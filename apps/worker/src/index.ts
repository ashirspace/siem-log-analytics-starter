import 'dotenv/config';
import http from 'node:http';
import { loadConfig } from '@siem/config';
import { createLogger } from '@siem/logger';
import { NatsBroker, subjects } from '@siem/broker';
import { getDb, schema } from '@siem/database';
import { createArchiveProvider } from '@siem/archive';
import {
  AssetEnrichmentProvider,
  UserEnrichmentProvider,
  createGeoIpProvider,
  createThreatIntelProvider
} from '@siem/enrichment';
import { createCorrelationProvider } from '@siem/correlation';
import { loadParserRegistry } from '@siem/parsers';
import { loadNormalizationConfiguration } from '@siem/normalization';
import { registry as metricsRegistry } from './metrics.js';
import {
  DEFAULT_RULES,
  DetectionEngine,
  loadDeclarativeRules,
  loadRiskScoringConfiguration,
  loadSigmaDirectory,
  sigmaRuleToRule,
  type RuleOverride
} from '@siem/detection-engine';
import { eq, sql } from 'drizzle-orm';
import { createPipelineHandler } from './pipeline/consumer.js';
import { createEnrichAndDetectHandler } from './pipeline/enrich-and-detect.js';
import { resolveTenantUuid } from './pipeline/tenant.js';
import { syncRulesToDatabase } from './pipeline/rules-sync.js';

const config = loadConfig();
const logger = createLogger({ service: 'siem-worker' });
const mode = config.WORKER_MODE;
const db = getDb();
const broker = new NatsBroker({
  url: config.NATS_URL,
  user: config.NATS_USER,
  password: config.NATS_PASSWORD,
  logger,
  reconnectWaitMs: config.NATS_RECONNECT_WAIT_MS,
  maxReconnectAttempts: config.NATS_MAX_RECONNECT_ATTEMPTS,
  duplicateWindowMs: config.NATS_DUPLICATE_WINDOW_MS,
  maxBackoffMs: config.NATS_MAX_BACKOFF_MS
});
const subjectNames = subjects(config.NATS_STREAM_PREFIX);
let ready = false;

async function connectWithRetry(): Promise<void> {
  for (let attempt = 1; attempt <= config.NATS_CONNECT_MAX_ATTEMPTS; attempt++) {
    try {
      await broker.connect();
      return;
    } catch (error) {
      logger.warn(
        { err: error, attempt, maxAttempts: config.NATS_CONNECT_MAX_ATTEMPTS },
        'NATS connection attempt failed, retrying'
      );
      await new Promise((resolve) => setTimeout(resolve, config.NATS_CONNECT_RETRY_MS));
    }
  }
  throw new Error(`Could not connect to NATS after ${config.NATS_CONNECT_MAX_ATTEMPTS} attempts`);
}

async function main(): Promise<void> {
  logger.info({ mode }, 'Starting SIEM worker');
  await connectWithRetry();
  await db.execute(sql`select 1`);
  logger.info({ subjects: subjectNames }, 'Worker connected to Postgres and NATS JetStream');

  if (mode === 'pipeline') await startPipeline();
  ready = true;

  const healthServer = http.createServer((request, response) => {
    if (request.url === '/health') {
      response.writeHead(ready ? 200 : 503, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ ready, mode }));
      return;
    }
    if (request.url === '/metrics') {
      metricsRegistry
        .metrics()
        .then((body) => {
          response.writeHead(200, { 'content-type': metricsRegistry.contentType });
          response.end(body);
        })
        .catch((error) => {
          logger.error({ err: error }, 'Failed to render metrics');
          response.writeHead(500);
          response.end();
        });
      return;
    }
    response.writeHead(404);
    response.end();
  });

  healthServer.listen(config.WORKER_HEALTH_PORT, () =>
    logger.info({ port: config.WORKER_HEALTH_PORT }, 'Worker health and metrics endpoint listening')
  );

  process.on('SIGTERM', async () => {
    logger.info('SIGTERM received, shutting down worker');
    await broker.close();
    healthServer.close(() => process.exit(0));
  });
}

async function startPipeline(): Promise<void> {
  const archive = createArchiveProvider({
    provider: config.ARCHIVE_PROVIDER,
    filesystemPath: config.ARCHIVE_PATH,
    minioEndpoint: config.MINIO_ENDPOINT,
    minioAccessKey: config.MINIO_ACCESS_KEY,
    minioSecretKey: config.MINIO_SECRET_KEY,
    minioBucket: config.MINIO_BUCKET
  });
  logger.info({ provider: config.ARCHIVE_PROVIDER }, 'Archive provider selected');

  await broker.ensureStream(`${config.NATS_STREAM_PREFIX}_logs`, [
    subjectNames.logsRaw,
    subjectNames.logsNormalized,
    subjectNames.logsEnriched,
    subjectNames.logsDeadLetter
  ]);
  await broker.ensureStream(`${config.NATS_STREAM_PREFIX}_events`, [
    subjectNames.alertsCreated,
    subjectNames.alertsUpdated,
    subjectNames.incidentsCreated,
    subjectNames.incidentsUpdated,
    subjectNames.auditEvents,
    subjectNames.reportsRequested,
    subjectNames.reportsCompleted,
    subjectNames.sourcesHealth
  ]);

  const configuredRules = loadDeclarativeRules(config.DETECTION_RULES_PATH);
  const sigmaRules = config.ENABLE_SIGMA_RULES ? loadSigmaDirectory(config.SIGMA_RULES_PATH) : [];
  const sigmaAsRules = sigmaRules.map(sigmaRuleToRule);
  if (sigmaRules.some((rule) => rule.unsupported.length > 0)) {
    logger.warn(
      { unsupported: sigmaRules.filter((rule) => rule.unsupported.length > 0).map((rule) => ({ id: rule.id, unsupported: rule.unsupported })) },
      'Some Sigma rules contain unsupported constructs'
    );
  }

  const allRules = [...configuredRules, ...(config.ENABLE_BUILTIN_RULES ? DEFAULT_RULES : []), ...sigmaAsRules];
  const riskConfig = loadRiskScoringConfiguration(config.RISK_SCORING_CONFIG_PATH);
  const parserRegistry = loadParserRegistry(config.PARSER_CONFIG_PATH);
  const normalizationConfig = loadNormalizationConfiguration(config.NORMALIZATION_CONFIG_PATH);
  const tenantUuid = await resolveTenantUuid(db, config.DEFAULT_TENANT_ID);
  const ruleIdByKey = await syncRulesToDatabase(db, tenantUuid, allRules.map((rule) => rule.metadata));
  logger.info(
    {
      ruleCount: ruleIdByKey.size,
      configuredRuleCount: configuredRules.length,
      builtInRuleCount: config.ENABLE_BUILTIN_RULES ? DEFAULT_RULES.length : 0,
      sigmaRuleCount: sigmaAsRules.length
    },
    'Loaded and synced detection rules'
  );

  const correlation = createCorrelationProvider(config.CORRELATION_PROVIDER, db, config.REDIS_URL);
  const assets = new AssetEnrichmentProvider(config.ENRICHMENT_DATA_PATH);
  const users = new UserEnrichmentProvider(config.ENRICHMENT_DATA_PATH);
  const threatIntel = createThreatIntelProvider(config.THREAT_INTEL_PROVIDER, config.ENRICHMENT_DATA_PATH);
  const geoIp = createGeoIpProvider(config.GEOIP_PROVIDER, config.MAXMIND_DB_PATH);

  let ruleOverrides = new Map<string, RuleOverride>();
  async function refreshRuleOverrides(): Promise<void> {
    try {
      const rows = await db.select().from(schema.rules).where(eq(schema.rules.tenantId, tenantUuid));
      ruleOverrides = new Map(
        rows.map((row) => [
          row.ruleKey,
          {
            enabled: row.enabled,
            severity: row.severity,
            confidence: row.confidence,
            suppressionWindowSeconds: row.suppressionWindowSeconds
          }
        ])
      );
    } catch (error) {
      logger.warn({ err: error }, 'Failed to refresh rule overrides; retaining previous values');
    }
  }
  await refreshRuleOverrides();
  setInterval(() => void refreshRuleOverrides(), config.RULE_OVERRIDES_REFRESH_MS);

  const engine = new DetectionEngine(allRules, () => ruleOverrides);
  const onEventStored = createEnrichAndDetectHandler({
    db,
    broker,
    streamPrefix: config.NATS_STREAM_PREFIX,
    logger,
    correlation,
    assets,
    users,
    threatIntel,
    geoIp,
    engine,
    ruleIdByKey,
    riskConfig
  });

  const handler = createPipelineHandler({
    broker,
    archive,
    streamPrefix: config.NATS_STREAM_PREFIX,
    logger,
    registry: parserRegistry,
    normalizationConfig,
    defaultTenantId: config.DEFAULT_TENANT_ID,
    defaultOrganizationId: config.DEFAULT_ORGANIZATION_ID,
    onEventStored
  });
  await broker.subscribeDurable(`${config.NATS_STREAM_PREFIX}_logs`, 'pipeline-worker', subjectNames.logsRaw, handler, {
    maxDeliver: config.NATS_CONSUMER_MAX_DELIVER,
    backoffBaseMs: config.NATS_CONSUMER_BACKOFF_MS
  });
  logger.info({ subject: subjectNames.logsRaw }, 'Configuration-driven pipeline consumer subscribed');
}

main().catch((error) => {
  logger.error({ err: error }, 'Fatal worker startup error');
  process.exit(1);
});
