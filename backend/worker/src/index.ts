import 'dotenv/config';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { loadConfig } from '@siem/config';
import { createLogger } from '@siem/logger';
import { AwsBroker, subjects } from '@siem/broker';
import { getDb, schema } from '@siem/database';
import {
  AssetEnrichmentProvider,
  UserEnrichmentProvider,
  NoneThreatIntelProvider
} from '@siem/enrichment';
import { createCorrelationProvider, type CorrelationProvider } from '@siem/correlation';
import { registry as metricsRegistry } from './metrics.js';
import {
  DEFAULT_RULES,
  DetectionEngine,
  checkCollectorDisconnected,
  checkSourceSilence,
  loadSigmaDirectory,
  operationalRuleMetadata,
  sigmaRuleToRule,
  type RuleOverride
} from '@siem/detection-engine';
import { and, eq, sql } from 'drizzle-orm';
import { createPipelineHandler } from './pipeline/consumer.js';
import { createEnrichAndDetectHandler } from './pipeline/enrich-and-detect.js';
import { resolveTenantUuid } from './pipeline/tenant.js';
import { syncRulesToDatabase } from './pipeline/rules-sync.js';
import { startOutboxDispatcher } from './outbox-dispatcher.js';

const config = loadConfig();
const logger = createLogger({ service: 'siem-worker' });

const db = getDb();
const broker = new AwsBroker({
  region: config.AWS_REGION,
  endpoint: config.AWS_ENDPOINT_URL,
  logsTopicArn: config.AWS_SNS_LOGS_TOPIC_ARN,
  eventsTopicArn: config.AWS_SNS_EVENTS_TOPIC_ARN,
  pipelineQueueUrl: config.AWS_SQS_PIPELINE_QUEUE_URL,
  apiLiveLogQueueUrl: config.AWS_SQS_API_LIVE_LOG_QUEUE_URL,
  apiLiveAlertQueueUrl: config.AWS_SQS_API_LIVE_ALERT_QUEUE_URL,
  subjectPrefix: config.BROKER_SUBJECT_PREFIX,
  logger,
  visibilityTimeoutSeconds: config.AWS_SQS_VISIBILITY_TIMEOUT_SECONDS,
  waitTimeSeconds: config.AWS_SQS_WAIT_TIME_SECONDS,
  duplicateWindowMs: config.BROKER_DUPLICATE_WINDOW_MS
});
const subjectNames = subjects(config.BROKER_SUBJECT_PREFIX);

let ready = false;
let lastProcessedAt: Date | null = null;

async function connectWithRetry(): Promise<void> {
  let attempt = 0;
  for (;;) {
    attempt += 1;
    try {
      await broker.connect();
      return;
    } catch (error) {
      const delayMs = Math.min(
        config.BROKER_CONNECT_RETRY_MS * 2 ** Math.min(attempt - 1, 5),
        config.BROKER_MAX_BACKOFF_MS
      );
      logger.warn({ err: error, attempt, delayMs }, 'AWS broker connection attempt failed, retrying');
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
}

async function main(): Promise<void> {
  logger.info('Starting SIEM pipeline worker');
  await connectWithRetry();
  await db.execute(sql`select 1`);
  logger.info({ subjects: subjectNames }, 'Worker connected to MySQL and AWS SNS/SQS');

  const sigmaRules = loadSigmaDirectory(config.SIGMA_RULES_PATH);
  const sigmaAsRules = sigmaRules.map(sigmaRuleToRule);
  if (sigmaRules.some((rule) => rule.unsupported.length > 0)) {
    logger.warn(
      { unsupported: sigmaRules.filter((r) => r.unsupported.length > 0).map((r) => ({ id: r.id, unsupported: r.unsupported })) },
      'Some Sigma rules contain constructs outside the supported subset (see docs/SIGMA_SUPPORT.md)'
    );
  }
  const allRules = [...DEFAULT_RULES, ...sigmaAsRules];

  const tenantUuid = await resolveTenantUuid(db, 'default');
  const ruleIdByKey = await syncRulesToDatabase(db, tenantUuid, [
    ...allRules.map((rule) => rule.metadata),
    ...operationalRuleMetadata
  ]);
  logger.info({ ruleCount: ruleIdByKey.size, sigmaRuleCount: sigmaAsRules.length }, 'Synced detection rules into MySQL');

  const correlation = createCorrelationProvider(db);
  const assets = new AssetEnrichmentProvider(config.ENRICHMENT_DATA_PATH);
  const users = new UserEnrichmentProvider(config.ENRICHMENT_DATA_PATH);
  const threatIntel = new NoneThreatIntelProvider();

  let ruleOverrides = new Map<string, RuleOverride>();
  async function refreshRuleOverrides(): Promise<void> {
    try {
      const rows = await db.select().from(schema.rules).where(eq(schema.rules.tenantId, tenantUuid));
      const next = new Map<string, RuleOverride>();
      for (const row of rows) {
        next.set(row.ruleKey, {
          enabled: row.enabled,
          severity: row.severity,
          confidence: row.confidence,
          suppressionWindowSeconds: row.suppressionWindowSeconds
        });
      }
      ruleOverrides = next;
    } catch (error) {
      logger.warn({ err: error }, 'Failed to refresh rule overrides from MySQL (keeping previous values)');
    }
  }
  await refreshRuleOverrides();
  const ruleOverridesRefreshMs = config.RULE_OVERRIDES_REFRESH_MS;
  setInterval(() => void refreshRuleOverrides(), ruleOverridesRefreshMs);
  logger.info({ intervalMs: ruleOverridesRefreshMs }, 'Rule overrides (enabled/severity/confidence/suppression) refresh scheduled');

  const engine = new DetectionEngine(allRules, () => ruleOverrides);

  const detectStoredEvent = createEnrichAndDetectHandler({
    db,
    broker,
    streamPrefix: config.BROKER_SUBJECT_PREFIX,
    logger,
    correlation,
    assets,
    users,
    threatIntel,
    engine,
    ruleIdByKey
  });
  const onEventStored: typeof detectStoredEvent = async (...args) => {
    await detectStoredEvent(...args);
    lastProcessedAt = new Date();
  };

  const handler = createPipelineHandler({
    broker,
    streamPrefix: config.BROKER_SUBJECT_PREFIX,
    logger,
    onEventStored,
    eventRetentionHours: config.EVENT_RETENTION_HOURS,
    deadLetterRetentionDays: config.DEAD_LETTER_RETENTION_DAYS
  });
  await broker.subscribeDurable(`${config.BROKER_SUBJECT_PREFIX}_raw`, 'pipeline-worker', subjectNames.logsRaw, handler, {
    maxDeliver: config.BROKER_CONSUMER_MAX_DELIVER,
    backoffBaseMs: config.BROKER_CONSUMER_BACKOFF_MS,
    maxBackoffMs: config.BROKER_MAX_BACKOFF_MS,
    concurrency: config.WORKER_CONCURRENCY
  });
  logger.info('Pipeline consumer subscribed to siem.logs.raw');

  startOutboxDispatcher({
    db,
    logger,
    enabled: config.N8N_ENABLED,
    webhookUrl: config.N8N_ALERT_WEBHOOK_URL ?? config.N8N_WEBHOOK_URL,
    webhookSecret: config.N8N_WEBHOOK_SECRET,
    maxAttempts: config.N8N_MAX_ATTEMPTS
  });

  const operationalSweepMs = 60_000;
  setInterval(() => {
    void runOperationalSweep(tenantUuid, correlation, ruleIdByKey);
  }, operationalSweepMs);
  logger.info({ intervalMs: operationalSweepMs }, 'Operational sweep (source-silence, collector-disconnected) scheduled');

  ready = true;

  const healthServer = http.createServer((req, res) => {
    if (req.url === '/health/live') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'healthy', service: 'worker' }));
      return;
    }
    if (req.url === '/health' || req.url === '/health/ready') {
      res.writeHead(ready ? 200 : 503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ready, consumerActive: ready, lastProcessedAt }));
      return;
    }
    if (req.url === '/metrics') {
      metricsRegistry
        .metrics()
        .then((body) => {
          res.writeHead(200, { 'content-type': metricsRegistry.contentType });
          res.end(body);
        })
        .catch((error) => {
          logger.error({ err: error }, 'Failed to render metrics');
          res.writeHead(500);
          res.end();
        });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  healthServer.listen(9100, () => logger.info('Worker health endpoint listening on :9100/health and :9100/metrics'));

  process.on('SIGTERM', async () => {
    logger.info('SIGTERM received, shutting down worker');
    await broker.close();
    healthServer.close(() => process.exit(0));
  });
}

async function runOperationalSweep(
  tenantUuid: string,
  correlation: CorrelationProvider,
  ruleIdByKey: Map<string, string>
): Promise<void> {
  try {
    const [silent, disconnected] = await Promise.all([
      checkSourceSilence(db, correlation, tenantUuid),
      checkCollectorDisconnected(db, correlation, tenantUuid)
    ]);

    for (const detection of [...silent, ...disconnected]) {
      const ruleDbId = ruleIdByKey.get(detection.ruleId);
      if (!ruleDbId) {
        await correlation.releaseSuppression(tenantUuid, detection.dedupeKey);
        continue;
      }
      try {
        const now = new Date();
        const detectionIdentity = createHash('sha256')
          .update(`${detection.dedupeKey}:${Math.floor(now.getTime() / 3_600_000)}`)
          .digest('hex');
        await db
          .insert(schema.alerts)
          .values({
            tenantId: tenantUuid,
            ruleId: ruleDbId,
            ruleVersion: 1,
            detectionIdentity,
            title: detection.title,
            explanation: detection.explanation,
            severity: 'medium',
            confidence: 90,
            riskScore: 40,
            status: 'open',
            firstSeen: now,
            lastSeen: now,
            eventCount: 0,
            dedupeKey: detection.dedupeKey
          })
          .onDuplicateKeyUpdate({ set: { detectionIdentity } });
        const [alertRow] = await db
          .select()
          .from(schema.alerts)
          .where(
            and(
              eq(schema.alerts.tenantId, tenantUuid),
              eq(schema.alerts.detectionIdentity, detectionIdentity)
            )
          );
        if (!alertRow) throw new Error(`Operational alert could not be reloaded: ${detectionIdentity}`);
        await broker.publish(subjectNames.alertsCreated, alertRow, { msgId: `alert:${alertRow.id}` });
        logger.info({ ruleId: detection.ruleId, alertId: alertRow.id }, 'Operational alert created');
      } catch (error) {
        await correlation.releaseSuppression(tenantUuid, detection.dedupeKey).catch((releaseError) => {
          logger.error({ err: releaseError, dedupeKey: detection.dedupeKey }, 'Failed to release operational suppression claim');
        });
        throw error;
      }
    }

    await correlation.cleanupExpired();
  } catch (error) {
    logger.error({ err: error }, 'Operational sweep failed');
  }
}

main().catch((error) => {
  logger.error({ err: error }, 'Fatal worker startup error');
  process.exit(1);
});
