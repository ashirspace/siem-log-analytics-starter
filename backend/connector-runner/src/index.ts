import 'dotenv/config';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { AwsBroker, subjects } from '@siem/broker';
import { loadConfig } from '@siem/config';
import { ConnectorError, executeConnector } from '@siem/connectors';
import { getDb, schema } from '@siem/database';
import { createLogger } from '@siem/logger';
import { and, eq } from 'drizzle-orm';
import { connectorMetrics, registry } from './metrics.js';

const config = loadConfig();
const logger = createLogger({ service: 'connector-runner' });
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
let scanActive = false;
let shuttingDown = false;
let brokerReady = false;

const server = http.createServer(async (req, res) => {
  if (req.url === '/metrics') {
    res.writeHead(200, { 'content-type': registry.contentType });
    res.end(await registry.metrics());
    return;
  }
  if (req.url === '/health/ready') {
    const healthy = !config.CONNECTOR_RUNNER_ENABLED || (brokerReady && await broker.isHealthy());
    res.writeHead(healthy ? 200 : 503, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ status: healthy ? 'ready' : 'not_ready', enabled: config.CONNECTOR_RUNNER_ENABLED }));
    return;
  }
  res.writeHead(404).end();
});

async function scanDueConnectors(): Promise<void> {
  if (scanActive || shuttingDown || !config.CONNECTOR_RUNNER_ENABLED) return;
  scanActive = true;
  try {
    const rows = await db
      .select()
      .from(schema.connectors)
      .where(and(eq(schema.connectors.enabled, true), eq(schema.connectors.connectorType, 'http_pull')));
    const now = Date.now();
    const due = rows.filter((connector) => {
      const jitterSeconds = stableJitterSeconds(connector.id, connector.pollingIntervalSeconds);
      const anchor = connector.lastRunAt ?? connector.createdAt;
      return anchor.getTime() + (connector.pollingIntervalSeconds + jitterSeconds) * 1000 <= now;
    });
    for (let offset = 0; offset < due.length; offset += 4) {
      await Promise.allSettled(due.slice(offset, offset + 4).map(runScheduledConnector));
    }
  } catch (error) {
    logger.error({ err: error }, 'Scheduled connector scan failed');
  } finally {
    scanActive = false;
  }
}

async function runScheduledConnector(connector: typeof schema.connectors.$inferSelect): Promise<void> {
  try {
    const result = await executeConnector({
      db,
      broker,
      logsRawSubject: subjectNames.logsRaw,
      connector,
      trigger: 'scheduled',
      limits: {
        defaultTimeoutMs: config.CONNECTOR_DEFAULT_TIMEOUT_MS,
        maxResponseBytes: config.CONNECTOR_MAX_RESPONSE_BYTES,
        maxEventsPerRun: config.CONNECTOR_MAX_EVENTS_PER_RUN,
        maxPagesPerRun: config.CONNECTOR_MAX_PAGES_PER_RUN,
        allowPrivateNetworks: config.CONNECTOR_ALLOW_PRIVATE_NETWORKS,
        allowInsecureHttp: config.CONNECTOR_ALLOW_INSECURE_HTTP
      },
      logger,
      metrics: connectorMetrics
    });
    await db.insert(schema.auditLog).values({
      tenantId: connector.tenantId,
      actorType: 'system',
      action: 'connector.scheduled_execution',
      targetType: 'connector',
      targetId: connector.id,
      metadata: { runId: result.runId, status: result.status, eventsPublished: result.eventsPublished }
    });
  } catch (error) {
    if (error instanceof ConnectorError && error.code === 'RUN_ALREADY_ACTIVE') return;
    logger.error({ err: error, connectorId: connector.id }, 'Scheduled connector execution failed');
    await db.insert(schema.auditLog).values({
      tenantId: connector.tenantId,
      actorType: 'system',
      action: 'connector.scheduled_execution_failed',
      targetType: 'connector',
      targetId: connector.id,
      metadata: { errorCode: error instanceof ConnectorError ? error.code : 'UNKNOWN_ERROR' }
    });
  }
}

async function connectBrokerWithRetry(): Promise<void> {
  let attempt = 0;
  while (!shuttingDown) {
    try {
      await broker.connect();
      brokerReady = true;
      return;
    } catch (error) {
      brokerReady = false;
      attempt += 1;
      const delayMs = Math.min(config.BROKER_CONNECT_RETRY_MS * 2 ** Math.min(attempt - 1, 5), config.BROKER_MAX_BACKOFF_MS);
      logger.warn({ err: error, attempt, delayMs }, 'Connector runner broker connection failed; retrying');
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
}

function stableJitterSeconds(id: string, interval: number): number {
  const max = Math.min(30, Math.max(1, Math.floor(interval * 0.1)));
  return createHash('sha256').update(id).digest().readUInt32BE(0) % (max + 1);
}

async function main(): Promise<void> {
  server.listen(config.CONNECTOR_RUNNER_PORT, () => {
    logger.info(
      { port: config.CONNECTOR_RUNNER_PORT, enabled: config.CONNECTOR_RUNNER_ENABLED },
      'Connector runner health and metrics server listening'
    );
  });
  await connectBrokerWithRetry();
  if (config.CONNECTOR_RUNNER_ENABLED) {
    await scanDueConnectors();
    setInterval(() => void scanDueConnectors(), config.CONNECTOR_RUNNER_POLL_INTERVAL_MS).unref();
  }
}

main().catch((error) => {
  logger.error({ err: error }, 'Fatal connector runner startup error');
  process.exit(1);
});

process.on('SIGTERM', async () => {
  shuttingDown = true;
  logger.info('SIGTERM received, stopping connector runner');
  await broker.close();
  server.close(() => process.exit(0));
});
