import 'dotenv/config';
import { createHmac, randomUUID } from 'node:crypto';
import http from 'node:http';
import { loadConfig } from '@siem/config';
import type { RawLogMessage } from '@siem/event-schema';
import { createLogger } from '@siem/logger';
import { NatsBroker, subjects } from '@siem/broker';
import { getDb, schema } from '@siem/database';
import { eq } from 'drizzle-orm';
import cors from 'cors';
import express from 'express';
import { Server } from 'socket.io';
import { z } from 'zod';
import { generateAttackSequence } from './generator.js';
import { registerHealthRoutes } from './health.js';
import { buildReportFromPostgres } from './report.js';
import { registerAuthRoutes } from './auth/routes.js';
import { registerAlertRoutes } from './routes/alerts.js';
import { registerIncidentRoutes } from './routes/incidents.js';
import { registerOverviewRoutes } from './routes/overview.js';
import { registerRuleRoutes } from './routes/rules.js';
import { registerSourceRoutes } from './routes/sources.js';
import { registerAuditRoutes } from './routes/audit.js';
import { registerReportRoutes } from './routes/reports.js';
import { registerFeedbackRoutes } from './routes/feedback.js';
import { registerUserRoutes } from './routes/users.js';
import { registerLegacyRoutes } from './routes/legacy.js';
import { metricsMiddleware, registerMetricsRoute, websocketConnections } from './metrics.js';
import { resolveDefaultTenantUuid } from './lib/tenant.js';
import { alertRowToLegacyAlert, canonicalDocumentToLegacyLogEvent } from './lib/legacy-mappers.js';
import { buildRawLogMessage, createIngestAuthentication } from './ingest.js';

const config = loadConfig();
const logger = createLogger({ service: 'siem-api' });
const port = Number(process.env.PORT ?? config.API_PORT);
const frontendOrigins = (process.env.FRONTEND_ORIGIN ?? config.CORS_ORIGINS)
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);
const n8nAlertWebhookUrl = config.N8N_ALERT_WEBHOOK_URL ?? config.N8N_WEBHOOK_URL;
const authenticateIngest = createIngestAuthentication(config);

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: frontendOrigins } });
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

app.use(cors({ origin: frontendOrigins }));
app.use(express.json({ limit: config.INGEST_BODY_LIMIT }));
app.use(metricsMiddleware);
registerMetricsRoute(app);
registerHealthRoutes(app, { db, broker });

registerAuthRoutes(app, {
  db,
  accessSecret: config.JWT_ACCESS_SECRET,
  refreshSecret: config.JWT_REFRESH_SECRET,
  accessTtl: config.JWT_ACCESS_TTL,
  refreshTtlSeconds: parseDurationSeconds(config.JWT_REFRESH_TTL),
  rateLimitWindowMs: config.AUTH_RATE_LIMIT_WINDOW_MS,
  rateLimitMax: config.AUTH_RATE_LIMIT_MAX
});
registerAlertRoutes(app, { db, io, broker, streamPrefix: config.NATS_STREAM_PREFIX, accessSecret: config.JWT_ACCESS_SECRET });
registerIncidentRoutes(app, { db, io, broker, streamPrefix: config.NATS_STREAM_PREFIX, accessSecret: config.JWT_ACCESS_SECRET });
registerOverviewRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerRuleRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerSourceRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerAuditRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerReportRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET, reportsPath: config.REPORTS_PATH });
registerFeedbackRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerUserRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerLegacyRoutes(app, { db, io });

app.get('/api/health', (_request, response) => {
  response.json({ status: 'ok', service: 'siem-api', now: new Date().toISOString() });
});

app.post('/api/logs', authenticateIngest, async (request, response, next) => {
  try {
    const requestId = request.header('x-request-id') ?? randomUUID();
    const message = buildRawLogMessage(request.body, request, config, requestId);
    await publishToDurablePipeline(message);
    response.status(202).json({ status: 'accepted', accepted: 1, requestId });
  } catch (error) {
    next(error);
  }
});

app.post('/api/logs/bulk', authenticateIngest, async (request, response, next) => {
  try {
    if (!Array.isArray(request.body)) {
      return response.status(400).json({ error: 'invalid_batch', message: 'Bulk ingestion requires a JSON array' });
    }
    if (request.body.length === 0 || request.body.length > config.INGEST_MAX_BATCH_SIZE) {
      return response.status(400).json({
        error: 'invalid_batch_size',
        message: `Batch size must be between 1 and ${config.INGEST_MAX_BATCH_SIZE}`
      });
    }
    const batchRequestId = request.header('x-request-id') ?? randomUUID();
    const messages = request.body.map((payload, index) =>
      buildRawLogMessage(payload, request, config, `${batchRequestId}:${index + 1}`)
    );
    for (const message of messages) await publishToDurablePipeline(message);
    response.status(202).json({ status: 'accepted', accepted: messages.length, requestId: batchRequestId });
  } catch (error) {
    next(error);
  }
});

app.post('/api/test/generate', async (request, response, next) => {
  try {
    const type = String(request.body?.type ?? 'normal');
    const payloads = generateAttackSequence(type);
    for (const [index, payload] of payloads.entries()) {
      await publishToDurablePipeline({
        tenantId: config.DEFAULT_TENANT_ID,
        source: config.INGEST_DEFAULT_SOURCE,
        sourceType: config.INGEST_DEFAULT_SOURCE_TYPE,
        integration: config.INGEST_DEFAULT_INTEGRATION,
        requestId: `test:${type}:${index + 1}:${randomUUID()}`,
        payload
      });
    }
    response.status(201).json({ generated: payloads.length, type });
  } catch (error) {
    next(error);
  }
});

app.get('/api/reports/summary', async (request, response, next) => {
  try {
    const hours = Math.min(Math.max(Number(request.query.hours ?? 24), 1), 24 * 30);
    const tenantId = await resolveDefaultTenantUuid(db);
    response.json(await buildReportFromPostgres(db, tenantId, hours));
  } catch (error) {
    next(error);
  }
});

app.post('/api/reports/generate', async (request, response, next) => {
  try {
    const hours = Math.min(Math.max(Number(request.body?.hours ?? 24), 1), 24 * 30);
    const tenantId = await resolveDefaultTenantUuid(db);
    response.json(await buildReportFromPostgres(db, tenantId, hours));
  } catch (error) {
    next(error);
  }
});

io.on('connection', (socket) => {
  websocketConnections.inc();
  socket.emit(config.SOCKET_READY_EVENT, { connectedAt: new Date().toISOString() });
  socket.on('disconnect', () => websocketConnections.dec());
});

async function publishToDurablePipeline(message: RawLogMessage): Promise<void> {
  await broker.publish(subjectNames.logsRaw, message, { msgId: message.requestId });
}

async function forwardAlertToN8n(payload: unknown): Promise<void> {
  if (!config.N8N_ENABLED || !n8nAlertWebhookUrl) return;
  const body = JSON.stringify(payload);
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (config.N8N_WEBHOOK_SECRET) {
    headers[config.N8N_WEBHOOK_SECRET_HEADER] = `sha256=${createHmac('sha256', config.N8N_WEBHOOK_SECRET).update(body).digest('hex')}`;
  }

  for (let attempt = 1; attempt <= config.N8N_WEBHOOK_MAX_ATTEMPTS; attempt++) {
    try {
      const response = await fetch(n8nAlertWebhookUrl, {
        method: 'POST',
        headers,
        body,
        signal: AbortSignal.timeout(config.N8N_WEBHOOK_TIMEOUT_MS)
      });
      if (response.ok) return;
      logger.warn({ status: response.status, attempt }, 'n8n webhook returned a non-2xx status');
    } catch (error) {
      logger.warn({ err: error, attempt }, 'Unable to forward alert to n8n');
    }
    if (attempt < config.N8N_WEBHOOK_MAX_ATTEMPTS) {
      await new Promise((resolve) => setTimeout(resolve, config.N8N_WEBHOOK_RETRY_MS * 2 ** (attempt - 1)));
    }
  }
  logger.error({ attempts: config.N8N_WEBHOOK_MAX_ATTEMPTS }, 'n8n webhook delivery exhausted configured attempts');
  throw new Error('n8n webhook delivery exhausted configured attempts');
}

app.use((error: unknown, _request: express.Request, response: express.Response, _next: express.NextFunction) => {
  logger.error({ err: error }, 'API request failed');
  if (error instanceof z.ZodError) return response.status(400).json({ error: 'invalid_request', issues: error.issues });
  if (error instanceof SyntaxError && 'body' in error) {
    return response.status(400).json({ error: 'invalid_json', message: 'Request body is not valid JSON' });
  }
  response.status(500).json({ error: 'internal_error', message: 'Internal server error' });
});

async function subscribeLiveFeeds(): Promise<void> {
  await broker.subscribeDurable(
    `${config.NATS_STREAM_PREFIX}_logs`,
    'api-live-log-feed',
    subjectNames.logsNormalized,
    async (data) => {
      io.emit(config.SOCKET_LOG_EVENT, canonicalDocumentToLegacyLogEvent(data as Record<string, any>));
    },
    { deliverPolicy: 'new' }
  );

  await broker.subscribeDurable(
    `${config.NATS_STREAM_PREFIX}_events`,
    'api-live-alert-feed',
    subjectNames.alertsCreated,
    async (data) => {
      const outbound = data as typeof schema.alerts.$inferSelect & {
        classification?: string;
        sourceEvent?: Record<string, unknown>;
        rule?: Record<string, unknown>;
      };
      const [ruleRow] = await db.select({ ruleKey: schema.rules.ruleKey }).from(schema.rules).where(eq(schema.rules.id, outbound.ruleId));
      const socketPayload = {
        ...alertRowToLegacyAlert(outbound, ruleRow?.ruleKey ?? 'unknown'),
        classification: outbound.classification,
        sourceEvent: outbound.sourceEvent,
        rule: outbound.rule
      };
      io.emit(config.SOCKET_ALERT_EVENT, socketPayload);
      await forwardAlertToN8n({
        schemaVersion: config.ALERT_PAYLOAD_SCHEMA_VERSION,
        type: config.N8N_ALERT_EVENT_TYPE,
        emittedAt: new Date().toISOString(),
        alert: socketPayload
      });
    },
    {
      deliverPolicy: 'new',
      maxDeliver: config.NATS_CONSUMER_MAX_DELIVER,
      backoffBaseMs: config.NATS_CONSUMER_BACKOFF_MS
    }
  );
}

async function connectBrokerWithRetry(): Promise<void> {
  for (let attempt = 1; attempt <= config.NATS_CONNECT_MAX_ATTEMPTS; attempt++) {
    try {
      await broker.connect();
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
      return;
    } catch (error) {
      logger.warn({ err: error, attempt, maxAttempts: config.NATS_CONNECT_MAX_ATTEMPTS }, 'NATS connection attempt failed, retrying');
      await new Promise((resolve) => setTimeout(resolve, config.NATS_CONNECT_RETRY_MS));
    }
  }
  throw new Error(`Could not connect to NATS after ${config.NATS_CONNECT_MAX_ATTEMPTS} attempts`);
}

async function main(): Promise<void> {
  await connectBrokerWithRetry();
  await subscribeLiveFeeds();
  server.listen(port, () => logger.info({ port, frontendOrigins }, 'SIEM API listening'));
}

function parseDurationSeconds(value: string): number {
  const match = /^(\d+)(s|m|h|d)$/.exec(value.trim());
  if (!match) throw new Error(`Unsupported duration "${value}"; use s, m, h, or d suffixes`);
  const multiplier = { s: 1, m: 60, h: 3600, d: 86_400 }[match[2] as 's' | 'm' | 'h' | 'd'];
  return Number(match[1]) * multiplier;
}

main().catch((error) => {
  logger.error({ err: error }, 'Fatal startup error');
  process.exit(1);
});

process.on('SIGTERM', async () => {
  logger.info('SIGTERM received, shutting down gracefully');
  await broker.close();
  server.close(() => process.exit(0));
});
