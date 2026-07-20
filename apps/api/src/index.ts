import 'dotenv/config';
import http from 'node:http';
import { loadConfig } from '@siem/config';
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

const config = loadConfig();
const logger = createLogger({ service: 'siem-api' });

const port = Number(process.env.PORT ?? config.API_PORT);
const frontendOrigin = process.env.FRONTEND_ORIGIN ?? 'http://localhost:5173';
const ingestApiKey = process.env.INGEST_API_KEY ?? config.INGEST_API_KEY;
const n8nAlertWebhookUrl = process.env.N8N_ALERT_WEBHOOK_URL;

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: frontendOrigin } });

const db = getDb();
const broker = new NatsBroker({ url: config.NATS_URL, user: config.NATS_USER, password: config.NATS_PASSWORD, logger });
const subjectNames = subjects(config.NATS_STREAM_PREFIX);

app.use(cors({ origin: frontendOrigin }));
app.use(express.json({ limit: '2mb' }));
app.use(metricsMiddleware);
registerMetricsRoute(app);

registerHealthRoutes(app, { db, broker });

registerAuthRoutes(app, {
  db,
  accessSecret: config.JWT_ACCESS_SECRET,
  refreshSecret: config.JWT_REFRESH_SECRET,
  accessTtl: config.JWT_ACCESS_TTL,
  refreshTtlSeconds: 7 * 24 * 60 * 60,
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

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'siem-api', now: new Date().toISOString() });
});

app.post('/api/logs', verifyIngestKey, async (req, res, next) => {
  try {
    await publishToDurablePipeline(req.body);
    res.status(202).json({ accepted: true });
  } catch (error) {
    next(error);
  }
});

app.post('/api/logs/bulk', verifyIngestKey, async (req, res, next) => {
  try {
    const payloads = Array.isArray(req.body) ? req.body : [req.body];
    const bounded = payloads.slice(0, 1000);
    for (const payload of bounded) await publishToDurablePipeline(payload);
    res.status(202).json({ accepted: bounded.length });
  } catch (error) {
    next(error);
  }
});

app.post('/api/test/generate', async (req, res, next) => {
  try {
    const type = String(req.body?.type ?? 'normal');
    const payloads = generateAttackSequence(type);
    for (const payload of payloads) await publishToDurablePipeline(payload);
    res.status(201).json({ generated: payloads.length, type });
  } catch (error) {
    next(error);
  }
});

app.get('/api/reports/summary', async (req, res, next) => {
  try {
    const hours = Math.min(Math.max(Number(req.query.hours ?? 24), 1), 24 * 30);
    const tenantId = await resolveDefaultTenantUuid(db);
    res.json(await buildReportFromPostgres(db, tenantId, hours));
  } catch (error) {
    next(error);
  }
});

app.post('/api/reports/generate', async (req, res, next) => {
  try {
    const hours = Math.min(Math.max(Number(req.body?.hours ?? 24), 1), 24 * 30);
    const tenantId = await resolveDefaultTenantUuid(db);
    res.json(await buildReportFromPostgres(db, tenantId, hours));
  } catch (error) {
    next(error);
  }
});

io.on('connection', (socket) => {
  websocketConnections.inc();
  socket.emit('system:ready', { connectedAt: new Date().toISOString() });
  socket.on('disconnect', () => websocketConnections.dec());
});

/**
 * The only ingestion path now — parse/normalize/redact/archive/store/detect all happen once,
 * in the worker's durable pipeline. This used to be a "dual write" alongside a synchronous
 * in-memory store + a second, separate rule-evaluation pass here in the API process; that
 * duplication is gone (see docs/IMPLEMENTATION_STATUS.md). A publish failure now surfaces as a
 * real error to the caller instead of being silently logged while the request still reports
 * success.
 */
async function publishToDurablePipeline(input: unknown): Promise<void> {
  const source = typeof input === 'object' && input !== null ? (input as Record<string, unknown>).source : undefined;
  await broker.publish(subjectNames.logsRaw, {
    source: typeof source === 'string' ? source : 'demo-ingest-api',
    sourceType: 'application',
    integration: 'demo-api',
    payload: input
  });
}

async function forwardAlertToN8n(alertRow: unknown): Promise<void> {
  if (!n8nAlertWebhookUrl) return;
  try {
    const response = await fetch(n8nAlertWebhookUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ alert: alertRow, source: 'siem-api-live-feed' }),
      signal: AbortSignal.timeout(5000)
    });
    if (!response.ok) logger.warn({ status: response.status }, 'n8n webhook returned a non-2xx status');
  } catch (error) {
    logger.warn({ err: error }, 'Unable to forward alert to n8n');
  }
}

function verifyIngestKey(req: express.Request, res: express.Response, next: express.NextFunction) {
  const provided = req.header('x-api-key');
  if (provided !== ingestApiKey) return res.status(401).json({ error: 'Invalid or missing x-api-key' });
  next();
}

app.use((error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error(error);
  if (error instanceof z.ZodError) return res.status(400).json({ error: 'Invalid request', issues: error.issues });
  res.status(500).json({ error: error instanceof Error ? error.message : 'Internal server error' });
});

/**
 * Bridges the durable pipeline to the dashboard's live Socket.IO stream (Live Logs, and the
 * legacy 'alert:new' event) without replaying the stream's entire history on every API restart
 * — deliverPolicy: 'new' starts each of these durable consumers from the moment of creation, not
 * from the beginning of the stream (see packages/broker's DurableConsumeOptions). This also
 * forwards every real alert to n8n, which previously only happened for alerts created through
 * the now-removed in-memory demo path — real pipeline alerts never reached the n8n webhook
 * before this fix.
 */
async function subscribeLiveFeeds(): Promise<void> {
  await broker.subscribeDurable(
    `${config.NATS_STREAM_PREFIX}_logs`,
    'api-live-log-feed',
    subjectNames.logsNormalized,
    async (data) => {
      io.emit('log:new', canonicalDocumentToLegacyLogEvent(data as Record<string, any>));
    },
    { deliverPolicy: 'new' }
  );

  await broker.subscribeDurable(
    `${config.NATS_STREAM_PREFIX}_events`,
    'api-live-alert-feed',
    subjectNames.alertsCreated,
    async (data) => {
      const alertRow = data as typeof schema.alerts.$inferSelect;
      const [ruleRow] = await db.select({ ruleKey: schema.rules.ruleKey }).from(schema.rules).where(eq(schema.rules.id, alertRow.ruleId));
      const legacyAlert = alertRowToLegacyAlert(alertRow, ruleRow?.ruleKey ?? 'unknown');
      io.emit('alert:new', legacyAlert);
      void forwardAlertToN8n(alertRow);
    },
    { deliverPolicy: 'new' }
  );
}

async function connectBrokerWithRetry(maxAttempts = 10, delayMs = 2000): Promise<void> {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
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
      logger.warn({ err: error, attempt, maxAttempts }, 'NATS connection attempt failed, retrying');
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  logger.error('Could not connect to NATS after retries; readiness checks will report not-ready until it recovers');
}

async function main(): Promise<void> {
  await connectBrokerWithRetry();
  await subscribeLiveFeeds();

  server.listen(port, () => {
    logger.info({ port, frontendOrigin }, 'SIEM API listening');
  });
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
