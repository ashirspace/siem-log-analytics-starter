import 'dotenv/config';
import http from 'node:http';
import { loadConfig } from '@siem/config';
import { createLogger } from '@siem/logger';
import { NatsBroker, subjects } from '@siem/broker';
import { getDb, schema } from '@siem/database';
import { and, eq } from 'drizzle-orm';
import cors from 'cors';
import express from 'express';
import { Server } from 'socket.io';
import { z } from 'zod';
import { generateAttackSequence } from './generator.js';
import { registerHealthRoutes } from './health.js';
import { buildReportFromMySql } from './report.js';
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
import { registerWebsiteConnectionRoutes } from './routes/website-connections.js';
import { metricsMiddleware, registerMetricsRoute, websocketConnections } from './metrics.js';
import { resolveDefaultTenantUuid } from './lib/tenant.js';
import { alertRowToLegacyAlert, canonicalDocumentToLegacyLogEvent } from './lib/legacy-mappers.js';
import { hashWebsiteApiKey, safelyEqualApiKeys } from './lib/website-keys.js';

const config = loadConfig();
const logger = createLogger({ service: 'siem-api' });

const port = Number(process.env.PORT ?? config.API_PORT);
const frontendOrigin = process.env.FRONTEND_ORIGIN ?? 'http://localhost:5173';
const ingestApiKey = process.env.INGEST_API_KEY ?? config.INGEST_API_KEY;
const configuredIngestKeys = [
  ...(config.INGEST_API_KEYS?.split(',') ?? []),
  ...(ingestApiKey ? [ingestApiKey] : [])
].map((key) => key.trim()).filter(Boolean);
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
registerWebsiteConnectionRoutes(app, {
  db,
  accessSecret: config.JWT_ACCESS_SECRET,
  ingestApiKeyHeader: config.INGEST_API_KEY_HEADER
});
registerLegacyRoutes(app, { db, io });

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'siem-api', now: new Date().toISOString() });
});

app.post('/api/logs', verifyIngestKey, ingestOne);
app.post('/api/ingest/:connectionId', verifyIngestKey, verifyConnectionPath, ingestOne);
app.post('/api/logs/bulk', verifyIngestKey, ingestBulk);
app.post('/api/ingest/:connectionId/bulk', verifyIngestKey, verifyConnectionPath, ingestBulk);

async function ingestOne(req: express.Request, res: express.Response, next: express.NextFunction) {
  try {
    const ingestContext = res.locals.ingestContext as IngestContext;
    await publishToDurablePipeline(req.body, ingestContext);
    await markWebsiteLogReceived(ingestContext);
    res.status(202).json({ accepted: true });
  } catch (error) {
    next(error);
  }
}

async function ingestBulk(req: express.Request, res: express.Response, next: express.NextFunction) {
  try {
    const ingestContext = res.locals.ingestContext as IngestContext;
    const payloads = Array.isArray(req.body) ? req.body : [req.body];
    const bounded = payloads.slice(0, 1000);
    for (const payload of bounded) await publishToDurablePipeline(payload, ingestContext);
    await markWebsiteLogReceived(ingestContext);
    res.status(202).json({ accepted: bounded.length });
  } catch (error) {
    next(error);
  }
}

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
    res.json(await buildReportFromMySql(db, tenantId, hours));
  } catch (error) {
    next(error);
  }
});

app.post('/api/reports/generate', async (req, res, next) => {
  try {
    const hours = Math.min(Math.max(Number(req.body?.hours ?? 24), 1), 24 * 30);
    const tenantId = await resolveDefaultTenantUuid(db);
    res.json(await buildReportFromMySql(db, tenantId, hours));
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
interface IngestContext {
  websiteConnectionId?: string;
  tenantName?: string;
  sourceName?: string;
}

async function publishToDurablePipeline(input: unknown, ingestContext: IngestContext = {}): Promise<void> {
  const source = typeof input === 'object' && input !== null ? (input as Record<string, unknown>).source : undefined;
  const payload =
    ingestContext.sourceName && input && typeof input === 'object' && !Array.isArray(input)
      ? { ...(input as Record<string, unknown>), source: ingestContext.sourceName }
      : input;
  await broker.publish(subjectNames.logsRaw, {
    tenantId: ingestContext.tenantName,
    source: ingestContext.sourceName ?? (typeof source === 'string' ? source : 'demo-ingest-api'),
    sourceType: 'application',
    integration: ingestContext.websiteConnectionId
      ? `website-http:${ingestContext.websiteConnectionId}`
      : 'demo-api',
    payload
  });
}

async function markWebsiteLogReceived(ingestContext: IngestContext): Promise<void> {
  if (!ingestContext.websiteConnectionId) return;
  const now = new Date();
  await db
    .update(schema.websiteConnections)
    .set({ lastReceivedAt: now, updatedAt: now })
    .where(eq(schema.websiteConnections.id, ingestContext.websiteConnectionId));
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

async function verifyIngestKey(req: express.Request, res: express.Response, next: express.NextFunction) {
  try {
    const headerName = config.INGEST_API_KEY_HEADER;
    const provided = req.header(headerName);
    if (!provided) return res.status(401).json({ error: `Invalid or missing ${headerName}` });

    if (configuredIngestKeys.some((key) => safelyEqualApiKeys(provided, key))) {
      res.locals.ingestContext = {};
      return next();
    }

    const [websiteConnection] = await db
      .select({
        id: schema.websiteConnections.id,
        tenantName: schema.tenants.name,
        sourceName: schema.websiteConnections.sourceName
      })
      .from(schema.websiteConnections)
      .innerJoin(schema.tenants, eq(schema.websiteConnections.tenantId, schema.tenants.id))
      .where(
        and(
          eq(schema.websiteConnections.apiKeyHash, hashWebsiteApiKey(provided)),
          eq(schema.websiteConnections.active, true)
        )
      );

    if (!websiteConnection) {
      return res.status(401).json({ error: `Invalid or missing ${headerName}` });
    }

    res.locals.ingestContext = {
      websiteConnectionId: websiteConnection.id,
      tenantName: websiteConnection.tenantName,
      sourceName: websiteConnection.sourceName
    } satisfies IngestContext;
    next();
  } catch (error) {
    next(error);
  }
}

function verifyConnectionPath(req: express.Request, res: express.Response, next: express.NextFunction) {
  const ingestContext = res.locals.ingestContext as IngestContext;
  if (!ingestContext.websiteConnectionId || ingestContext.websiteConnectionId !== String(req.params.connectionId)) {
    return res.status(401).json({ error: 'The ingestion URL and API key do not belong to the same connection' });
  }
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
