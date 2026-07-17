import 'dotenv/config';
import http from 'node:http';
import { randomUUID } from 'node:crypto';
import { loadConfig } from '@siem/config';
import { createLogger } from '@siem/logger';
import { NatsBroker, subjects } from '@siem/broker';
import { getDb } from '@siem/database';
import cors from 'cors';
import express from 'express';
import { Server } from 'socket.io';
import { z } from 'zod';
import { generateAttackSequence } from './generator.js';
import { registerHealthRoutes } from './health.js';
import { normalizeLog } from './normalize.js';
import { buildReport } from './report.js';
import { evaluateRules } from './ruleEngine.js';
import { Store } from './store.js';
import type { Alert, Incident, LogEvent } from './types.js';
import { registerAuthRoutes } from './auth/routes.js';
import { registerAlertRoutes } from './routes/alerts.js';
import { registerIncidentRoutes } from './routes/incidents.js';
import { registerOverviewRoutes } from './routes/overview.js';
import { registerRuleRoutes } from './routes/rules.js';
import { registerSourceRoutes } from './routes/sources.js';
import { registerAuditRoutes } from './routes/audit.js';
import { registerReportRoutes } from './routes/reports.js';
import { metricsMiddleware, registerMetricsRoute, websocketConnections } from './metrics.js';

const config = loadConfig();
const logger = createLogger({ service: 'siem-api' });

const port = Number(process.env.PORT ?? config.API_PORT);
const frontendOrigin = process.env.FRONTEND_ORIGIN ?? 'http://localhost:5173';
const ingestApiKey = process.env.INGEST_API_KEY ?? config.INGEST_API_KEY;
const dataDir = process.env.DATA_DIR ?? './data';
const n8nAlertWebhookUrl = process.env.N8N_ALERT_WEBHOOK_URL;

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: frontendOrigin } });
const store = new Store(dataDir);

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
  refreshTtlSeconds: 7 * 24 * 60 * 60
});
registerAlertRoutes(app, { db, io, broker, streamPrefix: config.NATS_STREAM_PREFIX, accessSecret: config.JWT_ACCESS_SECRET });
registerIncidentRoutes(app, { db, io, broker, streamPrefix: config.NATS_STREAM_PREFIX, accessSecret: config.JWT_ACCESS_SECRET });
registerOverviewRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerRuleRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerSourceRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerAuditRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
registerReportRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET, reportsPath: config.REPORTS_PATH });

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'siem-demo-backend',
    eventsInMemory: store.events.length,
    alertsInMemory: store.alerts.length,
    now: new Date().toISOString()
  });
});

app.post('/api/logs', verifyIngestKey, async (req, res, next) => {
  try {
    const result = await ingestOne(req.body);
    res.status(202).json(result);
  } catch (error) {
    next(error);
  }
});

app.post('/api/logs/bulk', verifyIngestKey, async (req, res, next) => {
  try {
    const payloads = Array.isArray(req.body) ? req.body : [req.body];
    const results = [];
    for (const payload of payloads.slice(0, 1000)) results.push(await ingestOne(payload));
    res.status(202).json({ accepted: results.length, results });
  } catch (error) {
    next(error);
  }
});

app.get('/api/logs', (req, res) => {
  const limit = Math.min(Number(req.query.limit ?? 200), 1000);
  const severity = String(req.query.severity ?? 'all');
  const search = String(req.query.search ?? '').toLowerCase();
  let events = [...store.events].reverse();
  if (severity !== 'all') events = events.filter((event) => event.severity === severity);
  if (search) {
    events = events.filter((event) =>
      [event.message, event.source, event.service, event.host, event.sourceIp, event.user]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(search))
    );
  }
  res.json(events.slice(0, limit));
});

app.get('/api/alerts', (req, res) => {
  const limit = Math.min(Number(req.query.limit ?? 100), 500);
  const status = String(req.query.status ?? 'all');
  let alerts = [...store.alerts].reverse();
  if (status !== 'all') alerts = alerts.filter((alert) => alert.status === status);
  res.json(alerts.slice(0, limit));
});

app.patch('/api/alerts/:id', (req, res) => {
  const schema = z.object({ status: z.enum(['open', 'acknowledged', 'closed']) });
  const patch = schema.parse(req.body);
  const alert = store.updateAlert(req.params.id, patch);
  if (!alert) return res.status(404).json({ error: 'Alert not found' });
  io.emit('alert:updated', alert);
  res.json(alert);
});

app.post('/api/incidents', (req, res) => {
  const schema = z.object({
    alertId: z.string(),
    title: z.string().min(3),
    priority: z.enum(['info', 'low', 'medium', 'high', 'critical']),
    owner: z.string().optional(),
    notes: z.string().optional()
  });
  const input = schema.parse(req.body);
  const incident: Incident = {
    id: randomUUID(),
    createdAt: new Date().toISOString(),
    alertId: input.alertId,
    title: input.title,
    priority: input.priority,
    status: 'new',
    owner: input.owner,
    notes: input.notes
  };
  store.addIncident(incident);
  io.emit('incident:new', incident);
  res.status(201).json(incident);
});

app.get('/api/incidents', (_req, res) => {
  res.json([...store.incidents].reverse().slice(0, 200));
});

app.get('/api/reports/summary', (req, res) => {
  const hours = Math.min(Math.max(Number(req.query.hours ?? 24), 1), 24 * 30);
  res.json(buildReport(store.events, store.alerts, hours));
});

app.post('/api/reports/generate', (req, res) => {
  const hours = Math.min(Math.max(Number(req.body?.hours ?? 24), 1), 24 * 30);
  res.json(buildReport(store.events, store.alerts, hours));
});

app.post('/api/test/generate', async (req, res, next) => {
  try {
    const type = String(req.body?.type ?? 'normal');
    const payloads = generateAttackSequence(type);
    const results = [];
    for (const payload of payloads) results.push(await ingestOne(payload));
    res.status(201).json({ generated: results.length, type, results });
  } catch (error) {
    next(error);
  }
});

io.on('connection', (socket) => {
  websocketConnections.inc();
  socket.emit('system:ready', {
    connectedAt: new Date().toISOString(),
    eventCount: store.events.length,
    alertCount: store.alerts.length
  });
  socket.on('disconnect', () => websocketConnections.dec());
});

async function ingestOne(input: unknown): Promise<{ event: LogEvent; alerts: Alert[] }> {
  const event = normalizeLog(input);
  store.addEvent(event);
  io.emit('log:new', event);

  const alerts = evaluateRules(event, { allEvents: store.events, existingAlerts: store.alerts });
  for (const alert of alerts) {
    store.addAlert(alert);
    io.emit('alert:new', alert);
    void forwardAlertToN8n(alert, event);
  }

  void publishRawToDurablePipeline(input);

  return { event, alerts };
}

/**
 * Transitional dual-write (Phase 2): the in-memory path above is untouched so today's demo
 * keeps working exactly as before, while this also feeds the same raw payload into the real
 * durable pipeline (NATS -> worker -> parse/normalize/redact/archive/Postgres, see
 * apps/worker/src/pipeline/consumer.ts). A NATS hiccup must not fail the request that already
 * succeeded against the in-memory store, so failures here are logged, not thrown.
 * This dual-write goes away once detection also moves onto the durable pipeline (Phase 3) and
 * the in-memory Store is retired.
 */
async function publishRawToDurablePipeline(input: unknown): Promise<void> {
  try {
    const source = typeof input === 'object' && input !== null ? (input as Record<string, unknown>).source : undefined;
    await broker.publish(subjectNames.logsRaw, {
      source: typeof source === 'string' ? source : 'demo-ingest-api',
      sourceType: 'application',
      integration: 'demo-api',
      payload: input
    });
  } catch (error) {
    logger.warn({ err: error }, 'Failed to publish raw event to the durable pipeline (in-memory ingestion still succeeded)');
  }
}

async function forwardAlertToN8n(alert: Alert, event: LogEvent): Promise<void> {
  if (!n8nAlertWebhookUrl) return;
  try {
    const response = await fetch(n8nAlertWebhookUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ alert, event, source: 'siem-demo-backend' }),
      signal: AbortSignal.timeout(5000)
    });
    if (!response.ok) console.warn(`n8n webhook returned ${response.status}`);
  } catch (error) {
    console.warn('Unable to forward alert to n8n:', error);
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
