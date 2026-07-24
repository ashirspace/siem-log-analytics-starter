import 'dotenv/config';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { hostname } from 'node:os';
import { StringDecoder } from 'node:string_decoder';
import { createGunzip } from 'node:zlib';
import { loadConfig } from '@siem/config';
import { createLogger } from '@siem/logger';
import { NatsBroker, subjects } from '@siem/broker';
import { getDb, schema } from '@siem/database';
import { and, eq } from 'drizzle-orm';
import cors from 'cors';
import express from 'express';
import { Server } from 'socket.io';
import { z } from 'zod';
import { verifyAccessToken } from '@siem/auth';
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
import { registerEventRoutes } from './routes/events.js';
import {
  ingestBatchSize,
  ingestBytesTotal,
  ingestEventsTotal,
  ingestPublishDuration,
  metricsMiddleware,
  registerMetricsRoute,
  websocketConnections
} from './metrics.js';
import { resolveDefaultTenantUuid } from './lib/tenant.js';
import { alertRowToLegacyAlert, canonicalDocumentToLegacyLogEvent } from './lib/legacy-mappers.js';
import { hashWebsiteApiKey, safelyEqualApiKeys } from './lib/website-keys.js';

const config = loadConfig();
const logger = createLogger({ service: 'siem-api' });

const port = Number(process.env.PORT ?? config.API_PORT);
const allowedOrigins = (process.env.FRONTEND_ORIGIN ?? config.CORS_ORIGINS)
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);
const ingestApiKey = process.env.INGEST_API_KEY ?? config.INGEST_API_KEY;
const configuredIngestKeys = [
  ...(config.INGEST_API_KEYS?.split(',') ?? []),
  ...(ingestApiKey ? [ingestApiKey] : [])
].map((key) => key.trim()).filter(Boolean);
const n8nAlertWebhookUrl = process.env.N8N_ALERT_WEBHOOK_URL;
const liveFeedInstanceId = (process.env.API_INSTANCE_ID ?? hostname())
  .replace(/[^a-zA-Z0-9_-]/g, '-')
  .slice(0, 64);

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: allowedOrigins } });

const db = getDb();
const broker = new NatsBroker({
  url: config.NATS_URL,
  user: config.NATS_USER,
  password: config.NATS_PASSWORD,
  logger,
  reconnectTimeWaitMs: config.NATS_RECONNECT_WAIT_MS,
  maxReconnectAttempts: config.NATS_MAX_RECONNECT_ATTEMPTS,
  duplicateWindowMs: config.NATS_DUPLICATE_WINDOW_MS,
  streamReplicas: config.NATS_STREAM_REPLICAS,
  streamMaxAgeSeconds: config.NATS_STREAM_MAX_AGE_SECONDS,
  streamMaxBytes: config.NATS_STREAM_MAX_BYTES,
  maxBackoffMs: config.NATS_MAX_BACKOFF_MS,
  maxAckPending: config.NATS_CONSUMER_MAX_ACK_PENDING
});
const subjectNames = subjects(config.NATS_STREAM_PREFIX);

if (config.TRUST_PROXY_HOPS > 0) app.set('trust proxy', config.TRUST_PROXY_HOPS);
app.use(cors({ origin: allowedOrigins }));
app.use(express.json({ limit: config.INGEST_BODY_LIMIT, type: ['application/json', 'application/*+json'] }));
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
registerEventRoutes(app, { db, accessSecret: config.JWT_ACCESS_SECRET });
if (config.NODE_ENV !== 'production') registerLegacyRoutes(app, { db, io });

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'siem-api', now: new Date().toISOString() });
});

app.post('/api/logs', verifyIngestKey, ingestOne);
app.post('/api/ingest/:connectionId', verifyIngestKey, verifyConnectionPath, ingestOne);
app.post('/api/logs/bulk', verifyIngestKey, ingestBulk);
app.post('/api/ingest/:connectionId/bulk', verifyIngestKey, verifyConnectionPath, ingestBulk);
app.post('/api/logs/ndjson', verifyIngestKey, ingestNdjson);
app.post('/api/ingest/:connectionId/ndjson', verifyIngestKey, verifyConnectionPath, ingestNdjson);

async function ingestOne(req: express.Request, res: express.Response, next: express.NextFunction) {
  try {
    const ingestContext = requestIngestContext(req, res.locals.ingestContext as IngestContext);
    const startedAt = process.hrtime.bigint();
    const bytes = serializedBytes(req.body);
    await publishToDurablePipeline(req.body, ingestContext);
    await markWebsiteLogReceived(ingestContext);
    recordIngestMetrics('single', 1, bytes, startedAt);
    res.status(202).json({ accepted: true });
  } catch (error) {
    next(error);
  }
}

async function ingestBulk(req: express.Request, res: express.Response, next: express.NextFunction) {
  try {
    const ingestContext = requestIngestContext(req, res.locals.ingestContext as IngestContext);
    const payloads = Array.isArray(req.body) ? req.body : [req.body];
    if (payloads.length === 0) throw new IngestHttpError(400, 'The batch must contain at least one event');
    if (payloads.length > config.INGEST_MAX_BATCH_SIZE) {
      throw new IngestHttpError(
        413,
        `Batch contains ${payloads.length} events; maximum is ${config.INGEST_MAX_BATCH_SIZE}`
      );
    }
    const startedAt = process.hrtime.bigint();
    const bytes = serializedBytes(req.body);
    await publishConcurrently(payloads, ingestContext);
    await markWebsiteLogReceived(ingestContext);
    recordIngestMetrics('json_bulk', payloads.length, bytes, startedAt);
    res.status(202).json({ accepted: payloads.length });
  } catch (error) {
    next(error);
  }
}

async function ingestNdjson(req: express.Request, res: express.Response, next: express.NextFunction) {
  try {
    if (!/^application\/(x-ndjson|ndjson)(?:;|$)/i.test(req.headers['content-type'] ?? '')) {
      throw new IngestHttpError(415, 'NDJSON ingestion requires Content-Type: application/x-ndjson');
    }
    const contentEncoding = String(req.headers['content-encoding'] ?? 'identity').toLowerCase();
    if (contentEncoding !== 'identity' && contentEncoding !== 'gzip') {
      throw new IngestHttpError(415, `Unsupported Content-Encoding: ${contentEncoding}`);
    }

    const ingestContext = requestIngestContext(req, res.locals.ingestContext as IngestContext);
    const startedAt = process.hrtime.bigint();
    const decoder = new StringDecoder('utf8');
    const inFlight = new Set<Promise<void>>();
    let pending = '';
    let totalBytes = 0;
    let accepted = 0;
    let malformed = 0;
    let lineNumber = 0;

    const enqueue = async (payload: unknown, context = ingestContext): Promise<void> => {
      if (accepted >= config.INGEST_STREAM_MAX_EVENTS) {
        throw new IngestHttpError(413, `NDJSON request exceeds ${config.INGEST_STREAM_MAX_EVENTS} events`);
      }
      accepted += 1;
      const task = publishToDurablePipeline(payload, context).finally(() => inFlight.delete(task));
      inFlight.add(task);
      if (inFlight.size >= config.INGEST_PUBLISH_CONCURRENCY) await Promise.race(inFlight);
    };

    const processLine = async (line: string): Promise<void> => {
      lineNumber += 1;
      if (!line.trim()) return;
      if (Buffer.byteLength(line) > config.INGEST_MAX_EVENT_BYTES) {
        throw new IngestHttpError(413, `NDJSON line ${lineNumber} exceeds the per-event byte limit`);
      }
      try {
        await enqueue(JSON.parse(line));
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
        // Preserve malformed lines durably and force the JSON parser so the worker records an
        // explicit parse-stage dead-letter event instead of silently treating it as plain text.
        malformed += 1;
        await enqueue(line, { ...ingestContext, parserOverride: 'json' });
      }
    };

    const inputStream = contentEncoding === 'gzip' ? req.pipe(createGunzip()) : req;
    for await (const chunk of inputStream) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buffer.byteLength;
      if (totalBytes > config.INGEST_STREAM_MAX_BYTES) {
        throw new IngestHttpError(413, `NDJSON request exceeds ${config.INGEST_STREAM_MAX_BYTES} bytes`);
      }
      pending += decoder.write(buffer);
      let newline = pending.indexOf('\n');
      while (newline >= 0) {
        const line = pending.slice(0, newline).replace(/\r$/, '');
        pending = pending.slice(newline + 1);
        await processLine(line);
        newline = pending.indexOf('\n');
      }
    }
    pending += decoder.end();
    if (pending.trim()) await processLine(pending.replace(/\r$/, ''));
    await Promise.all(inFlight);
    if (accepted === 0) throw new IngestHttpError(400, 'NDJSON request did not contain any events');

    await markWebsiteLogReceived(ingestContext);
    recordIngestMetrics('ndjson', accepted, totalBytes, startedAt, malformed);
    res.status(202).json({ accepted, malformedRoutedToDeadLetter: malformed });
  } catch (error) {
    next(error);
  }
}

if (config.NODE_ENV !== 'production') {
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
}

io.use((socket, next) => {
  const token = typeof socket.handshake.auth?.token === 'string' ? socket.handshake.auth.token : '';
  try {
    const claims = verifyAccessToken(token, config.JWT_ACCESS_SECRET);
    socket.data.user = claims;
    next();
  } catch {
    next(new Error('Authentication required'));
  }
});

io.on('connection', (socket) => {
  const tenantId = String(socket.data.user.tenantId);
  void socket.join(`tenant:${tenantId}`);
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
  sourceType?: string;
  integration?: string;
  collector?: string;
  parserOverride?: string;
}

async function publishToDurablePipeline(input: unknown, ingestContext: IngestContext = {}): Promise<void> {
  validateIngestPayload(input);
  const source = typeof input === 'object' && input !== null ? (input as Record<string, unknown>).source : undefined;
  const payload =
    ingestContext.sourceName && input && typeof input === 'object' && !Array.isArray(input)
      ? { ...(input as Record<string, unknown>), source: ingestContext.sourceName }
      : input;
  const envelope = {
    tenantId: ingestContext.tenantName,
    source: ingestContext.sourceName ?? (typeof source === 'string' ? source : config.INGEST_DEFAULT_SOURCE),
    sourceType: ingestContext.sourceType ?? config.INGEST_DEFAULT_SOURCE_TYPE,
    integration: ingestContext.integration ?? (
      ingestContext.websiteConnectionId
        ? `website-http:${ingestContext.websiteConnectionId}`
        : config.INGEST_DEFAULT_INTEGRATION
    ),
    collector: ingestContext.collector,
    parserOverride: ingestContext.parserOverride,
    payload
  };
  const msgId = createHash('sha256').update(JSON.stringify(envelope)).digest('hex');
  await broker.publish(subjectNames.logsRaw, envelope, { msgId });
}

class IngestHttpError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
    this.name = 'IngestHttpError';
  }
}

function serializedBytes(value: unknown): number {
  try {
    return Buffer.byteLength(JSON.stringify(value));
  } catch {
    throw new IngestHttpError(400, 'Payload is not JSON serializable');
  }
}

function validateIngestPayload(value: unknown): void {
  if (typeof value === 'string') {
    if (!value.trim()) throw new IngestHttpError(400, 'Log event cannot be empty');
  } else if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new IngestHttpError(400, 'Each log event must be a JSON object or non-empty text record');
  }
  const bytes = serializedBytes(value);
  if (bytes > config.INGEST_MAX_EVENT_BYTES) {
    throw new IngestHttpError(413, `Event is ${bytes} bytes; maximum is ${config.INGEST_MAX_EVENT_BYTES}`);
  }
}

function requestIngestContext(req: express.Request, base: IngestContext): IngestContext {
  const header = (name: string): string | undefined => {
    const value = req.header(name)?.trim();
    return value ? value.slice(0, 255) : undefined;
  };
  return {
    ...base,
    tenantName: base.tenantName ?? header(config.INGEST_TENANT_HEADER) ?? config.DEFAULT_TENANT_ID,
    sourceName: base.sourceName ?? header(config.INGEST_SOURCE_HEADER),
    sourceType: header(config.INGEST_SOURCE_TYPE_HEADER) ?? config.INGEST_DEFAULT_SOURCE_TYPE,
    integration: base.websiteConnectionId
      ? `website-http:${base.websiteConnectionId}`
      : header(config.INGEST_INTEGRATION_HEADER) ?? config.INGEST_DEFAULT_INTEGRATION,
    parserOverride: header(config.INGEST_PARSER_HEADER),
    collector: header('x-log-collector')
  };
}

async function publishConcurrently(payloads: unknown[], context: IngestContext): Promise<void> {
  let cursor = 0;
  const workers = Array.from(
    { length: Math.min(config.INGEST_PUBLISH_CONCURRENCY, payloads.length) },
    async () => {
      while (cursor < payloads.length) {
        const index = cursor;
        cursor += 1;
        await publishToDurablePipeline(payloads[index], context);
      }
    }
  );
  await Promise.all(workers);
}

function recordIngestMetrics(
  transport: 'single' | 'json_bulk' | 'ndjson',
  accepted: number,
  bytes: number,
  startedAt: bigint,
  malformed = 0
): void {
  ingestEventsTotal.inc({ transport, outcome: 'accepted' }, accepted - malformed);
  if (malformed > 0) ingestEventsTotal.inc({ transport, outcome: 'dead_letter' }, malformed);
  ingestBytesTotal.inc({ transport }, bytes);
  ingestBatchSize.observe({ transport }, accepted);
  ingestPublishDuration.observe({ transport }, Number(process.hrtime.bigint() - startedAt) / 1e9);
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
      // Shared keys are deliberately pinned to one configured tenant. Cross-tenant ingestion
      // must use a website/connection key whose tenant association is stored server-side.
      res.locals.ingestContext = { tenantName: config.DEFAULT_TENANT_ID } satisfies IngestContext;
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
  logger.error({ err: error }, 'Request failed');
  if (error instanceof IngestHttpError) return res.status(error.status).json({ error: error.message });
  if (typeof error === 'object' && error && 'type' in error && error.type === 'entity.too.large') {
    return res.status(413).json({ error: `Request body exceeds ${config.INGEST_BODY_LIMIT}` });
  }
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
    `api-live-log-feed-${liveFeedInstanceId}`,
    subjectNames.logsNormalized,
    async (data) => {
      const document = data as Record<string, any>;
      const tenantId = await resolveDefaultTenantUuid(db, String(document.tenantId ?? 'default'));
      io.to(`tenant:${tenantId}`).emit('log:new', canonicalDocumentToLegacyLogEvent(document));
    },
    { deliverPolicy: 'new', inactiveThresholdMs: 10 * 60 * 1000 }
  );

  await broker.subscribeDurable(
    `${config.NATS_STREAM_PREFIX}_events`,
    `api-live-alert-feed-${liveFeedInstanceId}`,
    subjectNames.alertsCreated,
    async (data) => {
      const alertRow = data as typeof schema.alerts.$inferSelect;
      const [ruleRow] = await db.select({ ruleKey: schema.rules.ruleKey }).from(schema.rules).where(eq(schema.rules.id, alertRow.ruleId));
      const legacyAlert = alertRowToLegacyAlert(alertRow, ruleRow?.ruleKey ?? 'unknown');
      io.to(`tenant:${alertRow.tenantId}`).emit('alert:new', legacyAlert);
      void forwardAlertToN8n(alertRow);
    },
    { deliverPolicy: 'new', inactiveThresholdMs: 10 * 60 * 1000 }
  );
}

async function connectBrokerWithRetry(
  maxAttempts = config.NATS_CONNECT_MAX_ATTEMPTS,
  delayMs = config.NATS_CONNECT_RETRY_MS
): Promise<void> {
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
    logger.info({ port, allowedOrigins, trustProxyHops: config.TRUST_PROXY_HOPS }, 'SIEM API listening');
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
