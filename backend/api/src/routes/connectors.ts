import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import express from 'express';
import type { BrokerProvider } from '@siem/broker';
import {
  ConnectorError,
  connectorInputSchema,
  connectorPatchSchema,
  executeConnector,
  redactSecrets,
  resolveCredential,
  type ConnectorRuntimeLimits
} from '@siem/connectors';
import { schema, type Database } from '@siem/database';
import type { Logger } from '@siem/logger';
import { and, desc, eq, isNull, sql } from 'drizzle-orm';
import { z } from 'zod';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { recordAudit } from '../lib/audit.js';
import {
  connectorWebhookKeyPrefix,
  generateConnectorWebhookKey,
  safelyCompareConnectorWebhookKey
} from '../lib/connector-keys.js';
import { connectorWebhookRejectedTotal, connectorWebhookRequestsTotal } from '../metrics.js';

export interface ConnectorRoutesConfig {
  db: Database;
  broker: BrokerProvider;
  logsRawSubject: string;
  accessSecret: string;
  apiKeyHashSecret: string;
  publicBaseUrl: string;
  limits: ConnectorRuntimeLimits;
  logger: Logger;
}

const webhookRateWindows = new Map<string, { startedAt: number; count: number }>();

export function registerConnectorRoutes(app: express.Express, config: ConnectorRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);
  const canRead = [auth, requirePermission('connectors:read')] as const;
  const canCreate = [auth, requirePermission('connectors:create')] as const;
  const canUpdate = [auth, requirePermission('connectors:update')] as const;
  const canDelete = [auth, requirePermission('connectors:delete')] as const;
  const canExecute = [auth, requirePermission('connectors:execute')] as const;

  app.get('/api/v2/connectors', ...canRead, async (req, res, next) => {
    try {
      const rows = await config.db
        .select()
        .from(schema.connectors)
        .where(eq(schema.connectors.tenantId, req.user!.tenantId))
        .orderBy(desc(schema.connectors.createdAt));
      res.json(rows.map((row) => connectorResponse(row, config.publicBaseUrl)));
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/connectors', ...canCreate, async (req, res, next) => {
    try {
      const input = connectorInputSchema.parse(req.body);
      validateConnectorUrlPolicy(input.baseUrl, input.connectorType, config.limits.allowInsecureHttp);
      const [identity] = await config.db
        .insert(schema.connectors)
        .values({
          tenantId: req.user!.tenantId,
          createdBy: req.user!.sub,
          ...toConnectorValues(input),
          status: input.enabled ? 'never_run' : 'disabled'
        })
        .$returningId();
      const connector = await findTenantConnector(config.db, req.user!.tenantId, identity.id);
      if (!connector) throw new Error('Created connector could not be reloaded');
      let key: { plaintext: string; prefix: string; shownOnce: true } | undefined;
      if (input.connectorType === 'webhook') {
        const generated = generateConnectorWebhookKey(config.apiKeyHashSecret);
        await config.db.insert(schema.connectorWebhookKeys).values({
          connectorId: connector.id,
          keyPrefix: generated.prefix,
          keyHash: generated.hash
        });
        key = { plaintext: generated.plaintext, prefix: generated.prefix, shownOnce: true };
      }
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'connector.created',
        targetType: 'connector',
        targetId: connector.id,
        metadata: { connectorType: connector.connectorType, source: connector.source }
      });
      res.status(201).json({ connector: connectorResponse(connector, config.publicBaseUrl), ...(key ? { key } : {}) });
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/connectors/:id', ...canRead, async (req, res, next) => {
    try {
      const connector = await findTenantConnector(config.db, req.user!.tenantId, String(req.params.id));
      if (!connector) return res.status(404).json({ error: 'Connector not found' });
      const [latestRun] = await config.db
        .select()
        .from(schema.connectorRuns)
        .where(and(eq(schema.connectorRuns.connectorId, connector.id), eq(schema.connectorRuns.tenantId, req.user!.tenantId)))
        .orderBy(desc(schema.connectorRuns.startedAt))
        .limit(1);
      res.json({ ...connectorResponse(connector, config.publicBaseUrl), latestRun: latestRun ?? null });
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v2/connectors/:id', ...canUpdate, async (req, res, next) => {
    try {
      const connector = await findTenantConnector(config.db, req.user!.tenantId, String(req.params.id));
      if (!connector) return res.status(404).json({ error: 'Connector not found' });
      const patch = connectorPatchSchema.parse(req.body);
      if (patch.connectorType && patch.connectorType !== connector.connectorType) {
        return res.status(400).json({ error: 'Connector type cannot be changed after creation' });
      }
      const merged = connectorInputSchema.parse({ ...connectorToInput(connector), ...patch });
      validateConnectorUrlPolicy(merged.baseUrl, merged.connectorType, config.limits.allowInsecureHttp);
      await config.db
        .update(schema.connectors)
        .set({ ...toConnectorValues(merged), status: merged.enabled ? (connector.status === 'disabled' ? 'never_run' : connector.status) : 'disabled', updatedAt: new Date() })
        .where(and(eq(schema.connectors.id, connector.id), eq(schema.connectors.tenantId, req.user!.tenantId)));
      const updated = await findTenantConnector(config.db, req.user!.tenantId, connector.id);
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'connector.updated',
        targetType: 'connector',
        targetId: connector.id,
        metadata: { fields: Object.keys(patch) }
      });
      res.json(updated ? connectorResponse(updated, config.publicBaseUrl) : null);
    } catch (error) {
      next(error);
    }
  });

  app.delete('/api/v2/connectors/:id', ...canDelete, async (req, res, next) => {
    try {
      const connector = await findTenantConnector(config.db, req.user!.tenantId, String(req.params.id));
      if (!connector) return res.status(404).json({ error: 'Connector not found' });
      await config.db
        .delete(schema.connectors)
        .where(and(eq(schema.connectors.id, connector.id), eq(schema.connectors.tenantId, req.user!.tenantId)));
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'connector.deleted',
        targetType: 'connector',
        targetId: connector.id,
        metadata: { name: connector.name, connectorType: connector.connectorType }
      });
      res.status(204).end();
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/connectors/:id/runs', ...canRead, async (req, res, next) => {
    try {
      const connector = await findTenantConnector(config.db, req.user!.tenantId, String(req.params.id));
      if (!connector) return res.status(404).json({ error: 'Connector not found' });
      const limit = z.coerce.number().int().min(1).max(200).default(50).parse(req.query.limit);
      const runs = await config.db
        .select()
        .from(schema.connectorRuns)
        .where(and(eq(schema.connectorRuns.connectorId, connector.id), eq(schema.connectorRuns.tenantId, req.user!.tenantId)))
        .orderBy(desc(schema.connectorRuns.startedAt))
        .limit(limit);
      res.json(runs);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/connectors/:id/test', ...canExecute, async (req, res, next) => {
    await executeFromApi(req, res, next, config, 'test');
  });
  app.post('/api/v2/connectors/:id/run', ...canExecute, async (req, res, next) => {
    await executeFromApi(req, res, next, config, 'manual');
  });

  for (const action of ['enable', 'disable'] as const) {
    app.post(`/api/v2/connectors/:id/${action}`, ...canUpdate, async (req, res, next) => {
      try {
        const connector = await findTenantConnector(config.db, req.user!.tenantId, String(req.params.id));
        if (!connector) return res.status(404).json({ error: 'Connector not found' });
        const enabled = action === 'enable';
        await config.db
          .update(schema.connectors)
          .set({ enabled, status: enabled ? (connector.lastSuccessAt ? 'healthy' : 'never_run') : 'disabled', updatedAt: new Date() })
          .where(and(eq(schema.connectors.id, connector.id), eq(schema.connectors.tenantId, req.user!.tenantId)));
        await recordAudit(config.db, {
          tenantId: req.user!.tenantId,
          actorId: req.user!.sub,
          action: `connector.${action}d`,
          targetType: 'connector',
          targetId: connector.id
        });
        const updated = await findTenantConnector(config.db, req.user!.tenantId, connector.id);
        res.json(updated ? connectorResponse(updated, config.publicBaseUrl) : null);
      } catch (error) {
        next(error);
      }
    });
  }

  app.post('/api/v2/connectors/:id/rotate-key', ...canUpdate, async (req, res, next) => {
    try {
      const connector = await findTenantConnector(config.db, req.user!.tenantId, String(req.params.id));
      if (!connector) return res.status(404).json({ error: 'Connector not found' });
      if (connector.connectorType !== 'webhook') return res.status(400).json({ error: 'Only webhook connectors have inbound keys' });
      const generated = generateConnectorWebhookKey(config.apiKeyHashSecret);
      await config.db.transaction(async (tx) => {
        await tx
          .update(schema.connectorWebhookKeys)
          .set({ revokedAt: new Date() })
          .where(and(eq(schema.connectorWebhookKeys.connectorId, connector.id), isNull(schema.connectorWebhookKeys.revokedAt)));
        await tx.insert(schema.connectorWebhookKeys).values({
          connectorId: connector.id,
          keyPrefix: generated.prefix,
          keyHash: generated.hash
        });
      });
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'connector.key_rotated',
        targetType: 'connector',
        targetId: connector.id,
        metadata: { prefix: generated.prefix }
      });
      res.status(201).json({ plaintext: generated.plaintext, prefix: generated.prefix, shownOnce: true });
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/connectors/webhook/:connectorId', express.text({
    type: 'text/plain',
    limit: config.limits.maxResponseBytes,
    verify: (req, _res, buffer) => {
      (req as express.Request & { rawBody?: Buffer }).rawBody = Buffer.from(buffer);
    }
  }), async (req, res, next) => {
    connectorWebhookRequestsTotal.inc({ outcome: 'received' });
    try {
      await ingestWebhook(req, res, config);
    } catch (error) {
      const connectorError = error instanceof ConnectorError ? error : null;
      connectorWebhookRejectedTotal.inc({ reason: connectorError?.code ?? 'invalid_request' });
      if (connectorError) {
      const status = connectorError.code === 'AUTHENTICATION_FAILED' ? 401 :
          connectorError.code === 'CONNECTOR_DISABLED' ? 403 :
          connectorError.code === 'RATE_LIMITED' ? 429 :
          connectorError.code === 'MAX_EVENTS_REACHED' || connectorError.code === 'RESPONSE_TOO_LARGE' ? 413 : 400;
        return res.status(status).json({ error: connectorError.message, code: connectorError.code });
      }
      next(error);
    }
  });
}

async function executeFromApi(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction,
  config: ConnectorRoutesConfig,
  trigger: 'test' | 'manual'
): Promise<void> {
  const connector = await findTenantConnector(config.db, req.user!.tenantId, String(req.params.id));
  if (!connector) {
    res.status(404).json({ error: 'Connector not found' });
    return;
  }
  try {
    const result = await executeConnector({
      db: config.db,
      broker: config.broker,
      logsRawSubject: config.logsRawSubject,
      connector,
      trigger,
      limits: config.limits,
      logger: config.logger
    });
    await recordAudit(config.db, {
      tenantId: req.user!.tenantId,
      actorId: req.user!.sub,
      action: `connector.${trigger === 'test' ? 'tested' : 'executed'}`,
      targetType: 'connector',
      targetId: connector.id,
      metadata: { runId: result.runId, status: result.status, eventsPublished: result.eventsPublished }
    });
    res.json(result);
  } catch (error) {
    if (error instanceof ConnectorError) {
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: `connector.${trigger === 'test' ? 'test_failed' : 'execution_failed'}`,
        targetType: 'connector',
        targetId: connector.id,
        metadata: { errorCode: error.code }
      });
      const status = error.code === 'CONNECTOR_DISABLED' ? 409 :
        error.code === 'RUN_ALREADY_ACTIVE' ? 409 :
        error.code === 'AUTHENTICATION_FAILED' ? 422 : 502;
      res.status(status).json({ error: error.message, code: error.code });
      return;
    }
    next(error);
  }
}

async function ingestWebhook(req: express.Request, res: express.Response, config: ConnectorRoutesConfig): Promise<void> {
  const connectorId = String(req.params.connectorId);
  const [connector] = await config.db.select().from(schema.connectors).where(eq(schema.connectors.id, connectorId));
  if (!connector || connector.connectorType !== 'webhook') throw new ConnectorError('AUTHENTICATION_FAILED', 'Invalid connector key');
  if (!connector.enabled) throw new ConnectorError('CONNECTOR_DISABLED', 'The webhook connector is disabled');

  const provided = req.header('x-connector-key') ?? '';
  const prefix = connectorWebhookKeyPrefix(provided);
  if (!prefix) throw new ConnectorError('AUTHENTICATION_FAILED', 'Invalid connector key');
  const keys = await config.db
    .select()
    .from(schema.connectorWebhookKeys)
    .where(
      and(
        eq(schema.connectorWebhookKeys.connectorId, connector.id),
        eq(schema.connectorWebhookKeys.keyPrefix, prefix),
        isNull(schema.connectorWebhookKeys.revokedAt)
      )
    );
  const key = keys.find((candidate) =>
    (!candidate.expiresAt || candidate.expiresAt.getTime() > Date.now()) &&
    safelyCompareConnectorWebhookKey(provided, candidate.keyHash, config.apiKeyHashSecret)
  );
  if (!key) throw new ConnectorError('AUTHENTICATION_FAILED', 'Invalid connector key');
  if (!consumeWebhookRateLimit(key.id, key.rateLimitPerMinute)) {
    throw new ConnectorError('RATE_LIMITED', 'The webhook rate limit was exceeded');
  }
  const requestIp = req.ip ?? req.socket.remoteAddress ?? '';
  if (connector.ipAllowlist.length > 0 && !ipAllowed(requestIp, connector.ipAllowlist)) {
    throw new ConnectorError('AUTHENTICATION_FAILED', 'The webhook sender IP is not allowed');
  }
  if (connector.webhookSignatureHeader) {
    const secret = resolveCredential(connector.credentialReference);
    if (!secret) throw new ConnectorError('AUTHENTICATION_FAILED', 'The webhook signature credential is unavailable');
    const providedSignature = req.header(connector.webhookSignatureHeader) ?? '';
    const rawBody = (resRawBody(req) ?? Buffer.from(JSON.stringify(req.body))).toString('utf8');
    const expected = `sha256=${createHmac('sha256', secret).update(rawBody).digest('hex')}`;
    if (!safeStringEqual(providedSignature, expected)) {
      throw new ConnectorError('AUTHENTICATION_FAILED', 'The webhook signature is invalid');
    }
  }

  if (req.body === undefined || req.body === null || req.body === '') {
    throw new ConnectorError('INVALID_RESPONSE', 'The webhook request body is empty or has an unsupported content type');
  }
  const bytes = Buffer.byteLength(JSON.stringify(req.body));
  if (bytes > config.limits.maxResponseBytes) throw new ConnectorError('RESPONSE_TOO_LARGE', 'The webhook request is too large');
  const events = Array.isArray(req.body) ? req.body : [req.body];
  if (events.length === 0) throw new ConnectorError('INVALID_RESPONSE', 'The webhook payload did not contain any events');
  if (events.length > Math.min(connector.maxEventsPerRun, config.limits.maxEventsPerRun)) {
    throw new ConnectorError('MAX_EVENTS_REACHED', 'The webhook payload contains too many events');
  }
  const startedAt = new Date();
  const [runIdentity] = await config.db
    .insert(schema.connectorRuns)
    .values({
      tenantId: connector.tenantId,
      connectorId: connector.id,
      triggerType: 'webhook',
      status: 'running',
      startedAt,
      requestCount: 1
    })
    .$returningId();
  if (!runIdentity) throw new ConnectorError('UNKNOWN_ERROR', 'The webhook run could not be created');
  const tenantName = await resolveTenantName(config.db, connector.tenantId);
  let published = 0;
  try {
    for (const event of events) {
      const envelope = {
        tenantId: tenantName,
        source: connector.source,
        sourceType: connector.sourceType,
        integration: `webhook:${connector.id}`,
        collector: 'connector-webhook',
        parserOverride: connector.parserOverride ?? undefined,
        payload: event
      };
      const msgId = createHash('sha256').update(JSON.stringify(envelope)).digest('hex');
      await config.broker.publish(config.logsRawSubject, envelope, { msgId });
      published += 1;
    }
  } catch (error) {
    const completedAt = new Date();
    await config.db
      .update(schema.connectorRuns)
      .set({
        status: 'failed',
        completedAt,
        eventsFetched: events.length,
        eventsPublished: published,
        eventsSkipped: events.length - published,
        errorCode: 'BROKER_PUBLISH_FAILED',
        errorMessage: 'Webhook events could not be published to the ingestion pipeline',
        durationMs: completedAt.getTime() - startedAt.getTime()
      })
      .where(eq(schema.connectorRuns.id, runIdentity.id));
    const failures = connector.consecutiveFailures + 1;
    await config.db
      .update(schema.connectors)
      .set({
        status: failures >= 3 ? 'failing' : 'degraded',
        lastRunAt: completedAt,
        lastFailureAt: completedAt,
        consecutiveFailures: failures,
        updatedAt: completedAt
      })
      .where(eq(schema.connectors.id, connector.id));
    throw new ConnectorError('BROKER_PUBLISH_FAILED', 'Webhook events could not be published to the ingestion pipeline');
  }
  const completedAt = new Date();
  await config.db.transaction(async (tx) => {
    await tx
      .update(schema.connectorRuns)
      .set({
        status: 'success',
        completedAt,
        eventsFetched: events.length,
        eventsPublished: published,
        responseStatus: 202,
        durationMs: completedAt.getTime() - startedAt.getTime()
      })
      .where(eq(schema.connectorRuns.id, runIdentity.id));
    await tx
      .update(schema.connectors)
      .set({
        status: 'healthy',
        lastRunAt: completedAt,
        lastSuccessAt: completedAt,
        lastEventAt: completedAt,
        consecutiveFailures: 0,
        eventsReceived: sql`${schema.connectors.eventsReceived} + ${published}`,
        updatedAt: completedAt
      })
      .where(eq(schema.connectors.id, connector.id));
    await tx
      .update(schema.connectorWebhookKeys)
      .set({ lastUsedAt: completedAt })
      .where(eq(schema.connectorWebhookKeys.id, key.id));
    await tx.insert(schema.auditLog).values({
      tenantId: connector.tenantId,
      actorType: 'integration_service',
      action: 'connector.webhook_executed',
      targetType: 'connector',
      targetId: connector.id,
      metadata: { runId: runIdentity.id, eventsPublished: published }
    });
  });
  connectorWebhookRequestsTotal.inc({ outcome: 'accepted' });
  res.status(202).json({ accepted: published, runId: runIdentity.id });
}

async function findTenantConnector(db: Database, tenantId: string, connectorId: string) {
  const [connector] = await db
    .select()
    .from(schema.connectors)
    .where(and(eq(schema.connectors.id, connectorId), eq(schema.connectors.tenantId, tenantId)));
  return connector;
}

async function resolveTenantName(db: Database, tenantId: string): Promise<string> {
  const [tenant] = await db.select({ name: schema.tenants.name }).from(schema.tenants).where(eq(schema.tenants.id, tenantId));
  if (!tenant) throw new ConnectorError('UNKNOWN_ERROR', 'The connector tenant no longer exists');
  return tenant.name;
}

function toConnectorValues(input: z.infer<typeof connectorInputSchema>) {
  return {
    name: input.name,
    description: input.description ?? null,
    connectorType: input.connectorType,
    source: input.source,
    sourceType: input.sourceType,
    enabled: input.enabled,
    baseUrl: input.baseUrl ?? null,
    httpMethod: input.httpMethod,
    authenticationType: input.authenticationType,
    credentialReference: input.credentialReference ?? null,
    authenticationConfig: input.authenticationConfig,
    headers: input.headers,
    queryParameters: input.queryParameters,
    requestBody: input.requestBody ?? null,
    pollingIntervalSeconds: input.pollingIntervalSeconds,
    timeoutMs: input.timeoutMs,
    eventsPath: input.eventsPath ?? null,
    paginationType: input.paginationType,
    paginationParameter: input.paginationParameter ?? null,
    nextCursorPath: input.nextCursorPath ?? null,
    nextUrlPath: input.nextUrlPath ?? null,
    timestampParameter: input.timestampParameter ?? null,
    parserOverride: input.parserOverride ?? null,
    maxEventsPerRun: input.maxEventsPerRun,
    maxPagesPerRun: input.maxPagesPerRun,
    allowPrivateNetworks: input.allowPrivateNetworks,
    webhookSignatureHeader: input.webhookSignatureHeader ?? null,
    ipAllowlist: input.ipAllowlist
  };
}

function connectorToInput(connector: typeof schema.connectors.$inferSelect) {
  const {
    id: _id,
    tenantId: _tenantId,
    status: _status,
    lastCursor: _lastCursor,
    lastRunAt: _lastRunAt,
    lastSuccessAt: _lastSuccessAt,
    lastFailureAt: _lastFailureAt,
    lastEventAt: _lastEventAt,
    consecutiveFailures: _consecutiveFailures,
    eventsReceived: _eventsReceived,
    runLockToken: _runLockToken,
    runLockUntil: _runLockUntil,
    createdBy: _createdBy,
    createdAt: _createdAt,
    updatedAt: _updatedAt,
    ...input
  } = connector;
  return input;
}

function connectorResponse(connector: typeof schema.connectors.$inferSelect, publicBaseUrl: string) {
  const { runLockToken: _lockToken, runLockUntil: _lockUntil, ...safe } = connector;
  const jitterSeconds = stableJitterSeconds(connector.id, connector.pollingIntervalSeconds);
  const anchor = connector.lastRunAt ?? connector.createdAt;
  const nextScheduledRun =
    connector.enabled && connector.connectorType === 'http_pull'
      ? new Date(anchor.getTime() + (connector.pollingIntervalSeconds + jitterSeconds) * 1000)
      : null;
  return {
    ...safe,
    credentialConfigured: connector.authenticationType === 'none' || Boolean(connector.credentialReference),
    nextScheduledRun,
    webhookUrl:
      connector.connectorType === 'webhook'
        ? `${publicBaseUrl.replace(/\/$/, '')}/api/connectors/webhook/${connector.id}`
        : null
  };
}

function stableJitterSeconds(id: string, interval: number): number {
  const max = Math.min(30, Math.max(1, Math.floor(interval * 0.1)));
  const hash = createHash('sha256').update(id).digest().readUInt32BE(0);
  return hash % (max + 1);
}

function consumeWebhookRateLimit(id: string, limit: number): boolean {
  const now = Date.now();
  const current = webhookRateWindows.get(id);
  if (!current || now - current.startedAt >= 60_000) {
    webhookRateWindows.set(id, { startedAt: now, count: 1 });
    return true;
  }
  current.count += 1;
  return current.count <= limit;
}

function ipAllowed(address: string, allowlist: string[]): boolean {
  const normalized = address.replace(/^::ffff:/, '');
  return allowlist.some((entry) => {
    if (!entry.includes('/')) return entry === normalized;
    const [network, bitsText] = entry.split('/');
    const bits = Number(bitsText);
    if (!network || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const ipNumber = ipv4Number(normalized);
    const networkNumber = ipv4Number(network);
    if (ipNumber === null || networkNumber === null) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipNumber & mask) === (networkNumber & mask);
  });
}

function ipv4Number(address: string): number | null {
  const parts = address.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0;
}

function safeStringEqual(actual: string, expected: string): boolean {
  const actualBuffer = Buffer.from(actual);
  const expectedBuffer = Buffer.from(expected);
  return actualBuffer.length === expectedBuffer.length && timingSafeEqual(actualBuffer, expectedBuffer);
}

function validateConnectorUrlPolicy(baseUrl: string | null | undefined, connectorType: string, allowInsecureHttp: boolean): void {
  if (connectorType !== 'http_pull' || !baseUrl) return;
  const protocol = new URL(baseUrl).protocol;
  if (protocol !== 'https:' && !(allowInsecureHttp && protocol === 'http:')) {
    throw new ConnectorError('SSRF_BLOCKED', 'HTTP Pull connectors require an HTTPS URL');
  }
}

function resRawBody(req: express.Request): Buffer | undefined {
  return (req as express.Request & { rawBody?: Buffer }).rawBody;
}
