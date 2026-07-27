import { createHash, randomUUID } from 'node:crypto';
import type { BrokerProvider } from '@siem/broker';
import { schema, type Database } from '@siem/database';
import type { Logger } from '@siem/logger';
import { and, eq, isNull, lt, or, sql } from 'drizzle-orm';
import { authenticationHeaders, redactSecrets, resolveCredential } from './credentials.js';
import { extractEvents, readJsonPath, sampleFields } from './json-path.js';
import { safeJsonRequest } from './http-client.js';
import { applyPaginationToUrl, nextPaginationState } from './pagination.js';
import {
  ConnectorError,
  type ConnectorMetricRecorder,
  type ConnectorRuntimeLimits,
  type ConnectorTrigger
} from './types.js';

export type ConnectorRow = typeof schema.connectors.$inferSelect;

export interface ExecuteConnectorOptions {
  db: Database;
  broker: BrokerProvider;
  logsRawSubject: string;
  connector: ConnectorRow;
  trigger: ConnectorTrigger;
  limits: ConnectorRuntimeLimits;
  logger?: Logger;
  metrics?: ConnectorMetricRecorder;
  env?: NodeJS.ProcessEnv;
  request?: typeof safeJsonRequest;
}

export interface ConnectorRunResult {
  runId: string;
  success: boolean;
  status: 'success' | 'partial' | 'failed';
  statusCode: number | null;
  contentType: string | null;
  eventsFetched: number;
  eventsPublished: number;
  requestCount: number;
  nextCursor: string | null;
  sampleFields: string[];
  message: string;
  errorCode?: string;
}

export async function executeConnector(options: ExecuteConnectorOptions): Promise<ConnectorRunResult> {
  const { connector, db, metrics } = options;
  const isTest = options.trigger === 'test';
  if (!isTest && !connector.enabled) throw new ConnectorError('CONNECTOR_DISABLED', 'The connector is disabled');
  if (connector.connectorType !== 'http_pull') throw new ConnectorError('INVALID_RESPONSE', 'Only HTTP Pull connectors can be executed');

  const lockToken = randomUUID();
  const locked = await acquireRunLock(db, connector.id, lockToken);
  if (!locked) throw new ConnectorError('RUN_ALREADY_ACTIVE', 'Another connector run is already active');

  const startedAt = new Date();
  const [runIdentity] = await db
    .insert(schema.connectorRuns)
    .values({
      tenantId: connector.tenantId,
      connectorId: connector.id,
      triggerType: options.trigger,
      status: 'running',
      startedAt
    })
    .$returningId();
  if (!runIdentity) {
    await releaseRunLock(db, connector.id, lockToken);
    throw new ConnectorError('UNKNOWN_ERROR', 'The connector run could not be created');
  }
  const runId = runIdentity.id;
  metrics?.runStarted?.(options.trigger);

  let eventsFetched = 0;
  let eventsPublished = 0;
  let requestCount = 0;
  let responseStatus: number | null = null;
  let contentType: string | null = null;
  let nextCursor: string | null = connector.lastCursor;
  let samples: string[] = [];
  let partialCode: 'MAX_PAGES_REACHED' | 'MAX_EVENTS_REACHED' | undefined;

  try {
    const credential = connector.authenticationType === 'none'
      ? undefined
      : resolveCredential(connector.credentialReference, options.env);
    const authHeaders = authenticationHeaders(connector.authenticationType, credential, connector.authenticationConfig);
    const headers = normalizeHeaders({ ...connector.headers, ...authHeaders });
    if (connector.httpMethod === 'POST' && !headers['content-type']) headers['content-type'] = 'application/json';
    const maxEvents = isTest
      ? 5
      : Math.min(connector.maxEventsPerRun, options.limits.maxEventsPerRun);
    const maxPages = isTest
      ? 1
      : Math.min(connector.maxPagesPerRun, options.limits.maxPagesPerRun);
    const timeoutMs = isTest
      ? Math.min(connector.timeoutMs, options.limits.defaultTimeoutMs, 5000)
      : Math.min(connector.timeoutMs, options.limits.defaultTimeoutMs);
    const baseUrl = connector.baseUrl;
    if (!baseUrl) throw new ConnectorError('INVALID_RESPONSE', 'The connector URL is missing');
    const configuredHostname = new URL(baseUrl).hostname;
    const tenantName = await resolveTenantName(db, connector.tenantId);
    const checkpointAtStart = startedAt.toISOString();
    let requestUrl = buildRequestUrl(baseUrl, connector.queryParameters);
    let pageNumber = 1;
    let hasMore = true;

    while (hasMore && requestCount < maxPages && eventsFetched < maxEvents) {
      const pageUrl = applyPaginationToUrl(requestUrl, connector, {
        cursor: nextCursor,
        pageNumber,
        requestUrl
      }, connector.lastSuccessAt?.toISOString());

      const response = await (options.request ?? safeJsonRequest)({
        url: pageUrl,
        method: connector.httpMethod as 'GET' | 'POST',
        headers,
        body: connector.requestBody,
        timeoutMs,
        maxResponseBytes: options.limits.maxResponseBytes,
        maxRedirects: options.limits.maxRedirects ?? 3,
        maxRetries: options.limits.maxRetries ?? 2,
        retry: !isTest,
        security: {
          allowInsecureHttp: options.limits.allowInsecureHttp,
          allowPrivateNetworks: options.limits.allowPrivateNetworks && connector.allowPrivateNetworks,
          expectedHostname: configuredHostname
        },
        onRequestCompleted: (duration) => metrics?.requestCompleted?.(duration)
      });
      requestCount += 1;
      responseStatus = response.status;
      contentType = response.contentType;
      const pageEvents = extractEvents(response.body, connector.eventsPath);
      if (samples.length === 0) samples = sampleFields(pageEvents);
      if (pageEvents.length === 0) {
        hasMore = false;
        break;
      }

      const capacity = maxEvents - eventsFetched;
      const selected = pageEvents.slice(0, capacity);
      eventsFetched += selected.length;
      metrics?.eventsFetched?.(selected.length);

      if (!isTest) {
        for (const event of selected) {
          const envelope = {
            tenantId: tenantName,
            source: connector.source,
            sourceType: connector.sourceType,
            integration: `http-pull:${connector.id}`,
            collector: 'connector-runner',
            parserOverride: connector.parserOverride ?? undefined,
            payload: event
          };
          const vendorId = extractVendorEventId(event);
          const msgId = createHash('sha256')
            .update(vendorId ? `${connector.id}:${vendorId}` : JSON.stringify(envelope))
            .digest('hex');
          try {
            await options.broker.publish(options.logsRawSubject, envelope, { msgId });
          } catch (error) {
            options.logger?.error({ err: error, connectorId: connector.id, runId }, 'Connector broker publish failed');
            throw new ConnectorError('BROKER_PUBLISH_FAILED', 'Collected events could not be published to the ingestion pipeline', true);
          }
          eventsPublished += 1;
          metrics?.eventsPublished?.(1);
        }
      }

      if (pageEvents.length > selected.length || eventsFetched >= maxEvents) {
        partialCode = 'MAX_EVENTS_REACHED';
        break;
      }
      const pagination = nextPaginationState(
        response.body,
        response.finalUrl,
        pageEvents.length,
        connector,
        { cursor: nextCursor, pageNumber, requestUrl },
        checkpointAtStart
      );
      nextCursor = pagination.cursor;
      pageNumber = pagination.pageNumber;
      requestUrl = pagination.requestUrl;
      hasMore = pagination.hasMore;
    }

    if (!isTest && hasMore && requestCount >= maxPages) partialCode = 'MAX_PAGES_REACHED';
    const completedAt = new Date();
    const status = partialCode ? 'partial' : 'success';
    const durationMs = completedAt.getTime() - startedAt.getTime();
    await db
      .update(schema.connectorRuns)
      .set({
        status,
        completedAt,
        eventsFetched,
        eventsPublished,
        eventsSkipped: Math.max(0, eventsFetched - eventsPublished),
        requestCount,
        responseStatus,
        nextCursor,
        errorCode: partialCode ?? null,
        errorMessage: partialCode ? limitMessage(partialCode) : null,
        durationMs
      })
      .where(eq(schema.connectorRuns.id, runId));

    if (!isTest) {
      await db
        .update(schema.connectors)
        .set({
          lastCursor: nextCursor,
          lastRunAt: completedAt,
          lastSuccessAt: completedAt,
          lastEventAt: eventsPublished > 0 ? completedAt : connector.lastEventAt,
          consecutiveFailures: 0,
          status: 'healthy',
          eventsReceived: sql`${schema.connectors.eventsReceived} + ${eventsPublished}`,
          updatedAt: completedAt
        })
        .where(eq(schema.connectors.id, connector.id));
      metrics?.connectorHealth?.('healthy', 0, completedAt);
    }
    metrics?.runCompleted?.(options.trigger, status, durationMs / 1000);
    return {
      runId,
      success: true,
      status,
      statusCode: responseStatus,
      contentType,
      eventsFetched,
      eventsPublished,
      requestCount,
      nextCursor,
      sampleFields: samples,
      message: isTest ? 'Connection successful' : partialCode ? limitMessage(partialCode) : 'Connector run completed',
      ...(partialCode ? { errorCode: partialCode } : {})
    };
  } catch (error) {
    const connectorError = toConnectorError(error);
    const completedAt = new Date();
    const durationMs = completedAt.getTime() - startedAt.getTime();
    const safeMessage = redactSecrets(connectorError.message, [
      options.env?.[connector.credentialReference ?? ''],
      process.env[connector.credentialReference ?? '']
    ]);
    await db
      .update(schema.connectorRuns)
      .set({
        status: 'failed',
        completedAt,
        eventsFetched,
        eventsPublished,
        eventsSkipped: Math.max(0, eventsFetched - eventsPublished),
        requestCount,
        responseStatus: connectorError.responseStatus ?? responseStatus,
        nextCursor: connector.lastCursor,
        errorCode: connectorError.code,
        errorMessage: safeMessage,
        durationMs
      })
      .where(eq(schema.connectorRuns.id, runId));
    if (!isTest) {
      const failures = connector.consecutiveFailures + 1;
      const status = failures >= 3 ? 'failing' : 'degraded';
      await db
        .update(schema.connectors)
        .set({
          lastRunAt: completedAt,
          lastFailureAt: completedAt,
          consecutiveFailures: failures,
          status,
          updatedAt: completedAt
        })
        .where(eq(schema.connectors.id, connector.id));
      metrics?.connectorHealth?.(status, failures);
    }
    metrics?.runCompleted?.(options.trigger, 'failed', durationMs / 1000);
    options.logger?.error(
      { err: error, connectorId: connector.id, runId, errorCode: connectorError.code },
      'Connector run failed'
    );
    throw new ConnectorError(connectorError.code, safeMessage, connectorError.retryable, connectorError.responseStatus);
  } finally {
    await releaseRunLock(db, connector.id, lockToken);
  }
}

async function acquireRunLock(db: Database, connectorId: string, token: string): Promise<boolean> {
  const now = new Date();
  await db
    .update(schema.connectors)
    .set({ runLockToken: token, runLockUntil: new Date(now.getTime() + 30 * 60 * 1000) })
    .where(
      and(
        eq(schema.connectors.id, connectorId),
        or(isNull(schema.connectors.runLockUntil), lt(schema.connectors.runLockUntil, now))
      )
    );
  const [claimed] = await db
    .select({ token: schema.connectors.runLockToken })
    .from(schema.connectors)
    .where(and(eq(schema.connectors.id, connectorId), eq(schema.connectors.runLockToken, token)));
  return claimed?.token === token;
}

async function releaseRunLock(db: Database, connectorId: string, token: string): Promise<void> {
  await db
    .update(schema.connectors)
    .set({ runLockToken: null, runLockUntil: null })
    .where(and(eq(schema.connectors.id, connectorId), eq(schema.connectors.runLockToken, token)));
}

async function resolveTenantName(db: Database, tenantId: string): Promise<string> {
  const [tenant] = await db.select({ name: schema.tenants.name }).from(schema.tenants).where(eq(schema.tenants.id, tenantId));
  if (!tenant) throw new ConnectorError('UNKNOWN_ERROR', 'The connector tenant no longer exists');
  return tenant.name;
}

function buildRequestUrl(baseUrl: string, query: Record<string, string>): string {
  const url = new URL(baseUrl);
  for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
  return url.toString();
}

function normalizeHeaders(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(headers).map(([name, value]) => [name.toLowerCase(), value]));
}

function extractVendorEventId(event: unknown): string | null {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return null;
  const row = event as Record<string, unknown>;
  for (const key of ['id', 'event_id', 'eventId', 'uuid']) {
    const value = row[key];
    if (typeof value === 'string' || typeof value === 'number') return String(value);
  }
  return null;
}

function toConnectorError(error: unknown): ConnectorError {
  if (error instanceof ConnectorError) return error;
  return new ConnectorError('UNKNOWN_ERROR', 'The connector run failed unexpectedly');
}

function limitMessage(code: 'MAX_PAGES_REACHED' | 'MAX_EVENTS_REACHED'): string {
  return code === 'MAX_PAGES_REACHED'
    ? 'The configured maximum page count was reached; continue from the saved checkpoint on the next run'
    : 'The configured maximum event count was reached; continue from the saved checkpoint on the next run';
}
