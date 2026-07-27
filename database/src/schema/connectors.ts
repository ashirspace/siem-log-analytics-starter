import { randomUUID } from 'node:crypto';
import {
  bigint,
  boolean,
  datetime,
  index,
  int,
  json,
  mysqlTable,
  text,
  uniqueIndex,
  varchar
} from 'drizzle-orm/mysql-core';
import { tenants, users } from './tenancy.js';

const idColumn = (name: string) => varchar(name, { length: 36 }).$defaultFn(() => randomUUID());
const dateColumn = (name: string) => datetime(name, { mode: 'date', fsp: 3 });

export const connectors = mysqlTable(
  'connectors',
  {
    id: idColumn('id').primaryKey(),
    tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
    name: varchar('name', { length: 255 }).notNull(),
    description: text('description'),
    connectorType: varchar('connector_type', { length: 32 }).notNull(),
    source: varchar('source', { length: 255 }).notNull(),
    sourceType: varchar('source_type', { length: 100 }).notNull(),
    enabled: boolean('enabled').notNull().default(false),
    status: varchar('status', { length: 32 }).notNull().default('never_run'),
    baseUrl: varchar('base_url', { length: 2048 }),
    httpMethod: varchar('http_method', { length: 12 }).notNull().default('GET'),
    authenticationType: varchar('authentication_type', { length: 32 }).notNull().default('none'),
    credentialReference: varchar('credential_reference', { length: 255 }),
    authenticationConfig: json('authentication_config').$type<Record<string, unknown>>().notNull().$defaultFn(() => ({})),
    headers: json('headers').$type<Record<string, string>>().notNull().$defaultFn(() => ({})),
    queryParameters: json('query_parameters').$type<Record<string, string>>().notNull().$defaultFn(() => ({})),
    requestBody: json('request_body').$type<unknown>(),
    pollingIntervalSeconds: int('polling_interval_seconds').notNull().default(300),
    timeoutMs: int('timeout_ms').notNull().default(10_000),
    eventsPath: varchar('events_path', { length: 500 }),
    paginationType: varchar('pagination_type', { length: 32 }).notNull().default('none'),
    paginationParameter: varchar('pagination_parameter', { length: 255 }),
    nextCursorPath: varchar('next_cursor_path', { length: 500 }),
    nextUrlPath: varchar('next_url_path', { length: 500 }),
    timestampParameter: varchar('timestamp_parameter', { length: 255 }),
    parserOverride: varchar('parser_override', { length: 100 }),
    lastCursor: text('last_cursor'),
    lastRunAt: dateColumn('last_run_at'),
    lastSuccessAt: dateColumn('last_success_at'),
    lastFailureAt: dateColumn('last_failure_at'),
    lastEventAt: dateColumn('last_event_at'),
    consecutiveFailures: int('consecutive_failures').notNull().default(0),
    eventsReceived: bigint('events_received', { mode: 'number', unsigned: true }).notNull().default(0),
    maxEventsPerRun: int('max_events_per_run').notNull().default(1000),
    maxPagesPerRun: int('max_pages_per_run').notNull().default(20),
    allowPrivateNetworks: boolean('allow_private_networks').notNull().default(false),
    webhookSignatureHeader: varchar('webhook_signature_header', { length: 255 }),
    ipAllowlist: json('ip_allowlist').$type<string[]>().notNull().$defaultFn(() => []),
    runLockToken: varchar('run_lock_token', { length: 64 }),
    runLockUntil: dateColumn('run_lock_until'),
    createdBy: varchar('created_by', { length: 36 }).references(() => users.id),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
    updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    tenantNameUnique: uniqueIndex('connectors_tenant_name_unique').on(table.tenantId, table.name),
    tenantStatusIdx: index('connectors_tenant_status_idx').on(table.tenantId, table.status),
    schedulerIdx: index('connectors_scheduler_idx').on(table.enabled, table.connectorType, table.lastRunAt),
    lockIdx: index('connectors_lock_idx').on(table.runLockUntil)
  })
);

export const connectorRuns = mysqlTable(
  'connector_runs',
  {
    id: idColumn('id').primaryKey(),
    tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
    connectorId: varchar('connector_id', { length: 36 }).notNull().references(() => connectors.id, { onDelete: 'cascade' }),
    triggerType: varchar('trigger_type', { length: 32 }).notNull(),
    status: varchar('status', { length: 32 }).notNull().default('running'),
    startedAt: dateColumn('started_at').notNull().$defaultFn(() => new Date()),
    completedAt: dateColumn('completed_at'),
    eventsFetched: int('events_fetched').notNull().default(0),
    eventsPublished: int('events_published').notNull().default(0),
    eventsSkipped: int('events_skipped').notNull().default(0),
    requestCount: int('request_count').notNull().default(0),
    responseStatus: int('response_status'),
    nextCursor: text('next_cursor'),
    errorCode: varchar('error_code', { length: 64 }),
    errorMessage: text('error_message'),
    durationMs: int('duration_ms'),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    connectorStartedIdx: index('connector_runs_connector_started_idx').on(table.connectorId, table.startedAt),
    tenantStartedIdx: index('connector_runs_tenant_started_idx').on(table.tenantId, table.startedAt),
    statusIdx: index('connector_runs_status_idx').on(table.status)
  })
);

export const connectorWebhookKeys = mysqlTable(
  'connector_webhook_keys',
  {
    id: idColumn('id').primaryKey(),
    connectorId: varchar('connector_id', { length: 36 }).notNull().references(() => connectors.id, { onDelete: 'cascade' }),
    keyHash: varchar('key_hash', { length: 64 }).notNull(),
    keyPrefix: varchar('key_prefix', { length: 24 }).notNull(),
    rateLimitPerMinute: int('rate_limit_per_minute').notNull().default(600),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
    expiresAt: dateColumn('expires_at'),
    lastUsedAt: dateColumn('last_used_at'),
    revokedAt: dateColumn('revoked_at')
  },
  (table) => ({
    hashUnique: uniqueIndex('connector_webhook_keys_hash_unique').on(table.keyHash),
    prefixIdx: index('connector_webhook_keys_prefix_idx').on(table.keyPrefix),
    connectorIdx: index('connector_webhook_keys_connector_idx').on(table.connectorId)
  })
);
