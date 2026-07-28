import { randomUUID } from 'node:crypto';
import { bigint, boolean, datetime, index, int, json, mysqlTable, text, uniqueIndex, varchar } from 'drizzle-orm/mysql-core';
import { tenants, users } from './tenancy.js';

const idColumn = (name: string) => varchar(name, { length: 36 }).$defaultFn(() => randomUUID());
const dateColumn = (name: string) => datetime(name, { mode: 'date', fsp: 3 });

export const collectors = mysqlTable('collectors', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  name: varchar('name', { length: 255 }).notNull(),
  kind: varchar('kind', { length: 100 }).notNull(),
  lastHeartbeatAt: dateColumn('last_heartbeat_at'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const sources = mysqlTable(
  'sources',
  {
    id: idColumn('id').primaryKey(),
    tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
    name: varchar('name', { length: 255 }).notNull(),
    sourceType: varchar('source_type', { length: 100 }).notNull(),
    parserName: varchar('parser_name', { length: 100 }).notNull().default('auto'),
    enabled: boolean('enabled').notNull().default(true),
    status: varchar('status', { length: 32 }).notNull().default('disconnected'),
    integration: varchar('integration', { length: 255 }),
    lastSeenAt: dateColumn('last_seen_at'),
    lastEventAt: dateColumn('last_event_at'),
    lastError: text('last_error'),
    eventsReceived: bigint('events_received', { mode: 'number', unsigned: true }).notNull().default(0),
    eventsRejected: bigint('events_rejected', { mode: 'number', unsigned: true }).notNull().default(0),
    silenceThresholdMinutes: int('silence_threshold_minutes').notNull().default(60),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
    updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    tenantSourceUnique: uniqueIndex('sources_tenant_name_unique').on(table.tenantId, table.name),
    tenantLastEventIdx: index('sources_tenant_last_event_idx').on(table.tenantId, table.lastEventAt)
  })
);

export const sourceApiKeys = mysqlTable(
  'source_api_keys',
  {
    id: idColumn('id').primaryKey(),
    sourceId: varchar('source_id', { length: 36 }).notNull().references(() => sources.id, { onDelete: 'cascade' }),
    keyPrefix: varchar('key_prefix', { length: 24 }).notNull(),
    keyHash: varchar('key_hash', { length: 64 }).notNull(),
    enabled: boolean('enabled').notNull().default(true),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
    expiresAt: dateColumn('expires_at'),
    lastUsedAt: dateColumn('last_used_at'),
    revokedAt: dateColumn('revoked_at'),
    rateLimitPerMinute: int('rate_limit_per_minute').notNull().default(6000)
  },
  (table) => ({
    keyHashUnique: uniqueIndex('source_api_keys_key_hash_unique').on(table.keyHash),
    prefixIdx: index('source_api_keys_prefix_idx').on(table.keyPrefix),
    sourceIdx: index('source_api_keys_source_idx').on(table.sourceId)
  })
);

/**
 * Dashboard-managed website integrations. Only a short key prefix is retained for display;
 * the complete secret is returned once and its SHA-256 hash is the only value persisted.
 */
export const websiteConnections = mysqlTable(
  'website_connections',
  {
    id: idColumn('id').primaryKey(),
    tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
    createdBy: varchar('created_by', { length: 36 }).references(() => users.id),
    websiteUrl: varchar('website_url', { length: 512 }).notNull(),
    sourceName: varchar('source_name', { length: 255 }).notNull(),
    hostingProvider: varchar('hosting_provider', { length: 100 }).notNull().default('other'),
    runtime: varchar('runtime', { length: 100 }).notNull().default('universal'),
    apiKeyHash: varchar('api_key_hash', { length: 128 }).notNull(),
    apiKeyPrefix: varchar('api_key_prefix', { length: 24 }).notNull(),
    active: boolean('active').notNull().default(true),
    verificationStartedAt: dateColumn('verification_started_at').notNull().$defaultFn(() => new Date()),
    lastReceivedAt: dateColumn('last_received_at'),
    lastTestedAt: dateColumn('last_tested_at'),
    disconnectedAt: dateColumn('disconnected_at'),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
    updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    tenantWebsiteUnique: uniqueIndex('website_connections_tenant_website_unique').on(table.tenantId, table.websiteUrl),
    apiKeyHashUnique: uniqueIndex('website_connections_api_key_hash_unique').on(table.apiKeyHash),
    tenantIdx: index('website_connections_tenant_idx').on(table.tenantId),
    sourceIdx: index('website_connections_source_idx').on(table.sourceName)
  })
);

export const assets = mysqlTable('assets', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  hostname: varchar('hostname', { length: 255 }),
  ip: varchar('ip', { length: 45 }),
  criticality: varchar('criticality', { length: 32 }).notNull().default('low'),
  environment: varchar('environment', { length: 100 }).notNull().default('production'),
  owner: varchar('owner', { length: 255 }),
  businessService: varchar('business_service', { length: 255 }),
  publicFacing: boolean('public_facing').notNull().default(false),
  labels: json('labels').$type<Record<string, string>>().notNull().$defaultFn(() => ({})),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const identities = mysqlTable('identities', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  username: varchar('username', { length: 255 }).notNull(),
  domain: varchar('domain', { length: 255 }),
  department: varchar('department', { length: 255 }),
  role: varchar('role', { length: 255 }),
  privileged: boolean('privileged').notNull().default(false),
  accountStatus: varchar('account_status', { length: 50 }).notNull().default('active'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});
