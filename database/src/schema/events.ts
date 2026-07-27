import { randomUUID } from 'node:crypto';
import { boolean, datetime, index, int, json, mysqlTable, primaryKey, text, uniqueIndex, varchar } from 'drizzle-orm/mysql-core';
import { severityEnum } from './enums.js';
import { tenants } from './tenancy.js';

const idColumn = (name: string) => varchar(name, { length: 36 }).$defaultFn(() => randomUUID());
const dateColumn = (name: string) => datetime(name, { mode: 'date', fsp: 3 });

export const eventsHot = mysqlTable(
  'events_hot',
  {
    id: idColumn('id').notNull(),
    tenantId: varchar('tenant_id', { length: 36 }).notNull(),
    sourceId: varchar('source_id', { length: 36 }),
    fingerprint: varchar('fingerprint', { length: 128 }).notNull(),
    schemaVersion: varchar('schema_version', { length: 32 }).notNull().default('1.0.0'),

    timestamp: dateColumn('timestamp').notNull(),
    receivedAt: dateColumn('received_at').notNull().$defaultFn(() => new Date()),
    processedAt: dateColumn('processed_at'),
    detectionCompletedAt: dateColumn('detection_completed_at'),

    source: varchar('source', { length: 255 }).notNull(),
    sourceType: varchar('source_type', { length: 100 }).notNull(),
    collector: varchar('collector', { length: 255 }),
    integration: varchar('integration', { length: 255 }),
    parserName: varchar('parser_name', { length: 255 }),
    parserVersion: varchar('parser_version', { length: 64 }),
    hostName: varchar('host_name', { length: 255 }),
    hostIp: varchar('host_ip', { length: 45 }),
    userName: varchar('user_name', { length: 255 }),
    userDomain: varchar('user_domain', { length: 255 }),
    sourceIp: varchar('source_ip', { length: 45 }),
    destinationIp: varchar('destination_ip', { length: 45 }),
    eventCategory: varchar('event_category', { length: 100 }),
    eventType: varchar('event_type', { length: 100 }),
    eventAction: varchar('event_action', { length: 255 }),
    eventOutcome: varchar('event_outcome', { length: 50 }),
    eventCode: varchar('event_code', { length: 100 }),
    severity: severityEnum('severity').notNull().default('informational'),
    riskScore: int('risk_score').notNull().default(0),
    httpStatusCode: int('http_status_code'),
    httpMethod: varchar('http_method', { length: 16 }),
    message: text('message'),
    rawMessage: text('raw_message'),
    redacted: boolean('redacted').notNull().default(false),
    redactedFields: json('redacted_fields').$type<string[]>().notNull().$defaultFn(() => []),
    archivePath: text('archive_path'),
    document: json('document').notNull(),
    tags: json('tags').$type<string[]>().notNull().$defaultFn(() => []),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    primary: primaryKey({ columns: [table.id, table.receivedAt], name: 'events_hot_pk' }),
    tenantTimestampIdx: index('events_tenant_timestamp_idx').on(table.tenantId, table.timestamp),
    tenantDetectionPendingIdx: index('events_tenant_detection_pending_idx').on(
      table.tenantId,
      table.detectionCompletedAt
    ),
    tenantFingerprintIdx: index('events_tenant_fingerprint_idx').on(table.tenantId, table.fingerprint),
    sourceIdx: index('events_source_idx').on(table.source),
    severityIdx: index('events_severity_idx').on(table.severity),
    hostIdx: index('events_host_idx').on(table.hostName),
    userIdx: index('events_user_idx').on(table.userName),
    sourceIpIdx: index('events_source_ip_idx').on(table.sourceIp),
    destinationIpIdx: index('events_destination_ip_idx').on(table.destinationIp),
    eventCodeIdx: index('events_event_code_idx').on(table.eventCode)
  })
);

// Keep the established application symbol while making the production table name explicit.
export const events = eventsHot;

export const eventDedup = mysqlTable(
  'event_dedup',
  {
    fingerprint: varchar('fingerprint', { length: 128 }).notNull(),
    sourceId: varchar('source_id', { length: 36 }).notNull(),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
    expiresAt: dateColumn('expires_at').notNull()
  },
  (table) => ({
    fingerprintUnique: uniqueIndex('event_dedup_fingerprint_unique').on(table.fingerprint),
    expiresIdx: index('event_dedup_expires_idx').on(table.expiresAt)
  })
);

export const deadLetterEvents = mysqlTable('dead_letter_events', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  sourceId: varchar('source_id', { length: 36 }),
  sourceName: varchar('source_name', { length: 255 }),
  stage: varchar('stage', { length: 100 }).notNull(),
  reason: text('reason').notNull(),
  payload: json('payload').notNull(),
  deliveryAttempts: int('delivery_attempts').notNull().default(1),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
  expiresAt: dateColumn('expires_at')
});
