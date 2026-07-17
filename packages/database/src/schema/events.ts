import { boolean, index, integer, jsonb, pgTable, text, timestamp, uniqueIndex, uuid } from 'drizzle-orm/pg-core';
import { severityEnum } from './enums.js';
import { tenants } from './tenancy.js';

/**
 * Not physically partitioned by timestamp yet (spec §13 says "when practical"). For the
 * lite profile's expected volume (demo/small-SOC scale) a single indexed table is simpler to
 * operate and migrate; partitioning is documented as a scale-profile follow-up in
 * docs/SCALING_PATH.md rather than built speculatively here.
 */
export const events = pgTable(
  'events',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
    fingerprint: text('fingerprint').notNull(),
    schemaVersion: text('schema_version').notNull().default('1.0.0'),

    timestamp: timestamp('timestamp', { withTimezone: true }).notNull(),
    receivedAt: timestamp('received_at', { withTimezone: true }).notNull().defaultNow(),
    processedAt: timestamp('processed_at', { withTimezone: true }),

    source: text('source').notNull(),
    sourceType: text('source_type').notNull(),
    collector: text('collector'),
    integration: text('integration'),

    parserName: text('parser_name'),
    parserVersion: text('parser_version'),

    hostName: text('host_name'),
    hostIp: text('host_ip'),

    userName: text('user_name'),
    userDomain: text('user_domain'),

    sourceIp: text('source_ip'),
    destinationIp: text('destination_ip'),

    eventCategory: text('event_category'),
    eventType: text('event_type'),
    eventAction: text('event_action'),
    eventOutcome: text('event_outcome'),
    eventCode: text('event_code'),
    severity: severityEnum('severity').notNull().default('informational'),
    riskScore: integer('risk_score').notNull().default(0),

    httpStatusCode: integer('http_status_code'),
    httpMethod: text('http_method'),

    message: text('message'),
    rawMessage: text('raw_message'),

    redacted: boolean('redacted').notNull().default(false),
    redactedFields: jsonb('redacted_fields').$type<string[]>().notNull().default([]),

    archivePath: text('archive_path'),

    document: jsonb('document').notNull(),

    tags: jsonb('tags').$type<string[]>().notNull().default([])
  },
  (table) => ({
    tenantTimestampIdx: index('events_tenant_timestamp_idx').on(table.tenantId, table.timestamp),
    tenantFingerprintUnique: uniqueIndex('events_tenant_fingerprint_unique').on(table.tenantId, table.fingerprint),
    sourceIdx: index('events_source_idx').on(table.source),
    severityIdx: index('events_severity_idx').on(table.severity),
    hostIdx: index('events_host_idx').on(table.hostName),
    userIdx: index('events_user_idx').on(table.userName),
    sourceIpIdx: index('events_source_ip_idx').on(table.sourceIp),
    destinationIpIdx: index('events_destination_ip_idx').on(table.destinationIp),
    eventCodeIdx: index('events_event_code_idx').on(table.eventCode)
  })
);

export const deadLetterEvents = pgTable('dead_letter_events', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  stage: text('stage').notNull(),
  reason: text('reason').notNull(),
  payload: jsonb('payload').notNull(),
  deliveryAttempts: integer('delivery_attempts').notNull().default(1),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});
