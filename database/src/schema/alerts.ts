import { randomUUID } from 'node:crypto';
import { datetime, index, int, json, mysqlTable, text, uniqueIndex, varchar } from 'drizzle-orm/mysql-core';
import { alertStatusEnum, feedbackTypeEnum, severityEnum } from './enums.js';
import { rules } from './rules.js';
import { tenants, users } from './tenancy.js';

const idColumn = (name: string) => varchar(name, { length: 36 }).$defaultFn(() => randomUUID());
const dateColumn = (name: string) => datetime(name, { mode: 'date', fsp: 3 });

export const alerts = mysqlTable(
  'alerts',
  {
    id: idColumn('id').primaryKey(),
    tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
    ruleId: varchar('rule_id', { length: 36 }).notNull().references(() => rules.id),
    ruleVersion: int('rule_version').notNull().default(1),
    detectionIdentity: varchar('detection_identity', { length: 64 }),
    title: varchar('title', { length: 500 }).notNull(),
    explanation: text('explanation').notNull(),
    severity: severityEnum('severity').notNull(),
    confidence: int('confidence').notNull().default(50),
    riskScore: int('risk_score').notNull().default(0),
    status: alertStatusEnum('status').notNull().default('open'),
    sourceIp: varchar('source_ip', { length: 45 }),
    destinationIp: varchar('destination_ip', { length: 45 }),
    userName: varchar('user_name', { length: 255 }),
    hostName: varchar('host_name', { length: 255 }),
    firstSeen: dateColumn('first_seen').notNull(),
    lastSeen: dateColumn('last_seen').notNull(),
    eventCount: int('event_count').notNull().default(1),
    mitreTactics: json('mitre_tactics').$type<string[]>().notNull().$defaultFn(() => []),
    mitreTechniques: json('mitre_techniques').$type<string[]>().notNull().$defaultFn(() => []),
    assigneeId: varchar('assignee_id', { length: 36 }).references(() => users.id),
    tags: json('tags').$type<string[]>().notNull().$defaultFn(() => []),
    recommendedActions: json('recommended_actions').$type<string[]>().notNull().$defaultFn(() => []),
    dedupeKey: varchar('dedupe_key', { length: 500 }).notNull(),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
    updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    tenantDetectionIdentityUnique: uniqueIndex('alerts_tenant_detection_identity_unique').on(
      table.tenantId,
      table.detectionIdentity
    ),
    tenantCreatedIdx: index('alerts_tenant_created_idx').on(table.tenantId, table.createdAt)
  })
);

export const alertEvents = mysqlTable(
  'alert_events',
  {
    id: idColumn('id').primaryKey(),
    alertId: varchar('alert_id', { length: 36 }).notNull().references(() => alerts.id),
    eventId: varchar('event_id', { length: 36 }).notNull(),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    alertEventUnique: uniqueIndex('alert_events_alert_event_unique').on(table.alertId, table.eventId)
  })
);

export const alertEvidence = mysqlTable(
  'alert_evidence',
  {
    id: idColumn('id').primaryKey(),
    alertId: varchar('alert_id', { length: 36 }).notNull().references(() => alerts.id),
    originalEventId: varchar('original_event_id', { length: 36 }),
    eventTimestamp: dateColumn('event_timestamp').notNull(),
    eventSnapshot: json('event_snapshot').notNull(),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    alertEventUnique: uniqueIndex('alert_evidence_alert_event_unique').on(table.alertId, table.originalEventId),
    alertIdx: index('alert_evidence_alert_idx').on(table.alertId)
  })
);

export const alertStatusHistory = mysqlTable('alert_status_history', {
  id: idColumn('id').primaryKey(),
  alertId: varchar('alert_id', { length: 36 }).notNull().references(() => alerts.id),
  fromStatus: alertStatusEnum('from_status'),
  toStatus: alertStatusEnum('to_status').notNull(),
  changedBy: varchar('changed_by', { length: 36 }).references(() => users.id),
  reason: text('reason'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const alertComments = mysqlTable('alert_comments', {
  id: idColumn('id').primaryKey(),
  alertId: varchar('alert_id', { length: 36 }).notNull().references(() => alerts.id),
  authorId: varchar('author_id', { length: 36 }).references(() => users.id),
  body: text('body').notNull(),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const feedback = mysqlTable('feedback', {
  id: idColumn('id').primaryKey(),
  alertId: varchar('alert_id', { length: 36 }).notNull().references(() => alerts.id),
  ruleId: varchar('rule_id', { length: 36 }).notNull().references(() => rules.id),
  analystId: varchar('analyst_id', { length: 36 }).references(() => users.id),
  feedbackType: feedbackTypeEnum('feedback_type').notNull(),
  reason: text('reason'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const tuningRecommendations = mysqlTable('tuning_recommendations', {
  id: idColumn('id').primaryKey(),
  ruleId: varchar('rule_id', { length: 36 }).notNull().references(() => rules.id),
  recommendationType: varchar('recommendation_type', { length: 100 }).notNull(),
  rationale: text('rationale').notNull(),
  status: varchar('status', { length: 50 }).notNull().default('pending'),
  reviewedBy: varchar('reviewed_by', { length: 36 }).references(() => users.id),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});
