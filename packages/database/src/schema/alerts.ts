import { integer, jsonb, pgTable, text, timestamp, uuid } from 'drizzle-orm/pg-core';
import { alertStatusEnum, feedbackTypeEnum, severityEnum } from './enums.js';
import { rules } from './rules.js';
import { tenants, users } from './tenancy.js';

export const alerts = pgTable('alerts', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  ruleId: uuid('rule_id').notNull().references(() => rules.id),
  ruleVersion: integer('rule_version').notNull().default(1),
  title: text('title').notNull(),
  explanation: text('explanation').notNull(),
  severity: severityEnum('severity').notNull(),
  confidence: integer('confidence').notNull().default(50),
  riskScore: integer('risk_score').notNull().default(0),
  status: alertStatusEnum('status').notNull().default('open'),
  sourceIp: text('source_ip'),
  destinationIp: text('destination_ip'),
  userName: text('user_name'),
  hostName: text('host_name'),
  firstSeen: timestamp('first_seen', { withTimezone: true }).notNull(),
  lastSeen: timestamp('last_seen', { withTimezone: true }).notNull(),
  eventCount: integer('event_count').notNull().default(1),
  mitreTactics: jsonb('mitre_tactics').$type<string[]>().notNull().default([]),
  mitreTechniques: jsonb('mitre_techniques').$type<string[]>().notNull().default([]),
  assigneeId: uuid('assignee_id').references(() => users.id),
  tags: jsonb('tags').$type<string[]>().notNull().default([]),
  recommendedActions: jsonb('recommended_actions').$type<string[]>().notNull().default([]),
  dedupeKey: text('dedupe_key').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow()
});

export const alertEvents = pgTable('alert_events', {
  id: uuid('id').primaryKey().defaultRandom(),
  alertId: uuid('alert_id').notNull().references(() => alerts.id),
  eventId: uuid('event_id').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const alertStatusHistory = pgTable('alert_status_history', {
  id: uuid('id').primaryKey().defaultRandom(),
  alertId: uuid('alert_id').notNull().references(() => alerts.id),
  fromStatus: alertStatusEnum('from_status'),
  toStatus: alertStatusEnum('to_status').notNull(),
  changedBy: uuid('changed_by').references(() => users.id),
  reason: text('reason'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const alertComments = pgTable('alert_comments', {
  id: uuid('id').primaryKey().defaultRandom(),
  alertId: uuid('alert_id').notNull().references(() => alerts.id),
  authorId: uuid('author_id').references(() => users.id),
  body: text('body').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const feedback = pgTable('feedback', {
  id: uuid('id').primaryKey().defaultRandom(),
  alertId: uuid('alert_id').notNull().references(() => alerts.id),
  ruleId: uuid('rule_id').notNull().references(() => rules.id),
  analystId: uuid('analyst_id').references(() => users.id),
  feedbackType: feedbackTypeEnum('feedback_type').notNull(),
  reason: text('reason'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const tuningRecommendations = pgTable('tuning_recommendations', {
  id: uuid('id').primaryKey().defaultRandom(),
  ruleId: uuid('rule_id').notNull().references(() => rules.id),
  recommendationType: text('recommendation_type').notNull(),
  rationale: text('rationale').notNull(),
  status: text('status').notNull().default('pending'),
  reviewedBy: uuid('reviewed_by').references(() => users.id),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});
