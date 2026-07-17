import { boolean, integer, jsonb, pgTable, text, timestamp, uuid } from 'drizzle-orm/pg-core';
import { ruleTypeEnum, severityEnum } from './enums.js';
import { tenants } from './tenancy.js';

export const rules = pgTable('rules', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  ruleKey: text('rule_key').notNull(),
  name: text('name').notNull(),
  description: text('description').notNull(),
  ruleType: ruleTypeEnum('rule_type').notNull(),
  severity: severityEnum('severity').notNull(),
  confidence: integer('confidence').notNull().default(50),
  enabled: boolean('enabled').notNull().default(true),
  currentVersion: integer('current_version').notNull().default(1),
  mitreTactics: jsonb('mitre_tactics').$type<string[]>().notNull().default([]),
  mitreTechniques: jsonb('mitre_techniques').$type<string[]>().notNull().default([]),
  requiredDataSources: jsonb('required_data_sources').$type<string[]>().notNull().default([]),
  groupingFields: jsonb('grouping_fields').$type<string[]>().notNull().default([]),
  timeWindowSeconds: integer('time_window_seconds'),
  suppressionWindowSeconds: integer('suppression_window_seconds').notNull().default(120),
  falsePositiveGuidance: text('false_positive_guidance'),
  recommendedAction: text('recommended_action'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow()
});

export const ruleVersions = pgTable('rule_versions', {
  id: uuid('id').primaryKey().defaultRandom(),
  ruleId: uuid('rule_id').notNull().references(() => rules.id),
  version: integer('version').notNull(),
  definition: jsonb('definition').notNull(),
  approvedBy: uuid('approved_by'),
  status: text('status').notNull().default('pending'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const suppressionRules = pgTable('suppression_rules', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  ruleId: uuid('rule_id').references(() => rules.id),
  matchField: text('match_field').notNull(),
  matchValue: text('match_value').notNull(),
  reason: text('reason'),
  expiresAt: timestamp('expires_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const allowlists = pgTable('allowlists', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  kind: text('kind').notNull(),
  value: text('value').notNull(),
  reason: text('reason'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});
