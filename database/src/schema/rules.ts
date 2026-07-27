import { randomUUID } from 'node:crypto';
import { boolean, datetime, int, json, mysqlTable, text, varchar } from 'drizzle-orm/mysql-core';
import { ruleTypeEnum, severityEnum } from './enums.js';
import { tenants } from './tenancy.js';

const idColumn = (name: string) => varchar(name, { length: 36 }).$defaultFn(() => randomUUID());
const dateColumn = (name: string) => datetime(name, { mode: 'date', fsp: 3 });

export const rules = mysqlTable('rules', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  ruleKey: varchar('rule_key', { length: 255 }).notNull(),
  name: varchar('name', { length: 255 }).notNull(),
  description: text('description').notNull(),
  ruleType: ruleTypeEnum('rule_type').notNull(),
  severity: severityEnum('severity').notNull(),
  confidence: int('confidence').notNull().default(50),
  baseRiskScore: int('base_risk_score').notNull().default(50),
  enabled: boolean('enabled').notNull().default(true),
  currentVersion: int('current_version').notNull().default(1),
  mitreTactics: json('mitre_tactics').$type<string[]>().notNull().$defaultFn(() => []),
  mitreTechniques: json('mitre_techniques').$type<string[]>().notNull().$defaultFn(() => []),
  requiredDataSources: json('required_data_sources').$type<string[]>().notNull().$defaultFn(() => []),
  platforms: json('platforms').$type<string[]>().notNull().$defaultFn(() => []),
  eventCategories: json('event_categories').$type<string[]>().notNull().$defaultFn(() => []),
  eventTypes: json('event_types').$type<string[]>().notNull().$defaultFn(() => []),
  requiredFields: json('required_fields').$type<string[]>().notNull().$defaultFn(() => []),
  groupingFields: json('grouping_fields').$type<string[]>().notNull().$defaultFn(() => []),
  timeWindowSeconds: int('time_window_seconds'),
  suppressionWindowSeconds: int('suppression_window_seconds').notNull().default(120),
  falsePositiveGuidance: text('false_positive_guidance'),
  recommendedAction: text('recommended_action'),
  recommendedActions: json('recommended_actions').$type<string[]>().notNull().$defaultFn(() => []),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
  updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date())
});

export const ruleVersions = mysqlTable('rule_versions', {
  id: idColumn('id').primaryKey(),
  ruleId: varchar('rule_id', { length: 36 }).notNull().references(() => rules.id),
  version: int('version').notNull(),
  definition: json('definition').notNull(),
  approvedBy: varchar('approved_by', { length: 36 }),
  status: varchar('status', { length: 50 }).notNull().default('pending'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const suppressionRules = mysqlTable('suppression_rules', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  ruleId: varchar('rule_id', { length: 36 }).references(() => rules.id),
  matchField: varchar('match_field', { length: 255 }).notNull(),
  matchValue: varchar('match_value', { length: 500 }).notNull(),
  reason: text('reason'),
  expiresAt: dateColumn('expires_at'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const allowlists = mysqlTable('allowlists', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  kind: varchar('kind', { length: 100 }).notNull(),
  value: varchar('value', { length: 500 }).notNull(),
  reason: text('reason'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});
