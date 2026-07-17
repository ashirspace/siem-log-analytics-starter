import { boolean, integer, jsonb, pgTable, text, timestamp, uuid } from 'drizzle-orm/pg-core';
import { tenants } from './tenancy.js';

export const collectors = pgTable('collectors', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  name: text('name').notNull(),
  kind: text('kind').notNull(),
  lastHeartbeatAt: timestamp('last_heartbeat_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const sources = pgTable('sources', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  name: text('name').notNull(),
  sourceType: text('source_type').notNull(),
  integration: text('integration'),
  lastEventAt: timestamp('last_event_at', { withTimezone: true }),
  silenceThresholdMinutes: integer('silence_threshold_minutes').notNull().default(60),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const assets = pgTable('assets', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  hostname: text('hostname'),
  ip: text('ip'),
  criticality: text('criticality').notNull().default('low'),
  environment: text('environment').notNull().default('production'),
  owner: text('owner'),
  businessService: text('business_service'),
  publicFacing: boolean('public_facing').notNull().default(false),
  labels: jsonb('labels').$type<Record<string, string>>().notNull().default({}),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const identities = pgTable('identities', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  username: text('username').notNull(),
  domain: text('domain'),
  department: text('department'),
  role: text('role'),
  privileged: boolean('privileged').notNull().default(false),
  accountStatus: text('account_status').notNull().default('active'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});
