import { randomUUID } from 'node:crypto';
import { boolean, datetime, int, json, mysqlTable, varchar } from 'drizzle-orm/mysql-core';
import { tenants } from './tenancy.js';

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

export const sources = mysqlTable('sources', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  name: varchar('name', { length: 255 }).notNull(),
  sourceType: varchar('source_type', { length: 100 }).notNull(),
  integration: varchar('integration', { length: 255 }),
  lastEventAt: dateColumn('last_event_at'),
  silenceThresholdMinutes: int('silence_threshold_minutes').notNull().default(60),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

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
