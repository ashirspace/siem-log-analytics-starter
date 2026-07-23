import { randomUUID } from 'node:crypto';
import { datetime, int, json, mysqlTable, text, uniqueIndex, varchar } from 'drizzle-orm/mysql-core';
import { tenants, users } from './tenancy.js';

const idColumn = (name: string) => varchar(name, { length: 36 }).$defaultFn(() => randomUUID());
const dateColumn = (name: string) => datetime(name, { mode: 'date', fsp: 3 });

export const auditLog = mysqlTable('audit_log', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  actorId: varchar('actor_id', { length: 36 }).references(() => users.id),
  actorType: varchar('actor_type', { length: 50 }).notNull().default('user'),
  action: varchar('action', { length: 255 }).notNull(),
  targetType: varchar('target_type', { length: 100 }),
  targetId: varchar('target_id', { length: 255 }),
  metadata: json('metadata').notNull().$defaultFn(() => ({})),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const correlationState = mysqlTable(
  'correlation_state',
  {
    id: idColumn('id').primaryKey(),
    tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
    key: varchar('key', { length: 500 }).notNull(),
    windowStart: dateColumn('window_start').notNull(),
    windowEnd: dateColumn('window_end').notNull(),
    count: int('count').notNull().default(0),
    state: json('state').notNull().$defaultFn(() => ({})),
    updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    tenantKeyUnique: uniqueIndex('correlation_state_tenant_key_unique').on(table.tenantId, table.key)
  })
);

export const reports = mysqlTable('reports', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  reportType: varchar('report_type', { length: 100 }).notNull(),
  format: varchar('format', { length: 50 }).notNull(),
  windowHours: int('window_hours').notNull(),
  filePath: text('file_path'),
  generatedBy: varchar('generated_by', { length: 36 }).references(() => users.id),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const reportSchedules = mysqlTable('report_schedules', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  reportType: varchar('report_type', { length: 100 }).notNull(),
  cronExpression: varchar('cron_expression', { length: 255 }).notNull(),
  enabled: varchar('enabled', { length: 10 }).notNull().default('true'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const notificationChannels = mysqlTable('notification_channels', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  kind: varchar('kind', { length: 100 }).notNull(),
  config: json('config').notNull().$defaultFn(() => ({})),
  enabled: varchar('enabled', { length: 10 }).notNull().default('false'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});
