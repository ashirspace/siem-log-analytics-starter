import { randomUUID } from 'node:crypto';
import { bigint, datetime, index, int, json, mysqlTable, text, uniqueIndex, varchar } from 'drizzle-orm/mysql-core';
import { alerts } from './alerts.js';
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

export const automationOutbox = mysqlTable(
  'automation_outbox',
  {
    id: idColumn('id').primaryKey(),
    alertId: varchar('alert_id', { length: 36 }).references(() => alerts.id),
    eventType: varchar('event_type', { length: 100 }).notNull(),
    payload: json('payload').notNull(),
    status: varchar('status', { length: 32 }).notNull().default('pending'),
    attemptCount: int('attempt_count').notNull().default(0),
    nextAttemptAt: dateColumn('next_attempt_at').notNull().$defaultFn(() => new Date()),
    lastAttemptAt: dateColumn('last_attempt_at'),
    lastError: text('last_error'),
    deliveredAt: dateColumn('delivered_at'),
    createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
    updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    dispatchIdx: index('automation_outbox_dispatch_idx').on(table.status, table.nextAttemptAt)
  })
);

export const retentionHistory = mysqlTable('retention_history', {
  id: idColumn('id').primaryKey(),
  status: varchar('status', { length: 32 }).notNull(),
  dryRun: varchar('dry_run', { length: 5 }).notNull().default('false'),
  cutoffAt: dateColumn('cutoff_at').notNull(),
  partitionsDropped: json('partitions_dropped').$type<string[]>().notNull().$defaultFn(() => []),
  estimatedRowsRemoved: bigint('estimated_rows_removed', { mode: 'number', unsigned: true }).notNull().default(0),
  error: text('error'),
  startedAt: dateColumn('started_at').notNull(),
  completedAt: dateColumn('completed_at').notNull()
});

export const systemHealthHistory = mysqlTable(
  'system_health_history',
  {
    id: idColumn('id').primaryKey(),
    service: varchar('service', { length: 100 }).notNull(),
    status: varchar('status', { length: 32 }).notNull(),
    latencyMs: int('latency_ms'),
    message: text('message'),
    checkedAt: dateColumn('checked_at').notNull().$defaultFn(() => new Date())
  },
  (table) => ({
    serviceCheckedIdx: index('system_health_service_checked_idx').on(table.service, table.checkedAt)
  })
);
