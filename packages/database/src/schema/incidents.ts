import { randomUUID } from 'node:crypto';
import { datetime, mysqlTable, text, varchar } from 'drizzle-orm/mysql-core';
import { incidentStatusEnum, severityEnum } from './enums.js';
import { alerts } from './alerts.js';
import { tenants, users } from './tenancy.js';

const idColumn = (name: string) => varchar(name, { length: 36 }).$defaultFn(() => randomUUID());
const dateColumn = (name: string) => datetime(name, { mode: 'date', fsp: 3 });

export const incidents = mysqlTable('incidents', {
  id: idColumn('id').primaryKey(),
  tenantId: varchar('tenant_id', { length: 36 }).notNull().references(() => tenants.id),
  title: varchar('title', { length: 500 }).notNull(),
  priority: severityEnum('priority').notNull(),
  status: incidentStatusEnum('status').notNull().default('new'),
  ownerId: varchar('owner_id', { length: 36 }).references(() => users.id),
  notes: text('notes'),
  slaDueAt: dateColumn('sla_due_at'),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date()),
  updatedAt: dateColumn('updated_at').notNull().$defaultFn(() => new Date()),
  closedAt: dateColumn('closed_at')
});

export const incidentAlerts = mysqlTable('incident_alerts', {
  id: idColumn('id').primaryKey(),
  incidentId: varchar('incident_id', { length: 36 }).notNull().references(() => incidents.id),
  alertId: varchar('alert_id', { length: 36 }).notNull().references(() => alerts.id),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const incidentComments = mysqlTable('incident_comments', {
  id: idColumn('id').primaryKey(),
  incidentId: varchar('incident_id', { length: 36 }).notNull().references(() => incidents.id),
  authorId: varchar('author_id', { length: 36 }).references(() => users.id),
  body: text('body').notNull(),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});

export const incidentEvidence = mysqlTable('incident_evidence', {
  id: idColumn('id').primaryKey(),
  incidentId: varchar('incident_id', { length: 36 }).notNull().references(() => incidents.id),
  kind: varchar('kind', { length: 100 }).notNull(),
  reference: text('reference').notNull(),
  description: text('description'),
  addedBy: varchar('added_by', { length: 36 }).references(() => users.id),
  createdAt: dateColumn('created_at').notNull().$defaultFn(() => new Date())
});
