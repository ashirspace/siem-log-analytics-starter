import { pgTable, text, timestamp, uuid } from 'drizzle-orm/pg-core';
import { incidentStatusEnum, severityEnum } from './enums.js';
import { alerts } from './alerts.js';
import { tenants, users } from './tenancy.js';

export const incidents = pgTable('incidents', {
  id: uuid('id').primaryKey().defaultRandom(),
  tenantId: uuid('tenant_id').notNull().references(() => tenants.id),
  title: text('title').notNull(),
  priority: severityEnum('priority').notNull(),
  status: incidentStatusEnum('status').notNull().default('new'),
  ownerId: uuid('owner_id').references(() => users.id),
  notes: text('notes'),
  slaDueAt: timestamp('sla_due_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  closedAt: timestamp('closed_at', { withTimezone: true })
});

export const incidentAlerts = pgTable('incident_alerts', {
  id: uuid('id').primaryKey().defaultRandom(),
  incidentId: uuid('incident_id').notNull().references(() => incidents.id),
  alertId: uuid('alert_id').notNull().references(() => alerts.id),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const incidentComments = pgTable('incident_comments', {
  id: uuid('id').primaryKey().defaultRandom(),
  incidentId: uuid('incident_id').notNull().references(() => incidents.id),
  authorId: uuid('author_id').references(() => users.id),
  body: text('body').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});

export const incidentEvidence = pgTable('incident_evidence', {
  id: uuid('id').primaryKey().defaultRandom(),
  incidentId: uuid('incident_id').notNull().references(() => incidents.id),
  kind: text('kind').notNull(),
  reference: text('reference').notNull(),
  description: text('description'),
  addedBy: uuid('added_by').references(() => users.id),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow()
});
