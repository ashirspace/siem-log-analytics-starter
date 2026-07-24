import type express from 'express';
import { and, desc, eq, inArray, like, or } from 'drizzle-orm';
import { schema, type Database } from '@siem/database';
import { z } from 'zod';
import type { Server } from 'socket.io';
import { resolveDefaultTenantUuid } from '../lib/tenant.js';
import {
  alertRowToLegacyAlert,
  eventRowToLegacyLogEvent,
  incidentRowToLegacyIncident,
  legacyAlertStatusToCanonical,
  legacySeverityToCanonical
} from '../lib/legacy-mappers.js';
import type { Severity } from '../types.js';

export interface LegacyRoutesConfig {
  db: Database;
  io: Server;
}

/**
 * The original demo's unauthenticated v1 routes (/api/logs, /api/alerts, /api/incidents),
 * pointed at the durable MySQL pipeline instead of the in-memory Store that used to back
 * them — see docs/IMPLEMENTATION_STATUS.md's "Live Logs still reads the legacy stream" gap.
 * These stay unauthenticated (matching the original demo's contract for the Live Logs page and
 * any existing curl-based integration), scoped to the single default tenant since there is no
 * JWT here to read a tenantId from.
 */
export function registerLegacyRoutes(app: express.Express, config: LegacyRoutesConfig): void {
  const { db } = config;

  app.get('/api/logs', async (req, res, next) => {
    try {
      const tenantId = await resolveDefaultTenantUuid(db);
      const limit = Math.min(Number(req.query.limit ?? 200), 1000);
      const severity = String(req.query.severity ?? 'all');
      const search = String(req.query.search ?? '').trim();

      const conditions = [eq(schema.events.tenantId, tenantId)];
      if (severity !== 'all') conditions.push(eq(schema.events.severity, legacySeverityToCanonical(severity as Severity)));
      if (search) {
        const term = `%${search}%`;
        conditions.push(
          or(
            like(schema.events.message, term),
            like(schema.events.source, term),
            like(schema.events.hostName, term),
            like(schema.events.sourceIp, term),
            like(schema.events.userName, term)
          )!
        );
      }

      const rows = await db
        .select()
        .from(schema.events)
        .where(and(...conditions))
        .orderBy(desc(schema.events.timestamp))
        .limit(limit);

      res.json(rows.map(eventRowToLegacyLogEvent));
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/alerts', async (req, res, next) => {
    try {
      const tenantId = await resolveDefaultTenantUuid(db);
      const limit = Math.min(Number(req.query.limit ?? 100), 500);
      const status = String(req.query.status ?? 'all');

      const conditions = [eq(schema.alerts.tenantId, tenantId)];
      if (status === 'open' || status === 'acknowledged' || status === 'closed') {
        conditions.push(eq(schema.alerts.status, legacyAlertStatusToCanonical(status)));
      }

      const rows = await db
        .select({ alert: schema.alerts, ruleKey: schema.rules.ruleKey })
        .from(schema.alerts)
        .innerJoin(schema.rules, eq(schema.alerts.ruleId, schema.rules.id))
        .where(and(...conditions))
        .orderBy(desc(schema.alerts.createdAt))
        .limit(limit);

      res.json(rows.map((row) => alertRowToLegacyAlert(row.alert, row.ruleKey)));
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/alerts/:id', async (req, res, next) => {
    try {
      const bodySchema = z.object({ status: z.enum(['open', 'acknowledged', 'closed']) });
      const patch = bodySchema.parse(req.body);
      const id = String(req.params.id);

      await db
        .update(schema.alerts)
        .set({ status: legacyAlertStatusToCanonical(patch.status), updatedAt: new Date() })
        .where(eq(schema.alerts.id, id));
      const [updated] = await db.select().from(schema.alerts).where(eq(schema.alerts.id, id));
      if (!updated) return res.status(404).json({ error: 'Alert not found' });

      await db.insert(schema.alertStatusHistory).values({ alertId: updated.id, toStatus: updated.status, reason: 'Updated via legacy API' });

      const [ruleRow] = await db.select({ ruleKey: schema.rules.ruleKey }).from(schema.rules).where(eq(schema.rules.id, updated.ruleId));
      const legacyAlert = alertRowToLegacyAlert(updated, ruleRow?.ruleKey ?? 'unknown');
      config.io.emit('alert:updated', legacyAlert);
      res.json(legacyAlert);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/incidents', async (req, res, next) => {
    try {
      const bodySchema = z.object({
        alertId: z.string().uuid(),
        title: z.string().min(3),
        priority: z.enum(['info', 'low', 'medium', 'high', 'critical']),
        owner: z.string().optional(),
        notes: z.string().optional()
      });
      const input = bodySchema.parse(req.body);
      const tenantId = await resolveDefaultTenantUuid(db);

      const [alertExists] = await db.select({ id: schema.alerts.id }).from(schema.alerts).where(eq(schema.alerts.id, input.alertId));
      if (!alertExists) return res.status(400).json({ error: 'alertId does not reference a known alert' });

      const [incidentId] = await db
        .insert(schema.incidents)
        .values({
          tenantId,
          title: input.title,
          priority: legacySeverityToCanonical(input.priority),
          status: 'new',
          notes: input.notes
        })
        .$returningId();
      if (!incidentId) throw new Error('Failed to create incident');
      const [incidentRow] = await db.select().from(schema.incidents).where(eq(schema.incidents.id, incidentId.id));
      if (!incidentRow) throw new Error('Failed to create incident');

      await db.insert(schema.incidentAlerts).values({ incidentId: incidentRow.id, alertId: input.alertId });

      const legacyIncident = incidentRowToLegacyIncident(incidentRow, input.alertId);
      config.io.emit('incident:new', legacyIncident);
      res.status(201).json(legacyIncident);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/incidents', async (_req, res, next) => {
    try {
      const tenantId = await resolveDefaultTenantUuid(db);
      const rows = await db
        .select()
        .from(schema.incidents)
        .where(eq(schema.incidents.tenantId, tenantId))
        .orderBy(desc(schema.incidents.createdAt))
        .limit(200);

      const incidentIds = rows.map((row) => row.id);
      const links = incidentIds.length
        ? await db.select().from(schema.incidentAlerts).where(inArray(schema.incidentAlerts.incidentId, incidentIds))
        : [];
      const firstAlertByIncident = new Map<string, string>();
      for (const link of links) {
        if (!firstAlertByIncident.has(link.incidentId)) firstAlertByIncident.set(link.incidentId, link.alertId);
      }

      res.json(rows.map((row) => incidentRowToLegacyIncident(row, firstAlertByIncident.get(row.id))));
    } catch (error) {
      next(error);
    }
  });
}
