import type express from 'express';
import { z } from 'zod';
import { schema, type Database } from '@siem/database';
import type { BrokerProvider } from '@siem/broker';
import { subjects } from '@siem/broker';
import type { Server as SocketServer } from 'socket.io';
import { and, desc, eq, inArray } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { recordAudit } from '../lib/audit.js';

export interface IncidentRoutesConfig {
  db: Database;
  io: SocketServer;
  broker: BrokerProvider;
  streamPrefix: string;
  accessSecret: string;
}

const PRIORITIES = ['informational', 'low', 'medium', 'high', 'critical'] as const;
const INCIDENT_STATUSES = ['new', 'triaged', 'investigating', 'contained', 'recovering', 'resolved', 'closed'] as const;

const createIncidentSchema = z.object({
  title: z.string().min(3).max(300),
  priority: z.enum(PRIORITIES),
  ownerId: z.string().uuid().optional(),
  notes: z.string().max(4000).optional(),
  alertIds: z.array(z.string().uuid()).default([])
});

const patchIncidentSchema = z.object({
  title: z.string().min(3).max(300).optional(),
  priority: z.enum(PRIORITIES).optional(),
  status: z.enum(INCIDENT_STATUSES).optional(),
  ownerId: z.string().uuid().nullable().optional(),
  notes: z.string().max(4000).optional()
});

const commentSchema = z.object({ body: z.string().min(1).max(4000) });
const evidenceSchema = z.object({ kind: z.string().min(1).max(100), reference: z.string().min(1).max(2000), description: z.string().max(2000).optional() });
const linkAlertsSchema = z.object({ alertIds: z.array(z.string().uuid()).min(1) });

/** Real, MySQL-backed incident-management endpoints (spec §17), mounted under
 * `/api/v2/incidents` alongside the v2 alert routes. */
export function registerIncidentRoutes(app: express.Express, config: IncidentRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);
  const subjectNames = subjects(config.streamPrefix);

  app.post('/api/v2/incidents', auth, requirePermission('incidents:write'), async (req, res, next) => {
    try {
      const input = createIncidentSchema.parse(req.body);
      if (input.alertIds.length > 0) {
        const allowedAlerts = await config.db
          .select({ id: schema.alerts.id })
          .from(schema.alerts)
          .where(
            and(
              eq(schema.alerts.tenantId, req.user!.tenantId),
              inArray(schema.alerts.id, input.alertIds)
            )
          );
        if (allowedAlerts.length !== new Set(input.alertIds).size) {
          return res.status(400).json({ error: 'One or more alertIds do not belong to this tenant' });
        }
      }
      const [incidentId] = await config.db
        .insert(schema.incidents)
        .values({
          tenantId: req.user!.tenantId,
          title: input.title,
          priority: input.priority,
          ownerId: input.ownerId,
          notes: input.notes,
          status: 'new'
        })
        .$returningId();
      const [incident] = await config.db.select().from(schema.incidents).where(eq(schema.incidents.id, incidentId.id));

      if (!incident) return res.status(500).json({ error: 'Failed to create incident' });

      for (const alertId of input.alertIds) {
        await config.db.insert(schema.incidentAlerts).values({ incidentId: incident.id, alertId });
      }

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'incident.created',
        targetType: 'incident',
        targetId: incident.id,
        metadata: { alertIds: input.alertIds }
      });

      config.io.to(`tenant:${req.user!.tenantId}`).emit('incident:new', incident);
      await config.broker.publish(subjectNames.incidentsCreated, incident);

      res.status(201).json(incident);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/incidents', auth, requirePermission('incidents:read'), async (req, res, next) => {
    try {
      const limit = Math.min(Number(req.query.limit ?? 100), 500);
      const rows = await config.db
        .select()
        .from(schema.incidents)
        .where(eq(schema.incidents.tenantId, req.user!.tenantId))
        .orderBy(desc(schema.incidents.createdAt))
        .limit(limit);
      res.json(rows);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/incidents/:id', auth, requirePermission('incidents:read'), async (req, res, next) => {
    try {
      const [incident] = await config.db
        .select()
        .from(schema.incidents)
        .where(and(eq(schema.incidents.id, String(req.params.id)), eq(schema.incidents.tenantId, req.user!.tenantId)));
      if (!incident) return res.status(404).json({ error: 'Incident not found' });

      const [links, comments, evidence] = await Promise.all([
        config.db.select().from(schema.incidentAlerts).where(eq(schema.incidentAlerts.incidentId, incident.id)),
        config.db.select().from(schema.incidentComments).where(eq(schema.incidentComments.incidentId, incident.id)).orderBy(schema.incidentComments.createdAt),
        config.db.select().from(schema.incidentEvidence).where(eq(schema.incidentEvidence.incidentId, incident.id)).orderBy(schema.incidentEvidence.createdAt)
      ]);

      res.json({ ...incident, alertLinks: links, comments, evidence });
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v2/incidents/:id', auth, requirePermission('incidents:write'), async (req, res, next) => {
    try {
      const patch = patchIncidentSchema.parse(req.body);
      const [incident] = await config.db
        .select()
        .from(schema.incidents)
        .where(and(eq(schema.incidents.id, String(req.params.id)), eq(schema.incidents.tenantId, req.user!.tenantId)));
      if (!incident) return res.status(404).json({ error: 'Incident not found' });

      const closedAt = patch.status === 'closed' ? new Date() : incident.closedAt;
      await config.db
        .update(schema.incidents)
        .set({ ...patch, closedAt, updatedAt: new Date() })
        .where(and(eq(schema.incidents.id, incident.id), eq(schema.incidents.tenantId, req.user!.tenantId)));
      const [updated] = await config.db
        .select()
        .from(schema.incidents)
        .where(and(eq(schema.incidents.id, incident.id), eq(schema.incidents.tenantId, req.user!.tenantId)));
      if (!updated) return res.status(500).json({ error: 'Failed to reload updated incident' });

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'incident.updated',
        targetType: 'incident',
        targetId: incident.id,
        metadata: patch
      });

      config.io.to(`tenant:${req.user!.tenantId}`).emit('incident:updated', updated);
      await config.broker.publish(subjectNames.incidentsUpdated, updated);
      res.json(updated);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/incidents/:id/comments', auth, requirePermission('incidents:write'), async (req, res, next) => {
    try {
      const { body } = commentSchema.parse(req.body);
      const [incident] = await config.db
        .select()
        .from(schema.incidents)
        .where(and(eq(schema.incidents.id, String(req.params.id)), eq(schema.incidents.tenantId, req.user!.tenantId)));
      if (!incident) return res.status(404).json({ error: 'Incident not found' });

      const [commentId] = await config.db
        .insert(schema.incidentComments)
        .values({ incidentId: incident.id, authorId: req.user!.sub, body })
        .$returningId();
      const [comment] = await config.db.select().from(schema.incidentComments).where(eq(schema.incidentComments.id, commentId.id));

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'incident.commented',
        targetType: 'incident',
        targetId: incident.id
      });

      res.status(201).json(comment);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/incidents/:id/evidence', auth, requirePermission('incidents:write'), async (req, res, next) => {
    try {
      const input = evidenceSchema.parse(req.body);
      const [incident] = await config.db
        .select()
        .from(schema.incidents)
        .where(and(eq(schema.incidents.id, String(req.params.id)), eq(schema.incidents.tenantId, req.user!.tenantId)));
      if (!incident) return res.status(404).json({ error: 'Incident not found' });

      const [evidenceId] = await config.db
        .insert(schema.incidentEvidence)
        .values({ incidentId: incident.id, kind: input.kind, reference: input.reference, description: input.description, addedBy: req.user!.sub })
        .$returningId();
      const [evidence] = await config.db.select().from(schema.incidentEvidence).where(eq(schema.incidentEvidence.id, evidenceId.id));

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'incident.evidence_added',
        targetType: 'incident',
        targetId: incident.id
      });

      res.status(201).json(evidence);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/incidents/:id/alerts', auth, requirePermission('incidents:write'), async (req, res, next) => {
    try {
      const { alertIds } = linkAlertsSchema.parse(req.body);
      const [incident] = await config.db
        .select()
        .from(schema.incidents)
        .where(and(eq(schema.incidents.id, String(req.params.id)), eq(schema.incidents.tenantId, req.user!.tenantId)));
      if (!incident) return res.status(404).json({ error: 'Incident not found' });

      const allowedAlerts = await config.db
        .select({ id: schema.alerts.id })
        .from(schema.alerts)
        .where(
          and(
            eq(schema.alerts.tenantId, req.user!.tenantId),
            inArray(schema.alerts.id, alertIds)
          )
        );
      if (allowedAlerts.length !== new Set(alertIds).size) {
        return res.status(400).json({ error: 'One or more alertIds do not belong to this tenant' });
      }

      const links = [];
      for (const alertId of alertIds) {
        await config.db.insert(schema.incidentAlerts).values({ incidentId: incident.id, alertId });
        const [link] = await config.db
          .select()
          .from(schema.incidentAlerts)
          .where(and(eq(schema.incidentAlerts.incidentId, incident.id), eq(schema.incidentAlerts.alertId, alertId)));
        links.push(link);
      }

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'incident.alerts_linked',
        targetType: 'incident',
        targetId: incident.id,
        metadata: { alertIds }
      });

      res.status(201).json(links);
    } catch (error) {
      next(error);
    }
  });
}
