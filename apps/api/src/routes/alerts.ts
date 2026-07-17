import type express from 'express';
import { z } from 'zod';
import { schema, type Database } from '@siem/database';
import type { BrokerProvider } from '@siem/broker';
import { subjects } from '@siem/broker';
import type { Server as SocketServer } from 'socket.io';
import { and, desc, eq } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { recordAudit } from '../lib/audit.js';
import { suggestTuning } from '../lib/tuning.js';

export interface AlertRoutesConfig {
  db: Database;
  io: SocketServer;
  broker: BrokerProvider;
  streamPrefix: string;
  accessSecret: string;
}

const ALERT_STATUSES = ['open', 'acknowledged', 'investigating', 'contained', 'resolved', 'false_positive', 'closed', 'reopened'] as const;
const FEEDBACK_TYPES = ['true_positive', 'false_positive', 'expected_activity', 'duplicate', 'needs_more_data'] as const;

const statusSchema = z.object({ status: z.enum(ALERT_STATUSES), reason: z.string().optional() });
const assignSchema = z.object({ assigneeId: z.string().uuid().nullable() });
const commentSchema = z.object({ body: z.string().min(1).max(4000) });
const feedbackSchema = z.object({ feedbackType: z.enum(FEEDBACK_TYPES), reason: z.string().max(2000).optional() });

/**
 * Real, Postgres-backed alert workflow endpoints (spec §17/§19), mounted under `/api/v2/alerts`
 * so they don't collide with the original in-memory `/api/alerts` the current dashboard still
 * reads (Phase 5 cuts the dashboard over and retires the v1 path).
 */
export function registerAlertRoutes(app: express.Express, config: AlertRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);
  const subjectNames = subjects(config.streamPrefix);

  app.get('/api/v2/alerts', auth, requirePermission('alerts:read'), async (req, res, next) => {
    try {
      const status = typeof req.query.status === 'string' ? req.query.status : undefined;
      const limit = Math.min(Number(req.query.limit ?? 100), 500);

      const conditions = [eq(schema.alerts.tenantId, req.user!.tenantId)];
      if (status && (ALERT_STATUSES as readonly string[]).includes(status)) {
        conditions.push(eq(schema.alerts.status, status as (typeof ALERT_STATUSES)[number]));
      }

      const rows = await config.db
        .select()
        .from(schema.alerts)
        .where(and(...conditions))
        .orderBy(desc(schema.alerts.createdAt))
        .limit(limit);

      res.json(rows);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/alerts/:id', auth, requirePermission('alerts:read'), async (req, res, next) => {
    try {
      const [alert] = await config.db.select().from(schema.alerts).where(eq(schema.alerts.id, String(req.params.id)));
      if (!alert) return res.status(404).json({ error: 'Alert not found' });

      const [events, comments, statusHistory, feedbackRows] = await Promise.all([
        config.db.select().from(schema.alertEvents).where(eq(schema.alertEvents.alertId, alert.id)),
        config.db.select().from(schema.alertComments).where(eq(schema.alertComments.alertId, alert.id)).orderBy(schema.alertComments.createdAt),
        config.db
          .select()
          .from(schema.alertStatusHistory)
          .where(eq(schema.alertStatusHistory.alertId, alert.id))
          .orderBy(schema.alertStatusHistory.createdAt),
        config.db.select().from(schema.feedback).where(eq(schema.feedback.alertId, alert.id))
      ]);

      res.json({ ...alert, events, comments, statusHistory, feedback: feedbackRows });
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v2/alerts/:id/status', auth, requirePermission('alerts:write'), async (req, res, next) => {
    try {
      const { status, reason } = statusSchema.parse(req.body);
      const [alert] = await config.db.select().from(schema.alerts).where(eq(schema.alerts.id, String(req.params.id)));
      if (!alert) return res.status(404).json({ error: 'Alert not found' });

      const [updated] = await config.db
        .update(schema.alerts)
        .set({ status, updatedAt: new Date() })
        .where(eq(schema.alerts.id, alert.id))
        .returning();

      await config.db.insert(schema.alertStatusHistory).values({
        alertId: alert.id,
        fromStatus: alert.status,
        toStatus: status,
        changedBy: req.user!.sub,
        reason
      });
      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'alert.status_changed',
        targetType: 'alert',
        targetId: alert.id,
        metadata: { from: alert.status, to: status, reason }
      });

      config.io.emit('alert:updated', updated);
      await config.broker.publish(subjectNames.alertsUpdated, updated);

      res.json(updated);
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v2/alerts/:id/assign', auth, requirePermission('alerts:write'), async (req, res, next) => {
    try {
      const { assigneeId } = assignSchema.parse(req.body);
      const [alert] = await config.db.select().from(schema.alerts).where(eq(schema.alerts.id, String(req.params.id)));
      if (!alert) return res.status(404).json({ error: 'Alert not found' });

      const [updated] = await config.db
        .update(schema.alerts)
        .set({ assigneeId, updatedAt: new Date() })
        .where(eq(schema.alerts.id, alert.id))
        .returning();

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'alert.assigned',
        targetType: 'alert',
        targetId: alert.id,
        metadata: { assigneeId }
      });

      config.io.emit('alert:updated', updated);
      await config.broker.publish(subjectNames.alertsUpdated, updated);
      res.json(updated);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/alerts/:id/comments', auth, requirePermission('alerts:write'), async (req, res, next) => {
    try {
      const { body } = commentSchema.parse(req.body);
      const [alert] = await config.db.select().from(schema.alerts).where(eq(schema.alerts.id, String(req.params.id)));
      if (!alert) return res.status(404).json({ error: 'Alert not found' });

      const [comment] = await config.db
        .insert(schema.alertComments)
        .values({ alertId: alert.id, authorId: req.user!.sub, body })
        .returning();

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'alert.commented',
        targetType: 'alert',
        targetId: alert.id
      });

      res.status(201).json(comment);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/alerts/:id/feedback', auth, requirePermission('alerts:write'), async (req, res, next) => {
    try {
      const { feedbackType, reason } = feedbackSchema.parse(req.body);
      const [alert] = await config.db.select().from(schema.alerts).where(eq(schema.alerts.id, String(req.params.id)));
      if (!alert) return res.status(404).json({ error: 'Alert not found' });

      const [feedbackRow] = await config.db
        .insert(schema.feedback)
        .values({ alertId: alert.id, ruleId: alert.ruleId, analystId: req.user!.sub, feedbackType, reason })
        .returning();

      const suggestion = suggestTuning(feedbackType);
      let recommendation = null;
      if (suggestion) {
        [recommendation] = await config.db
          .insert(schema.tuningRecommendations)
          .values({
            ruleId: alert.ruleId,
            recommendationType: suggestion.recommendationType,
            rationale: suggestion.rationale,
            status: 'pending'
          })
          .returning();
      }

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'alert.feedback_submitted',
        targetType: 'alert',
        targetId: alert.id,
        metadata: { feedbackType }
      });

      res.status(201).json({ feedback: feedbackRow, tuningRecommendation: recommendation });
    } catch (error) {
      next(error);
    }
  });
}
