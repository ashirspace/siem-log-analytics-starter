import type express from 'express';
import { z } from 'zod';
import { schema, type Database } from '@siem/database';
import { and, desc, eq } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { recordAudit } from '../lib/audit.js';

export interface FeedbackRoutesConfig {
  db: Database;
  accessSecret: string;
}

const FEEDBACK_TYPES = ['true_positive', 'false_positive', 'expected_activity', 'duplicate', 'needs_more_data'] as const;
const RECOMMENDATION_STATUSES = ['pending', 'approved', 'rejected'] as const;

const reviewSchema = z.object({ status: z.enum(['approved', 'rejected']) });

/**
 * Aggregates what's already captured per-alert (feedback) and per-rule
 * (tuning recommendations) into two tenant-wide views — nothing here is new data, it's the
 * first place either can be seen without opening one alert or rule at a time (spec §21's
 * feedback-history gap, called out in the SentinelFlow audit's product roadmap).
 */
export function registerFeedbackRoutes(app: express.Express, config: FeedbackRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);

  app.get('/api/v2/feedback', auth, requirePermission('alerts:read'), async (req, res, next) => {
    try {
      const limit = Math.min(Number(req.query.limit ?? 200), 1000);
      const feedbackType = typeof req.query.feedbackType === 'string' ? req.query.feedbackType : undefined;

      const conditions = [eq(schema.alerts.tenantId, req.user!.tenantId)];
      if (feedbackType && (FEEDBACK_TYPES as readonly string[]).includes(feedbackType)) {
        conditions.push(eq(schema.feedback.feedbackType, feedbackType as (typeof FEEDBACK_TYPES)[number]));
      }

      const rows = await config.db
        .select({
          id: schema.feedback.id,
          feedbackType: schema.feedback.feedbackType,
          reason: schema.feedback.reason,
          createdAt: schema.feedback.createdAt,
          alertId: schema.alerts.id,
          alertTitle: schema.alerts.title,
          alertSeverity: schema.alerts.severity,
          ruleId: schema.rules.id,
          ruleKey: schema.rules.ruleKey,
          ruleName: schema.rules.name,
          analystEmail: schema.users.email
        })
        .from(schema.feedback)
        .innerJoin(schema.alerts, eq(schema.feedback.alertId, schema.alerts.id))
        .innerJoin(schema.rules, eq(schema.feedback.ruleId, schema.rules.id))
        .leftJoin(schema.users, eq(schema.feedback.analystId, schema.users.id))
        .where(and(...conditions))
        .orderBy(desc(schema.feedback.createdAt))
        .limit(limit);

      res.json(rows);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/tuning-recommendations', auth, requirePermission('rules:read'), async (req, res, next) => {
    try {
      const status = typeof req.query.status === 'string' ? req.query.status : undefined;

      const conditions = [eq(schema.rules.tenantId, req.user!.tenantId)];
      if (status && (RECOMMENDATION_STATUSES as readonly string[]).includes(status)) {
        conditions.push(eq(schema.tuningRecommendations.status, status));
      }

      const rows = await config.db
        .select({
          id: schema.tuningRecommendations.id,
          recommendationType: schema.tuningRecommendations.recommendationType,
          rationale: schema.tuningRecommendations.rationale,
          status: schema.tuningRecommendations.status,
          createdAt: schema.tuningRecommendations.createdAt,
          ruleId: schema.rules.id,
          ruleKey: schema.rules.ruleKey,
          ruleName: schema.rules.name,
          reviewerEmail: schema.users.email
        })
        .from(schema.tuningRecommendations)
        .innerJoin(schema.rules, eq(schema.tuningRecommendations.ruleId, schema.rules.id))
        .leftJoin(schema.users, eq(schema.tuningRecommendations.reviewedBy, schema.users.id))
        .where(and(...conditions))
        .orderBy(desc(schema.tuningRecommendations.createdAt))
        .limit(200);

      res.json(rows);
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v2/tuning-recommendations/:id', auth, requirePermission('rules:approve'), async (req, res, next) => {
    try {
      const { status } = reviewSchema.parse(req.body);
      const recommendationId = String(req.params.id);
      const [existingResult] = await config.db
        .select({ recommendation: schema.tuningRecommendations })
        .from(schema.tuningRecommendations)
        .innerJoin(schema.rules, eq(schema.tuningRecommendations.ruleId, schema.rules.id))
        .where(
          and(
            eq(schema.tuningRecommendations.id, recommendationId),
            eq(schema.rules.tenantId, req.user!.tenantId)
          )
        );
      const existing = existingResult?.recommendation;
      if (!existing) return res.status(404).json({ error: 'Tuning recommendation not found' });

      await config.db
        .update(schema.tuningRecommendations)
        .set({ status, reviewedBy: req.user!.sub })
        .where(eq(schema.tuningRecommendations.id, recommendationId));
      const [updatedResult] = await config.db
        .select({ recommendation: schema.tuningRecommendations })
        .from(schema.tuningRecommendations)
        .innerJoin(schema.rules, eq(schema.tuningRecommendations.ruleId, schema.rules.id))
        .where(
          and(
            eq(schema.tuningRecommendations.id, recommendationId),
            eq(schema.rules.tenantId, req.user!.tenantId)
          )
        );
      const updated = updatedResult?.recommendation;
      if (!updated) return res.status(500).json({ error: 'Failed to reload tuning recommendation' });

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'tuning_recommendation.reviewed',
        targetType: 'tuning_recommendation',
        targetId: updated.id,
        metadata: { status }
      });

      res.json(updated);
    } catch (error) {
      next(error);
    }
  });
}
