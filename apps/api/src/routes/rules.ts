import type express from 'express';
import { schema, type Database } from '@siem/database';
import { eq } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';

export interface RuleRoutesConfig {
  db: Database;
  accessSecret: string;
}

/** Read-only rule catalog view (spec §21 "Detection Rules" / "Rule Details" pages). Rules
 * themselves are managed by the worker's rule sync (apps/worker/src/pipeline/rules-sync.ts);
 * editing/versioning/approval workflow (spec §17 "rule changes require approval") is deferred. */
export function registerRuleRoutes(app: express.Express, config: RuleRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);

  app.get('/api/v2/rules', auth, requirePermission('rules:read'), async (req, res, next) => {
    try {
      const rows = await config.db.select().from(schema.rules).where(eq(schema.rules.tenantId, req.user!.tenantId));
      res.json(rows);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/rules/:id', auth, requirePermission('rules:read'), async (req, res, next) => {
    try {
      const [rule] = await config.db.select().from(schema.rules).where(eq(schema.rules.id, String(req.params.id)));
      if (!rule) return res.status(404).json({ error: 'Rule not found' });

      const feedbackRows = await config.db.select().from(schema.feedback).where(eq(schema.feedback.ruleId, rule.id));
      const recommendations = await config.db
        .select()
        .from(schema.tuningRecommendations)
        .where(eq(schema.tuningRecommendations.ruleId, rule.id));

      res.json({ ...rule, feedback: feedbackRows, tuningRecommendations: recommendations });
    } catch (error) {
      next(error);
    }
  });
}
