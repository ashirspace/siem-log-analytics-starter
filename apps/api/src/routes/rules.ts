import type express from 'express';
import { z } from 'zod';
import { schema, type Database } from '@siem/database';
import { and, desc, eq } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { recordAudit } from '../lib/audit.js';

export interface RuleRoutesConfig {
  db: Database;
  accessSecret: string;
}

const SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'] as const;

/**
 * The editable subset (spec §17 "rule changes require approval"): enabled/severity/confidence/
 * suppressionWindowSeconds are the tunable knobs the worker's DetectionEngine actually reads
 * live from MySQL (see packages/detection-engine's RuleOverride + apps/worker's
 * refreshRuleOverrides) — editing them here has a real effect on detection within ~30s, not
 * just on what this page displays. The rule's actual match logic (pattern/threshold/correlation
 * predicate) stays code-defined; this deliberately does not pretend to be a full rule-authoring
 * surface.
 */
const proposedEditSchema = z
  .object({
    enabled: z.boolean().optional(),
    severity: z.enum(SEVERITIES).optional(),
    confidence: z.number().int().min(0).max(100).optional(),
    suppressionWindowSeconds: z.number().int().min(0).optional(),
    description: z.string().min(1).optional(),
    falsePositiveGuidance: z.string().optional(),
    recommendedAction: z.string().optional()
  })
  .refine((value) => Object.keys(value).length > 0, { message: 'At least one field must be proposed' });

const reviewSchema = z.object({ status: z.enum(['approved', 'rejected']) });

/** Read-only rule catalog view, plus a versioned edit/approval workflow for the tunable knobs
 * above (spec §21 "Detection Rules" / "Rule Details" pages). Rule rows themselves are created by
 * the worker's rule sync (apps/worker/src/pipeline/rules-sync.ts); this never inserts new rules,
 * only proposes and applies edits to existing ones. */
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
      const [rule] = await config.db
        .select()
        .from(schema.rules)
        .where(and(eq(schema.rules.id, String(req.params.id)), eq(schema.rules.tenantId, req.user!.tenantId)));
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

  app.get('/api/v2/rules/:id/versions', auth, requirePermission('rules:read'), async (req, res, next) => {
    try {
      const rows = await config.db
        .select({ version: schema.ruleVersions })
        .from(schema.ruleVersions)
        .innerJoin(schema.rules, eq(schema.ruleVersions.ruleId, schema.rules.id))
        .where(
          and(
            eq(schema.ruleVersions.ruleId, String(req.params.id)),
            eq(schema.rules.tenantId, req.user!.tenantId)
          )
        )
        .orderBy(desc(schema.ruleVersions.createdAt));
      res.json(rows.map((row) => row.version));
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/rules/:id/versions', auth, requirePermission('rules:write'), async (req, res, next) => {
    try {
      const changes = proposedEditSchema.parse(req.body);
      const [rule] = await config.db
        .select()
        .from(schema.rules)
        .where(and(eq(schema.rules.id, String(req.params.id)), eq(schema.rules.tenantId, req.user!.tenantId)));
      if (!rule) return res.status(404).json({ error: 'Rule not found' });

      const [versionId] = await config.db
        .insert(schema.ruleVersions)
        .values({
          ruleId: rule.id,
          version: rule.currentVersion + 1,
          definition: { changes, proposedBy: req.user!.sub },
          status: 'pending'
        })
        .$returningId();
      const [versionRow] = await config.db.select().from(schema.ruleVersions).where(eq(schema.ruleVersions.id, versionId.id));

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'rule.version_proposed',
        targetType: 'rule',
        targetId: rule.id,
        metadata: { versionId: versionRow?.id, changes }
      });

      res.status(201).json(versionRow);
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v2/rule-versions/:versionId', auth, requirePermission('rules:approve'), async (req, res, next) => {
    try {
      const { status } = reviewSchema.parse(req.body);
      const [versionResult] = await config.db
        .select({ version: schema.ruleVersions })
        .from(schema.ruleVersions)
        .innerJoin(schema.rules, eq(schema.ruleVersions.ruleId, schema.rules.id))
        .where(
          and(
            eq(schema.ruleVersions.id, String(req.params.versionId)),
            eq(schema.rules.tenantId, req.user!.tenantId)
          )
        );
      const version = versionResult?.version;
      if (!version) return res.status(404).json({ error: 'Rule version not found' });
      if (version.status !== 'pending') return res.status(409).json({ error: `This version is already ${version.status}` });

      await config.db
        .update(schema.ruleVersions)
        .set({ status, approvedBy: req.user!.sub })
        .where(eq(schema.ruleVersions.id, version.id));
      const [updatedVersion] = await config.db.select().from(schema.ruleVersions).where(eq(schema.ruleVersions.id, version.id));
      if (!updatedVersion) return res.status(500).json({ error: 'Failed to reload updated rule version' });

      if (status === 'approved') {
        const definition = version.definition as { changes: Record<string, unknown> };
        await config.db
          .update(schema.rules)
          .set({ ...definition.changes, currentVersion: version.version, updatedAt: new Date() })
          .where(and(eq(schema.rules.id, version.ruleId), eq(schema.rules.tenantId, req.user!.tenantId)));
      }

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'rule.version_reviewed',
        targetType: 'rule',
        targetId: version.ruleId,
        metadata: { versionId: version.id, status }
      });

      res.json(updatedVersion);
    } catch (error) {
      next(error);
    }
  });
}
