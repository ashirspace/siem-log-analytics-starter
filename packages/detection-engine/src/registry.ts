import type { Detection, DetectionContext, Rule, RuleMetadata, RuleOverride, StoredEvent } from './types.js';
import { patternRules } from './rules/pattern-rules.js';
import { enrichmentRules } from './rules/enrichment-rules.js';
import { thresholdRules } from './rules/threshold-rules.js';
import { correlationRules } from './rules/correlation-rules.js';

export const DEFAULT_RULES: Rule[] = [...patternRules, ...enrichmentRules, ...thresholdRules, ...correlationRules];

export interface FiredDetection {
  detection: Detection;
  rule: RuleMetadata;
}

/**
 * Evaluates every registered rule against one normalized event, applying suppression
 * (spec §17 "Alert suppression") and, for any rule that fires, recording short-lived
 * "precursor" markers keyed by IP/host/user so later correlation rules (spec §14, multi-stage
 * sequences) can detect "X followed by Y" without each pair of rules needing bespoke plumbing.
 */
export class DetectionEngine {
  constructor(
    private readonly rules: Rule[] = DEFAULT_RULES,
    /** A live accessor (not a snapshot) so the worker can refresh the map on an interval and
     * every subsequent evaluate() call sees approved edits without re-constructing the engine. */
    private readonly getOverrides?: () => ReadonlyMap<string, RuleOverride>
  ) {}

  async evaluate(event: StoredEvent, context: DetectionContext): Promise<FiredDetection[]> {
    const fired: FiredDetection[] = [];
    const overrides = this.getOverrides?.();

    for (const rule of this.rules) {
      const override = overrides?.get(rule.metadata.id);
      if (override?.enabled === false) continue;

      const detection = await rule.evaluate(event, context);
      if (!detection) continue;

      const effectiveMetadata: RuleMetadata = override
        ? {
            ...rule.metadata,
            severity: override.severity,
            confidence: override.confidence,
            suppressionWindowSeconds: override.suppressionWindowSeconds
          }
        : rule.metadata;

      const suppressed = await context.correlation.isSuppressed(context.tenantUuid, detection.dedupeKey);
      if (suppressed) continue;

      await context.correlation.recordFire(context.tenantUuid, detection.dedupeKey, effectiveMetadata.suppressionWindowSeconds);

      const markerTtl = effectiveMetadata.timeWindowSeconds ?? 600;
      const markerState = { eventId: event.dbId, at: event.timestamp };
      if (detection.sourceIp) {
        await context.correlation.setState(context.tenantUuid, `precursor:${rule.metadata.id}:ip:${detection.sourceIp}`, markerState, markerTtl);
      }
      if (detection.hostName) {
        await context.correlation.setState(context.tenantUuid, `precursor:${rule.metadata.id}:host:${detection.hostName}`, markerState, markerTtl);
      }
      if (detection.userName) {
        await context.correlation.setState(context.tenantUuid, `precursor:${rule.metadata.id}:user:${detection.userName}`, markerState, markerTtl);
      }

      fired.push({ detection, rule: effectiveMetadata });
    }

    return fired;
  }
}
