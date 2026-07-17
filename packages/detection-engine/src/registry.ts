import type { Detection, DetectionContext, Rule, RuleMetadata, StoredEvent } from './types.js';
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
  constructor(private readonly rules: Rule[] = DEFAULT_RULES) {}

  async evaluate(event: StoredEvent, context: DetectionContext): Promise<FiredDetection[]> {
    const fired: FiredDetection[] = [];

    for (const rule of this.rules) {
      const detection = await rule.evaluate(event, context);
      if (!detection) continue;

      const suppressed = await context.correlation.isSuppressed(context.tenantUuid, detection.dedupeKey);
      if (suppressed) continue;

      await context.correlation.recordFire(context.tenantUuid, detection.dedupeKey, rule.metadata.suppressionWindowSeconds);

      const markerTtl = rule.metadata.timeWindowSeconds ?? 600;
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

      fired.push({ detection, rule: rule.metadata });
    }

    return fired;
  }
}
