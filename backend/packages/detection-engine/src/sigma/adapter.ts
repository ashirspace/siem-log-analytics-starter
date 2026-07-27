import type { Detection, Rule, RuleMetadata, StoredEvent } from '../types.js';
import type { SigmaRule } from './loader.js';
import { resolveField } from './field-map.js';

const LEVEL_TO_SEVERITY: Record<string, RuleMetadata['severity']> = {
  low: 'low',
  medium: 'medium',
  high: 'high',
  critical: 'critical',
  informational: 'informational'
};

/**
 * Wraps a loaded Sigma rule as a normal detection-engine Rule so it runs through the same
 * DetectionEngine.evaluate() loop (and the same suppression bookkeeping) as native rules —
 * spec §14: Sigma rules "must be evaluated by the worker," not decorative UI metadata.
 */
export function sigmaRuleToRule(sigma: SigmaRule): Rule {
  const metadata: RuleMetadata = {
    id: `SIGMA-${sigma.id}`,
    version: 1,
    name: sigma.title,
    description: sigma.description || `Imported Sigma rule from ${sigma.filePath}`,
    ruleType: 'sigma',
    severity: LEVEL_TO_SEVERITY[sigma.level.toLowerCase()] ?? 'medium',
    confidence: 60,
    requiredDataSources: [sigma.logsource.product ?? sigma.logsource.category ?? 'unknown'],
    mitreTactics: [],
    mitreTechniques: sigma.mitreTechniques,
    groupingFields: sigma.fields,
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: sigma.falsePositives.join('; ') || 'None documented in the source Sigma rule.',
    recommendedAction: 'Review the matched event against the Sigma rule\'s intent; this project only evaluates a documented subset of Sigma syntax (see docs/SIGMA_SUPPORT.md).'
  };

  return {
    metadata,
    async evaluate(event: StoredEvent): Promise<Detection | null> {
      if (!sigma.predicate(event)) return null;
      const sourceIp = resolveField(event, 'sourceIp') as string | undefined;
      const hostName = resolveField(event, 'hostName') as string | undefined;
      const userName = resolveField(event, 'userName') as string | undefined;
      const actor = sourceIp ?? hostName ?? userName ?? 'unknown';

      return {
        ruleId: metadata.id,
        title: sigma.title,
        explanation: `Sigma rule "${sigma.title}" (${sigma.id}) matched this event.`,
        eventIds: [event.dbId],
        firstSeen: event.timestamp,
        lastSeen: event.timestamp,
        relatedEventCount: 1,
        sourceIp,
        hostName,
        userName,
        dedupeKey: `${metadata.id}:${actor}`
      };
    }
  };
}
