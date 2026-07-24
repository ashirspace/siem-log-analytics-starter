import type { Severity } from '@siem/event-schema';

export interface RiskScoreInputs {
  severity: Severity;
  assetCriticality?: 'low' | 'medium' | 'high' | 'critical';
  privilegedUser?: boolean;
  maxThreatConfidence?: number; // 0-100, highest confidence among any threat-intel matches
  publicFacing?: boolean;
  relatedEventCount?: number; // how many events contributed to this detection
  detectionConfidence: number; // 0-100, the rule's own confidence
  multiStageCorrelation?: boolean; // true if this detection is part of a correlated, multi-stage chain
}

/**
 * Transparent, documented 0-100 risk score (spec §12). Each component is capped independently
 * so no single factor can dominate; the weighted sum is clamped to 100 before the rule's own
 * detection confidence is applied as a final multiplier (a highly-confident critical detection
 * scores near 100; the same detection from a 50%-confidence rule scores roughly half).
 * See docs/DETECTION_ENGINE.md for the worked formula and rationale.
 */
export function calculateRiskScore(inputs: RiskScoreInputs): number {
  const severityBase: Record<Severity, number> = {
    informational: 0,
    low: 10,
    medium: 25,
    high: 45,
    critical: 65
  };

  const criticalityBonus: Record<'low' | 'medium' | 'high' | 'critical', number> = {
    low: 0,
    medium: 3,
    high: 7,
    critical: 12
  };

  const base = severityBase[inputs.severity];
  const criticality = criticalityBonus[inputs.assetCriticality ?? 'low'];
  const privileged = inputs.privilegedUser ? 8 : 0;
  const threat = Math.round(((inputs.maxThreatConfidence ?? 0) / 100) * 10);
  const exposure = inputs.publicFacing ? 3 : 0;
  const frequency = Math.min(7, Math.floor((inputs.relatedEventCount ?? 1) / 3));
  const correlationStage = inputs.multiStageCorrelation ? 10 : 0;

  const rawSum = base + criticality + privileged + threat + exposure + frequency + correlationStage;
  const clamped = Math.min(100, Math.max(0, rawSum));

  const confidenceMultiplier = Math.min(100, Math.max(0, inputs.detectionConfidence)) / 100;
  return Math.round(Math.min(100, Math.max(0, clamped * confidenceMultiplier)));
}
