import { readFileSync } from 'node:fs';
import { z } from 'zod';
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
  ruleRiskWeight?: number; // configurable rule-specific contribution
}

const severityWeightsSchema = z.object({ informational: z.number(), low: z.number(), medium: z.number(), high: z.number(), critical: z.number() });

export const riskScoringConfigurationSchema = z.object({
  version: z.number().int().positive(),
  score: z.object({
    severityBase: severityWeightsSchema,
    assetCriticalityBonus: z.object({ low: z.number(), medium: z.number(), high: z.number(), critical: z.number() }),
    privilegedUserBonus: z.number(),
    maxThreatConfidenceBonus: z.number(),
    publicFacingBonus: z.number(),
    ruleRiskWeightMultiplier: z.number().nonnegative(),
    frequency: z.object({ eventsPerPoint: z.number().positive(), maxBonus: z.number().nonnegative() }),
    multiStageCorrelationBonus: z.number(),
    minimum: z.number(),
    maximum: z.number()
  }),
  classifications: z
    .array(
      z.object({
        name: z.enum(['critical', 'non_critical', 'normal', 'informational']),
        minimumScore: z.number(),
        createAlert: z.boolean(),
        alertSeverity: z.enum(['informational', 'low', 'medium', 'high', 'critical']),
        description: z.string()
      })
    )
    .length(4)
});

export type RiskScoringConfiguration = z.infer<typeof riskScoringConfigurationSchema>;
export type AlertClassification = RiskScoringConfiguration['classifications'][number];

/**
 * Transparent, documented 0-100 risk score (spec §12). Each component is capped independently
 * so no single factor can dominate; the weighted sum is clamped to 100 before the rule's own
 * detection confidence is applied as a final multiplier (a highly-confident critical detection
 * scores near 100; the same detection from a 50%-confidence rule scores roughly half).
 * See docs/DETECTION_ENGINE.md for the worked formula and rationale.
 */
export function calculateRiskScore(inputs: RiskScoreInputs, config: RiskScoringConfiguration): number {
  const base = config.score.severityBase[inputs.severity];
  const criticality = config.score.assetCriticalityBonus[inputs.assetCriticality ?? 'low'];
  const privileged = inputs.privilegedUser ? config.score.privilegedUserBonus : 0;
  const boundedThreatConfidence = Math.min(100, Math.max(0, inputs.maxThreatConfidence ?? 0));
  const threat = Math.round((boundedThreatConfidence / 100) * config.score.maxThreatConfidenceBonus);
  const exposure = inputs.publicFacing ? config.score.publicFacingBonus : 0;
  const frequency = Math.min(
    config.score.frequency.maxBonus,
    Math.floor((inputs.relatedEventCount ?? 1) / config.score.frequency.eventsPerPoint)
  );
  const correlationStage = inputs.multiStageCorrelation ? config.score.multiStageCorrelationBonus : 0;
  const ruleWeight = Math.max(0, inputs.ruleRiskWeight ?? 0) * config.score.ruleRiskWeightMultiplier;

  const rawSum = base + criticality + privileged + threat + exposure + frequency + correlationStage + ruleWeight;
  const clamped = Math.min(config.score.maximum, Math.max(config.score.minimum, rawSum));

  const confidenceMultiplier = Math.min(100, Math.max(0, inputs.detectionConfidence)) / 100;
  return Math.round(Math.min(config.score.maximum, Math.max(config.score.minimum, clamped * confidenceMultiplier)));
}

export function classifyRiskScore(score: number, config: RiskScoringConfiguration): AlertClassification {
  const ordered = [...config.classifications].sort((left, right) => right.minimumScore - left.minimumScore);
  const classification = ordered.find((item) => score >= item.minimumScore);
  if (!classification) throw new Error(`Risk score ${score} does not match any configured classification`);
  return classification;
}

export function loadRiskScoringConfiguration(path: string): RiskScoringConfiguration {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`Unable to read risk-scoring configuration at ${path}`, { cause: error });
  }
  const result = riskScoringConfigurationSchema.safeParse(raw);
  if (!result.success) throw new Error(`Invalid risk-scoring configuration at ${path}: ${result.error.message}`);
  const names = new Set(result.data.classifications.map((item) => item.name));
  if (names.size !== 4) throw new Error(`Risk-scoring configuration at ${path} must define each classification exactly once`);
  if (!result.data.classifications.some((item) => item.minimumScore <= result.data.score.minimum)) {
    throw new Error(`Risk-scoring configuration at ${path} does not cover the minimum score`);
  }
  return result.data;
}
