import { describe, expect, it } from 'vitest';
import { calculateRiskScore, classifyRiskScore, type RiskScoringConfiguration } from '../risk-score.js';

const config: RiskScoringConfiguration = {
  version: 1,
  score: {
    severityBase: { informational: 0, low: 10, medium: 30, high: 55, critical: 75 },
    assetCriticalityBonus: { low: 0, medium: 4, high: 8, critical: 12 },
    privilegedUserBonus: 8,
    maxThreatConfidenceBonus: 10,
    publicFacingBonus: 5,
    ruleRiskWeightMultiplier: 0.25,
    frequency: { eventsPerPoint: 5, maxBonus: 10 },
    multiStageCorrelationBonus: 10,
    minimum: 0,
    maximum: 100
  },
  classifications: [
    { name: 'critical', minimumScore: 75, createAlert: true, alertSeverity: 'critical', description: 'Immediate action.' },
    { name: 'non_critical', minimumScore: 40, createAlert: true, alertSeverity: 'medium', description: 'Investigate.' },
    { name: 'normal', minimumScore: 20, createAlert: false, alertSeverity: 'low', description: 'Expected.' },
    { name: 'informational', minimumScore: 0, createAlert: false, alertSeverity: 'informational', description: 'Audit only.' }
  ]
};

describe('calculateRiskScore', () => {
  it('scores an informational, low-confidence, unremarkable event near zero', () => {
    const score = calculateRiskScore({ severity: 'informational', detectionConfidence: 50 }, config);
    expect(score).toBeLessThan(10);
  });

  it('scores a critical detection with full confidence near the top of the range', () => {
    const score = calculateRiskScore({
      severity: 'critical',
      assetCriticality: 'critical',
      privilegedUser: true,
      maxThreatConfidence: 100,
      publicFacing: true,
      relatedEventCount: 30,
      detectionConfidence: 100,
      multiStageCorrelation: true
    }, config);
    expect(score).toBeGreaterThanOrEqual(90);
    expect(score).toBeLessThanOrEqual(100);
  });

  it('scales down proportionally to detection confidence', () => {
    const fullConfidence = calculateRiskScore({ severity: 'high', detectionConfidence: 100 }, config);
    const halfConfidence = calculateRiskScore({ severity: 'high', detectionConfidence: 50 }, config);
    expect(halfConfidence).toBeLessThan(fullConfidence);
    expect(Math.abs(halfConfidence - fullConfidence / 2)).toBeLessThanOrEqual(1);
  });

  it('never exceeds 100 or drops below 0', () => {
    const score = calculateRiskScore({
      severity: 'critical',
      assetCriticality: 'critical',
      privilegedUser: true,
      maxThreatConfidence: 999,
      publicFacing: true,
      relatedEventCount: 1000,
      detectionConfidence: 999,
      multiStageCorrelation: true
    }, config);
    expect(score).toBeLessThanOrEqual(100);
    expect(score).toBeGreaterThanOrEqual(0);
  });

  it('a privileged user and public-facing asset raise the score over an otherwise identical event', () => {
    const plain = calculateRiskScore({ severity: 'medium', detectionConfidence: 80 }, config);
    const elevated = calculateRiskScore({
      severity: 'medium',
      detectionConfidence: 80,
      privilegedUser: true,
      publicFacing: true,
      assetCriticality: 'critical'
    }, config);
    expect(elevated).toBeGreaterThan(plain);
  });

  it('classifies scores using configured thresholds instead of fixed code values', () => {
    expect(classifyRiskScore(75, config).name).toBe('critical');
    expect(classifyRiskScore(40, config).name).toBe('non_critical');
    expect(classifyRiskScore(20, config).name).toBe('normal');
    expect(classifyRiskScore(0, config).name).toBe('informational');
  });
});
