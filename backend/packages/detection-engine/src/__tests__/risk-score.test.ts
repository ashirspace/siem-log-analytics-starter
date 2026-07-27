import { describe, expect, it } from 'vitest';
import { calculateRiskScore } from '../risk-score.js';

describe('calculateRiskScore', () => {
  it('scores an informational, low-confidence, unremarkable event near zero', () => {
    const score = calculateRiskScore({ severity: 'informational', detectionConfidence: 50 });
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
    });
    expect(score).toBeGreaterThanOrEqual(90);
    expect(score).toBeLessThanOrEqual(100);
  });

  it('scales down proportionally to detection confidence', () => {
    const fullConfidence = calculateRiskScore({ severity: 'high', detectionConfidence: 100 });
    const halfConfidence = calculateRiskScore({ severity: 'high', detectionConfidence: 50 });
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
    });
    expect(score).toBeLessThanOrEqual(100);
    expect(score).toBeGreaterThanOrEqual(0);
  });

  it('a privileged user and public-facing asset raise the score over an otherwise identical event', () => {
    const plain = calculateRiskScore({ severity: 'medium', detectionConfidence: 80 });
    const elevated = calculateRiskScore({
      severity: 'medium',
      detectionConfidence: 80,
      privilegedUser: true,
      publicFacing: true,
      assetCriticality: 'critical'
    });
    expect(elevated).toBeGreaterThan(plain);
  });
});
