import { describe, expect, it } from 'vitest';
import type { CorrelationProvider } from '@siem/correlation';
import { DetectionEngine } from '../registry.js';
import type { DetectionContext, Rule, RuleOverride } from '../types.js';
import { buildEvent } from './test-helpers.js';

function makeCorrelation(): CorrelationProvider {
  return {
    isSuppressed: async () => false,
    recordFire: async () => undefined,
    tryAcquireSuppression: async () => true,
    releaseSuppression: async () => undefined,
    getState: async () => undefined,
    setState: async () => undefined,
    cleanupExpired: async () => 0
  };
}

function makeContext(): DetectionContext {
  return {
    db: undefined as unknown as DetectionContext['db'],
    tenantUuid: 'tenant-1',
    correlation: makeCorrelation(),
    enrichment: { sourceIpThreat: [], destinationIpThreat: [] }
  };
}

function makeRule(id: string, metadataOverrides: Partial<Rule['metadata']> = {}): Rule {
  return {
    metadata: {
      id,
      version: 1,
      name: id,
      description: 'test rule',
      ruleType: 'pattern',
      severity: 'medium',
      confidence: 50,
      requiredDataSources: [],
      mitreTactics: [],
      mitreTechniques: [],
      groupingFields: [],
      suppressionWindowSeconds: 60,
      falsePositiveGuidance: '',
      recommendedAction: '',
      ...metadataOverrides
    },
    evaluate: async () => ({
      ruleId: id,
      title: 'fired',
      explanation: 'fired',
      eventIds: ['e1'],
      firstSeen: '2026-07-17T10:00:00.000Z',
      lastSeen: '2026-07-17T10:00:00.000Z',
      relatedEventCount: 1,
      dedupeKey: `${id}:dedupe`
    })
  };
}

describe('DetectionEngine rule overrides (live-editable enabled/severity/confidence/suppression)', () => {
  it('fires with the rule\'s own metadata when no override map is supplied at all', async () => {
    const rule = makeRule('TEST-RULE-000');
    const engine = new DetectionEngine([rule]);
    const fired = await engine.evaluate(buildEvent(), makeContext());
    expect(fired).toHaveLength(1);
    expect(fired[0]?.rule.severity).toBe('medium');
  });

  it('skips evaluation entirely for a rule disabled via override', async () => {
    const rule = makeRule('TEST-RULE-001');
    const overrides = new Map<string, RuleOverride>([
      ['TEST-RULE-001', { enabled: false, severity: 'medium', confidence: 50, suppressionWindowSeconds: 60 }]
    ]);
    const engine = new DetectionEngine([rule], () => overrides);
    const fired = await engine.evaluate(buildEvent(), makeContext());
    expect(fired).toHaveLength(0);
  });

  it('fires with original metadata when the override map has no entry for this rule', async () => {
    const rule = makeRule('TEST-RULE-002');
    const engine = new DetectionEngine([rule], () => new Map());
    const fired = await engine.evaluate(buildEvent(), makeContext());
    expect(fired).toHaveLength(1);
    expect(fired[0]?.rule.severity).toBe('medium');
    expect(fired[0]?.rule.confidence).toBe(50);
  });

  it('applies an override to severity/confidence/suppressionWindowSeconds on the fired detection', async () => {
    const rule = makeRule('TEST-RULE-003', { severity: 'low', confidence: 30, suppressionWindowSeconds: 60 });
    const overrides = new Map<string, RuleOverride>([
      ['TEST-RULE-003', { enabled: true, severity: 'critical', confidence: 95, suppressionWindowSeconds: 900 }]
    ]);
    const engine = new DetectionEngine([rule], () => overrides);
    const fired = await engine.evaluate(buildEvent(), makeContext());
    expect(fired).toHaveLength(1);
    expect(fired[0]?.rule.severity).toBe('critical');
    expect(fired[0]?.rule.confidence).toBe(95);
    expect(fired[0]?.rule.suppressionWindowSeconds).toBe(900);
  });
});
