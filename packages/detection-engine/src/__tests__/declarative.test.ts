import { describe, expect, it } from 'vitest';
import { createDeclarativeRule, declarativeRulesConfigurationSchema } from '../declarative.js';
import { buildContext, buildEvent } from './test-helpers.js';

describe('declarative detection rules', () => {
  it('evaluates configured match conditions and renders event fields in alert text', async () => {
    const definition = declarativeRulesConfigurationSchema.parse({
      version: 1,
      rules: [
        {
          id: 'TEST-CONFIG-RULE',
          version: 1,
          enabled: true,
          name: 'Configured rule',
          description: 'A rule supplied as data.',
          severity: 'high',
          confidence: 88,
          riskWeight: 7,
          suppressionWindowSeconds: 60,
          match: {
            all: [
              { field: 'event.action', operator: 'equals', value: 'configuration-change' },
              { field: 'user.name', operator: 'exists' }
            ]
          },
          titleTemplate: 'Change by {{user.name}}',
          explanationTemplate: '{{user.name}} changed {{source}}'
        }
      ]
    }).rules[0]!;
    const rule = createDeclarativeRule(definition);
    const event = buildEvent({ source: 'identity-api', user: { name: 'operator' }, event: { action: 'configuration-change' } });

    const detection = await rule.evaluate(event, buildContext());

    expect(detection).toMatchObject({
      ruleId: 'TEST-CONFIG-RULE',
      title: 'Change by operator',
      explanation: 'operator changed identity-api',
      eventIds: ['db-event-1']
    });
    expect(rule.metadata.riskWeight).toBe(7);
  });

  it('returns null when a configured condition does not match', async () => {
    const definition = declarativeRulesConfigurationSchema.parse({
      version: 1,
      rules: [
        {
          id: 'TEST-NO-MATCH',
          version: 1,
          enabled: true,
          name: 'No match',
          description: 'Negative test.',
          severity: 'medium',
          confidence: 80,
          suppressionWindowSeconds: 60,
          match: { all: [{ field: 'event.outcome', operator: 'equals', value: 'failure' }] },
          titleTemplate: 'Failure',
          explanationTemplate: 'Failure'
        }
      ]
    }).rules[0]!;

    expect(await createDeclarativeRule(definition).evaluate(buildEvent(), buildContext())).toBeNull();
  });
});
