import { describe, expect, it } from 'vitest';
import { subjects } from '../subjects.js';

describe('subjects', () => {
  it('prefixes every subject with the configured stream prefix', () => {
    const result = subjects('siem');
    expect(result.logsRaw).toBe('siem.logs.raw');
    expect(result.alertsCreated).toBe('siem.alerts.created');
    expect(result.sourcesHealth).toBe('siem.sources.health');
  });

  it('supports a different prefix per tenant deployment', () => {
    const result = subjects('acme');
    expect(result.logsRaw).toBe('acme.logs.raw');
  });
});
