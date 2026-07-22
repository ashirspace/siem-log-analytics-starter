import { describe, expect, it } from 'vitest';
import { validateIp } from '../ip.js';
import { normalizeOutcome } from '../outcome.js';
import { normalizeToCanonicalEvent } from '../normalize.js';
import type { NormalizationConfiguration } from '../config.js';

const config: NormalizationConfiguration = {
  version: 1,
  schemaVersion: '1.0.0',
  defaultSeverity: 'informational',
  severityAliases: {
    informational: ['informational', 'info'],
    low: ['low', 'debug'],
    medium: ['medium', 'warning', 'warn'],
    high: ['high', 'error'],
    critical: ['critical', 'fatal']
  },
  numericSeverityThresholds: [
    { minimum: 50, severity: 'critical' },
    { minimum: 40, severity: 'high' },
    { minimum: 30, severity: 'medium' },
    { minimum: 20, severity: 'low' },
    { minimum: 0, severity: 'informational' }
  ],
  outcomeAliases: { success: ['success', 'succeeded', 'allowed'], failure: ['failure', 'failed', 'denied'] }
};

describe('validateIp', () => {
  it('accepts a valid IPv4 address', () => {
    expect(validateIp('203.0.113.5')).toBe('203.0.113.5');
  });

  it('accepts a valid IPv6 address', () => {
    expect(validateIp('2001:db8::1')).toBe('2001:db8::1');
  });

  it('rejects a hostname or garbage value', () => {
    expect(validateIp('not-an-ip')).toBeUndefined();
    expect(validateIp('-')).toBeUndefined();
    expect(validateIp(undefined)).toBeUndefined();
  });
});

describe('normalizeOutcome', () => {
  it('maps common success/failure aliases', () => {
    expect(normalizeOutcome('Success', config)).toBe('success');
    expect(normalizeOutcome('DENIED', config)).toBe('failure');
    expect(normalizeOutcome('whatever', config)).toBe('unknown');
    expect(normalizeOutcome(undefined, config)).toBe('unknown');
  });
});

describe('normalizeToCanonicalEvent', () => {
  const meta = { source: 'test-source', sourceType: 'application', parserName: 'json', parserVersion: '1.0.0' };

  it('produces a schema-valid canonical event from minimal parsed fields', () => {
    const event = normalizeToCanonicalEvent({ message: 'hello world' }, meta, config);
    expect(event.schemaVersion).toBe('1.0.0');
    expect(event.message).toBe('hello world');
    expect(event.event.severity).toBe('informational');
    expect(event.parser).toEqual({ name: 'json', version: '1.0.0' });
  });

  it('converts a non-UTC timestamp to a UTC ISO string', () => {
    const event = normalizeToCanonicalEvent(
      { message: 'x', timestamp: '2026-07-17T10:00:00+05:30' },
      meta,
      config
    );
    expect(event.timestamp).toBe('2026-07-17T04:30:00.000Z');
  });

  it('falls back to the current time for an unparseable timestamp', () => {
    const event = normalizeToCanonicalEvent({ message: 'x', timestamp: 'not-a-date' }, meta, config);
    expect(() => new Date(event.timestamp).toISOString()).not.toThrow();
  });

  it('drops an invalid sourceIp instead of propagating it', () => {
    const event = normalizeToCanonicalEvent({ message: 'x', sourceIp: 'not-an-ip' }, meta, config);
    expect(event.network.sourceIp).toBeNull();
  });

  it('keeps a valid sourceIp', () => {
    const event = normalizeToCanonicalEvent({ message: 'x', sourceIp: '203.0.113.5' }, meta, config);
    expect(event.network.sourceIp).toBe('203.0.113.5');
  });

  it('produces the same fingerprint for identical input and a different one for different input', () => {
    const a = normalizeToCanonicalEvent({ message: 'same', timestamp: '2026-01-01T00:00:00Z' }, meta, config);
    const b = normalizeToCanonicalEvent({ message: 'same', timestamp: '2026-01-01T00:00:00Z' }, meta, config);
    const c = normalizeToCanonicalEvent({ message: 'different', timestamp: '2026-01-01T00:00:00Z' }, meta, config);
    expect(a.fingerprint).toBe(b.fingerprint);
    expect(a.fingerprint).not.toBe(c.fingerprint);
  });

  it('maps severity strings onto the 5-level scale', () => {
    const event = normalizeToCanonicalEvent({ message: 'x', severity: 'fatal' }, meta, config);
    expect(event.event.severity).toBe('critical');
  });
});
