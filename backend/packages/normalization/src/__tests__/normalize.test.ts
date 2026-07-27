import { describe, expect, it } from 'vitest';
import { validateIp } from '../ip.js';
import { normalizeOutcome } from '../outcome.js';
import { normalizeToCanonicalEvent } from '../normalize.js';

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
    expect(normalizeOutcome('Success')).toBe('success');
    expect(normalizeOutcome('DENIED')).toBe('failure');
    expect(normalizeOutcome('whatever')).toBe('unknown');
    expect(normalizeOutcome(undefined)).toBe('unknown');
  });
});

describe('normalizeToCanonicalEvent', () => {
  const meta = { source: 'test-source', sourceType: 'application', parserName: 'json', parserVersion: '1.0.0' };

  it('produces a schema-valid canonical event from minimal parsed fields', () => {
    const event = normalizeToCanonicalEvent({ message: 'hello world' }, meta);
    expect(event.schemaVersion).toBe('1.0.0');
    expect(event.message).toBe('hello world');
    expect(event.event.severity).toBe('informational');
    expect(event.parser).toEqual({ name: 'json', version: '1.0.0' });
  });

  it('converts a non-UTC timestamp to a UTC ISO string', () => {
    const event = normalizeToCanonicalEvent(
      { message: 'x', timestamp: '2026-07-17T10:00:00+05:30' },
      meta
    );
    expect(event.timestamp).toBe('2026-07-17T04:30:00.000Z');
  });

  it('falls back to the current time for an unparseable timestamp', () => {
    const event = normalizeToCanonicalEvent({ message: 'x', timestamp: 'not-a-date' }, meta);
    expect(() => new Date(event.timestamp).toISOString()).not.toThrow();
  });

  it('drops an invalid sourceIp instead of propagating it', () => {
    const event = normalizeToCanonicalEvent({ message: 'x', sourceIp: 'not-an-ip' }, meta);
    expect(event.network.sourceIp).toBeNull();
  });

  it('keeps a valid sourceIp', () => {
    const event = normalizeToCanonicalEvent({ message: 'x', sourceIp: '203.0.113.5' }, meta);
    expect(event.network.sourceIp).toBe('203.0.113.5');
  });

  it('produces the same fingerprint for identical input and a different one for different input', () => {
    const a = normalizeToCanonicalEvent({ message: 'same', timestamp: '2026-01-01T00:00:00Z' }, meta);
    const b = normalizeToCanonicalEvent({ message: 'same', timestamp: '2026-01-01T00:00:00Z' }, meta);
    const c = normalizeToCanonicalEvent({ message: 'different', timestamp: '2026-01-01T00:00:00Z' }, meta);
    expect(a.fingerprint).toBe(b.fingerprint);
    expect(a.fingerprint).not.toBe(c.fingerprint);
  });

  it('maps severity strings onto the 5-level scale', () => {
    const event = normalizeToCanonicalEvent({ message: 'x', severity: 'fatal' }, meta);
    expect(event.event.severity).toBe('critical');
  });

  it('preserves normalized connection and geographical metadata', () => {
    const event = normalizeToCanonicalEvent(
      {
        message: 'login failed',
        connectionType: 'third-party',
        country: 'India',
        region: 'Maharashtra',
        city: 'Mumbai'
      },
      meta
    );
    expect(event.network.connectionType).toBe('third_party');
    expect(event.geo).toMatchObject({
      country: 'India',
      region: 'Maharashtra',
      city: 'Mumbai'
    });
  });

  it('preserves investigation identifiers, labels and HTTP client context', () => {
    const event = normalizeToCanonicalEvent(
      {
        message: 'request rejected',
        userId: 'user-42',
        httpUserAgent: 'ABP-Live-Mobile/1.0',
        connectionType: 'tor',
        labels: { 'abp.correlation_id': 'corr-42' },
        traceId: 'corr-42',
        requestId: 'req-42'
      },
      meta
    );
    expect(event.user.id).toBe('user-42');
    expect(event.http.userAgent).toBe('ABP-Live-Mobile/1.0');
    expect(event.network.connectionType).toBe('tor');
    expect(event.labels['abp.correlation_id']).toBe('corr-42');
    expect(event.traceId).toBe('corr-42');
    expect(event.requestId).toBe('req-42');
  });
});
