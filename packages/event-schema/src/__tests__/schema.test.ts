import { describe, expect, it } from 'vitest';
import { normalizeSeverity } from '../severity.js';
import { computeFingerprint } from '../fingerprint.js';
import { canonicalEventSchema, CANONICAL_SCHEMA_VERSION } from '../canonical-event.js';
import { rawIngestSchema } from '../raw-ingest.js';

describe('normalizeSeverity', () => {
  it('maps common aliases onto the 5-level scale', () => {
    expect(normalizeSeverity('fatal')).toBe('critical');
    expect(normalizeSeverity('ERROR')).toBe('high');
    expect(normalizeSeverity('warn')).toBe('medium');
    expect(normalizeSeverity('debug')).toBe('low');
    expect(normalizeSeverity(undefined)).toBe('informational');
    expect(normalizeSeverity('nonsense-value')).toBe('informational');
  });

  it('maps numeric severities by threshold', () => {
    expect(normalizeSeverity(95)).toBe('critical');
    expect(normalizeSeverity(75)).toBe('high');
    expect(normalizeSeverity(45)).toBe('medium');
    expect(normalizeSeverity(15)).toBe('low');
    expect(normalizeSeverity(0)).toBe('informational');
  });
});

describe('computeFingerprint', () => {
  it('is deterministic for identical input', () => {
    const input = { source: 'a', sourceType: 'linux', timestamp: '2026-01-01T00:00:00Z', message: 'failed login' };
    expect(computeFingerprint(input)).toBe(computeFingerprint(input));
  });

  it('differs when any material field changes', () => {
    const base = { source: 'a', sourceType: 'linux', timestamp: '2026-01-01T00:00:00Z', message: 'failed login' };
    const changed = { ...base, sourceIp: '10.0.0.1' };
    expect(computeFingerprint(base)).not.toBe(computeFingerprint(changed));
  });
});

describe('canonicalEventSchema', () => {
  it('applies defaults for every nested optional group', () => {
    const parsed = canonicalEventSchema.parse({
      id: 'event-1',
      fingerprint: 'abc',
      timestamp: '2026-01-01T00:00:00Z',
      receivedAt: '2026-01-01T00:00:01Z',
      source: 'test',
      sourceType: 'application',
      parser: { name: 'json', version: '1.0.0' },
      host: {},
      user: {},
      network: {},
      http: {},
      process: {},
      event: {},
      geo: {},
      threat: {},
      mitre: {},
      security: {}
    });
    expect(parsed.schemaVersion).toBe(CANONICAL_SCHEMA_VERSION);
    expect(parsed.event.severity).toBe('informational');
    expect(parsed.threat.reputation).toBe('unknown');
    expect(parsed.host.publicFacing).toBe(false);
    expect(parsed.tags).toEqual([]);
  });

  it('rejects a payload missing required fields', () => {
    expect(() => canonicalEventSchema.parse({})).toThrow();
  });
});

describe('rawIngestSchema', () => {
  it('accepts a structured JSON object', () => {
    expect(() => rawIngestSchema.parse({ message: 'hello' })).not.toThrow();
  });

  it('accepts a raw text line', () => {
    expect(() => rawIngestSchema.parse('Jan 1 00:00:00 host sshd: Failed password')).not.toThrow();
  });

  it('rejects an empty string', () => {
    expect(() => rawIngestSchema.parse('')).toThrow();
  });
});
