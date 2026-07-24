import type { CanonicalEvent } from '@siem/event-schema';
import type { DetectionContext, StoredEvent } from '../types.js';

/** Minimal canonical-event builder for rule tests — fills every required group with safe
 * defaults so a test only needs to override the fields it cares about. */
export function buildEvent(overrides: DeepPartialEvent = {}): StoredEvent {
  const base: CanonicalEvent = {
    schemaVersion: '1.1.0',
    id: 'event-1',
    fingerprint: 'fp-1',
    timestamp: '2026-07-17T10:00:00.000Z',
    receivedAt: '2026-07-17T10:00:00.000Z',
    processedAt: null,
    tenantId: 'default',
    organizationId: 'default',
    source: 'test-source',
    sourceType: 'application',
    collector: null,
    integration: null,
    parser: { name: 'json', version: '1.0.0' },
    host: { id: null, name: null, ip: [], os: null, environment: null, criticality: null, owner: null, businessService: null, publicFacing: false },
    user: { id: null, name: null, domain: null, email: null, department: null, role: null, privileged: false, accountStatus: null },
    network: { sourceIp: null, sourcePort: null, destinationIp: null, destinationPort: null, protocol: null, direction: null },
    http: { method: null, url: null, path: null, statusCode: null, userAgent: null },
    process: { name: null, path: null, pid: null, parentName: null, commandLine: null, hash: null },
    event: { category: null, type: null, action: null, outcome: null, code: null, severity: 'informational', riskScore: 0 },
    message: null,
    rawMessage: null,
    geo: { country: null, region: null, city: null, latitude: null, longitude: null },
    threat: { reputation: 'unknown', confidence: 0, matches: [] },
    access: { channel: 'unknown', networkType: 'unknown', provider: null, isVpn: false, isProxy: false, isTor: false, isHosting: false },
    client: { type: 'unknown', name: null, clientId: null, authType: null },
    attack: { method: null, technique: null, initialAccess: 'unknown', confidence: 0, evidence: [] },
    mitre: { tactics: [], techniques: [] },
    security: { redacted: false, redactedFields: [] },
    labels: {},
    tags: [],
    traceId: null,
    requestId: null
  };

  const merged: CanonicalEvent = {
    ...base,
    ...overrides,
    host: { ...base.host, ...overrides.host },
    user: { ...base.user, ...overrides.user },
    network: { ...base.network, ...overrides.network },
    http: { ...base.http, ...overrides.http },
    process: { ...base.process, ...overrides.process },
    event: { ...base.event, ...overrides.event },
    geo: { ...base.geo, ...overrides.geo }
  };

  return { ...merged, dbId: overrides.dbId ?? 'db-event-1' };
}

type DeepPartialEvent = Partial<Omit<CanonicalEvent, 'host' | 'user' | 'network' | 'http' | 'process' | 'event' | 'geo'>> & {
  host?: Partial<CanonicalEvent['host']>;
  user?: Partial<CanonicalEvent['user']>;
  network?: Partial<CanonicalEvent['network']>;
  http?: Partial<CanonicalEvent['http']>;
  process?: Partial<CanonicalEvent['process']>;
  event?: Partial<CanonicalEvent['event']>;
  geo?: Partial<CanonicalEvent['geo']>;
  dbId?: string;
};

/** A DetectionContext with no real Postgres/correlation behind it, for rules that never touch
 * `context.db`/`context.correlation` (pattern and enrichment-only rules). */
export function buildContext(overrides: Partial<DetectionContext['enrichment']> = {}): DetectionContext {
  return {
    db: undefined as unknown as DetectionContext['db'],
    tenantUuid: 'tenant-1',
    correlation: undefined as unknown as DetectionContext['correlation'],
    enrichment: {
      sourceIpThreat: [],
      destinationIpThreat: [],
      ...overrides
    }
  };
}
