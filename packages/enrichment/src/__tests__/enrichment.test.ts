import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { isPrivateOrReservedIp } from '../ip-utils.js';
import { AssetEnrichmentProvider, UserEnrichmentProvider } from '../asset-enrichment.js';
import { LocalThreatIntelProvider, NoneThreatIntelProvider, createThreatIntelProvider } from '../threat-intel.js';
import { NoneGeoIpProvider, MaxMindLocalGeoIpProvider, createGeoIpProvider } from '../geoip.js';
import { MitreLookup } from '../mitre.js';
import { analyzeAttackAccess } from '../attack-access.js';
import { canonicalEventSchema } from '@siem/event-schema';

const dataRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../data');

describe('isPrivateOrReservedIp', () => {
  it('flags RFC1918 and loopback ranges as private', () => {
    expect(isPrivateOrReservedIp('10.0.1.5')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.1')).toBe(true);
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
  });

  it('does not flag a public IP as private', () => {
    expect(isPrivateOrReservedIp('203.0.113.5')).toBe(false);
  });

  it('flags IPv6 loopback and link-local', () => {
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
  });
});

describe('AssetEnrichmentProvider', () => {
  const provider = new AssetEnrichmentProvider(dataRoot);

  it('finds a known asset by hostname (case-insensitive)', () => {
    const asset = provider.lookupByHostname('WEB-01');
    expect(asset?.criticality).toBe('high');
    expect(asset?.publicFacing).toBe(true);
  });

  it('finds a known asset by ip', () => {
    const asset = provider.lookupByIp('10.0.0.5');
    expect(asset?.hostname).toBe('DC01');
    expect(asset?.criticality).toBe('critical');
  });

  it('returns undefined for an unknown host, not a throw', () => {
    expect(provider.lookupByHostname('does-not-exist')).toBeUndefined();
    expect(provider.lookupByHostname(null)).toBeUndefined();
  });
});

describe('UserEnrichmentProvider', () => {
  const provider = new UserEnrichmentProvider(dataRoot);

  it('finds a known privileged user', () => {
    const user = provider.lookup('admin', 'CORP');
    expect(user?.privileged).toBe(true);
  });

  it('finds a non-privileged user', () => {
    const user = provider.lookup('jdoe', 'CORP');
    expect(user?.privileged).toBe(false);
  });

  it('returns undefined for an unknown user', () => {
    expect(provider.lookup('nobody', 'CORP')).toBeUndefined();
  });
});

describe('threat intel providers', () => {
  it('NoneThreatIntelProvider never returns a match', async () => {
    const provider = new NoneThreatIntelProvider();
    expect(await provider.ip('203.0.113.66')).toEqual([]);
  });

  it('LocalThreatIntelProvider matches a known-malicious sample IP', async () => {
    const provider = new LocalThreatIntelProvider(dataRoot);
    const matches = await provider.ip('203.0.113.66');
    expect(matches.length).toBeGreaterThan(0);
    expect(matches[0]?.category).toBe('c2');
  });

  it('LocalThreatIntelProvider never enriches a private IP', async () => {
    const provider = new LocalThreatIntelProvider(dataRoot);
    expect(await provider.ip('10.0.0.5')).toEqual([]);
  });

  it('LocalThreatIntelProvider matches a known suspicious domain and hash', async () => {
    const provider = new LocalThreatIntelProvider(dataRoot);
    expect((await provider.domain('malicious-c2.test')).length).toBeGreaterThan(0);
    expect((await provider.hash('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')).length).toBeGreaterThan(0);
  });

  it('createThreatIntelProvider falls back to none for an unimplemented remote provider', async () => {
    const provider = createThreatIntelProvider('otx', dataRoot);
    expect(await provider.ip('203.0.113.66')).toEqual([]);
  });
});

describe('geoip providers', () => {
  it('NoneGeoIpProvider always returns null', async () => {
    const provider = new NoneGeoIpProvider();
    expect(await provider.lookup('203.0.113.5')).toBeNull();
  });

  it('MaxMindLocalGeoIpProvider fails safe (returns null) when no db path is configured', async () => {
    const provider = new MaxMindLocalGeoIpProvider(undefined);
    expect(await provider.lookup('203.0.113.5')).toBeNull();
  });

  it('createGeoIpProvider defaults to none for an unrecognized value', () => {
    const provider = createGeoIpProvider('none');
    expect(provider).toBeInstanceOf(NoneGeoIpProvider);
  });
});

describe('MitreLookup', () => {
  const mitre = new MitreLookup(dataRoot);

  it('resolves a known technique', () => {
    const info = mitre.lookup('T1110');
    expect(info?.name).toBe('Brute Force');
  });

  it('returns undefined for an unknown technique id', () => {
    expect(mitre.lookup('T9999')).toBeUndefined();
  });
});

describe('attack access analysis', () => {
  function event(overrides: Record<string, unknown> = {}) {
    return canonicalEventSchema.parse({
      id: 'event-1',
      fingerprint: 'fingerprint-1',
      timestamp: '2026-01-01T00:00:00.000Z',
      receivedAt: '2026-01-01T00:00:00.000Z',
      source: 'web',
      sourceType: 'application',
      parser: {},
      host: {},
      user: {},
      network: { sourceIp: '198.51.100.10' },
      http: {},
      process: {},
      event: {},
      geo: {},
      threat: {},
      access: {},
      client: {},
      attack: {},
      mitre: {},
      security: {},
      ...overrides
    });
  }

  it('identifies automated failed-login traffic without claiming access succeeded', () => {
    const result = analyzeAttackAccess(
      event({
        http: { method: 'POST', path: '/api/auth/login', userAgent: 'python-requests/2.32' },
        event: { type: 'authentication', action: 'login', outcome: 'failure', severity: 'medium' }
      }),
      []
    );
    expect(result.access.channel).toBe('automated-script');
    expect(result.client.name).toBe('Python requests');
    expect(result.attack.method).toBe('credential-attack');
    expect(result.attack.initialAccess).toBe('not-achieved');
  });

  it('only labels a VPN when threat intelligence supplies VPN evidence', () => {
    const result = analyzeAttackAccess(event(), [
      { indicator: '198.51.100.10', category: 'commercial-vpn', confidence: 90, source: 'privacy-feed' }
    ]);
    expect(result.access.networkType).toBe('vpn');
    expect(result.access.isVpn).toBe(true);
    expect(result.attack.evidence.some((item) => item.includes('commercial-vpn'))).toBe(true);
  });

  it('uses a supplied client id as evidence of a third-party application', () => {
    const result = analyzeAttackAccess(event({ labels: { clientId: 'booking-mobile', clientName: 'Booking Mobile' } }), []);
    expect(result.access.channel).toBe('third-party-app');
    expect(result.client.clientId).toBe('booking-mobile');
  });
});
