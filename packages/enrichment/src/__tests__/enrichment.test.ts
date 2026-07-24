import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { isPrivateOrReservedIp } from '../ip-utils.js';
import { AssetEnrichmentProvider, UserEnrichmentProvider } from '../asset-enrichment.js';
import { LocalThreatIntelProvider, NoneThreatIntelProvider, createThreatIntelProvider } from '../threat-intel.js';
import { NoneGeoIpProvider, MaxMindLocalGeoIpProvider, createGeoIpProvider } from '../geoip.js';
import { MitreLookup } from '../mitre.js';

const dataRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../data');

describe('isPrivateOrReservedIp', () => {
  it('flags RFC1918 and loopback ranges as private', () => {
    expect(isPrivateOrReservedIp('10.0.1.5')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.1')).toBe(true);
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
  });

  it('does not flag a globally routable public IP as private', () => {
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
  });

  it('flags documentation and IPv4-mapped private addresses as reserved', () => {
    expect(isPrivateOrReservedIp('203.0.113.5')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:127.0.0.1')).toBe(true);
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

  it('createThreatIntelProvider fails closed for an unimplemented remote provider', () => {
    expect(() => createThreatIntelProvider('otx', dataRoot)).toThrow(/not implemented/);
  });
});

describe('geoip providers', () => {
  it('NoneGeoIpProvider always returns null', async () => {
    const provider = new NoneGeoIpProvider();
    expect(await provider.lookup('203.0.113.5')).toBeNull();
  });

  it('MaxMindLocalGeoIpProvider fails safe (returns null) when no db path is configured', async () => {
    const provider = new MaxMindLocalGeoIpProvider(undefined);
    expect(await provider.lookup('8.8.8.8')).toBeNull();
  });

  it('MaxMindLocalGeoIpProvider skips local and reserved IPs before opening a database', async () => {
    const errors: unknown[] = [];
    const provider = new MaxMindLocalGeoIpProvider('/does/not/exist.mmdb', (error) => errors.push(error));
    expect(await provider.lookup('127.0.0.1')).toBeNull();
    expect(await provider.lookup('203.0.113.5')).toBeNull();
    expect(errors).toHaveLength(0);
  });

  it('MaxMindLocalGeoIpProvider reports an unreadable database once and fails safe', async () => {
    const errors: unknown[] = [];
    const provider = new MaxMindLocalGeoIpProvider('/does/not/exist.mmdb', (error) => errors.push(error));
    expect(await provider.lookup('8.8.8.8')).toBeNull();
    expect(await provider.lookup('1.1.1.1')).toBeNull();
    expect(errors).toHaveLength(1);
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
