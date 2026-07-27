import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { isPrivateOrReservedIp } from '../ip-utils.js';
import { AssetEnrichmentProvider, UserEnrichmentProvider } from '../asset-enrichment.js';
import { NoneThreatIntelProvider } from '../threat-intel.js';
import { MitreLookup } from '../mitre.js';

const dataRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../../data');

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
