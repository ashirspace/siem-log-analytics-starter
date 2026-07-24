import { loadJsonFile } from './data-loader.js';
import { isPrivateOrReservedIp } from './ip-utils.js';

export interface ThreatMatch {
  indicator: string;
  category: string;
  confidence: number;
  source: string;
}

export interface ThreatIntelLookup {
  ip(value: string): Promise<ThreatMatch[]>;
  domain(value: string): Promise<ThreatMatch[]>;
  hash(value: string): Promise<ThreatMatch[]>;
}

/** `THREAT_INTEL_PROVIDER=none` — always returns no matches. The zero-cost default when even
 * the local sample lists aren't wanted. */
export class NoneThreatIntelProvider implements ThreatIntelLookup {
  async ip(_value: string): Promise<ThreatMatch[]> {
    return [];
  }
  async domain(_value: string): Promise<ThreatMatch[]> {
    return [];
  }
  async hash(_value: string): Promise<ThreatMatch[]> {
    return [];
  }
}

interface IpEntry {
  ip: string;
  confidence: number;
  category: string;
  description?: string;
}
interface DomainEntry {
  domain: string;
  confidence: number;
  category: string;
}
interface HashEntry {
  sha256: string;
  confidence: number;
  family: string;
}

/**
 * `THREAT_INTEL_PROVIDER=local` (the zero-cost default) — matches against the sample lists
 * under `data/threat-intel/`. Explicitly configured indicators are authoritative (including
 * safe documentation-range fixtures and deliberately listed internal indicators). Unknown
 * private/reserved IPs are not sent anywhere or treated as external reputation matches.
 */
export class LocalThreatIntelProvider implements ThreatIntelLookup {
  private readonly ips: IpEntry[];
  private readonly domains: DomainEntry[];
  private readonly hashes: HashEntry[];

  constructor(dataRoot: string) {
    this.ips = loadJsonFile<{ ips: IpEntry[] }>(dataRoot, 'threat-intel/malicious-ips.json', { ips: [] }).ips;
    this.domains = loadJsonFile<{ domains: DomainEntry[] }>(dataRoot, 'threat-intel/suspicious-domains.json', {
      domains: []
    }).domains;
    this.hashes = loadJsonFile<{ hashes: HashEntry[] }>(dataRoot, 'threat-intel/malicious-hashes.json', {
      hashes: []
    }).hashes;
  }

  async ip(value: string): Promise<ThreatMatch[]> {
    const match = this.ips.find((entry) => entry.ip === value);
    if (!match && isPrivateOrReservedIp(value)) return [];
    return match
      ? [{ indicator: value, category: match.category, confidence: match.confidence, source: 'local-threat-intel' }]
      : [];
  }

  async domain(value: string): Promise<ThreatMatch[]> {
    const match = this.domains.find((entry) => entry.domain.toLowerCase() === value.toLowerCase());
    return match
      ? [{ indicator: value, category: match.category, confidence: match.confidence, source: 'local-threat-intel' }]
      : [];
  }

  async hash(value: string): Promise<ThreatMatch[]> {
    const match = this.hashes.find((entry) => entry.sha256.toLowerCase() === value.toLowerCase());
    return match
      ? [{ indicator: value, category: match.family, confidence: match.confidence, source: 'local-threat-intel' }]
      : [];
  }
}

export function createThreatIntelProvider(provider: 'none' | 'local' | string, dataRoot: string): ThreatIntelLookup {
  if (provider === 'local') return new LocalThreatIntelProvider(dataRoot);
  if (provider === 'none') return new NoneThreatIntelProvider();
  // Never silently pretend an unimplemented remote source returned "no matches": that would
  // make an investigation look clean when enrichment never happened.
  throw new Error(`Threat-intelligence provider "${provider}" is not implemented`);
}
