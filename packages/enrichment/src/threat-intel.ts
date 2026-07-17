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
 * under `data/threat-intel/`. Never enriches a private/reserved IP (spec §12), since an
 * internal RFC1918 address can never be a hit against an external reputation list.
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
    if (isPrivateOrReservedIp(value)) return [];
    const match = this.ips.find((entry) => entry.ip === value);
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
  // otx/abuseipdb/virustotal/misp are documented-but-not-implemented remote adapters (spec
  // §12); falling back to `none` keeps the system safe-by-default instead of throwing at
  // startup for an unimplemented provider.
  return new NoneThreatIntelProvider();
}
