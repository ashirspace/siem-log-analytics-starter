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

/** The focused production pilot does not call external or bundled threat-intelligence feeds. */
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
