export interface GeoLocation {
  country: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
}

export interface GeoIpProvider {
  lookup(ip: string): Promise<GeoLocation | null>;
}

const EMPTY_GEO: GeoLocation = { country: null, region: null, city: null, latitude: null, longitude: null };

/** `GEOIP_PROVIDER=none` — the required zero-cost default. Every consumer must tolerate a
 * null/empty geo result (spec §12: "the platform must still work when no GeoIP database is
 * installed"). */
export class NoneGeoIpProvider implements GeoIpProvider {
  async lookup(_ip: string): Promise<GeoLocation | null> {
    return null;
  }
}

/**
 * `GEOIP_PROVIDER=maxmind_local` — optional. This adapter defines the interface a real MaxMind
 * GeoLite2 MMDB reader would implement; wiring an actual `.mmdb` reader library is left for
 * whoever enables this provider, since shipping a real GeoIP database is outside this
 * project's zero-cost default. Until `MAXMIND_DB_PATH` points at a real file, this behaves
 * exactly like `NoneGeoIpProvider` rather than throwing, so enabling the provider without a
 * database configured fails safe.
 */
export class MaxMindLocalGeoIpProvider implements GeoIpProvider {
  constructor(private readonly dbPath?: string) {}

  async lookup(_ip: string): Promise<GeoLocation | null> {
    if (!this.dbPath) return null;
    // Live verification pending: requires a real MaxMind GeoLite2 .mmdb file, which this
    // zero-cost project does not ship. Documented as an unverified credential-dependent
    // integration per spec §34 rule 27.
    return EMPTY_GEO;
  }
}

export function createGeoIpProvider(provider: 'none' | 'maxmind_local' | string, dbPath?: string): GeoIpProvider {
  if (provider === 'maxmind_local') return new MaxMindLocalGeoIpProvider(dbPath);
  return new NoneGeoIpProvider();
}
