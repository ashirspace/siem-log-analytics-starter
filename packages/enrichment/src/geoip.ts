import { AddressNotFoundError, Reader, type ReaderModel } from '@maxmind/geoip2-node';
import { isIP } from 'node:net';
import { isPrivateOrReservedIp, normalizeIpAddress } from './ip-utils.js';

export interface GeoLocation {
  country: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  accuracyRadiusKm: number | null;
}

export interface GeoIpProvider {
  lookup(ip: string): Promise<GeoLocation | null>;
}

/** `GEOIP_PROVIDER=none` — the required zero-cost default. Every consumer must tolerate a
 * null/empty geo result (spec §12: "the platform must still work when no GeoIP database is
 * installed"). */
export class NoneGeoIpProvider implements GeoIpProvider {
  async lookup(_ip: string): Promise<GeoLocation | null> {
    return null;
  }
}

/**
 * `GEOIP_PROVIDER=maxmind_local` — reads a GeoLite2/GeoIP2 City MMDB file locally. The reader is
 * opened once and reused because database construction is expensive. Private, loopback and
 * reserved addresses are deliberately skipped: they do not have a meaningful internet
 * location. Missing/unreadable database files fail safely and are reported once through the
 * optional structured-log callback.
 */
export class MaxMindLocalGeoIpProvider implements GeoIpProvider {
  private readerPromise: Promise<ReaderModel | null> | undefined;

  constructor(
    private readonly dbPath?: string,
    private readonly onError?: (error: unknown) => void
  ) {}

  private getReader(): Promise<ReaderModel | null> {
    if (this.readerPromise) return this.readerPromise;
    if (!this.dbPath) return Promise.resolve(null);
    this.readerPromise = Reader.open(this.dbPath).catch((error: unknown) => {
      this.onError?.(error);
      return null;
    });
    return this.readerPromise;
  }

  async lookup(ip: string): Promise<GeoLocation | null> {
    const normalizedIp = normalizeIpAddress(ip);
    if (!isIP(normalizedIp) || isPrivateOrReservedIp(normalizedIp)) return null;

    const reader = await this.getReader();
    if (!reader) return null;

    try {
      const result = reader.city(normalizedIp);
      const subdivision = result.subdivisions?.at(-1);
      return {
        country: result.country?.names.en ?? result.country?.isoCode ?? null,
        region: subdivision?.names.en ?? subdivision?.isoCode ?? null,
        city: result.city?.names.en ?? null,
        latitude: result.location?.latitude ?? null,
        longitude: result.location?.longitude ?? null,
        accuracyRadiusKm: result.location?.accuracyRadius ?? null
      };
    } catch (error) {
      if (error instanceof AddressNotFoundError) return null;
      this.onError?.(error);
      return null;
    }
  }
}

export function createGeoIpProvider(
  provider: 'none' | 'maxmind_local' | string,
  dbPath?: string,
  onError?: (error: unknown) => void
): GeoIpProvider {
  if (provider === 'maxmind_local') return new MaxMindLocalGeoIpProvider(dbPath, onError);
  return new NoneGeoIpProvider();
}
