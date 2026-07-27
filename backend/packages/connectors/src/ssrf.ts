import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { ConnectorError } from './types.js';

export interface UrlSecurityOptions {
  allowPrivateNetworks: boolean;
  allowInsecureHttp: boolean;
  expectedHostname?: string;
  resolveAddresses?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
  onResolved?: (addresses: Array<{ address: string; family: number }>) => void;
}

export async function assertSafeUrl(rawUrl: string, options: UrlSecurityOptions): Promise<URL> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new ConnectorError('SSRF_BLOCKED', 'The connector URL is invalid');
  }
  if (url.username || url.password) throw new ConnectorError('SSRF_BLOCKED', 'Credentials must not be embedded in connector URLs');
  if (url.protocol !== 'https:' && !(options.allowInsecureHttp && url.protocol === 'http:')) {
    throw new ConnectorError('SSRF_BLOCKED', 'Only HTTPS connector URLs are allowed');
  }
  if (options.expectedHostname && url.hostname.toLowerCase() !== options.expectedHostname.toLowerCase()) {
    throw new ConnectorError('SSRF_BLOCKED', 'Redirects and next-page URLs must remain on the configured host');
  }

  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === 'metadata.google.internal') {
    throw new ConnectorError('SSRF_BLOCKED', 'The connector URL resolves to a blocked host');
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = isIP(hostname)
      ? [{ address: hostname, family: isIP(hostname) }]
      : options.resolveAddresses
        ? await options.resolveAddresses(hostname)
        : await lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new ConnectorError('DNS_FAILURE', 'The connector hostname could not be resolved', true);
  }
  if (addresses.length === 0) throw new ConnectorError('DNS_FAILURE', 'The connector hostname did not resolve', true);
  for (const { address } of addresses) {
    if (isAlwaysBlockedAddress(address) || (!options.allowPrivateNetworks && isPrivateAddress(address))) {
      throw new ConnectorError('SSRF_BLOCKED', 'The connector URL resolves to a blocked network');
    }
  }
  options.onResolved?.(addresses);
  return url;
}

export function isAlwaysBlockedAddress(address: string): boolean {
  const normalized = normalizeIp(address);
  if (normalized === '0.0.0.0' || normalized === '::' || normalized === '::1') return true;
  if (normalized === '169.254.169.254' || normalized === 'fd00:ec2::254') return true;
  if (normalized.includes(':')) {
    return normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb');
  }
  const octets = normalized.split('.').map(Number);
  return octets[0] === 127 || (octets[0] === 169 && octets[1] === 254);
}

export function isPrivateAddress(address: string): boolean {
  const normalized = normalizeIp(address);
  if (isAlwaysBlockedAddress(normalized)) return true;
  if (normalized.includes(':')) {
    return normalized.startsWith('fc') || normalized.startsWith('fd');
  }
  const octets = normalized.split('.').map(Number);
  return octets[0] === 10 ||
    (octets[0] === 172 && (octets[1] ?? 0) >= 16 && (octets[1] ?? 0) <= 31) ||
    (octets[0] === 192 && octets[1] === 168) ||
    (octets[0] === 100 && (octets[1] ?? 0) >= 64 && (octets[1] ?? 0) <= 127);
}

function normalizeIp(address: string): string {
  return address.toLowerCase().replace(/^::ffff:/, '');
}
