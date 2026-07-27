import { isIP } from 'node:net';

const PRIVATE_V4_RANGES: Array<[number, number]> = [
  [ipToInt('0.0.0.0'), ipToInt('0.255.255.255')], // "this" network
  [ipToInt('10.0.0.0'), ipToInt('10.255.255.255')],
  [ipToInt('100.64.0.0'), ipToInt('100.127.255.255')], // carrier-grade NAT
  [ipToInt('172.16.0.0'), ipToInt('172.31.255.255')],
  [ipToInt('192.168.0.0'), ipToInt('192.168.255.255')],
  [ipToInt('127.0.0.0'), ipToInt('127.255.255.255')], // loopback
  [ipToInt('169.254.0.0'), ipToInt('169.254.255.255')], // link-local
  [ipToInt('192.0.0.0'), ipToInt('192.0.0.255')], // IETF protocol assignments
  [ipToInt('192.0.2.0'), ipToInt('192.0.2.255')], // documentation
  [ipToInt('198.18.0.0'), ipToInt('198.19.255.255')], // benchmark testing
  [ipToInt('198.51.100.0'), ipToInt('198.51.100.255')], // documentation
  [ipToInt('203.0.113.0'), ipToInt('203.0.113.255')], // documentation
  [ipToInt('224.0.0.0'), ipToInt('239.255.255.255')], // multicast
  [ipToInt('240.0.0.0'), ipToInt('255.255.255.255')] // reserved/broadcast
];

function ipToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] ?? 0) << 24) + ((parts[1] ?? 0) << 16) + ((parts[2] ?? 0) << 8) + (parts[3] ?? 0);
}

/**
 * Private/loopback/link-local/multicast detection (spec §12: "private-IP detection",
 * Network rules use this to distinguish internal/reserved addresses from routable addresses.
 * IPv6 handling covers the common private/loopback/multicast prefixes; it is not an
 * exhaustive RFC 4291 reserved-range table.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const normalizedIp = normalizeIpAddress(ip);
  const version = isIP(normalizedIp);
  if (version === 4) {
    const value = ipToInt(normalizedIp);
    return PRIVATE_V4_RANGES.some(([start, end]) => value >= start && value <= end);
  }
  if (version === 6) {
    const normalized = normalizedIp.toLowerCase();
    return (
      normalized === '::' ||
      normalized === '::1' ||
      normalized.startsWith('fe80:') || // link-local
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') || // unique local
      normalized.startsWith('ff') || // multicast
      normalized.startsWith('2001:db8:') // documentation
    );
  }
  return false;
}

/** Convert the IPv4-mapped IPv6 form commonly produced by reverse proxies/Node into IPv4. */
export function normalizeIpAddress(ip: string): string {
  const value = ip.trim().split('%')[0] ?? '';
  const mappedIpv4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(value)?.[1];
  return mappedIpv4 && isIP(mappedIpv4) === 4 ? mappedIpv4 : value;
}
