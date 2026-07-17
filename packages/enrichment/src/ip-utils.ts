import { isIP } from 'node:net';

const PRIVATE_V4_RANGES: Array<[number, number]> = [
  [ipToInt('10.0.0.0'), ipToInt('10.255.255.255')],
  [ipToInt('172.16.0.0'), ipToInt('172.31.255.255')],
  [ipToInt('192.168.0.0'), ipToInt('192.168.255.255')],
  [ipToInt('127.0.0.0'), ipToInt('127.255.255.255')], // loopback
  [ipToInt('169.254.0.0'), ipToInt('169.254.255.255')], // link-local
  [ipToInt('224.0.0.0'), ipToInt('239.255.255.255')] // multicast
];

function ipToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] ?? 0) << 24) + ((parts[1] ?? 0) << 16) + ((parts[2] ?? 0) << 8) + (parts[3] ?? 0);
}

/**
 * Private/loopback/link-local/multicast detection (spec §12: "private-IP detection",
 * §12 GeoIP: "Do not enrich private, loopback, multicast, or reserved IP addresses").
 * IPv6 handling covers the common private/loopback/multicast prefixes; it is not an
 * exhaustive RFC 4291 reserved-range table.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const version = isIP(ip);
  if (version === 4) {
    const value = ipToInt(ip);
    return PRIVATE_V4_RANGES.some(([start, end]) => value >= start && value <= end);
  }
  if (version === 6) {
    const normalized = ip.toLowerCase();
    return (
      normalized === '::1' ||
      normalized.startsWith('fe80:') || // link-local
      normalized.startsWith('fc') ||
      normalized.startsWith('fd') || // unique local
      normalized.startsWith('ff') // multicast
    );
  }
  return false;
}
