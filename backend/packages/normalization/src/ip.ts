import { isIP } from 'node:net';

/** Returns the input unchanged if it is a syntactically valid IPv4 or IPv6 address, otherwise
 * `undefined` — spec §11 "validate IPv4 and IPv6 values". Garbage in a sourceIp/destinationIp
 * field (a hostname, an empty string, `"-"`) should not silently propagate as if it were an IP. */
export function validateIp(value?: string | null): string | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  return isIP(trimmed) !== 0 ? trimmed : undefined;
}
