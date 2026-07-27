import { createHash } from 'node:crypto';

export interface FingerprintInput {
  source: string;
  sourceType: string;
  timestamp: string;
  message: string;
  sourceIp?: string | null;
  userName?: string | null;
  eventCode?: string | null;
}

/**
 * Deterministic identity for an event: the same underlying log line, ingested twice (e.g. a
 * retried publish after a network blip), produces the same fingerprint. Used both as the
 * SNS message attributes (dedup at the consumer) and the MySQL `events.fingerprint` index (dedup
 * at the storage layer), per spec §8/§11 ("deterministic event fingerprints").
 */
export function computeFingerprint(input: FingerprintInput): string {
  const basis = [
    input.source,
    input.sourceType,
    input.timestamp,
    input.message,
    input.sourceIp ?? '',
    input.userName ?? '',
    input.eventCode ?? ''
  ].join('|');
  return createHash('sha256').update(basis).digest('hex');
}
