import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const KEY_PREFIX = 'abp_siem_';

export interface GeneratedSourceKey {
  plaintext: string;
  prefix: string;
  hash: string;
}

export function hashSourceApiKey(plaintext: string, pepper: string): string {
  return createHmac('sha256', pepper).update(plaintext, 'utf8').digest('hex');
}

export function sourceKeyPrefix(plaintext: string): string | null {
  const match = /^abp_siem_([a-f0-9]{8})_(.+)$/i.exec(plaintext);
  return match?.[1] ?? null;
}

export function generateSourceApiKey(pepper: string): GeneratedSourceKey {
  const prefix = randomBytes(4).toString('hex');
  const secret = randomBytes(32).toString('base64url');
  const plaintext = `${KEY_PREFIX}${prefix}_${secret}`;
  return { plaintext, prefix, hash: hashSourceApiKey(plaintext, pepper) };
}

export function safelyCompareSourceKey(plaintext: string, storedHash: string, pepper: string): boolean {
  const calculated = Buffer.from(hashSourceApiKey(plaintext, pepper), 'hex');
  const expected = Buffer.from(storedHash, 'hex');
  return calculated.length === expected.length && timingSafeEqual(calculated, expected);
}
