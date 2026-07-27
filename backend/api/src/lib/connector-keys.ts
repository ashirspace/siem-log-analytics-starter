import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const PREFIX = 'sfwh_';

export function generateConnectorWebhookKey(pepper: string) {
  const prefix = randomBytes(4).toString('hex');
  const plaintext = `${PREFIX}${prefix}_${randomBytes(32).toString('base64url')}`;
  return { plaintext, prefix, hash: hashConnectorWebhookKey(plaintext, pepper) };
}

export function connectorWebhookKeyPrefix(plaintext: string): string | null {
  return /^sfwh_([a-f0-9]{8})_/i.exec(plaintext)?.[1] ?? null;
}

export function hashConnectorWebhookKey(plaintext: string, pepper: string): string {
  return createHmac('sha256', pepper).update(plaintext, 'utf8').digest('hex');
}

export function safelyCompareConnectorWebhookKey(plaintext: string, expectedHash: string, pepper: string): boolean {
  const actual = Buffer.from(hashConnectorWebhookKey(plaintext, pepper), 'hex');
  const expected = Buffer.from(expectedHash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
