import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const WEBSITE_KEY_PREFIX = 'sf_live_';

export function generateWebsiteApiKey(): string {
  return `${WEBSITE_KEY_PREFIX}${randomBytes(24).toString('base64url')}`;
}

export function hashWebsiteApiKey(apiKey: string): string {
  return createHash('sha256').update(apiKey).digest('hex');
}

export function visibleKeyPrefix(apiKey: string): string {
  return apiKey.slice(0, 15);
}

export function safelyEqualApiKeys(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}
