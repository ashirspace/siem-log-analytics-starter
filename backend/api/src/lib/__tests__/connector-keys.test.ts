import { describe, expect, it } from 'vitest';
import {
  connectorWebhookKeyPrefix,
  generateConnectorWebhookKey,
  hashConnectorWebhookKey,
  safelyCompareConnectorWebhookKey
} from '../connector-keys.js';

describe('connector webhook keys', () => {
  const pepper = 'connector-test-pepper-000000000';

  it('returns a one-time high-entropy value and stores only its HMAC', () => {
    const key = generateConnectorWebhookKey(pepper);
    expect(key.plaintext).toMatch(/^sfwh_[a-f0-9]{8}_[A-Za-z0-9_-]{40,}$/);
    expect(key.hash).toHaveLength(64);
    expect(key.hash).not.toContain(key.plaintext);
    expect(connectorWebhookKeyPrefix(key.plaintext)).toBe(key.prefix);
  });

  it('uses constant-time digest comparison semantics', () => {
    const key = generateConnectorWebhookKey(pepper);
    expect(safelyCompareConnectorWebhookKey(key.plaintext, key.hash, pepper)).toBe(true);
    expect(safelyCompareConnectorWebhookKey(`${key.plaintext}x`, key.hash, pepper)).toBe(false);
    expect(hashConnectorWebhookKey(key.plaintext, pepper)).toBe(key.hash);
  });
});
