import { describe, expect, it } from 'vitest';
import {
  generateSourceApiKey,
  hashSourceApiKey,
  safelyCompareSourceKey,
  sourceKeyPrefix
} from '../source-keys.js';

describe('source API keys', () => {
  const pepper = 'test-only-source-key-pepper';

  it('generates a high-entropy one-time key and stores only its HMAC', () => {
    const generated = generateSourceApiKey(pepper);
    expect(generated.plaintext).toMatch(/^abp_siem_[a-f0-9]{8}_[A-Za-z0-9_-]{40,}$/);
    expect(generated.hash).toHaveLength(64);
    expect(generated.hash).not.toContain(generated.plaintext);
    expect(sourceKeyPrefix(generated.plaintext)).toBe(generated.prefix);
  });

  it('uses constant-time hash comparison semantics', () => {
    const generated = generateSourceApiKey(pepper);
    expect(safelyCompareSourceKey(generated.plaintext, generated.hash, pepper)).toBe(true);
    expect(safelyCompareSourceKey(`${generated.plaintext}x`, generated.hash, pepper)).toBe(false);
    expect(generated.hash).toBe(hashSourceApiKey(generated.plaintext, pepper));
  });
});
