import { describe, expect, it } from 'vitest';
import {
  generateWebsiteApiKey,
  hashWebsiteApiKey,
  safelyEqualApiKeys,
  visibleKeyPrefix
} from '../website-keys.js';

describe('website ingestion keys', () => {
  it('generates unique, copy-friendly production keys', () => {
    const first = generateWebsiteApiKey();
    const second = generateWebsiteApiKey();

    expect(first).toMatch(/^sf_live_[A-Za-z0-9_-]{32}$/);
    expect(second).not.toBe(first);
    expect(visibleKeyPrefix(first)).toBe(first.slice(0, 15));
  });

  it('hashes keys deterministically without retaining the secret', () => {
    const key = generateWebsiteApiKey();
    const hash = hashWebsiteApiKey(key);

    expect(hash).toMatch(/^[a-f0-9]{64}$/);
    expect(hashWebsiteApiKey(key)).toBe(hash);
    expect(hash).not.toContain(key);
  });

  it('compares configured keys without accepting different lengths', () => {
    expect(safelyEqualApiKeys('same-key', 'same-key')).toBe(true);
    expect(safelyEqualApiKeys('same-key', 'different-key')).toBe(false);
    expect(safelyEqualApiKeys('short', 'shorter')).toBe(false);
  });
});
