import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Redis } from 'ioredis';
import { RedisCorrelationProvider } from '../redis-correlation.js';

/**
 * A minimal in-memory fake covering only the ioredis surface RedisCorrelationProvider uses
 * (exists/get/set with EX), including TTL expiry — enough to prove the provider's logic is
 * correct without requiring a live Redis server for unit tests. Live wiring against a real
 * Redis instance is verified separately (see docs/IMPLEMENTATION_STATUS.md Phase 7).
 */
class FakeRedis {
  private store = new Map<string, { value: string; expiresAt?: number }>();

  async exists(key: string): Promise<number> {
    this.evictIfExpired(key);
    return this.store.has(key) ? 1 : 0;
  }

  async get(key: string): Promise<string | null> {
    this.evictIfExpired(key);
    return this.store.get(key)?.value ?? null;
  }

  async set(key: string, value: string, mode?: string, ttlSeconds?: number, condition?: string): Promise<'OK' | null> {
    this.evictIfExpired(key);
    if (condition === 'NX' && this.store.has(key)) return null;
    const expiresAt = mode === 'EX' && ttlSeconds ? Date.now() + ttlSeconds * 1000 : undefined;
    this.store.set(key, { value, expiresAt });
    return 'OK';
  }

  async del(key: string): Promise<number> {
    return this.store.delete(key) ? 1 : 0;
  }

  private evictIfExpired(key: string): void {
    const entry = this.store.get(key);
    if (entry?.expiresAt && entry.expiresAt <= Date.now()) this.store.delete(key);
  }
}

describe('RedisCorrelationProvider', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('is not suppressed before any fire is recorded', async () => {
    const provider = new RedisCorrelationProvider(new FakeRedis() as unknown as Redis);
    expect(await provider.isSuppressed('tenant-1', 'rule:actor')).toBe(false);
  });

  it('is suppressed immediately after recordFire', async () => {
    const provider = new RedisCorrelationProvider(new FakeRedis() as unknown as Redis);
    await provider.recordFire('tenant-1', 'rule:actor', 60);
    expect(await provider.isSuppressed('tenant-1', 'rule:actor')).toBe(true);
  });

  it('allows only one atomic suppression claim and can release it after a failed write', async () => {
    const provider = new RedisCorrelationProvider(new FakeRedis() as unknown as Redis);
    expect(await provider.tryAcquireSuppression('tenant-1', 'rule:actor', 60)).toBe(true);
    expect(await provider.tryAcquireSuppression('tenant-1', 'rule:actor', 60)).toBe(false);
    await provider.releaseSuppression('tenant-1', 'rule:actor');
    expect(await provider.tryAcquireSuppression('tenant-1', 'rule:actor', 60)).toBe(true);
  });

  it('expires suppression after the TTL elapses', async () => {
    vi.useFakeTimers();
    const provider = new RedisCorrelationProvider(new FakeRedis() as unknown as Redis);
    await provider.recordFire('tenant-1', 'rule:actor', 60);
    expect(await provider.isSuppressed('tenant-1', 'rule:actor')).toBe(true);
    vi.advanceTimersByTime(61_000);
    expect(await provider.isSuppressed('tenant-1', 'rule:actor')).toBe(false);
  });

  it('round-trips arbitrary JSON state via setState/getState', async () => {
    const provider = new RedisCorrelationProvider(new FakeRedis() as unknown as Redis);
    await provider.setState('tenant-1', 'precursor:X:ip:1.2.3.4', { eventId: 'abc', at: '2026-01-01T00:00:00Z' }, 60);
    const state = await provider.getState<{ eventId: string }>('tenant-1', 'precursor:X:ip:1.2.3.4');
    expect(state?.eventId).toBe('abc');
  });

  it('returns undefined for state that was never set', async () => {
    const provider = new RedisCorrelationProvider(new FakeRedis() as unknown as Redis);
    expect(await provider.getState('tenant-1', 'nonexistent')).toBeUndefined();
  });

  it('isolates suppression state between tenants', async () => {
    const provider = new RedisCorrelationProvider(new FakeRedis() as unknown as Redis);
    await provider.recordFire('tenant-1', 'rule:actor', 60);
    expect(await provider.isSuppressed('tenant-2', 'rule:actor')).toBe(false);
  });
});
