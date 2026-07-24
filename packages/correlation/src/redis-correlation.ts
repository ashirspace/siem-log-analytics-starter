import type { Redis } from 'ioredis';
import type { CorrelationProvider } from './types.js';

function suppressKey(tenantId: string, key: string): string {
  return `siem:suppress:${tenantId}:${key}`;
}

function stateKey(tenantId: string, key: string): string {
  return `siem:state:${tenantId}:${key}`;
}

/**
 * Optional `scale`-profile `CorrelationProvider` (spec §16: "Add an optional Redis
 * implementation"). Same interface as `MySqlCorrelationProvider`, so the detection engine
 * and worker wiring do not change at all when swapping providers — only
 * `CORRELATION_PROVIDER=redis` plus a `REDIS_URL` differ. Suppression uses `SET ... PX ...`
 * (atomic, TTL-native) instead of a manual window-end comparison, since Redis expiry does
 * that natively.
 */
export class RedisCorrelationProvider implements CorrelationProvider {
  constructor(private readonly redis: Redis) {}

  async isSuppressed(tenantId: string, key: string): Promise<boolean> {
    const exists = await this.redis.exists(suppressKey(tenantId, key));
    return exists === 1;
  }

  async recordFire(tenantId: string, key: string, suppressionWindowSeconds: number): Promise<void> {
    await this.redis.set(suppressKey(tenantId, key), '1', 'EX', Math.max(1, suppressionWindowSeconds));
  }

  async tryAcquireSuppression(tenantId: string, key: string, suppressionWindowSeconds: number): Promise<boolean> {
    const result = await this.redis.set(
      suppressKey(tenantId, key),
      '1',
      'EX',
      Math.max(1, suppressionWindowSeconds),
      'NX'
    );
    return result === 'OK';
  }

  async releaseSuppression(tenantId: string, key: string): Promise<void> {
    await this.redis.del(suppressKey(tenantId, key));
  }

  async getState<T>(tenantId: string, key: string): Promise<T | undefined> {
    const raw = await this.redis.get(stateKey(tenantId, key));
    if (!raw) return undefined;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return undefined;
    }
  }

  async setState(tenantId: string, key: string, state: unknown, ttlSeconds: number): Promise<void> {
    await this.redis.set(stateKey(tenantId, key), JSON.stringify(state), 'EX', Math.max(1, ttlSeconds));
  }

  async cleanupExpired(): Promise<number> {
    // Redis expires keys natively via TTL; there is nothing to sweep manually.
    return 0;
  }
}
