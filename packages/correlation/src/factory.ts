import type { Database } from '@siem/database';
import { Redis } from 'ioredis';
import { PostgresCorrelationProvider } from './postgres-correlation.js';
import { RedisCorrelationProvider } from './redis-correlation.js';
import type { CorrelationProvider } from './types.js';

/** Selects the correlation backend from `CORRELATION_PROVIDER` (spec §16/§30). `postgres` is
 * the zero-cost default and needs no extra service; `redis` is the optional `scale`-profile
 * upgrade and requires `REDIS_URL`. */
export function createCorrelationProvider(provider: 'postgres' | 'redis' | string, db: Database, redisUrl?: string): CorrelationProvider {
  if (provider === 'redis') {
    if (!redisUrl) throw new Error('CORRELATION_PROVIDER=redis requires REDIS_URL to be set');
    return new RedisCorrelationProvider(new Redis(redisUrl));
  }
  return new PostgresCorrelationProvider(db);
}
