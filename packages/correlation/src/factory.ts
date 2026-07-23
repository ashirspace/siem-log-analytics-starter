import type { Database } from '@siem/database';
import { Redis } from 'ioredis';
import { MySqlCorrelationProvider } from './mysql-correlation.js';
import { RedisCorrelationProvider } from './redis-correlation.js';
import type { CorrelationProvider } from './types.js';

/** Selects the correlation backend from `CORRELATION_PROVIDER` (spec §16/§30). `mysql` is
 * the zero-cost default and needs no extra service; `redis` is the optional `scale`-profile
 * upgrade and requires `REDIS_URL`. */
export function createCorrelationProvider(provider: 'mysql' | 'redis' | string, db: Database, redisUrl?: string): CorrelationProvider {
  if (provider === 'redis') {
    if (!redisUrl) throw new Error('CORRELATION_PROVIDER=redis requires REDIS_URL to be set');
    return new RedisCorrelationProvider(new Redis(redisUrl));
  }
  return new MySqlCorrelationProvider(db);
}
