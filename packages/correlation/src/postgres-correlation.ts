import type { Database } from '@siem/database';
import { schema } from '@siem/database';
import { and, eq, lt } from 'drizzle-orm';
import type { CorrelationProvider } from './types.js';

/**
 * Default `CORRELATION_PROVIDER=postgres` implementation (spec §16). Threshold-rule counting
 * itself queries the `events` table directly for a true sliding window (see
 * packages/detection-engine) rather than duplicating counters here; this table exists
 * specifically for suppression/cooldown windows and small pieces of sequence state that need
 * to survive a worker restart — e.g. "did rule X already fire for this actor in the last N
 * seconds" and "did we see a brute-force alert for this IP recently, to correlate against a
 * subsequent successful login."
 */
export class PostgresCorrelationProvider implements CorrelationProvider {
  constructor(private readonly db: Database) {}

  async isSuppressed(tenantId: string, key: string): Promise<boolean> {
    const [row] = await this.db
      .select()
      .from(schema.correlationState)
      .where(and(eq(schema.correlationState.tenantId, tenantId), eq(schema.correlationState.key, key)));
    if (!row) return false;
    return row.windowEnd.getTime() > Date.now();
  }

  async recordFire(tenantId: string, key: string, suppressionWindowSeconds: number): Promise<void> {
    const now = new Date();
    const windowEnd = new Date(now.getTime() + suppressionWindowSeconds * 1000);
    await this.db
      .insert(schema.correlationState)
      .values({ tenantId, key, windowStart: now, windowEnd, count: 1, state: {} })
      .onConflictDoUpdate({
        target: [schema.correlationState.tenantId, schema.correlationState.key],
        set: { windowStart: now, windowEnd, count: 1, updatedAt: now }
      });
  }

  async getState<T>(tenantId: string, key: string): Promise<T | undefined> {
    const [row] = await this.db
      .select()
      .from(schema.correlationState)
      .where(and(eq(schema.correlationState.tenantId, tenantId), eq(schema.correlationState.key, key)));
    if (!row) return undefined;
    if (row.windowEnd.getTime() <= Date.now()) return undefined; // expired
    return row.state as T;
  }

  async setState(tenantId: string, key: string, state: unknown, ttlSeconds: number): Promise<void> {
    const now = new Date();
    const windowEnd = new Date(now.getTime() + ttlSeconds * 1000);
    await this.db
      .insert(schema.correlationState)
      .values({ tenantId, key, windowStart: now, windowEnd, count: 0, state: state as object })
      .onConflictDoUpdate({
        target: [schema.correlationState.tenantId, schema.correlationState.key],
        set: { windowEnd, state: state as object, updatedAt: now }
      });
  }

  async cleanupExpired(): Promise<number> {
    const result = await this.db.delete(schema.correlationState).where(lt(schema.correlationState.windowEnd, new Date()));
    return result.count ?? 0;
  }
}
