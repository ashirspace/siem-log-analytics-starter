import type { Database } from '@siem/database';
import { schema } from '@siem/database';
import { and, count, eq, lt } from 'drizzle-orm';
import type { CorrelationProvider } from './types.js';

/**
 * Default `CORRELATION_PROVIDER=mysql` implementation (spec §16). Threshold-rule counting
 * itself queries the `events` table directly for a true sliding window (see
 * backend/packages/detection-engine) rather than duplicating counters here; this table exists
 * specifically for suppression/cooldown windows and small pieces of sequence state that need
 * to survive a worker restart — e.g. "did rule X already fire for this actor in the last N
 * seconds" and "did we see a brute-force alert for this IP recently, to correlate against a
 * subsequent successful login."
 */
export class MySqlCorrelationProvider implements CorrelationProvider {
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
      .onDuplicateKeyUpdate({ set: { windowStart: now, windowEnd, count: 1, updatedAt: now } });
  }

  async tryAcquireSuppression(tenantId: string, key: string, suppressionWindowSeconds: number): Promise<boolean> {
    return this.db.transaction(async (tx) => {
      const now = new Date();
      const [row] = await tx
        .select()
        .from(schema.correlationState)
        .where(and(eq(schema.correlationState.tenantId, tenantId), eq(schema.correlationState.key, key)))
        .for('update');
      if (row?.windowEnd && row.windowEnd.getTime() > now.getTime()) return false;

      const windowEnd = new Date(now.getTime() + Math.max(1, suppressionWindowSeconds) * 1000);
      if (row) {
        await tx
          .update(schema.correlationState)
          .set({ windowStart: now, windowEnd, count: 1, updatedAt: now })
          .where(eq(schema.correlationState.id, row.id));
      } else {
        await tx
          .insert(schema.correlationState)
          .values({ tenantId, key, windowStart: now, windowEnd, count: 1, state: {} });
      }
      return true;
    });
  }

  async releaseSuppression(tenantId: string, key: string): Promise<void> {
    await this.db
      .delete(schema.correlationState)
      .where(and(eq(schema.correlationState.tenantId, tenantId), eq(schema.correlationState.key, key)));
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
      .onDuplicateKeyUpdate({ set: { windowEnd, state: state as object, updatedAt: now } });
  }

  async cleanupExpired(): Promise<number> {
    const [expired] = await this.db
      .select({ value: count() })
      .from(schema.correlationState)
      .where(lt(schema.correlationState.windowEnd, new Date()));
    await this.db.delete(schema.correlationState).where(lt(schema.correlationState.windowEnd, new Date()));
    return expired?.value ?? 0;
  }
}
