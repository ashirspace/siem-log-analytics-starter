import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import { closeDb, getDb, schema } from '@siem/database';
import { MySqlCorrelationProvider } from '../mysql-correlation.js';

const integration = process.env.RUN_DB_TESTS === 'true' ? describe : describe.skip;

integration('MySqlCorrelationProvider', () => {
  let db: ReturnType<typeof getDb>;
  let provider: MySqlCorrelationProvider;
  const usedTenantIds: string[] = [];
  let tenantId = '';

  beforeAll(() => {
    db = getDb();
    provider = new MySqlCorrelationProvider(db);
  });

  beforeEach(() => {
    tenantId = randomUUID();
    usedTenantIds.push(tenantId);
  });

  afterAll(async () => {
    for (const id of usedTenantIds) {
      await db.delete(schema.correlationState).where(eq(schema.correlationState.tenantId, id));
    }
    await closeDb();
  });

  it('is not suppressed for an unknown key, then is suppressed after recordFire', async () => {
    expect(await provider.isSuppressed(tenantId, 'brute-force:1.2.3.4')).toBe(false);
    await provider.recordFire(tenantId, 'brute-force:1.2.3.4', 60);
    expect(await provider.isSuppressed(tenantId, 'brute-force:1.2.3.4')).toBe(true);
  });

  it('lets the suppression window expire', async () => {
    await provider.recordFire(tenantId, 'short-window', 1);
    expect(await provider.isSuppressed(tenantId, 'short-window')).toBe(true);
    await new Promise((r) => setTimeout(r, 1100));
    expect(await provider.isSuppressed(tenantId, 'short-window')).toBe(false);
  });

  it('tryAcquireSuppression wins once, then blocks a concurrent second call', async () => {
    const first = await provider.tryAcquireSuppression(tenantId, 'race-key', 30);
    const second = await provider.tryAcquireSuppression(tenantId, 'race-key', 30);
    expect(first).toBe(true);
    expect(second).toBe(false);
  });

  it('releaseSuppression lets a new acquire succeed again', async () => {
    await provider.tryAcquireSuppression(tenantId, 'release-key', 30);
    await provider.releaseSuppression(tenantId, 'release-key');
    expect(await provider.tryAcquireSuppression(tenantId, 'release-key', 30)).toBe(true);
  });

  it('round-trips state and expires it after ttlSeconds', async () => {
    await provider.setState(tenantId, 'seq-state', { step: 2 }, 1);
    expect(await provider.getState(tenantId, 'seq-state')).toEqual({ step: 2 });
    await new Promise((r) => setTimeout(r, 1100));
    expect(await provider.getState(tenantId, 'seq-state')).toBeUndefined();
  });

  it('cleanupExpired removes expired rows without touching active ones', async () => {
    await provider.recordFire(tenantId, 'expired-key', 1);
    await provider.recordFire(tenantId, 'still-active', 60);
    await new Promise((r) => setTimeout(r, 1100));
    const deleted = await provider.cleanupExpired();
    expect(deleted).toBeGreaterThanOrEqual(1);
    expect(await provider.isSuppressed(tenantId, 'still-active')).toBe(true);
  });
});