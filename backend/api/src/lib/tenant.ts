import { schema, type Database } from '@siem/database';
import { eq } from 'drizzle-orm';

const cache = new Map<string, string>();

/**
 * Mirrors backend/worker/src/pipeline/tenant.ts: the legacy (unauthenticated) v1 routes have no
 * JWT to read a tenantId from, so they operate against the single default tenant, same as the
 * worker's ingest path does for events with no explicit tenantId.
 */
export async function resolveDefaultTenantUuid(db: Database, logicalName = 'default'): Promise<string> {
  const cached = cache.get(logicalName);
  if (cached) return cached;

  const [tenant] = await db.select().from(schema.tenants).where(eq(schema.tenants.name, logicalName));
  if (!tenant) throw new Error(`Unknown tenant "${logicalName}" — run db:seed or create it first`);

  cache.set(logicalName, tenant.id);
  return tenant.id;
}
