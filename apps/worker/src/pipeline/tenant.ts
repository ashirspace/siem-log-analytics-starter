import { schema, type Database } from '@siem/database';
import { eq } from 'drizzle-orm';

const cache = new Map<string, string>();

/**
 * Canonical events carry a logical tenant name (e.g. "default", matching spec §7's example
 * JSON), but Postgres foreign keys need the tenant's UUID. This resolves and caches that
 * mapping so the hot ingestion path doesn't hit the tenants table on every event.
 */
export async function resolveTenantUuid(db: Database, logicalName: string): Promise<string> {
  const cached = cache.get(logicalName);
  if (cached) return cached;

  const [tenant] = await db.select().from(schema.tenants).where(eq(schema.tenants.name, logicalName));
  if (!tenant) throw new Error(`Unknown tenant "${logicalName}" — run db:seed or create it first`);

  cache.set(logicalName, tenant.id);
  return tenant.id;
}

export function clearTenantCacheForTests(): void {
  cache.clear();
}
