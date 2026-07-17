import 'dotenv/config';
import { hashPassword } from '@siem/auth';
import { createLogger } from '@siem/logger';
import { eq } from 'drizzle-orm';
import { getDb, schema } from './client.js';

const logger = createLogger({ service: 'db-seed' });

const DEFAULT_TENANT_NAME = 'default';
const DEFAULT_ADMIN_EMAIL = 'admin@example.com';
const DEFAULT_ADMIN_PASSWORD = process.env.SEED_ADMIN_PASSWORD ?? 'ChangeMe123!';

async function main(): Promise<void> {
  const db = getDb();

  let [tenant] = await db.select().from(schema.tenants).where(eq(schema.tenants.name, DEFAULT_TENANT_NAME));
  if (!tenant) {
    const inserted = await db.insert(schema.tenants).values({ name: DEFAULT_TENANT_NAME }).returning();
    tenant = inserted[0];
    if (!tenant) throw new Error('Failed to create default tenant');
    logger.info({ tenantId: tenant.id }, 'Created default tenant');
  }
  if (!tenant) throw new Error('Default tenant not found and could not be created');

  const [existingAdmin] = await db.select().from(schema.users).where(eq(schema.users.email, DEFAULT_ADMIN_EMAIL));
  if (!existingAdmin) {
    const passwordHash = await hashPassword(DEFAULT_ADMIN_PASSWORD);
    await db.insert(schema.users).values({
      tenantId: tenant.id,
      email: DEFAULT_ADMIN_EMAIL,
      passwordHash,
      role: 'super_admin',
      displayName: 'Default Admin'
    });
    logger.warn(
      { email: DEFAULT_ADMIN_EMAIL },
      'Created default admin user with a development-only password. Change it immediately after first login.'
    );
  } else {
    logger.info('Default admin user already exists, skipping');
  }

  const existingSources = await db.select().from(schema.sources).where(eq(schema.sources.tenantId, tenant.id));
  if (existingSources.length === 0) {
    await db.insert(schema.sources).values([
      { tenantId: tenant.id, name: 'synthetic-generator', sourceType: 'application', integration: 'demo-generator' },
      { tenantId: tenant.id, name: 'linux-auth', sourceType: 'linux', integration: 'auth-log' },
      { tenantId: tenant.id, name: 'windows-security', sourceType: 'windows', integration: 'windows-event-log' },
      { tenantId: tenant.id, name: 'nginx-access', sourceType: 'nginx', integration: 'nginx-access-log' }
    ]);
    logger.info('Seeded default sources');
  }

  logger.info('Seed complete');
  process.exit(0);
}

main().catch((error) => {
  logger.error({ err: error }, 'Seed failed');
  process.exit(1);
});
