import 'dotenv/config';
import { hashPassword } from '@siem/auth';
import { createLogger } from '@siem/logger';
import { eq } from 'drizzle-orm';
import { getDb, schema } from './client.js';

const logger = createLogger({ service: 'db-seed' });

const tenantName = process.env.SEED_TENANT_NAME ?? 'default';
const adminEmail = process.env.SEED_ADMIN_EMAIL ?? 'admin@example.com';
const adminPassword = process.env.SEED_ADMIN_PASSWORD ?? 'ChangeMe123!';
const adminDisplayName = process.env.SEED_ADMIN_DISPLAY_NAME ?? 'Sentinel Flow Administrator';

async function main(): Promise<void> {
  if (process.env.NODE_ENV === 'production' && !process.env.SEED_ADMIN_PASSWORD) {
    throw new Error('SEED_ADMIN_PASSWORD must be set when seeding a production deployment');
  }
  const db = getDb();

  let [tenant] = await db.select().from(schema.tenants).where(eq(schema.tenants.name, tenantName));
  if (!tenant) {
    const inserted = await db.insert(schema.tenants).values({ name: tenantName }).returning();
    tenant = inserted[0];
    if (!tenant) throw new Error('Failed to create default tenant');
    logger.info({ tenantId: tenant.id }, 'Created default tenant');
  }
  if (!tenant) throw new Error('Default tenant not found and could not be created');

  const [existingAdmin] = await db.select().from(schema.users).where(eq(schema.users.email, adminEmail));
  if (!existingAdmin) {
    const passwordHash = await hashPassword(adminPassword);
    await db.insert(schema.users).values({
      tenantId: tenant.id,
      email: adminEmail,
      passwordHash,
      role: 'super_admin',
      displayName: adminDisplayName
    });
    logger.warn(
      { email: adminEmail, tenant: tenantName },
      'Created configured bootstrap administrator'
    );
  } else {
    logger.info('Default admin user already exists, skipping');
  }

  logger.info('Seed complete');
  process.exit(0);
}

main().catch((error) => {
  logger.error({ err: error }, 'Seed failed');
  process.exit(1);
});
