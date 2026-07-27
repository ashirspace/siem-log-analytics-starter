import { fileURLToPath } from 'node:url';
import { hashPassword } from '@siem/auth';
import { createLogger } from '@siem/logger';
import { config as loadEnv } from 'dotenv';
import { eq } from 'drizzle-orm';
import { getDb, schema } from './client.js';

loadEnv({ path: fileURLToPath(new URL('../../../.env', import.meta.url)) });

const logger = createLogger({ service: 'db-seed' });

const tenantName = process.env.SEED_TENANT_NAME;
const adminEmail = process.env.SEED_ADMIN_EMAIL;
const adminPassword = process.env.SEED_ADMIN_PASSWORD;
const adminDisplayName = process.env.SEED_ADMIN_DISPLAY_NAME;

async function main(): Promise<void> {
  const missing = [
    ['SEED_TENANT_NAME', tenantName],
    ['SEED_ADMIN_EMAIL', adminEmail],
    ['SEED_ADMIN_PASSWORD', adminPassword],
    ['SEED_ADMIN_DISPLAY_NAME', adminDisplayName]
  ].filter(([, value]) => !value).map(([name]) => name);
  if (missing.length > 0) {
    throw new Error(`Missing required seed configuration: ${missing.join(', ')}`);
  }
  const db = getDb();

  let [tenant] = await db.select().from(schema.tenants).where(eq(schema.tenants.name, tenantName!));
  if (!tenant) {
    const [inserted] = await db.insert(schema.tenants).values({ name: tenantName! }).$returningId();
    if (!inserted) throw new Error('Failed to create default tenant');
    [tenant] = await db.select().from(schema.tenants).where(eq(schema.tenants.id, inserted.id));
    if (!tenant) throw new Error('Created tenant could not be reloaded');
    logger.info({ tenantId: tenant.id }, 'Created default tenant');
  }
  if (!tenant) throw new Error('Default tenant not found and could not be created');

  const [existingAdmin] = await db.select().from(schema.users).where(eq(schema.users.email, adminEmail!));
  if (!existingAdmin) {
    const passwordHash = await hashPassword(adminPassword!);
    await db.insert(schema.users).values({
      tenantId: tenant.id,
      email: adminEmail!,
      passwordHash,
      role: 'super_admin',
      displayName: adminDisplayName!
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
