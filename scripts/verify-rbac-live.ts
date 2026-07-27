/**
 * Live proof that requirePermission actually enforces least-privilege against a running server
 * — not just that backend/packages/auth's role→permission table is correct in isolation (that part was
 * already unit-tested). Creates a real read_only user, logs in for a real JWT, and confirms a
 * write endpoint the role must not have access to returns 403 — then deletes the test user.
 *
 * Usage: API_BASE_URL=http://localhost:4000 npx tsx scripts/verify-rbac-live.ts
 */
import { getDb, schema } from '@siem/database';
import { hashPassword } from '@siem/auth';
import { eq } from 'drizzle-orm';

const API_BASE_URL = process.env.API_BASE_URL ?? 'http://localhost:4000';
const TEST_EMAIL = 'rbac-live-check@example.com';
const TEST_PASSWORD = 'RbacLiveCheck123!';

async function main(): Promise<void> {
  const db = getDb();
  const checks: Array<{ name: string; pass: boolean; detail: string }> = [];

  const [tenant] = await db.select().from(schema.tenants).limit(1);
  if (!tenant) throw new Error('No tenant found — run db:seed first');

  const [priorUser] = await db.select().from(schema.users).where(eq(schema.users.email, TEST_EMAIL));
  if (priorUser) {
    await db.delete(schema.refreshTokens).where(eq(schema.refreshTokens.userId, priorUser.id));
    await db.delete(schema.users).where(eq(schema.users.id, priorUser.id));
  }
  const passwordHash = await hashPassword(TEST_PASSWORD);
  const [user] = await db
    .insert(schema.users)
    .values({ tenantId: tenant.id, email: TEST_EMAIL, passwordHash, role: 'read_only', displayName: 'RBAC Live Check' })
    .returning();
  if (!user) throw new Error('Failed to create test user');

  try {
    const loginRes = await fetch(`${API_BASE_URL}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: TEST_EMAIL, password: TEST_PASSWORD })
    });
    const loginBody = await loginRes.json();
    checks.push({ name: 'read_only user can log in', pass: loginRes.status === 200 && Boolean(loginBody.accessToken), detail: `status ${loginRes.status}` });

    const readRes = await fetch(`${API_BASE_URL}/api/v2/alerts?limit=1`, {
      headers: { authorization: `Bearer ${loginBody.accessToken}` }
    });
    checks.push({ name: 'read_only user CAN read alerts (alerts:read)', pass: readRes.status === 200, detail: `status ${readRes.status}` });

    const writeRes = await fetch(`${API_BASE_URL}/api/v2/alerts/00000000-0000-0000-0000-000000000000/status`, {
      method: 'PATCH',
      headers: { authorization: `Bearer ${loginBody.accessToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'acknowledged' })
    });
    checks.push({
      name: 'read_only user CANNOT write to alerts (alerts:write) — expect 403',
      pass: writeRes.status === 403,
      detail: `status ${writeRes.status}`
    });

    const noAuthRes = await fetch(`${API_BASE_URL}/api/v2/alerts`);
    checks.push({ name: 'no token at all — expect 401', pass: noAuthRes.status === 401, detail: `status ${noAuthRes.status}` });
  } finally {
    await db.delete(schema.refreshTokens).where(eq(schema.refreshTokens.userId, user.id));
    await db.delete(schema.users).where(eq(schema.users.id, user.id));
  }

  console.log('--- RBAC live verification ---');
  for (const check of checks) {
    console.log(`${check.pass ? '✓' : '✗'} ${check.name} (${check.detail})`);
  }
  const failed = checks.filter((c) => !c.pass);
  console.log(`\n${checks.length - failed.length}/${checks.length} checks passed.`);
  process.exit(failed.length > 0 ? 1 : 0);
}

main().catch((error) => {
  console.error('RBAC live verification failed:', error);
  process.exit(1);
});
