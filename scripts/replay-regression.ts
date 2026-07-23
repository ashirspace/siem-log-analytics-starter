/**
 * Detection regression suite: feeds recorded fixture events back through the REAL running
 * pipeline (POST /api/logs, the same durable ingest -> parse -> normalize -> redact -> store ->
 * enrich -> detect path every real log source uses) and diffs the resulting alerts against
 * each fixture's expectation. Unlike the unit tests in packages/detection-engine, this catches
 * regressions in the full wiring — parser field mapping, tenant resolution, enrichment lookups,
 * the live rule-override refresh — not just an isolated rule's predicate function.
 *
 * Add a new fixture by dropping a .json file in fixtures/detection-regression/ — no code
 * change needed here. Each fixture's events may use {{ip}}/{{host}}/{{user}} placeholders,
 * substituted with fresh random values per run so a rule's own suppression/dedupe window never
 * causes a rerun to falsely look like a miss (each event within one fixture shares the same
 * substituted values, so a fixture testing a threshold rule still correlates correctly).
 *
 * Known limitation: fixtures that intentionally test a FIXED indicator (e.g.
 * known-malicious-ip-fire.json, which must use the real sample threat-intel IP, not a random
 * one) are still subject to that rule's own suppression window — running this suite twice
 * within that window can show a false failure for that one fixture. That is correct detection
 * behavior (the rule is suppressing a genuine dedupe), not a bug in this tool.
 *
 * Usage: API_BASE_URL=http://localhost:4000 npx tsx scripts/replay-regression.ts
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getDb, schema } from '@siem/database';
import { and, eq, gte } from 'drizzle-orm';

const API_BASE_URL = process.env.API_BASE_URL ?? 'http://localhost:4000';
const INGEST_API_KEY = process.env.INGEST_API_KEY;
if (!INGEST_API_KEY) throw new Error('INGEST_API_KEY is required to run detection regression tests');
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = process.env.FIXTURES_DIR ?? path.join(__dirname, '..', 'fixtures', 'detection-regression');

const POSITIVE_TIMEOUT_MS = 8000;
const NEGATIVE_GRACE_MS = 4000;
const POLL_INTERVAL_MS = 400;

interface Fixture {
  name: string;
  events: Array<Record<string, unknown>>;
  expect: { ruleKey: string; shouldFire: boolean };
}

function randomTestIp(): string {
  // RFC 5737 TEST-NET-2 (198.51.100.0/24) — safe, non-routable documentation range.
  return `198.51.100.${Math.floor(Math.random() * 253) + 1}`;
}

function randomSuffix(): string {
  return Math.random().toString(36).slice(2, 8);
}

function substitute(events: Array<Record<string, unknown>>, vars: Record<string, string>): Array<Record<string, unknown>> {
  let text = JSON.stringify(events);
  for (const [key, value] of Object.entries(vars)) {
    text = text.split(`{{${key}}}`).join(value);
  }
  return JSON.parse(text);
}

async function postEvent(payload: Record<string, unknown>): Promise<void> {
  const response = await fetch(`${API_BASE_URL}/api/logs`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': INGEST_API_KEY },
    body: JSON.stringify(payload)
  });
  if (!response.ok) throw new Error(`Ingest failed (${response.status}): ${await response.text()}`);
}

async function ruleFiredSince(
  db: ReturnType<typeof getDb>,
  tenantId: string,
  ruleKey: string,
  sinceMs: number
): Promise<boolean> {
  const [rule] = await db.select().from(schema.rules).where(eq(schema.rules.ruleKey, ruleKey));
  if (!rule) throw new Error(`Fixture references an unknown rule key: ${ruleKey}`);
  const rows = await db
    .select({ id: schema.alerts.id })
    .from(schema.alerts)
    .where(and(eq(schema.alerts.ruleId, rule.id), gte(schema.alerts.createdAt, new Date(sinceMs))))
    .limit(1);
  return rows.length > 0;
}

async function waitUntilFired(
  db: ReturnType<typeof getDb>,
  tenantId: string,
  ruleKey: string,
  sinceMs: number,
  timeoutMs: number
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await ruleFiredSince(db, tenantId, ruleKey, sinceMs)) return true;
    if (Date.now() >= deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
  }
}

async function main(): Promise<void> {
  const db = getDb();
  const [tenant] = await db.select().from(schema.tenants).limit(1);
  if (!tenant) throw new Error('No tenant found — run db:seed first');

  const files = fs
    .readdirSync(FIXTURES_DIR)
    .filter((file) => file.endsWith('.json'))
    .sort();
  if (files.length === 0) throw new Error(`No fixtures found in ${FIXTURES_DIR}`);

  console.log(`Detection regression suite — ${files.length} fixture(s) against ${API_BASE_URL}\n`);

  const results: Array<{ name: string; pass: boolean; detail: string }> = [];

  for (const file of files) {
    const fixture: Fixture = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, file), 'utf8'));
    const vars = { ip: randomTestIp(), host: `test-host-${randomSuffix()}`, user: `test-user-${randomSuffix()}` };
    const events = substitute(fixture.events, vars);

    const sinceMs = Date.now();
    for (const [index, event] of events.entries()) {
      await postEvent({ ...event, timestamp: new Date(Date.now() + index * 50).toISOString() });
    }

    let fired: boolean;
    if (fixture.expect.shouldFire) {
      fired = await waitUntilFired(db, tenant.id, fixture.expect.ruleKey, sinceMs, POSITIVE_TIMEOUT_MS);
    } else {
      await new Promise((resolve) => setTimeout(resolve, NEGATIVE_GRACE_MS));
      fired = await ruleFiredSince(db, tenant.id, fixture.expect.ruleKey, sinceMs);
    }

    const pass = fired === fixture.expect.shouldFire;
    const detail = `expected shouldFire=${fixture.expect.shouldFire}, observed fired=${fired}`;
    results.push({ name: fixture.name, pass, detail });
    console.log(`${pass ? '✓' : '✗'} ${fixture.name} (${detail})`);
  }

  const failed = results.filter((r) => !r.pass);
  console.log(`\n${results.length - failed.length}/${results.length} fixtures passed.`);
  process.exit(failed.length > 0 ? 1 : 0);
}

main().catch((error) => {
  console.error('Detection regression suite failed to run:', error);
  process.exit(1);
});
