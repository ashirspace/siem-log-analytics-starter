import 'dotenv/config';

/**
 * Credential Compromise Scenario (spec §27) — posts a real, safe attack-shaped event sequence
 * through the live ingestion API and asserts every expected alert and the resulting incident
 * actually appear. Every step here is a real HTTP call against a running `lite` stack — this
 * is not a mocked test, it drives the same path a real analyst/integration would.
 *
 * Requires: `docker compose --profile lite up` already running, with the API reachable at
 * API_BASE_URL (default http://localhost:4000) and the seeded admin user present.
 *
 * Re-running this immediately (within a few minutes) will legitimately show fewer new alerts
 * for the brute-force/threat-intel rules, since suppression correctly prevents re-firing the
 * same rule for the same actor within its configured window — that is expected behavior, not
 * a demo failure.
 */

const API_BASE_URL = process.env.API_BASE_URL ?? 'http://localhost:4000';
const INGEST_API_KEY = process.env.INGEST_API_KEY ?? 'demo-key';
const ADMIN_EMAIL = process.env.SEED_ADMIN_EMAIL ?? 'admin@example.com';
// Intentionally has no hardcoded fallback here (unlike packages/database/src/seed.ts, which
// documents its own dev-only default) — this script only ever needs to match whatever value
// was actually used to seed the admin account, so guessing a literal here would either
// duplicate that secret in a second file or silently fail login with a confusing 401.
const ADMIN_PASSWORD = process.env.SEED_ADMIN_PASSWORD;
if (!ADMIN_PASSWORD) {
  console.error(
    'SEED_ADMIN_PASSWORD is not set. Set it to whatever password the stack was seeded with ' +
      '(see packages/database/src/seed.ts\'s SEED_ADMIN_PASSWORD default) and re-run.'
  );
  process.exit(1);
}

const ATTACKER_IP = '203.0.113.77'; // matches the sample local threat-intel list
const VICTIM_USER = 'jdoe';
const VICTIM_HOST = 'dev-workstation-01';

interface StepResult {
  name: string;
  passed: boolean;
  detail: string;
}

const results: StepResult[] = [];

function record(name: string, passed: boolean, detail: string): void {
  results.push({ name, passed, detail });
  console.log(`${passed ? '✓' : '✗'} ${name} — ${detail}`);
}

async function ingest(payload: Record<string, unknown>): Promise<void> {
  const response = await fetch(`${API_BASE_URL}/api/logs`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': INGEST_API_KEY },
    body: JSON.stringify(payload)
  });
  if (!response.ok) throw new Error(`Ingest failed (${response.status}): ${await response.text()}`);
}

async function login(): Promise<string> {
  const response = await fetch(`${API_BASE_URL}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: ADMIN_EMAIL, password: ADMIN_PASSWORD })
  });
  if (!response.ok) throw new Error(`Login failed (${response.status}): ${await response.text()}`);
  const data = (await response.json()) as { accessToken: string };
  return data.accessToken;
}

async function apiV2<T>(path: string, token: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, ...(options?.headers ?? {}) }
  });
  if (!response.ok) throw new Error(`${path} failed (${response.status}): ${await response.text()}`);
  return response.json() as Promise<T>;
}

interface AlertSummary {
  id: string;
  title: string;
  ruleId: string;
  dedupeKey: string;
  createdAt: string;
}

/**
 * Only ever matches an alert created at or after `sinceMs` (this run's start time). Without
 * this guard, a title-substring match could silently pick up a stale alert left over from
 * earlier manual testing and report success even if this run's detection was actually broken
 * — exactly the failure mode a "verification" script exists to catch, not produce.
 */
async function waitForAlert(
  token: string,
  sinceMs: number,
  predicate: (alert: AlertSummary) => boolean,
  label: string,
  timeoutMs = 15000
): Promise<AlertSummary | null> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const alerts = await apiV2<AlertSummary[]>('/api/v2/alerts?limit=200', token);
    const match = alerts.find((alert) => Date.parse(alert.createdAt) >= sinceMs && predicate(alert));
    if (match) return match;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  console.warn(`Timed out waiting for alert: ${label}`);
  return null;
}

async function main(): Promise<void> {
  console.log(`Credential Compromise Scenario against ${API_BASE_URL}\n`);
  const runStartedAt = Date.now();
  const runId = runStartedAt.toString(36);
  const source = `demo-credential-compromise-${runId}`;

  // 1. Several failed logins from one IP
  console.log('Step 1: repeated failed logins from one source...');
  for (let i = 0; i < 6; i++) {
    await ingest({
      timestamp: new Date().toISOString(),
      source,
      eventType: 'authentication',
      outcome: 'failure',
      user: VICTIM_USER,
      sourceIp: ATTACKER_IP,
      host: VICTIM_HOST,
      message: `Failed password for ${VICTIM_USER} from ${ATTACKER_IP}`
    });
  }

  const token = await login();
  const bruteForce = await waitForAlert(token, runStartedAt, (a) => a.title.includes('Brute-Force'), 'brute-force');
  record('Brute-force alert created', Boolean(bruteForce), bruteForce ? bruteForce.id : 'no matching alert found');

  // 2. Successful login from the same IP
  console.log('\nStep 2: successful login from the same source...');
  await ingest({
    timestamp: new Date().toISOString(),
    source,
    eventType: 'authentication',
    outcome: 'success',
    user: VICTIM_USER,
    sourceIp: ATTACKER_IP,
    host: VICTIM_HOST,
    message: `Successful login for ${VICTIM_USER} from ${ATTACKER_IP}`
  });
  const successAfterFailures = await waitForAlert(token, runStartedAt, (a) => a.title.includes('Successful Login After Repeated Failures'), 'success-after-failures');
  record('Correlated success-after-failures alert created', Boolean(successAfterFailures), successAfterFailures ? successAfterFailures.id : 'no matching alert found');

  // 3. Privileged-group membership change
  console.log('\nStep 3: privileged-group membership change...');
  await ingest({
    timestamp: new Date().toISOString(),
    source,
    eventType: 'iam',
    action: 'added-to-privileged-group',
    outcome: 'success',
    user: VICTIM_USER,
    host: VICTIM_HOST,
    message: `${VICTIM_USER} was added to the local Administrators group`
  });
  const privEscalation = await waitForAlert(token, runStartedAt, (a) => a.title.includes('Privileged Group'), 'priv-escalation');
  record('Privilege-escalation alert created', Boolean(privEscalation), privEscalation ? privEscalation.id : 'no matching alert found');

  // 4. Suspicious PowerShell event
  console.log('\nStep 4: suspicious encoded PowerShell...');
  await ingest({
    timestamp: new Date().toISOString(),
    source,
    eventType: 'process',
    outcome: 'success',
    user: VICTIM_USER,
    host: VICTIM_HOST,
    processName: 'powershell.exe',
    message: 'powershell.exe -EncodedCommand JABhAGIAYwA= -NoProfile'
  });
  const powershellAlert = await waitForAlert(token, runStartedAt, (a) => a.title.includes('PowerShell'), 'powershell');
  record('Suspicious PowerShell alert created', Boolean(powershellAlert), powershellAlert ? powershellAlert.id : 'no matching alert found');

  // 5. Outbound connection to a locally flagged IP
  console.log('\nStep 5: outbound connection to a flagged destination...');
  await ingest({
    timestamp: new Date().toISOString(),
    source,
    eventType: 'network',
    outcome: 'success',
    host: VICTIM_HOST,
    destinationIp: '203.0.113.100', // matches the sample malicious-ips.json entry
    message: `Outbound connection from ${VICTIM_HOST} to 203.0.113.100`
  });
  const outboundAlert = await waitForAlert(
    token,
    runStartedAt,
    (a) => a.title.includes('Malicious IP') || a.title.includes('Outbound') || a.title.includes('PowerShell Then Outbound'),
    'outbound'
  );
  record('Outbound/known-malicious-IP alert created', Boolean(outboundAlert), outboundAlert ? outboundAlert.id : 'no matching alert found');

  // Multi-stage incident
  console.log('\nCreating a multi-stage incident linking every alert found above...');
  const linkedAlertIds = [bruteForce, successAfterFailures, privEscalation, powershellAlert, outboundAlert]
    .filter((a): a is AlertSummary => a !== null)
    .map((a) => a.id);

  if (linkedAlertIds.length > 0) {
    const incident = await apiV2<{ id: string }>('/api/v2/incidents', token, {
      method: 'POST',
      body: JSON.stringify({
        title: `Credential Compromise Scenario — ${VICTIM_USER}@${VICTIM_HOST} (${runId})`,
        priority: 'critical',
        alertIds: linkedAlertIds
      })
    });
    record('Multi-stage incident created', true, incident.id);

    const report = await apiV2<{ id: string }>(`/api/v2/incidents/${incident.id}/report`, token, { method: 'POST' });
    record('Downloadable incident report generated', true, `report id ${report.id} — GET /api/v2/reports/${report.id}/download`);
  } else {
    record('Multi-stage incident created', false, 'no alerts to link');
  }

  console.log('\n--- Summary ---');
  const passed = results.filter((r) => r.passed).length;
  console.log(`${passed}/${results.length} checks passed.`);
  if (passed < results.length) {
    console.log('Some expected detections did not fire — see the ✗ lines above.');
    process.exit(1);
  }
  console.log('Credential Compromise Scenario completed successfully.');
}

main().catch((error) => {
  console.error('Demo failed:', error);
  process.exit(1);
});
