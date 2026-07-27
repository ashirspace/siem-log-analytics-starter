import { createReadStream } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { createInterface } from 'node:readline';

interface Result {
  sent: number;
  accepted: number;
  malformed: number;
  durationMs: number;
  status: number;
  error?: string;
}

interface PlatformSnapshot {
  queueBacklog: number | null;
  totalEvents: number | null;
  alerts: number | null;
}

function required(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}

function positiveInt(name: string, fallback: number): number {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`);
  return value;
}

function percentile(values: number[], percentileValue: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.ceil((percentileValue / 100) * sorted.length) - 1);
  return sorted[Math.max(0, index)] ?? 0;
}

async function main(): Promise<void> {
const inputPath = process.argv[2];
if (!inputPath) {
  throw new Error('Usage: npm run load-test:ingest -- /absolute/path/to/sanitized-production-shaped.ndjson');
}

const endpoint = new URL(required('SIEM_LOADTEST_URL'));
if (endpoint.protocol !== 'https:' && process.env.ALLOW_INSECURE_LOADTEST !== 'true') {
  throw new Error('SIEM_LOADTEST_URL must use HTTPS (set ALLOW_INSECURE_LOADTEST=true only for local testing)');
}

const apiKey = required('SIEM_SOURCE_API_KEY');
const concurrency = positiveInt('LOADTEST_CONCURRENCY', 8);
const recordsPerRequest = positiveInt('LOADTEST_RECORDS_PER_REQUEST', 500);
const timeoutMs = positiveInt('LOADTEST_REQUEST_TIMEOUT_MS', 60_000);
const minimumRecords = positiveInt('LOADTEST_MINIMUM_RECORDS', 10_000);
const drainTimeoutMs = positiveInt('LOADTEST_DRAIN_TIMEOUT_MS', 120_000);
const adminToken = process.env.SIEM_ADMIN_TOKEN?.trim();

const results: Result[] = [];
const inFlight = new Set<Promise<void>>();
let batch: string[] = [];
let inputRecords = 0;

async function send(lines: string[]): Promise<void> {
  const startedAt = performance.now();
  const body = gzipSync(Buffer.from(`${lines.join('\n')}\n`));
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-ndjson',
        'content-encoding': 'gzip',
        'x-api-key': apiKey
      },
      body,
      signal: AbortSignal.timeout(timeoutMs)
    });
    const responseBody = await response.text();
    let accepted = 0;
    let malformed = 0;
    try {
      const parsed = JSON.parse(responseBody) as { accepted?: number; malformedRoutedToDeadLetter?: number };
      accepted = Number(parsed.accepted ?? 0);
      malformed = Number(parsed.malformedRoutedToDeadLetter ?? 0);
    } catch {
      // Preserve the status and bounded response text below without exposing request secrets.
    }
    results.push({
      sent: lines.length,
      accepted,
      malformed,
      durationMs: performance.now() - startedAt,
      status: response.status,
      ...(!response.ok ? { error: responseBody.slice(0, 500) } : {})
    });
  } catch (error) {
    results.push({
      sent: lines.length,
      accepted: 0,
      malformed: 0,
      durationMs: performance.now() - startedAt,
      status: 0,
      error: error instanceof Error ? error.message : String(error)
    });
  }
}

async function schedule(lines: string[]): Promise<void> {
  const task = send(lines).finally(() => inFlight.delete(task));
  inFlight.add(task);
  if (inFlight.size >= concurrency) await Promise.race(inFlight);
}

async function platformSnapshot(): Promise<PlatformSnapshot> {
  const healthUrl = new URL('/health/dependencies', endpoint);
  const healthResponse = await fetch(healthUrl, { signal: AbortSignal.timeout(timeoutMs) });
  const health = healthResponse.ok
    ? await healthResponse.json() as { nats?: { pendingMessages?: number | null } }
    : {};
  if (!adminToken) {
    return { queueBacklog: health.nats?.pendingMessages ?? null, totalEvents: null, alerts: null };
  }
  const overviewUrl = new URL('/api/v2/overview', endpoint);
  const overviewResponse = await fetch(overviewUrl, {
    headers: { authorization: `Bearer ${adminToken}` },
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!overviewResponse.ok) {
    throw new Error(`Load-test stats request failed (${overviewResponse.status}); refresh SIEM_ADMIN_TOKEN`);
  }
  const overview = await overviewResponse.json() as { totalEvents?: number; openAlerts?: number };
  return {
    queueBacklog: health.nats?.pendingMessages ?? null,
    totalEvents: Number(overview.totalEvents ?? 0),
    alerts: Number(overview.openAlerts ?? 0)
  };
}

const beforeSnapshot = await platformSnapshot();
const testStartedAt = performance.now();
const reader = createInterface({ input: createReadStream(inputPath), crlfDelay: Infinity });
for await (const line of reader) {
  if (!line.trim()) continue;
  JSON.parse(line);
  inputRecords += 1;
  batch.push(line);
  if (batch.length >= recordsPerRequest) {
    const ready = batch;
    batch = [];
    await schedule(ready);
  }
}
if (batch.length > 0) await schedule(batch);
await Promise.all(inFlight);

if (inputRecords < minimumRecords) {
  throw new Error(`Load smoke test requires at least ${minimumRecords} records; input contained ${inputRecords}`);
}

let afterSnapshot = await platformSnapshot();
const drainStartedAt = Date.now();
while (
  afterSnapshot.queueBacklog !== null
  && afterSnapshot.queueBacklog > (beforeSnapshot.queueBacklog ?? 0)
  && Date.now() - drainStartedAt < drainTimeoutMs
) {
  await new Promise((resolve) => setTimeout(resolve, 1000));
  afterSnapshot = await platformSnapshot();
}

const totalDurationSeconds = (performance.now() - testStartedAt) / 1000;
const accepted = results.reduce((sum, result) => sum + result.accepted, 0);
const malformed = results.reduce((sum, result) => sum + result.malformed, 0);
const rejectedEvents = inputRecords - accepted;
const storedEventDelta = beforeSnapshot.totalEvents === null || afterSnapshot.totalEvents === null
  ? null
  : afterSnapshot.totalEvents - beforeSnapshot.totalEvents;
const duplicateEvents = storedEventDelta === null ? null : Math.max(0, accepted - malformed - storedEventDelta);
const alertsCreated = beforeSnapshot.alerts === null || afterSnapshot.alerts === null
  ? null
  : afterSnapshot.alerts - beforeSnapshot.alerts;
const failedRequests = results.filter((result) => result.status < 200 || result.status >= 300);
const rateLimitedRequests = results.filter((result) => result.status === 429);
const latencies = results.map((result) => result.durationMs);

console.log(JSON.stringify({
  inputPath,
  inputRecords,
  requests: results.length,
  accepted,
  rejectedEvents,
  duplicateEvents,
  malformedRoutedToDeadLetter: malformed,
  failedRequests: failedRequests.length,
  rateLimitedRequests: rateLimitedRequests.length,
  acceptancePercent: Number(((accepted / Math.max(inputRecords, 1)) * 100).toFixed(3)),
  elapsedSeconds: Number(totalDurationSeconds.toFixed(3)),
  averageEventsPerSecond: Number((accepted / Math.max(totalDurationSeconds, 0.001)).toFixed(2)),
  acceptedEventsPerSecond: Number((accepted / Math.max(totalDurationSeconds, 0.001)).toFixed(2)),
  alertsCreated,
  queueBacklog: {
    before: beforeSnapshot.queueBacklog,
    after: afterSnapshot.queueBacklog,
    drainWaitMs: Date.now() - drainStartedAt
  },
  mysqlRowCounts: {
    before: beforeSnapshot.totalEvents,
    after: afterSnapshot.totalEvents,
    delta: storedEventDelta
  },
  requestLatencyMs: {
    p50: Number(percentile(latencies, 50).toFixed(2)),
    p95: Number(percentile(latencies, 95).toFixed(2)),
    p99: Number(percentile(latencies, 99).toFixed(2))
  },
  failures: failedRequests.slice(0, 10).map((result) => ({ status: result.status, error: result.error }))
}, null, 2));

if (failedRequests.length > 0 || accepted !== inputRecords) process.exitCode = 1;
}

void main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
