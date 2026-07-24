import { createReadStream } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { createInterface } from 'node:readline';

interface Result {
  accepted: number;
  durationMs: number;
  status: number;
  error?: string;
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

const inputPath = process.argv[2];
if (!inputPath) {
  throw new Error('Usage: npm run load-test:ingest -- /absolute/path/to/sanitized-production-shaped.ndjson');
}

const endpoint = new URL(required('SENTINEL_FLOW_LOADTEST_URL'));
if (endpoint.protocol !== 'https:' && process.env.ALLOW_INSECURE_LOADTEST !== 'true') {
  throw new Error('SENTINEL_FLOW_LOADTEST_URL must use HTTPS (set ALLOW_INSECURE_LOADTEST=true only for local testing)');
}

const apiKey = required('SENTINEL_FLOW_API_KEY');
const source = required('SENTINEL_FLOW_SOURCE');
const sourceType = required('SENTINEL_FLOW_SOURCE_TYPE');
const collector = required('SENTINEL_FLOW_COLLECTOR');
const concurrency = positiveInt('LOADTEST_CONCURRENCY', 8);
const recordsPerRequest = positiveInt('LOADTEST_RECORDS_PER_REQUEST', 500);
const timeoutMs = positiveInt('LOADTEST_REQUEST_TIMEOUT_MS', 60_000);

const results: Result[] = [];
const inFlight = new Set<Promise<void>>();
let batch: string[] = [];

async function send(lines: string[]): Promise<void> {
  const startedAt = performance.now();
  const body = gzipSync(Buffer.from(`${lines.join('\n')}\n`));
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-ndjson',
        'content-encoding': 'gzip',
        'x-api-key': apiKey,
        'x-log-source': source,
        'x-log-source-type': sourceType,
        'x-log-integration': 'abp-live-capacity-validation',
        'x-log-collector': collector
      },
      body,
      signal: AbortSignal.timeout(timeoutMs)
    });
    const responseBody = await response.text();
    let accepted = 0;
    try {
      accepted = Number((JSON.parse(responseBody) as { accepted?: number }).accepted ?? 0);
    } catch {
      // Preserve the status and bounded response text below without exposing request secrets.
    }
    results.push({
      accepted,
      durationMs: performance.now() - startedAt,
      status: response.status,
      ...(!response.ok ? { error: responseBody.slice(0, 500) } : {})
    });
  } catch (error) {
    results.push({
      accepted: 0,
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

const testStartedAt = performance.now();
const reader = createInterface({ input: createReadStream(inputPath), crlfDelay: Infinity });
for await (const line of reader) {
  if (!line.trim()) continue;
  JSON.parse(line);
  batch.push(line);
  if (batch.length >= recordsPerRequest) {
    const ready = batch;
    batch = [];
    await schedule(ready);
  }
}
if (batch.length > 0) await schedule(batch);
await Promise.all(inFlight);

const totalDurationSeconds = (performance.now() - testStartedAt) / 1000;
const accepted = results.reduce((sum, result) => sum + result.accepted, 0);
const failedRequests = results.filter((result) => result.status < 200 || result.status >= 300);
const latencies = results.map((result) => result.durationMs);

console.log(JSON.stringify({
  inputPath,
  requests: results.length,
  accepted,
  failedRequests: failedRequests.length,
  elapsedSeconds: Number(totalDurationSeconds.toFixed(3)),
  acceptedEventsPerSecond: Number((accepted / Math.max(totalDurationSeconds, 0.001)).toFixed(2)),
  requestLatencyMs: {
    p50: Number(percentile(latencies, 50).toFixed(2)),
    p95: Number(percentile(latencies, 95).toFixed(2)),
    p99: Number(percentile(latencies, 99).toFixed(2))
  },
  failures: failedRequests.slice(0, 10).map((result) => ({ status: result.status, error: result.error }))
}, null, 2));

if (failedRequests.length > 0 || accepted === 0) process.exitCode = 1;
