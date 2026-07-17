import 'dotenv/config';
import http from 'node:http';
import { loadConfig } from '@siem/config';
import { createLogger } from '@siem/logger';
import { NatsBroker, subjects } from '@siem/broker';
import { getDb } from '@siem/database';
import { FilesystemArchiveProvider } from '@siem/archive';
import { sql } from 'drizzle-orm';
import { createPipelineHandler } from './pipeline/consumer.js';

const config = loadConfig();
const logger = createLogger({ service: 'siem-worker' });

/**
 * WORKER_MODE lets one codebase run as a single `pipeline` process (the `lite` profile
 * default) or be split into dedicated containers under the `scale` profile without any code
 * fork — spec §5: "The apps/worker application must support process modes."
 * parser/enrichment/detection/report modes are implemented in Phase 2-3; pipeline mode already
 * runs all of them in-process so `lite` is fully functional on its own.
 */
type WorkerMode = 'pipeline' | 'parser' | 'enrichment' | 'detection' | 'report';

const mode = (process.env.WORKER_MODE as WorkerMode) ?? 'pipeline';

const db = getDb();
const broker = new NatsBroker({ url: config.NATS_URL, user: config.NATS_USER, password: config.NATS_PASSWORD, logger });
const subjectNames = subjects(config.NATS_STREAM_PREFIX);

let ready = false;

async function connectWithRetry(maxAttempts = 10, delayMs = 2000): Promise<void> {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await broker.connect();
      return;
    } catch (error) {
      logger.warn({ err: error, attempt, maxAttempts }, 'NATS connection attempt failed, retrying');
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  throw new Error('Could not connect to NATS after retries');
}

async function main(): Promise<void> {
  logger.info({ mode }, 'Starting SIEM worker');
  await connectWithRetry();
  await db.execute(sql`select 1`);
  logger.info({ subjects: subjectNames }, 'Worker connected to Postgres and NATS JetStream');

  if (mode === 'pipeline') {
    const archive = new FilesystemArchiveProvider(config.ARCHIVE_PATH);
    await broker.ensureStream(`${config.NATS_STREAM_PREFIX}_logs`, [
      subjectNames.logsRaw,
      subjectNames.logsNormalized,
      subjectNames.logsEnriched,
      subjectNames.logsDeadLetter
    ]);
    const handler = createPipelineHandler({ broker, archive, streamPrefix: config.NATS_STREAM_PREFIX, logger });
    await broker.subscribeDurable(`${config.NATS_STREAM_PREFIX}_logs`, 'pipeline-worker', subjectNames.logsRaw, handler, {
      maxDeliver: 5
    });
    logger.info('Pipeline consumer subscribed to siem.logs.raw');
  }

  ready = true;

  const healthServer = http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(ready ? 200 : 503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ready, mode }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  healthServer.listen(9100, () => logger.info('Worker health endpoint listening on :9100/health'));

  process.on('SIGTERM', async () => {
    logger.info('SIGTERM received, shutting down worker');
    await broker.close();
    healthServer.close(() => process.exit(0));
  });
}

main().catch((error) => {
  logger.error({ err: error }, 'Fatal worker startup error');
  process.exit(1);
});
