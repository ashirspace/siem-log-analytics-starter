import 'dotenv/config';
import http from 'node:http';
import { randomUUID } from 'node:crypto';
import { loadConfig } from '@siem/config';
import { createLogger } from '@siem/logger';
import mysql, { type Pool, type RowDataPacket } from 'mysql2/promise';

const config = loadConfig();
const logger = createLogger({ service: 'siem-retention' });
const once = process.argv.includes('--once');
const dryRun = process.argv.includes('--dry-run');
let lastRun: { status: 'healthy' | 'failed' | 'never'; completedAt?: string; error?: string } = { status: 'never' };

interface PartitionRow extends RowDataPacket {
  PARTITION_NAME: string;
  PARTITION_DESCRIPTION: string;
  TABLE_ROWS: number;
}

function floorHour(date: Date): Date {
  const result = new Date(date);
  result.setUTCMinutes(0, 0, 0);
  return result;
}

function addHours(date: Date, hours: number): Date {
  return new Date(date.getTime() + hours * 3_600_000);
}

function mysqlDate(date: Date): string {
  return date.toISOString().slice(0, 23).replace('T', ' ');
}

function partitionName(boundary: Date): string {
  return `p_${boundary.toISOString().slice(0, 13).replace(/[-T]/g, '')}`;
}

async function listPartitions(pool: Pool): Promise<PartitionRow[]> {
  const [rows] = await pool.query<PartitionRow[]>(
    `SELECT PARTITION_NAME, PARTITION_DESCRIPTION, COALESCE(TABLE_ROWS, 0) AS TABLE_ROWS
       FROM information_schema.PARTITIONS
      WHERE TABLE_SCHEMA = DATABASE()
        AND TABLE_NAME = 'events_hot'
        AND PARTITION_NAME IS NOT NULL
      ORDER BY PARTITION_ORDINAL_POSITION`
  );
  return rows;
}

function parseBoundary(description: string): Date | null {
  if (!description || description.toUpperCase() === 'MAXVALUE') return null;
  const normalized = description.replace(/^'|'$/g, '');
  const parsed = new Date(`${normalized.replace(' ', 'T')}Z`);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

async function ensureFuturePartitions(pool: Pool, rows: PartitionRow[], isDryRun: boolean): Promise<string[]> {
  const finite = rows.map((row) => parseBoundary(row.PARTITION_DESCRIPTION)).filter((value): value is Date => Boolean(value));
  const latestBoundary = finite.sort((a, b) => b.getTime() - a.getTime())[0];
  const firstRun = !latestBoundary;
  const start = latestBoundary ?? floorHour(addHours(new Date(), -(config.EVENT_RETENTION_HOURS + 6)));
  const target = floorHour(addHours(new Date(), 24));
  const definitions: string[] = [];
  if (firstRun) {
    definitions.push(`PARTITION p_bootstrap VALUES LESS THAN ('${mysqlDate(start)}')`);
  }
  for (let boundary = addHours(start, 1); boundary <= target; boundary = addHours(boundary, 1)) {
    definitions.push(`PARTITION ${partitionName(boundary)} VALUES LESS THAN ('${mysqlDate(boundary)}')`);
  }
  if (definitions.length === 0) return [];
  definitions.push('PARTITION p_future VALUES LESS THAN (MAXVALUE)');
  if (!isDryRun) {
    await pool.query(`ALTER TABLE events_hot REORGANIZE PARTITION p_future INTO (${definitions.join(', ')})`);
  }
  return definitions
    .map((definition) => definition.split(' ')[1])
    .filter((name): name is string => Boolean(name) && name !== 'p_future');
}

async function runRetention(pool: Pool, isDryRun: boolean): Promise<void> {
  const startedAt = new Date();
  const cutoffAt = addHours(startedAt, -config.EVENT_RETENTION_HOURS);
  let dropped: string[] = [];
  let estimatedRowsRemoved = 0;
  try {
    const before = await listPartitions(pool);
    const created = await ensureFuturePartitions(pool, before, isDryRun);
    const current = isDryRun ? before : await listPartitions(pool);
    const expired = current.filter((row) => {
      if (row.PARTITION_NAME === 'p_future') return false;
      if (row.PARTITION_NAME === 'p_bootstrap') return true;
      const boundary = parseBoundary(row.PARTITION_DESCRIPTION);
      return Boolean(boundary && boundary <= cutoffAt);
    });
    dropped = expired.map((row) => row.PARTITION_NAME);
    estimatedRowsRemoved = expired.reduce((sum, row) => sum + Number(row.TABLE_ROWS), 0);
    if (!isDryRun && dropped.length > 0) {
      const safeNames = dropped.filter((name) => /^p_[a-zA-Z0-9_]+$/.test(name));
      await pool.query(`ALTER TABLE events_hot DROP PARTITION ${safeNames.join(', ')}`);
    }
    if (!isDryRun) {
      await pool.query('DELETE FROM event_dedup WHERE expires_at < UTC_TIMESTAMP(3) LIMIT 100000');
      await pool.query(
        'DELETE FROM dead_letter_events WHERE COALESCE(expires_at, DATE_ADD(created_at, INTERVAL ? DAY)) < UTC_TIMESTAMP(3) LIMIT 10000',
        [config.DEAD_LETTER_RETENTION_DAYS]
      );
      await pool.query(
        `DELETE FROM automation_outbox
          WHERE status IN ('delivered', 'failed')
            AND updated_at < DATE_SUB(UTC_TIMESTAMP(3), INTERVAL ? DAY)
          LIMIT 10000`,
        [config.OUTBOX_HISTORY_RETENTION_DAYS]
      );
    }
    const completedAt = new Date();
    await pool.query(
      `INSERT INTO retention_history
       (id, status, dry_run, cutoff_at, partitions_dropped, estimated_rows_removed, started_at, completed_at)
       VALUES (?, 'healthy', ?, ?, ?, ?, ?, ?)`,
      [randomUUID(), String(isDryRun), cutoffAt, JSON.stringify(dropped), estimatedRowsRemoved, startedAt, completedAt]
    );
    lastRun = { status: 'healthy', completedAt: completedAt.toISOString() };
    logger.info({ dryRun: isDryRun, created, dropped, estimatedRowsRemoved, cutoffAt }, 'Retention run complete');
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown retention error';
    const completedAt = new Date();
    await pool.query(
      `INSERT INTO retention_history
       (id, status, dry_run, cutoff_at, partitions_dropped, estimated_rows_removed, error, started_at, completed_at)
       VALUES (?, 'failed', ?, ?, ?, ?, ?, ?, ?)`,
      [randomUUID(), String(isDryRun), cutoffAt, JSON.stringify(dropped), estimatedRowsRemoved, message, startedAt, completedAt]
    ).catch(() => undefined);
    await pool.query(
      `INSERT INTO automation_outbox
       (id, alert_id, event_type, payload, status, attempt_count, next_attempt_at, created_at, updated_at)
       VALUES (?, NULL, 'system.retention.failed', ?, 'pending', 0, UTC_TIMESTAMP(3), UTC_TIMESTAMP(3), UTC_TIMESTAMP(3))`,
      [randomUUID(), JSON.stringify({ error: message, occurredAt: completedAt.toISOString() })]
    ).catch(() => undefined);
    lastRun = { status: 'failed', completedAt: completedAt.toISOString(), error: message };
    throw error;
  }
}

async function main(): Promise<void> {
  const pool = mysql.createPool({ uri: config.DATABASE_URL, connectionLimit: 2, timezone: 'Z' });
  if (once) {
    await runRetention(pool, dryRun);
    await pool.end();
    return;
  }

  const healthServer = http.createServer((_req, res) => {
    const healthy = lastRun.status !== 'failed';
    res.writeHead(healthy ? 200 : 503, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ service: 'retention', ...lastRun }));
  });
  healthServer.listen(9200, () => logger.info('Retention health endpoint listening on :9200'));

  const run = () => runRetention(pool, false).catch((error) => logger.error({ err: error }, 'Retention run failed'));
  await run();
  setInterval(run, config.RETENTION_INTERVAL_SECONDS * 1000).unref();
}

main().catch((error) => {
  logger.error({ err: error }, 'Retention service failed');
  process.exitCode = 1;
});
