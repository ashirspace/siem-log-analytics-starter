import { statfs } from 'node:fs/promises';
import type { BrokerProvider } from '@siem/broker';
import { loadConfig } from '@siem/config';
import { schema, type Database } from '@siem/database';
import { count, desc, eq, isNotNull, sql } from 'drizzle-orm';
import type express from 'express';

export interface HealthDeps {
  db: Database;
  broker: BrokerProvider;
}

async function dependencySnapshot(deps: HealthDeps) {
  const config = loadConfig();
  const mysqlStarted = performance.now();
  let mysqlStatus: 'healthy' | 'failed' = 'healthy';
  try {
    await deps.db.execute(sql`select 1`);
  } catch {
    mysqlStatus = 'failed';
  }
  const mysqlLatencyMs = Math.round(performance.now() - mysqlStarted);
  const brokerHealthy = await deps.broker.isHealthy();

  const [lastProcessed, lastDelivery, lastRetention, outboxRows, dlqRows, brokerBacklog] = await Promise.all([
    deps.db
      .select({ processedAt: schema.events.detectionCompletedAt })
      .from(schema.events)
      .where(isNotNull(schema.events.detectionCompletedAt))
      .orderBy(desc(schema.events.detectionCompletedAt))
      .limit(1)
      .catch(() => []),
    deps.db
      .select({ deliveredAt: schema.automationOutbox.deliveredAt })
      .from(schema.automationOutbox)
      .where(eq(schema.automationOutbox.status, 'delivered'))
      .orderBy(desc(schema.automationOutbox.deliveredAt))
      .limit(1)
      .catch(() => []),
    deps.db.select().from(schema.retentionHistory).orderBy(desc(schema.retentionHistory.completedAt)).limit(1).catch(() => []),
    deps.db
      .select({ status: schema.automationOutbox.status, value: count() })
      .from(schema.automationOutbox)
      .groupBy(schema.automationOutbox.status)
      .catch(() => []),
    deps.db.select({ value: count() }).from(schema.deadLetterEvents).catch(() => []),
    deps.broker.getBacklog().catch(() => null)
  ]);
  let diskUsagePercent: number | null = null;
  try {
    const disk = await statfs('/');
    diskUsagePercent = Math.round((1 - Number(disk.bavail) / Number(disk.blocks)) * 100);
  } catch {
    // Disk metrics are best-effort inside restricted containers.
  }
  const pendingOutbox = outboxRows
    .filter((row) => ['pending', 'processing', 'retry'].includes(row.status))
    .reduce((sum, row) => sum + Number(row.value), 0);
  const failedOutbox = outboxRows.find((row) => row.status === 'failed')?.value ?? 0;
  const retention = lastRetention[0];
  const status = mysqlStatus === 'healthy' && brokerHealthy && retention?.status !== 'failed' ? 'healthy' : 'degraded';

  return {
    status,
    mysql: { status: mysqlStatus, latencyMs: mysqlLatencyMs },
    broker: { status: brokerHealthy ? 'healthy' : 'failed', pendingMessages: brokerBacklog },
    worker: {
      status: lastProcessed[0]?.processedAt ? 'healthy' : 'waiting',
      lastProcessedAt: lastProcessed[0]?.processedAt ?? null
    },
    n8n: {
      status: !config.N8N_ENABLED ? 'disabled' : Number(failedOutbox) > 0 ? 'degraded' : 'healthy',
      lastDeliveredAt: lastDelivery[0]?.deliveredAt ?? null,
      pending: pendingOutbox,
      failed: Number(failedOutbox)
    },
    retention: {
      status: retention?.status ?? 'waiting',
      lastSuccessfulRun: retention?.status === 'healthy' ? retention.completedAt : null,
      lastError: retention?.error ?? null
    },
    deadLetter: { count: Number(dlqRows[0]?.value ?? 0) },
    disk: { usagePercent: diskUsagePercent },
    checkedAt: new Date().toISOString()
  };
}

export function registerHealthRoutes(app: express.Express, deps: HealthDeps): void {
  const live = (_req: express.Request, res: express.Response) => {
    res.json({ status: 'healthy', service: 'siem-api', now: new Date().toISOString() });
  };
  app.get('/health/live', live);
  app.get('/api/system/health', live);

  const ready = async (_req: express.Request, res: express.Response) => {
    const snapshot = await dependencySnapshot(deps);
    const isReady = snapshot.mysql.status === 'healthy' && snapshot.broker.status === 'healthy';
    res.status(isReady ? 200 : 503).json({ ready: isReady, ...snapshot });
  };
  app.get('/health/ready', ready);
  app.get('/api/system/readiness', ready);
  app.get('/health/dependencies', async (_req, res) => res.json(await dependencySnapshot(deps)));

  app.get('/health/sources', async (_req, res, next) => {
    try {
      const config = loadConfig();
      const rows = await deps.db.select().from(schema.sources);
      const states = { healthy: 0, delayed: 0, disconnected: 0, disabled: 0 };
      for (const source of rows) {
        if (!source.enabled) {
          states.disabled += 1;
          continue;
        }
        if (!source.lastSeenAt) {
          states.disconnected += 1;
          continue;
        }
        const age = (Date.now() - source.lastSeenAt.getTime()) / 1000;
        if (age >= config.SOURCE_DISCONNECTED_AFTER_SECONDS) states.disconnected += 1;
        else if (age >= config.SOURCE_DELAYED_AFTER_SECONDS) states.delayed += 1;
        else states.healthy += 1;
      }
      res.json({ status: states.disconnected > 0 ? 'degraded' : 'healthy', states, total: rows.length });
    } catch (error) {
      next(error);
    }
  });
}
