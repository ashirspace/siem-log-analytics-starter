import type { BrokerProvider } from '@siem/broker';
import type { Database } from '@siem/database';
import { sql } from 'drizzle-orm';
import type express from 'express';

export interface HealthDeps {
  db: Database;
  broker: BrokerProvider;
}

/**
 * `/api/system/health` is a liveness check (process up, does not touch dependencies).
 * `/api/system/readiness` actually queries Postgres and checks the NATS connection, so an
 * orchestrator/Compose healthcheck can tell "process running" apart from "can actually serve
 * ingestion" — the previous demo API only ever reported in-memory array lengths.
 */
export function registerHealthRoutes(app: express.Express, deps: HealthDeps): void {
  app.get('/api/system/health', (_req, res) => {
    res.json({ status: 'ok', service: 'siem-api', now: new Date().toISOString() });
  });

  app.get('/api/system/readiness', async (_req, res) => {
    const checks: Record<string, 'ok' | 'error'> = {};
    let ready = true;

    try {
      await deps.db.execute(sql`select 1`);
      checks.postgres = 'ok';
    } catch {
      checks.postgres = 'error';
      ready = false;
    }

    checks.nats = (await deps.broker.isHealthy()) ? 'ok' : 'error';
    if (checks.nats === 'error') ready = false;

    res.status(ready ? 200 : 503).json({ ready, checks, now: new Date().toISOString() });
  });
}
