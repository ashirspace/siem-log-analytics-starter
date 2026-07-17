import type express from 'express';
import { schema, type Database } from '@siem/database';
import { eq } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';

export interface SourceRoutesConfig {
  db: Database;
  accessSecret: string;
}

/** Read-only sources/collectors health view (spec §21 "Sources and Collectors" page). Sources
 * are created/refreshed automatically by the worker's touchSource() on ingestion; there is no
 * admin CRUD for them yet. */
export function registerSourceRoutes(app: express.Express, config: SourceRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);

  app.get('/api/v2/sources', auth, requirePermission('events:read'), async (req, res, next) => {
    try {
      const rows = await config.db.select().from(schema.sources).where(eq(schema.sources.tenantId, req.user!.tenantId));
      const now = Date.now();
      const withHealth = rows.map((source) => ({
        ...source,
        silent: source.lastEventAt ? now - source.lastEventAt.getTime() > source.silenceThresholdMinutes * 60 * 1000 : true
      }));
      res.json(withHealth);
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/v2/collectors', auth, requirePermission('events:read'), async (req, res, next) => {
    try {
      const rows = await config.db.select().from(schema.collectors).where(eq(schema.collectors.tenantId, req.user!.tenantId));
      res.json(rows);
    } catch (error) {
      next(error);
    }
  });
}
