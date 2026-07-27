import type express from 'express';
import { schema, type Database } from '@siem/database';
import { desc, eq } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';

export interface AuditRoutesConfig {
  db: Database;
  accessSecret: string;
}

/** Read-only audit-trail view (spec §21 "Audit Trail" page). */
export function registerAuditRoutes(app: express.Express, config: AuditRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);

  app.get('/api/v2/audit', auth, requirePermission('audit:read'), async (req, res, next) => {
    try {
      const limit = Math.min(Number(req.query.limit ?? 200), 1000);
      const rows = await config.db
        .select()
        .from(schema.auditLog)
        .where(eq(schema.auditLog.tenantId, req.user!.tenantId))
        .orderBy(desc(schema.auditLog.createdAt))
        .limit(limit);
      res.json(rows);
    } catch (error) {
      next(error);
    }
  });
}
