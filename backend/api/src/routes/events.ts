import type express from 'express';
import { and, desc, eq, like, or } from 'drizzle-orm';
import { schema, type Database } from '@siem/database';
import { z } from 'zod';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { eventRowToLegacyLogEvent } from '../lib/dashboard-mappers.js';

export interface EventRoutesConfig {
  db: Database;
  accessSecret: string;
}

const eventQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(1000).default(300),
  severity: z.enum(['all', 'informational', 'low', 'medium', 'high', 'critical']).default('all'),
  search: z.string().trim().max(255).default('')
});

/**
 * Tenant-scoped event search for the dashboard. The legacy LogEvent response shape is kept
 * temporarily so the Live Logs UI can move to authenticated access without duplicating the
 * canonical-to-display mapping.
 */
export function registerEventRoutes(app: express.Express, config: EventRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);

  app.get('/api/v2/events', auth, requirePermission('events:read'), async (req, res, next) => {
    try {
      const { limit, severity, search } = eventQuerySchema.parse(req.query);
      const conditions = [eq(schema.events.tenantId, req.user!.tenantId)];
      if (severity !== 'all') conditions.push(eq(schema.events.severity, severity));
      if (search) {
        const term = `%${search}%`;
        conditions.push(
          or(
            like(schema.events.message, term),
            like(schema.events.source, term),
            like(schema.events.hostName, term),
            like(schema.events.sourceIp, term),
            like(schema.events.userName, term)
          )!
        );
      }

      const rows = await config.db
        .select()
        .from(schema.events)
        .where(and(...conditions))
        .orderBy(desc(schema.events.timestamp))
        .limit(limit);

      res.json(rows.map(eventRowToLegacyLogEvent));
    } catch (error) {
      next(error);
    }
  });
}
