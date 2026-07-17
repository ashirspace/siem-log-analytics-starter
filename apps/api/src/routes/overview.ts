import type express from 'express';
import { schema, type Database } from '@siem/database';
import { and, count, desc, eq, gte, inArray, notInArray, sql } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';

export interface OverviewRoutesConfig {
  db: Database;
  accessSecret: string;
}

/**
 * A single aggregate endpoint backing the SOC Overview dashboard page — every number here is
 * computed from real Postgres data at request time (spec §21: "Do not hard-code dashboard
 * numbers"), not a static mock.
 */
export function registerOverviewRoutes(app: express.Express, config: OverviewRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);

  app.get('/api/v2/overview', auth, requirePermission('events:read'), async (req, res, next) => {
    try {
      const tenantId = req.user!.tenantId;
      const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
      const openStatuses = ['open', 'acknowledged', 'investigating', 'contained', 'reopened'] as const;
      const closedIncidentStatuses = ['resolved', 'closed'] as const;

      const [
        [totalEventsRow],
        [eventsLastHourRow],
        [openAlertsRow],
        [criticalAlertsRow],
        [activeIncidentsRow],
        severityRows,
        topRuleRows,
        recentCritical,
        sources
      ] = await Promise.all([
        config.db.select({ value: count() }).from(schema.events).where(eq(schema.events.tenantId, tenantId)),
        config.db
          .select({ value: count() })
          .from(schema.events)
          .where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, oneHourAgo))),
        config.db
          .select({ value: count() })
          .from(schema.alerts)
          .where(and(eq(schema.alerts.tenantId, tenantId), inArray(schema.alerts.status, [...openStatuses]))),
        config.db
          .select({ value: count() })
          .from(schema.alerts)
          .where(
            and(
              eq(schema.alerts.tenantId, tenantId),
              eq(schema.alerts.severity, 'critical'),
              inArray(schema.alerts.status, [...openStatuses])
            )
          ),
        config.db
          .select({ value: count() })
          .from(schema.incidents)
          .where(and(eq(schema.incidents.tenantId, tenantId), notInArray(schema.incidents.status, [...closedIncidentStatuses]))),
        config.db
          .select({ severity: schema.alerts.severity, value: count() })
          .from(schema.alerts)
          .where(eq(schema.alerts.tenantId, tenantId))
          .groupBy(schema.alerts.severity),
        config.db
          .select({ ruleKey: schema.rules.ruleKey, name: schema.rules.name, value: count() })
          .from(schema.alerts)
          .innerJoin(schema.rules, eq(schema.alerts.ruleId, schema.rules.id))
          .where(eq(schema.alerts.tenantId, tenantId))
          .groupBy(schema.rules.ruleKey, schema.rules.name)
          .orderBy(desc(sql`count(*)`))
          .limit(5),
        config.db
          .select()
          .from(schema.alerts)
          .where(and(eq(schema.alerts.tenantId, tenantId), eq(schema.alerts.severity, 'critical')))
          .orderBy(desc(schema.alerts.createdAt))
          .limit(5),
        config.db.select().from(schema.sources).where(eq(schema.sources.tenantId, tenantId))
      ]);

      const now = Date.now();
      const sourceHealth = sources.map((source) => ({
        ...source,
        silent: source.lastEventAt ? now - source.lastEventAt.getTime() > source.silenceThresholdMinutes * 60 * 1000 : true
      }));

      res.json({
        totalEvents: totalEventsRow?.value ?? 0,
        eventsPerSecondLastHour: Math.round(((eventsLastHourRow?.value ?? 0) / 3600) * 1000) / 1000,
        openAlerts: openAlertsRow?.value ?? 0,
        criticalAlerts: criticalAlertsRow?.value ?? 0,
        activeIncidents: activeIncidentsRow?.value ?? 0,
        alertsBySeverity: severityRows,
        topRules: topRuleRows,
        recentCriticalAlerts: recentCritical,
        sourceHealth,
        generatedAt: new Date().toISOString()
      });
    } catch (error) {
      next(error);
    }
  });
}
