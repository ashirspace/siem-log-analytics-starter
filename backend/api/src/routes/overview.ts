import type express from 'express';
import { schema, type Database } from '@siem/database';
import { loadConfig } from '@siem/config';
import { and, count, desc, eq, gte, inArray, sql } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';

export interface OverviewRoutesConfig {
  db: Database;
  accessSecret: string;
}

/**
 * A single aggregate endpoint backing the SOC Overview dashboard page — every number here is
 * computed from real MySQL data at request time (spec §21: "Do not hard-code dashboard
 * numbers"), not a static mock.
 */
export function registerOverviewRoutes(app: express.Express, config: OverviewRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);

  app.get('/api/v2/overview', auth, requirePermission('events:read'), async (req, res, next) => {
    try {
      const tenantId = req.user!.tenantId;
      const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000);
      const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);
      const openStatuses = ['open', 'acknowledged', 'investigating', 'contained', 'reopened'] as const;
      const runtime = loadConfig();

      const [
        [totalEventsRow],
        [eventsLastHourRow],
        [openAlertsRow],
        [criticalAlertsRow],
        [eventsLastDayRow],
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
          .from(schema.events)
          .where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, oneDayAgo))),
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
        health: !source.enabled
          ? 'disabled'
          : !source.lastSeenAt || now - source.lastSeenAt.getTime() >= runtime.SOURCE_DISCONNECTED_AFTER_SECONDS * 1000
            ? 'disconnected'
            : now - source.lastSeenAt.getTime() >= runtime.SOURCE_DELAYED_AFTER_SECONDS * 1000
              ? 'delayed'
              : 'healthy',
        silent: !source.lastSeenAt || now - source.lastSeenAt.getTime() >= runtime.SOURCE_DELAYED_AFTER_SECONDS * 1000
      }));
      const connectedSources = sourceHealth.filter((source) => source.health === 'healthy').length;
      const disconnectedSources = sourceHealth.filter((source) => source.health === 'disconnected').length;

      res.json({
        totalEvents: totalEventsRow?.value ?? 0,
        eventsLastHour: eventsLastHourRow?.value ?? 0,
        eventsLast24Hours: eventsLastDayRow?.value ?? 0,
        logsPerMinute: Math.round(((eventsLastHourRow?.value ?? 0) / 60) * 10) / 10,
        eventsPerSecondLastHour: Math.round(((eventsLastHourRow?.value ?? 0) / 3600) * 1000) / 1000,
        openAlerts: openAlertsRow?.value ?? 0,
        criticalAlerts: criticalAlertsRow?.value ?? 0,
        connectedSources,
        disconnectedSources,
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
