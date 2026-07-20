import { schema, type Database } from '@siem/database';
import { and, desc, eq, gte, count, inArray, isNotNull, sql } from 'drizzle-orm';
import type { ReportSummary, Severity } from './types.js';

const openAlertStatuses = ['open', 'acknowledged', 'investigating', 'contained', 'reopened'] as const;
const canonicalToLegacySeverity: Record<string, Severity> = {
  informational: 'info',
  low: 'low',
  medium: 'medium',
  high: 'high',
  critical: 'critical'
};

/**
 * Replaces the old buildReport(events[], alerts[], hours) that summarized whatever happened to
 * still be in the in-memory arrays. Every number here is a real Postgres aggregate for the
 * requested window, scoped to tenantId, so this report reflects the durable pipeline's actual
 * data and survives an API restart — the thing the previous version could not do.
 */
export async function buildReportFromPostgres(db: Database, tenantId: string, windowHours = 24): Promise<ReportSummary> {
  const to = new Date();
  const from = new Date(to.getTime() - windowHours * 60 * 60 * 1000);

  const [
    [totalEventsRow],
    [totalAlertsRow],
    [openAlertsRow],
    [criticalAlertsRow],
    severityRows,
    topSourceRows,
    topSourceIpRows,
    topRuleRows
  ] = await Promise.all([
    db.select({ value: count() }).from(schema.events).where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, from))),
    db.select({ value: count() }).from(schema.alerts).where(and(eq(schema.alerts.tenantId, tenantId), gte(schema.alerts.createdAt, from))),
    db
      .select({ value: count() })
      .from(schema.alerts)
      .where(
        and(eq(schema.alerts.tenantId, tenantId), gte(schema.alerts.createdAt, from), inArray(schema.alerts.status, [...openAlertStatuses]))
      ),
    db
      .select({ value: count() })
      .from(schema.alerts)
      .where(and(eq(schema.alerts.tenantId, tenantId), gte(schema.alerts.createdAt, from), eq(schema.alerts.severity, 'critical'))),
    db
      .select({ severity: schema.events.severity, value: count() })
      .from(schema.events)
      .where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, from)))
      .groupBy(schema.events.severity),
    db
      .select({ name: schema.events.source, value: count() })
      .from(schema.events)
      .where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, from)))
      .groupBy(schema.events.source)
      .orderBy(desc(sql`count(*)`))
      .limit(5),
    db
      .select({ name: schema.events.sourceIp, value: count() })
      .from(schema.events)
      .where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, from), isNotNull(schema.events.sourceIp)))
      .groupBy(schema.events.sourceIp)
      .orderBy(desc(sql`count(*)`))
      .limit(5),
    db
      .select({ name: schema.rules.name, value: count() })
      .from(schema.alerts)
      .innerJoin(schema.rules, eq(schema.alerts.ruleId, schema.rules.id))
      .where(and(eq(schema.alerts.tenantId, tenantId), gte(schema.alerts.createdAt, from)))
      .groupBy(schema.rules.name)
      .orderBy(desc(sql`count(*)`))
      .limit(5)
  ]);

  const severityCounts: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const row of severityRows) {
    severityCounts[canonicalToLegacySeverity[row.severity] ?? 'info'] += row.value;
  }

  const totalEvents = totalEventsRow?.value ?? 0;
  const totalAlerts = totalAlertsRow?.value ?? 0;
  const openAlerts = openAlertsRow?.value ?? 0;
  const criticalAlerts = criticalAlertsRow?.value ?? 0;
  const topRules = topRuleRows.map((row) => ({ name: row.name, count: row.value }));

  const recommendations: string[] = [];
  if (criticalAlerts > 0) recommendations.push('Immediately triage critical alerts and isolate affected hosts before collecting volatile evidence.');
  if ((topRules[0]?.name ?? '').toUpperCase().includes('BRUTE')) {
    recommendations.push('Enable MFA, rate limiting, account lockout, and source-IP blocking for repeated authentication failures.');
  }
  if ((topRules[0]?.name ?? '').toUpperCase().includes('WEB')) {
    recommendations.push('Review WAF rules, patch exposed applications, and inspect the targeted route and source IP.');
  }
  if (severityCounts.high + severityCounts.critical > Math.max(10, totalEvents * 0.15)) {
    recommendations.push('Investigate the elevated high-severity event ratio and validate service health and parsing quality.');
  }
  if (recommendations.length === 0) recommendations.push('No major pattern was detected; continue monitoring, tune noisy rules, and validate log-source coverage.');

  const eventWord = totalEvents === 1 ? 'event' : 'events';
  const alertWord = totalAlerts === 1 ? 'alert' : 'alerts';
  const criticalWord = criticalAlerts === 1 ? 'critical alert' : 'critical alerts';
  const openWord = openAlerts === 1 ? 'alert still open' : 'alerts still open';
  const executiveSummary =
    totalAlerts === 0
      ? `No security alerts were generated from ${totalEvents} ${eventWord} during the last ${windowHours} hours.`
      : `${totalAlerts} ${alertWord} were generated from ${totalEvents} ${eventWord} during the last ${windowHours} hours, including ${criticalAlerts} ${criticalWord} and ${openAlerts} ${openWord}.`;

  return {
    generatedAt: new Date().toISOString(),
    windowHours,
    from: from.toISOString(),
    to: to.toISOString(),
    totalEvents,
    totalAlerts,
    openAlerts,
    criticalAlerts,
    severityCounts,
    topSources: topSourceRows.map((row) => ({ name: row.name, count: row.value })),
    topSourceIps: topSourceIpRows.map((row) => ({ name: row.name ?? 'unknown', count: row.value })),
    topRules,
    recommendations,
    executiveSummary
  };
}
