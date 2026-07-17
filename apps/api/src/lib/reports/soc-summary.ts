import { schema, type Database } from '@siem/database';
import { and, count, desc, eq, gte, inArray, isNotNull, notInArray, sql } from 'drizzle-orm';

export interface SocSummaryReport {
  generatedAt: string;
  windowHours: number;
  from: string;
  to: string;
  totalEvents: number;
  totalAlerts: number;
  openAlerts: number;
  criticalAlerts: number;
  openIncidents: number;
  topSourceIps: Array<{ name: string; count: number }>;
  topUsers: Array<{ name: string; count: number }>;
  topHosts: Array<{ name: string; count: number }>;
  topRules: Array<{ name: string; count: number }>;
  mitreTactics: Array<{ name: string; count: number }>;
  sourceHealth: Array<{ name: string; silent: boolean }>;
  recommendations: string[];
  executiveSummary: string;
}

/**
 * Every number here is a real Postgres aggregate for the requested window — spec §23
 * ("Reports must be generated from stored data, not static templates with fake values") and
 * §11 acceptance criteria ("a report can be generated and downloaded").
 */
export async function buildSocSummaryReport(db: Database, tenantId: string, hours: number): Promise<SocSummaryReport> {
  const to = new Date();
  const from = new Date(to.getTime() - hours * 60 * 60 * 1000);
  const openAlertStatuses = ['open', 'acknowledged', 'investigating', 'contained', 'reopened'] as const;
  const closedIncidentStatuses = ['resolved', 'closed'] as const;

  const [
    [totalEventsRow],
    [totalAlertsRow],
    [openAlertsRow],
    [criticalAlertsRow],
    [openIncidentsRow],
    topSourceIpRows,
    topUserRows,
    topHostRows,
    topRuleRows,
    mitreRows,
    sources
  ] = await Promise.all([
    db.select({ value: count() }).from(schema.events).where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, from))),
    db.select({ value: count() }).from(schema.alerts).where(and(eq(schema.alerts.tenantId, tenantId), gte(schema.alerts.createdAt, from))),
    db
      .select({ value: count() })
      .from(schema.alerts)
      .where(and(eq(schema.alerts.tenantId, tenantId), inArray(schema.alerts.status, [...openAlertStatuses]))),
    db
      .select({ value: count() })
      .from(schema.alerts)
      .where(
        and(
          eq(schema.alerts.tenantId, tenantId),
          eq(schema.alerts.severity, 'critical'),
          gte(schema.alerts.createdAt, from),
          inArray(schema.alerts.status, [...openAlertStatuses])
        )
      ),
    db
      .select({ value: count() })
      .from(schema.incidents)
      .where(and(eq(schema.incidents.tenantId, tenantId), notInArray(schema.incidents.status, [...closedIncidentStatuses]))),
    db
      .select({ name: schema.events.sourceIp, value: count() })
      .from(schema.events)
      .where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, from), isNotNull(schema.events.sourceIp)))
      .groupBy(schema.events.sourceIp)
      .orderBy(desc(sql`count(*)`))
      .limit(10),
    db
      .select({ name: schema.events.userName, value: count() })
      .from(schema.events)
      .where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, from), isNotNull(schema.events.userName)))
      .groupBy(schema.events.userName)
      .orderBy(desc(sql`count(*)`))
      .limit(10),
    db
      .select({ name: schema.events.hostName, value: count() })
      .from(schema.events)
      .where(and(eq(schema.events.tenantId, tenantId), gte(schema.events.timestamp, from), isNotNull(schema.events.hostName)))
      .groupBy(schema.events.hostName)
      .orderBy(desc(sql`count(*)`))
      .limit(10),
    db
      .select({ name: schema.rules.name, value: count() })
      .from(schema.alerts)
      .innerJoin(schema.rules, eq(schema.alerts.ruleId, schema.rules.id))
      .where(and(eq(schema.alerts.tenantId, tenantId), gte(schema.alerts.createdAt, from)))
      .groupBy(schema.rules.name)
      .orderBy(desc(sql`count(*)`))
      .limit(10),
    db
      .select({ tactics: schema.alerts.mitreTactics })
      .from(schema.alerts)
      .where(and(eq(schema.alerts.tenantId, tenantId), gte(schema.alerts.createdAt, from))),
    db.select().from(schema.sources).where(eq(schema.sources.tenantId, tenantId))
  ]);

  const tacticCounts = new Map<string, number>();
  for (const row of mitreRows) {
    for (const tactic of row.tactics ?? []) {
      tacticCounts.set(tactic, (tacticCounts.get(tactic) ?? 0) + 1);
    }
  }
  const mitreTactics = [...tacticCounts.entries()]
    .map(([name, value]) => ({ name, count: value }))
    .sort((a, b) => b.count - a.count);

  const now = Date.now();
  const sourceHealth = sources.map((source) => ({
    name: source.name,
    silent: source.lastEventAt ? now - source.lastEventAt.getTime() > source.silenceThresholdMinutes * 60 * 1000 : true
  }));

  const totalEvents = totalEventsRow?.value ?? 0;
  const totalAlerts = totalAlertsRow?.value ?? 0;
  const openAlerts = openAlertsRow?.value ?? 0;
  const criticalAlerts = criticalAlertsRow?.value ?? 0;
  const openIncidents = openIncidentsRow?.value ?? 0;
  const silentSources = sourceHealth.filter((s) => s.silent).length;

  const recommendations: string[] = [];
  if (criticalAlerts > 0) recommendations.push(`Triage ${criticalAlerts} open critical alert(s) as the top priority.`);
  if (silentSources > 0) recommendations.push(`Investigate ${silentSources} silent log source(s) — no recent events received.`);
  if (openIncidents > 0) recommendations.push(`Review ${openIncidents} active incident(s) for SLA/ownership gaps.`);
  if (topRuleRows[0]) recommendations.push(`"${topRuleRows[0].name}" fired most often this window — consider tuning if noisy.`);
  if (recommendations.length === 0) recommendations.push('No urgent items — posture is stable for this window.');

  const executiveSummary =
    `Over the last ${hours} hours, ${totalEvents} events were ingested and ${totalAlerts} alerts were generated ` +
    `(${openAlerts} still open, ${criticalAlerts} critical). ${openIncidents} incident(s) remain active.`;

  return {
    generatedAt: new Date().toISOString(),
    windowHours: hours,
    from: from.toISOString(),
    to: to.toISOString(),
    totalEvents,
    totalAlerts,
    openAlerts,
    criticalAlerts,
    openIncidents,
    topSourceIps: topSourceIpRows.map((r) => ({ name: r.name ?? 'unknown', count: r.value })),
    topUsers: topUserRows.map((r) => ({ name: r.name ?? 'unknown', count: r.value })),
    topHosts: topHostRows.map((r) => ({ name: r.name ?? 'unknown', count: r.value })),
    topRules: topRuleRows.map((r) => ({ name: r.name, count: r.value })),
    mitreTactics,
    sourceHealth,
    recommendations,
    executiveSummary
  };
}
