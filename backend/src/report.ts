import type { Alert, LogEvent, ReportSummary, Severity } from './types.js';

const severities: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export function buildReport(events: LogEvent[], alerts: Alert[], windowHours = 24): ReportSummary {
  const to = new Date();
  const from = new Date(to.getTime() - windowHours * 60 * 60 * 1000);
  const filteredEvents = events.filter((event) => Date.parse(event.timestamp) >= from.getTime());
  const filteredAlerts = alerts.filter((alert) => Date.parse(alert.createdAt) >= from.getTime());

  const severityCounts = Object.fromEntries(severities.map((severity) => [severity, 0])) as Record<Severity, number>;
  for (const event of filteredEvents) severityCounts[event.severity] += 1;

  const topSources = topN(filteredEvents.map((event) => event.service ?? event.source), 5);
  const topSourceIps = topN(filteredEvents.map((event) => event.sourceIp).filter(Boolean) as string[], 5);
  const topRules = topN(filteredAlerts.map((alert) => alert.ruleId), 5);
  const criticalAlerts = filteredAlerts.filter((alert) => alert.severity === 'critical').length;
  const openAlerts = filteredAlerts.filter((alert) => alert.status === 'open').length;

  const recommendations: string[] = [];
  if (criticalAlerts > 0) recommendations.push('Immediately triage critical alerts and isolate affected hosts before collecting volatile evidence.');
  if ((topRules[0]?.name ?? '').includes('AUTH-BRUTE')) recommendations.push('Enable MFA, rate limiting, account lockout, and source-IP blocking for repeated authentication failures.');
  if ((topRules[0]?.name ?? '').includes('WEB-ATTACK')) recommendations.push('Review WAF rules, patch exposed applications, and inspect the targeted route and source IP.');
  if (severityCounts.high + severityCounts.critical > Math.max(10, filteredEvents.length * 0.15)) recommendations.push('Investigate the elevated high-severity event ratio and validate service health and parsing quality.');
  if (recommendations.length === 0) recommendations.push('No major pattern was detected; continue monitoring, tune noisy rules, and validate log-source coverage.');

  const eventWord = filteredEvents.length === 1 ? 'event' : 'events';
  const alertWord = filteredAlerts.length === 1 ? 'alert' : 'alerts';
  const criticalWord = criticalAlerts === 1 ? 'critical alert' : 'critical alerts';
  const openWord = openAlerts === 1 ? 'alert still open' : 'alerts still open';
  const executiveSummary = filteredAlerts.length === 0
    ? `No security alerts were generated from ${filteredEvents.length} ${eventWord} during the last ${windowHours} hours.`
    : `${filteredAlerts.length} ${alertWord} were generated from ${filteredEvents.length} ${eventWord} during the last ${windowHours} hours, including ${criticalAlerts} ${criticalWord} and ${openAlerts} ${openWord}.`;

  return {
    generatedAt: new Date().toISOString(),
    windowHours,
    from: from.toISOString(),
    to: to.toISOString(),
    totalEvents: filteredEvents.length,
    totalAlerts: filteredAlerts.length,
    openAlerts,
    criticalAlerts,
    severityCounts,
    topSources,
    topSourceIps,
    topRules,
    recommendations,
    executiveSummary
  };
}

function topN(values: string[], size: number): Array<{ name: string; count: number }> {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, size)
    .map(([name, count]) => ({ name, count }));
}
