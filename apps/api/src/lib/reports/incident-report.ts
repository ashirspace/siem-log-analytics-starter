import { schema, type Database } from '@siem/database';
import { and, asc, eq } from 'drizzle-orm';

export interface IncidentReport {
  incident: typeof schema.incidents.$inferSelect;
  alerts: Array<typeof schema.alerts.$inferSelect>;
  timeline: Array<{ at: string; kind: string; description: string }>;
  evidence: Array<typeof schema.incidentEvidence.$inferSelect>;
  mitreTactics: string[];
  mitreTechniques: string[];
  generatedAt: string;
}

/** Builds an incident report entirely from stored MySQL rows (spec §23 "Incident report":
 * summary, timeline, evidence, linked alerts, MITRE mapping, resolution). */
export async function buildIncidentReport(
  db: Database,
  incidentId: string,
  tenantId: string
): Promise<IncidentReport | null> {
  const [incident] = await db
    .select()
    .from(schema.incidents)
    .where(and(eq(schema.incidents.id, incidentId), eq(schema.incidents.tenantId, tenantId)));
  if (!incident) return null;

  const links = await db.select().from(schema.incidentAlerts).where(eq(schema.incidentAlerts.incidentId, incidentId));
  const alertIds = links.map((l) => l.alertId);

  const alerts = alertIds.length
    ? await db.select().from(schema.alerts).where(eq(schema.alerts.tenantId, incident.tenantId)).then((rows) => rows.filter((a) => alertIds.includes(a.id)))
    : [];

  const evidence = await db
    .select()
    .from(schema.incidentEvidence)
    .where(eq(schema.incidentEvidence.incidentId, incidentId))
    .orderBy(asc(schema.incidentEvidence.createdAt));

  const comments = await db
    .select()
    .from(schema.incidentComments)
    .where(eq(schema.incidentComments.incidentId, incidentId))
    .orderBy(asc(schema.incidentComments.createdAt));

  const statusHistoryPerAlert = await Promise.all(
    alerts.map((alert) =>
      db.select().from(schema.alertStatusHistory).where(eq(schema.alertStatusHistory.alertId, alert.id))
    )
  );

  const timeline: Array<{ at: string; kind: string; description: string }> = [
    { at: incident.createdAt.toISOString(), kind: 'incident_created', description: `Incident "${incident.title}" created.` },
    ...alerts.map((alert) => ({
      at: alert.createdAt.toISOString(),
      kind: 'alert_linked',
      description: `Alert "${alert.title}" (${alert.severity}) linked to this incident.`
    })),
    ...statusHistoryPerAlert.flat().map((entry) => ({
      at: entry.createdAt.toISOString(),
      kind: 'alert_status_change',
      description: `Alert status changed ${entry.fromStatus ?? 'created'} -> ${entry.toStatus}${entry.reason ? `: ${entry.reason}` : ''}`
    })),
    ...evidence.map((item) => ({
      at: item.createdAt.toISOString(),
      kind: 'evidence_added',
      description: `Evidence added (${item.kind}): ${item.reference}`
    })),
    ...comments.map((comment) => ({ at: comment.createdAt.toISOString(), kind: 'comment', description: comment.body })),
    ...(incident.closedAt ? [{ at: incident.closedAt.toISOString(), kind: 'incident_closed', description: 'Incident closed.' }] : [])
  ].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));

  const mitreTactics = [...new Set(alerts.flatMap((a) => a.mitreTactics))];
  const mitreTechniques = [...new Set(alerts.flatMap((a) => a.mitreTechniques))];

  return { incident, alerts, timeline, evidence, mitreTactics, mitreTechniques, generatedAt: new Date().toISOString() };
}
