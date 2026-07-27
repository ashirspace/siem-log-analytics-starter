export function subjects(prefix: string) {
  return {
    logsRaw: `${prefix}.logs.raw`,
    logsNormalized: `${prefix}.logs.normalized`,
    logsEnriched: `${prefix}.logs.enriched`,
    logsDeadLetter: `${prefix}.logs.dead_letter`,
    alertsCreated: `${prefix}.alerts.created`,
    alertsUpdated: `${prefix}.alerts.updated`,
    incidentsCreated: `${prefix}.incidents.created`,
    incidentsUpdated: `${prefix}.incidents.updated`,
    auditEvents: `${prefix}.audit.events`,
    reportsRequested: `${prefix}.reports.requested`,
    reportsCompleted: `${prefix}.reports.completed`,
    sourcesHealth: `${prefix}.sources.health`
  } as const;
}

export type Subjects = ReturnType<typeof subjects>;
