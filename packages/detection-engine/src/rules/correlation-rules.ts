import type { Detection, DetectionContext, Rule, StoredEvent } from '../types.js';
import { isPrivateOrReservedIp } from '@siem/enrichment';

function precursorKey(ruleId: string, dimension: 'ip' | 'host' | 'user', value: string): string {
  return `precursor:${ruleId}:${dimension}:${value}`;
}

export const successAfterFailuresRule: Rule = {
  metadata: {
    id: 'AUTH-SUCCESS-AFTER-FAILURES-001',
    version: 1,
    name: 'Successful Login After Repeated Failures',
    description: 'A successful authentication immediately following a recent brute-force detection for the same source or user.',
    ruleType: 'correlation',
    severity: 'critical',
    confidence: 80,
    requiredDataSources: ['linux-auth', 'windows-security', 'application-auth'],
    mitreTactics: ['Credential Access', 'Initial Access'],
    mitreTechniques: ['T1110', 'T1078'],
    groupingFields: ['sourceIp', 'userName'],
    timeWindowSeconds: 600,
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'A legitimate user who mistyped their password several times before succeeding will also match; check the account owner.',
    recommendedAction: 'Treat as likely compromise: force a credential reset and review what the session did after login.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.type !== 'authentication' || event.event.outcome !== 'success') return null;

    const byIp = event.network.sourceIp
      ? await context.correlation.getState(context.tenantUuid, precursorKey('AUTH-BRUTE-FORCE-001', 'ip', event.network.sourceIp))
      : undefined;
    const byUser = event.user.name
      ? await context.correlation.getState(context.tenantUuid, precursorKey('AUTH-BRUTE-FORCE-001', 'user', event.user.name))
      : undefined;
    if (!byIp && !byUser) return null;

    const actor = event.network.sourceIp ?? event.user.name ?? 'unknown';
    return {
      ruleId: 'AUTH-SUCCESS-AFTER-FAILURES-001',
      title: 'Successful Login After Repeated Failures',
      explanation: `${actor} successfully authenticated shortly after a brute-force pattern was detected for the same actor.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      sourceIp: event.network.sourceIp ?? undefined,
      userName: event.user.name ?? undefined,
      hostName: event.host.name ?? undefined,
      dedupeKey: `AUTH-SUCCESS-AFTER-FAILURES-001:${actor}`,
      multiStageCorrelation: true
    };
  }
};

export const privChangeThenActionRule: Rule = {
  metadata: {
    id: 'IAM-PRIV-CHANGE-THEN-ACTION-001',
    version: 1,
    name: 'Privileged Action Following Privilege Change',
    description: 'A user performs a privileged action shortly after being added to a privileged group.',
    ruleType: 'correlation',
    severity: 'critical',
    confidence: 80,
    requiredDataSources: ['windows-security', 'linux-auth'],
    mitreTactics: ['Privilege Escalation', 'Persistence'],
    mitreTechniques: ['T1098'],
    groupingFields: ['userName'],
    timeWindowSeconds: 900,
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'Legitimate onboarding (grant access, then use it) looks identical; correlate with a change ticket.',
    recommendedAction: 'Verify the privilege grant was authorized and that the subsequent action is expected for that user\'s role.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    const isPrivilegedAction = event.event.action === 'sudo' || event.user.privileged;
    if (!isPrivilegedAction || !event.user.name) return null;

    const precursor = await context.correlation.getState(
      context.tenantUuid,
      precursorKey('IAM-PRIV-GROUP-ADDED-001', 'user', event.user.name)
    );
    if (!precursor) return null;

    return {
      ruleId: 'IAM-PRIV-CHANGE-THEN-ACTION-001',
      title: 'Privileged Action Following Privilege Change',
      explanation: `${event.user.name} performed a privileged action shortly after being added to a privileged group.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      userName: event.user.name,
      hostName: event.host.name ?? undefined,
      dedupeKey: `IAM-PRIV-CHANGE-THEN-ACTION-001:${event.user.name}`,
      multiStageCorrelation: true
    };
  }
};

export const powershellThenOutboundRule: Rule = {
  metadata: {
    id: 'PROC-POWERSHELL-THEN-OUTBOUND-001',
    version: 1,
    name: 'Outbound Connection Following Suspicious PowerShell',
    description: 'A public, non-allowlisted outbound connection from a host that recently ran suspicious PowerShell.',
    ruleType: 'correlation',
    severity: 'critical',
    confidence: 85,
    requiredDataSources: ['sysmon', 'firewall', 'proxy'],
    mitreTactics: ['Command and Control'],
    mitreTechniques: ['T1071', 'T1059.001'],
    groupingFields: ['hostName'],
    timeWindowSeconds: 600,
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'Legitimate PowerShell automation that also makes outbound calls (e.g. package installers) can match; verify the destination.',
    recommendedAction: 'Isolate the host immediately and inspect the destination and payload of the outbound connection.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (!event.network.destinationIp || isPrivateOrReservedIp(event.network.destinationIp)) return null;
    if (!event.host.name) return null;

    const encodedPrecursor = await context.correlation.getState(
      context.tenantUuid,
      precursorKey('PROC-ENCODED-POWERSHELL-001', 'host', event.host.name)
    );
    const downloadPrecursor = await context.correlation.getState(
      context.tenantUuid,
      precursorKey('PROC-POWERSHELL-DOWNLOAD-EXEC-001', 'host', event.host.name)
    );
    if (!encodedPrecursor && !downloadPrecursor) return null;

    return {
      ruleId: 'PROC-POWERSHELL-THEN-OUTBOUND-001',
      title: 'Outbound Connection Following Suspicious PowerShell',
      explanation: `${event.host.name} made an outbound connection to ${event.network.destinationIp} shortly after suspicious PowerShell activity.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      hostName: event.host.name,
      destinationIp: event.network.destinationIp,
      dedupeKey: `PROC-POWERSHELL-THEN-OUTBOUND-001:${event.host.name}`,
      multiStageCorrelation: true
    };
  }
};

export const webAttackThenExecutionRule: Rule = {
  metadata: {
    id: 'WEB-ATTACK-THEN-EXECUTION-001',
    version: 1,
    name: 'Process Execution Following Web Attack',
    description: 'A process execution event on a host shortly after a web-attack pattern targeted it.',
    ruleType: 'correlation',
    severity: 'critical',
    confidence: 80,
    requiredDataSources: ['nginx-access', 'sysmon'],
    mitreTactics: ['Initial Access', 'Execution'],
    mitreTechniques: ['T1190', 'T1059'],
    groupingFields: ['hostName'],
    timeWindowSeconds: 600,
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'Unrelated process activity on a busy web server can coincide by chance; verify the process is not routine.',
    recommendedAction: 'Treat as likely successful exploitation; isolate the host and inspect the new process.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.type !== 'process' || !event.host.name) return null;

    const webAttackRuleIds = ['WEB-SQLI-001', 'WEB-XSS-001', 'WEB-TRAVERSAL-001', 'WEB-CMD-INJECTION-001', 'WEB-JNDI-001'];
    for (const ruleId of webAttackRuleIds) {
      const precursor = await context.correlation.getState(context.tenantUuid, precursorKey(ruleId, 'host', event.host.name));
      if (precursor) {
        return {
          ruleId: 'WEB-ATTACK-THEN-EXECUTION-001',
          title: 'Process Execution Following Web Attack',
          explanation: `A process executed on ${event.host.name} shortly after a web-attack pattern (${ruleId}) targeted it.`,
          eventIds: [event.dbId],
          firstSeen: event.timestamp,
          lastSeen: event.timestamp,
          relatedEventCount: 1,
          hostName: event.host.name,
          dedupeKey: `WEB-ATTACK-THEN-EXECUTION-001:${event.host.name}`,
          multiStageCorrelation: true
        };
      }
    }
    return null;
  }
};

export const impossibleTravelRule: Rule = {
  metadata: {
    id: 'AUTH-IMPOSSIBLE-TRAVEL-001',
    version: 1,
    name: 'Impossible-Travel-Style Authentication',
    description: 'Successful logins for the same user from two different countries within an implausibly short window.',
    ruleType: 'correlation',
    severity: 'high',
    confidence: 60,
    requiredDataSources: ['geoip'],
    mitreTactics: ['Initial Access', 'Defense Evasion'],
    mitreTechniques: ['T1078'],
    groupingFields: ['userName'],
    timeWindowSeconds: 3600,
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'VPN use or a GeoIP database with coarse/incorrect location data are common false-positive causes.',
    recommendedAction: 'Confirm with the user which location is legitimate; force a credential reset if neither is confirmed.',
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    // Requires a real GeoIP provider (GEOIP_PROVIDER=maxmind_local); with the zero-cost
    // GEOIP_PROVIDER=none default, event.geo.country is always null and this rule never
    // fires — that is correct, documented behavior (spec §31: "the SIEM still works with
    // GeoIP disabled"), not a bug.
    if (event.event.type !== 'authentication' || event.event.outcome !== 'success') return null;
    if (!event.geo.country || !event.user.name) return null;

    const key = precursorKey('AUTH-GEO-LOGIN-001', 'user', event.user.name);
    const previous = await context.correlation.getState<{ country: string; at: string }>(context.tenantUuid, key);
    await context.correlation.setState(context.tenantUuid, key, { country: event.geo.country, at: event.timestamp }, 3600);

    if (!previous || previous.country === event.geo.country) return null;

    return {
      ruleId: 'AUTH-IMPOSSIBLE-TRAVEL-001',
      title: 'Impossible-Travel-Style Authentication',
      explanation: `${event.user.name} authenticated from ${previous.country} and then ${event.geo.country} within the same hour.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      userName: event.user.name,
      dedupeKey: `AUTH-IMPOSSIBLE-TRAVEL-001:${event.user.name}`,
      multiStageCorrelation: true
    };
  }
};

export const correlationRules: Rule[] = [
  successAfterFailuresRule,
  privChangeThenActionRule,
  powershellThenOutboundRule,
  webAttackThenExecutionRule,
  impossibleTravelRule
];

export { precursorKey };
