import type { Detection, DetectionContext, Rule, StoredEvent } from '../types.js';

export const knownMaliciousIpRule: Rule = {
  metadata: {
    id: 'THREAT-KNOWN-MALICIOUS-IP-001',
    version: 1,
    name: 'Known-Malicious IP Observed',
    description: 'Detects traffic from or to an IP address present on the local threat-intelligence list.',
    ruleType: 'pattern',
    severity: 'critical',
    confidence: 85,
    requiredDataSources: ['any', 'threat-intel'],
    mitreTactics: ['Command and Control'],
    mitreTechniques: ['T1071'],
    groupingFields: ['sourceIp', 'destinationIp'],
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'Local threat-intel lists can go stale; confirm the indicator is still current before treating as a true positive.',
    recommendedAction: 'Block the IP at the perimeter and investigate all recent activity involving it.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    const matches = [...context.enrichment.sourceIpThreat, ...context.enrichment.destinationIpThreat];
    if (matches.length === 0) return null;
    const indicator = matches[0]?.indicator;
    return {
      ruleId: 'THREAT-KNOWN-MALICIOUS-IP-001',
      title: 'Known-Malicious IP Observed',
      explanation: `Event involved ${indicator}, which matches a local threat-intelligence entry (${matches[0]?.category}).`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      sourceIp: event.network.sourceIp ?? undefined,
      destinationIp: event.network.destinationIp ?? undefined,
      hostName: event.host.name ?? undefined,
      dedupeKey: `THREAT-KNOWN-MALICIOUS-IP-001:${indicator}`
    };
  }
};

export const unusualOutboundRule: Rule = {
  metadata: {
    id: 'NET-UNUSUAL-OUTBOUND-001',
    version: 1,
    name: 'Unusual Outbound Connection',
    description: 'Detects an outbound connection to a public destination flagged by local threat intelligence.',
    ruleType: 'pattern',
    severity: 'high',
    confidence: 70,
    requiredDataSources: ['firewall', 'proxy', 'sysmon', 'threat-intel'],
    mitreTactics: ['Command and Control'],
    mitreTechniques: ['T1071'],
    groupingFields: ['hostName', 'destinationIp'],
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'Shared hosting IPs can be flagged for unrelated reasons; verify the destination independently.',
    recommendedAction: 'Investigate the destination and the process/user responsible for the connection.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (!event.network.destinationIp) return null;
    if (context.enrichment.destinationIpThreat.length === 0) return null;
    return {
      ruleId: 'NET-UNUSUAL-OUTBOUND-001',
      title: 'Unusual Outbound Connection',
      explanation: `Outbound connection to ${event.network.destinationIp}, which matches a local threat-intelligence entry.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      destinationIp: event.network.destinationIp,
      hostName: event.host.name ?? undefined,
      dedupeKey: `NET-UNUSUAL-OUTBOUND-001:${event.network.destinationIp}`
    };
  }
};

export const disabledUserLoginRule: Rule = {
  metadata: {
    id: 'IAM-DISABLED-USER-LOGIN-001',
    version: 1,
    name: 'Successful Login by Disabled Account',
    description: 'Detects a successful authentication event for an account marked disabled in local identity enrichment.',
    ruleType: 'pattern',
    severity: 'critical',
    confidence: 90,
    requiredDataSources: ['identity-directory'],
    mitreTactics: ['Defense Evasion', 'Persistence'],
    mitreTechniques: ['T1078'],
    groupingFields: ['userName'],
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'Local identity data can be stale; confirm account status in the authoritative directory before acting.',
    recommendedAction: 'Immediately verify with IT whether the account should be disabled; suspend the session if not authorized.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.type !== 'authentication' || event.event.outcome !== 'success') return null;
    if (context.enrichment.user?.accountStatus !== 'disabled') return null;
    return {
      ruleId: 'IAM-DISABLED-USER-LOGIN-001',
      title: 'Successful Login by Disabled Account',
      explanation: `${event.user.name} authenticated successfully despite being marked disabled in local identity enrichment.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      userName: event.user.name ?? undefined,
      sourceIp: event.network.sourceIp ?? undefined,
      dedupeKey: `IAM-DISABLED-USER-LOGIN-001:${event.user.name ?? 'unknown'}`
    };
  }
};

export const enrichmentRules: Rule[] = [knownMaliciousIpRule, unusualOutboundRule, disabledUserLoginRule];
