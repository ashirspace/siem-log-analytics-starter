import type { Detection, DetectionContext, Rule, StoredEvent } from '../types.js';
import { countDistinctRecent, countRecentEvents } from '../helpers/threshold.js';

const FIVE_MINUTES = 300;
const ONE_MINUTE = 60;

export const bruteForceRule: Rule = {
  metadata: {
    id: 'AUTH-BRUTE-FORCE-001',
    version: 1,
    name: 'Brute-Force Authentication',
    description: 'Five or more failed authentications from the same source or for the same user within five minutes.',
    ruleType: 'threshold',
    severity: 'high',
    confidence: 80,
    requiredDataSources: ['linux-auth', 'windows-security', 'application-auth'],
    mitreTactics: ['Credential Access'],
    mitreTechniques: ['T1110'],
    groupingFields: ['sourceIp', 'userName'],
    timeWindowSeconds: FIVE_MINUTES,
    suppressionWindowSeconds: 120,
    falsePositiveGuidance: 'A misconfigured client retrying with a stale credential can look like this; check for a single automated caller.',
    recommendedAction: 'Rate-limit or block the source IP; force a password reset if the account may be targeted.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.type !== 'authentication' || event.event.outcome !== 'failure') return null;
    const groupBy = event.network.sourceIp ? { sourceIp: event.network.sourceIp } : { userName: event.user.name ?? undefined };
    if (!groupBy.sourceIp && !groupBy.userName) return null;

    const result = await countRecentEvents(context.db, {
      tenantId: context.tenantUuid,
      windowSeconds: FIVE_MINUTES,
      now: new Date(event.timestamp),
      eventType: 'authentication',
      eventOutcome: 'failure',
      ...groupBy
    });
    if (result.count < 5) return null;

    const actor = event.network.sourceIp ?? event.user.name ?? 'unknown';
    return {
      ruleId: 'AUTH-BRUTE-FORCE-001',
      title: 'Possible Brute-Force Authentication',
      explanation: `${result.count} failed authentication attempts were observed for ${actor} within five minutes.`,
      eventIds: result.eventIds,
      firstSeen: result.firstSeen,
      lastSeen: result.lastSeen,
      relatedEventCount: result.count,
      sourceIp: event.network.sourceIp ?? undefined,
      userName: event.user.name ?? undefined,
      hostName: event.host.name ?? undefined,
      dedupeKey: `AUTH-BRUTE-FORCE-001:${actor}`
    };
  }
};

export const rdpBruteForceRule: Rule = {
  metadata: {
    id: 'AUTH-RDP-BRUTE-FORCE-001',
    version: 1,
    name: 'Excessive RDP Authentication Failures',
    description: 'Five or more failed RDP authentications from the same source within five minutes.',
    ruleType: 'threshold',
    severity: 'high',
    confidence: 80,
    requiredDataSources: ['windows-security'],
    mitreTactics: ['Credential Access', 'Lateral Movement'],
    mitreTechniques: ['T1110', 'T1021.001'],
    groupingFields: ['sourceIp'],
    timeWindowSeconds: FIVE_MINUTES,
    suppressionWindowSeconds: 120,
    falsePositiveGuidance: 'Jump-host or bastion infrastructure that proxies many legitimate RDP sessions can trigger this; allowlist known bastions.',
    recommendedAction: 'Block the source IP at the firewall and confirm RDP is not unnecessarily exposed to the internet.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.type !== 'authentication' || event.event.outcome !== 'failure') return null;
    if (!/rdp|remote desktop/i.test(event.message ?? '')) return null;
    if (!event.network.sourceIp) return null;

    const result = await countRecentEvents(context.db, {
      tenantId: context.tenantUuid,
      windowSeconds: FIVE_MINUTES,
      now: new Date(event.timestamp),
      eventType: 'authentication',
      eventOutcome: 'failure',
      sourceIp: event.network.sourceIp
    });
    if (result.count < 5) return null;

    return {
      ruleId: 'AUTH-RDP-BRUTE-FORCE-001',
      title: 'Excessive RDP Authentication Failures',
      explanation: `${result.count} failed RDP authentication attempts were observed from ${event.network.sourceIp} within five minutes.`,
      eventIds: result.eventIds,
      firstSeen: result.firstSeen,
      lastSeen: result.lastSeen,
      relatedEventCount: result.count,
      sourceIp: event.network.sourceIp,
      hostName: event.host.name ?? undefined,
      dedupeKey: `AUTH-RDP-BRUTE-FORCE-001:${event.network.sourceIp}`
    };
  }
};

export const passwordSprayRule: Rule = {
  metadata: {
    id: 'AUTH-PASSWORD-SPRAY-001',
    version: 1,
    name: 'Password Spraying',
    description: 'One source IP failing authentication against three or more distinct usernames within five minutes.',
    ruleType: 'threshold',
    severity: 'high',
    confidence: 75,
    requiredDataSources: ['linux-auth', 'windows-security', 'application-auth'],
    mitreTactics: ['Credential Access'],
    mitreTechniques: ['T1110.003'],
    groupingFields: ['sourceIp'],
    timeWindowSeconds: FIVE_MINUTES,
    suppressionWindowSeconds: 180,
    falsePositiveGuidance: 'A shared NAT gateway with many real users can trigger this; check ISP/NAT context for the source IP.',
    recommendedAction: 'Block the source IP and review authentication logs for every targeted username.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.type !== 'authentication' || event.event.outcome !== 'failure') return null;
    if (!event.network.sourceIp) return null;

    const { distinctCount, eventIds } = await countDistinctRecent(
      context.db,
      {
        tenantId: context.tenantUuid,
        windowSeconds: FIVE_MINUTES,
        now: new Date(event.timestamp),
        eventType: 'authentication',
        eventOutcome: 'failure',
        sourceIp: event.network.sourceIp
      },
      'userName'
    );
    if (distinctCount < 3) return null;

    return {
      ruleId: 'AUTH-PASSWORD-SPRAY-001',
      title: 'Possible Password Spraying',
      explanation: `${event.network.sourceIp} attempted authentication against ${distinctCount} distinct usernames within five minutes.`,
      eventIds,
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: eventIds.length,
      sourceIp: event.network.sourceIp,
      dedupeKey: `AUTH-PASSWORD-SPRAY-001:${event.network.sourceIp}`
    };
  }
};

export const oneIpManyUsersRule: Rule = {
  metadata: {
    id: 'AUTH-ONE-IP-MANY-USERS-001',
    version: 1,
    name: 'One Source Attacking Multiple Users',
    description: 'One source IP generating failed authentication events against five or more distinct users within five minutes.',
    ruleType: 'threshold',
    severity: 'high',
    confidence: 75,
    requiredDataSources: ['linux-auth', 'windows-security', 'application-auth'],
    mitreTactics: ['Credential Access'],
    mitreTechniques: ['T1110'],
    groupingFields: ['sourceIp'],
    timeWindowSeconds: FIVE_MINUTES,
    suppressionWindowSeconds: 180,
    falsePositiveGuidance: 'Overlaps with password spraying; treat both as the same underlying incident if they fire together.',
    recommendedAction: 'Block the source IP; review all targeted accounts for compromise.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.type !== 'authentication' || event.event.outcome !== 'failure' || !event.network.sourceIp) return null;
    const { distinctCount, eventIds } = await countDistinctRecent(
      context.db,
      {
        tenantId: context.tenantUuid,
        windowSeconds: FIVE_MINUTES,
        now: new Date(event.timestamp),
        eventOutcome: 'failure',
        sourceIp: event.network.sourceIp
      },
      'userName'
    );
    if (distinctCount < 5) return null;
    return {
      ruleId: 'AUTH-ONE-IP-MANY-USERS-001',
      title: 'One Source Attacking Multiple Users',
      explanation: `${event.network.sourceIp} generated failed authentication events against ${distinctCount} distinct users.`,
      eventIds,
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: eventIds.length,
      sourceIp: event.network.sourceIp,
      dedupeKey: `AUTH-ONE-IP-MANY-USERS-001:${event.network.sourceIp}`
    };
  }
};

export const oneUserManyIpsRule: Rule = {
  metadata: {
    id: 'AUTH-ONE-USER-MANY-IPS-001',
    version: 1,
    name: 'One User Attacked From Multiple Sources',
    description: 'One username receiving failed authentication attempts from three or more distinct source IPs within five minutes.',
    ruleType: 'threshold',
    severity: 'high',
    confidence: 75,
    requiredDataSources: ['linux-auth', 'windows-security', 'application-auth'],
    mitreTactics: ['Credential Access'],
    mitreTechniques: ['T1110'],
    groupingFields: ['userName'],
    timeWindowSeconds: FIVE_MINUTES,
    suppressionWindowSeconds: 180,
    falsePositiveGuidance: 'A user connecting from a rotating mobile/VPN IP can look like this; check for legitimate travel/VPN context.',
    recommendedAction: 'Reset the affected user\'s credentials and enable MFA if not already required.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.type !== 'authentication' || event.event.outcome !== 'failure' || !event.user.name) return null;
    const { distinctCount, eventIds } = await countDistinctRecent(
      context.db,
      {
        tenantId: context.tenantUuid,
        windowSeconds: FIVE_MINUTES,
        now: new Date(event.timestamp),
        eventOutcome: 'failure',
        userName: event.user.name
      },
      'sourceIp'
    );
    if (distinctCount < 3) return null;
    return {
      ruleId: 'AUTH-ONE-USER-MANY-IPS-001',
      title: 'One User Attacked From Multiple Sources',
      explanation: `${event.user.name} received failed authentication attempts from ${distinctCount} distinct source IPs.`,
      eventIds,
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: eventIds.length,
      userName: event.user.name,
      dedupeKey: `AUTH-ONE-USER-MANY-IPS-001:${event.user.name}`
    };
  }
};

export const appErrorBurstRule: Rule = {
  metadata: {
    id: 'APP-ERROR-BURST-001',
    version: 1,
    name: 'Application Error Burst',
    description: 'Eight or more high/critical severity events for the same service within one minute.',
    ruleType: 'threshold',
    severity: 'high',
    confidence: 65,
    requiredDataSources: ['application-json'],
    mitreTactics: ['Impact'],
    mitreTechniques: [],
    groupingFields: ['source'],
    timeWindowSeconds: ONE_MINUTE,
    suppressionWindowSeconds: 180,
    falsePositiveGuidance: 'A dependency outage (database, downstream API) can cause a legitimate error burst unrelated to an attack.',
    recommendedAction: 'Check service health and recent deployments; escalate to on-call if the service is degraded.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.event.severity !== 'high' && event.event.severity !== 'critical') return null;
    const result = await countRecentEvents(context.db, {
      tenantId: context.tenantUuid,
      windowSeconds: ONE_MINUTE,
      now: new Date(event.timestamp),
      source: event.source,
      severityIn: ['high', 'critical']
    });
    if (result.count < 8) return null;
    return {
      ruleId: 'APP-ERROR-BURST-001',
      title: 'Application Error Burst',
      explanation: `${result.count} high-severity events occurred within one minute for ${event.source}.`,
      eventIds: result.eventIds,
      firstSeen: result.firstSeen,
      lastSeen: result.lastSeen,
      relatedEventCount: result.count,
      hostName: event.host.name ?? undefined,
      dedupeKey: `APP-ERROR-BURST-001:${event.source}`
    };
  }
};

export const nginxErrorBurstRule: Rule = {
  metadata: {
    id: 'WEB-NGINX-ERROR-BURST-001',
    version: 1,
    name: 'Nginx Error Burst',
    description: 'Eight or more 5xx responses from the same source within one minute.',
    ruleType: 'threshold',
    severity: 'high',
    confidence: 65,
    requiredDataSources: ['nginx-access'],
    mitreTactics: ['Impact'],
    mitreTechniques: [],
    groupingFields: ['source'],
    timeWindowSeconds: ONE_MINUTE,
    suppressionWindowSeconds: 180,
    falsePositiveGuidance: 'A backend outage can cause a legitimate 5xx burst; check upstream service health first.',
    recommendedAction: 'Check application/backend health; if not an outage, investigate for exploitation attempts causing crashes.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    if (event.sourceType !== 'nginx' || (event.http.statusCode ?? 0) < 500) return null;
    const result = await countRecentEvents(context.db, {
      tenantId: context.tenantUuid,
      windowSeconds: ONE_MINUTE,
      now: new Date(event.timestamp),
      source: event.source,
      httpStatusGte: 500
    });
    if (result.count < 8) return null;
    return {
      ruleId: 'WEB-NGINX-ERROR-BURST-001',
      title: 'Nginx Error Burst',
      explanation: `${result.count} server-error responses occurred within one minute for ${event.source}.`,
      eventIds: result.eventIds,
      firstSeen: result.firstSeen,
      lastSeen: result.lastSeen,
      relatedEventCount: result.count,
      dedupeKey: `WEB-NGINX-ERROR-BURST-001:${event.source}`
    };
  }
};

export const excessive4xxRule: Rule = {
  metadata: {
    id: 'WEB-EXCESSIVE-4XX-001',
    version: 1,
    name: 'Excessive 401/403 Responses',
    description: 'Ten or more 401/403 responses from the same source IP within five minutes.',
    ruleType: 'threshold',
    severity: 'medium',
    confidence: 65,
    requiredDataSources: ['nginx-access', 'application-http'],
    mitreTactics: ['Credential Access', 'Discovery'],
    mitreTechniques: [],
    groupingFields: ['sourceIp'],
    timeWindowSeconds: FIVE_MINUTES,
    suppressionWindowSeconds: 180,
    falsePositiveGuidance: 'A misconfigured client retrying with stale credentials can trigger this; check for a single automated caller.',
    recommendedAction: 'Rate-limit the source IP and inspect targeted endpoints for a scanning pattern.'
  },
  async evaluate(event: StoredEvent, context: DetectionContext): Promise<Detection | null> {
    const status = event.http.statusCode ?? 0;
    if (status !== 401 && status !== 403) return null;
    if (!event.network.sourceIp) return null;
    const result = await countRecentEvents(context.db, {
      tenantId: context.tenantUuid,
      windowSeconds: FIVE_MINUTES,
      now: new Date(event.timestamp),
      sourceIp: event.network.sourceIp,
      httpStatusIn: [401, 403]
    });
    if (result.count < 10) return null;
    return {
      ruleId: 'WEB-EXCESSIVE-4XX-001',
      title: 'Excessive 401/403 Responses',
      explanation: `${result.count} 401/403 responses were observed for ${event.network.sourceIp} within five minutes.`,
      eventIds: result.eventIds,
      firstSeen: result.firstSeen,
      lastSeen: result.lastSeen,
      relatedEventCount: result.count,
      sourceIp: event.network.sourceIp,
      dedupeKey: `WEB-EXCESSIVE-4XX-001:${event.network.sourceIp}`
    };
  }
};

export const thresholdRules: Rule[] = [
  bruteForceRule,
  rdpBruteForceRule,
  passwordSprayRule,
  oneIpManyUsersRule,
  oneUserManyIpsRule,
  appErrorBurstRule,
  nginxErrorBurstRule,
  excessive4xxRule
];
