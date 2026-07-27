import type { Detection, Rule, StoredEvent } from '../types.js';
import {
  COMMAND_INJECTION_PATTERN,
  ENCODED_POWERSHELL_PATTERN,
  JNDI_PATTERN,
  LOCAL_ADMIN_CREATED_PATTERN,
  MALWARE_KEYWORD_PATTERN,
  POWERSHELL_DOWNLOAD_EXEC_PATTERN,
  PRIV_GROUP_CHANGE_PATTERN,
  SQLI_PATTERN,
  TRAVERSAL_PATTERN,
  XSS_PATTERN
} from '../helpers/patterns.js';

function decodedSecurityText(value: string): string {
  let decoded = value.replace(/\+/g, ' ');
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  return `${value} ${decoded}`;
}

function webPatternRule(id: string, name: string, pattern: RegExp, mitreTechniques: string[]): Rule {
  return {
    metadata: {
      id,
      version: 1,
      name,
      description: `Detects a request pattern associated with ${name.toLowerCase()}.`,
      ruleType: 'pattern',
      severity: 'high',
      confidence: 80,
      requiredDataSources: ['nginx-access', 'application-http'],
      mitreTactics: ['Initial Access'],
      mitreTechniques,
      groupingFields: ['sourceIp'],
      suppressionWindowSeconds: 120,
      falsePositiveGuidance:
        'Security scanners and automated vulnerability testing can trigger this rule legitimately; allowlist known scanner source IPs.',
      recommendedAction: 'Review the request, confirm whether it reached the application layer, and block the source if malicious.'
    },
    async evaluate(event: StoredEvent): Promise<Detection | null> {
      if (event.event.type !== 'web') return null;
      const haystack = decodedSecurityText(`${event.http.url ?? ''} ${event.message ?? ''}`);
      if (!pattern.test(haystack)) return null;
      return {
        ruleId: id,
        title: name,
        explanation: `The request "${event.http.url ?? event.message}" matched a ${name.toLowerCase()} pattern.`,
        eventIds: [event.dbId],
        firstSeen: event.timestamp,
        lastSeen: event.timestamp,
        relatedEventCount: 1,
        sourceIp: event.network.sourceIp ?? undefined,
        hostName: event.host.name ?? undefined,
        dedupeKey: `${id}:${event.network.sourceIp ?? event.host.name ?? 'unknown'}`
      };
    }
  };
}

export const sqlInjectionRule = webPatternRule('WEB-SQLI-001', 'SQL Injection', SQLI_PATTERN, ['T1190']);
export const xssRule = webPatternRule('WEB-XSS-001', 'Cross-Site Scripting', XSS_PATTERN, ['T1190']);
export const traversalRule = webPatternRule('WEB-TRAVERSAL-001', 'Directory Traversal', TRAVERSAL_PATTERN, ['T1190']);
export const commandInjectionRule = webPatternRule('WEB-CMD-INJECTION-001', 'Command Injection', COMMAND_INJECTION_PATTERN, [
  'T1190',
  'T1059'
]);
export const jndiRule = webPatternRule('WEB-JNDI-001', 'JNDI / Log4Shell-style Injection', JNDI_PATTERN, ['T1190', 'T1055']);

export const encodedPowershellRule: Rule = {
  metadata: {
    id: 'PROC-ENCODED-POWERSHELL-001',
    version: 1,
    name: 'Suspicious Encoded PowerShell',
    description: 'Detects PowerShell invoked with -EncodedCommand or FromBase64String, a common obfuscation technique.',
    ruleType: 'pattern',
    severity: 'critical',
    confidence: 85,
    requiredDataSources: ['windows-security', 'sysmon', 'powershell-operational'],
    mitreTactics: ['Execution', 'Defense Evasion'],
    mitreTechniques: ['T1059.001', 'T1027'],
    groupingFields: ['hostName'],
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'Some legitimate deployment/automation tooling uses encoded PowerShell; verify against known-good scripts.',
    recommendedAction: 'Isolate the host if unrecognized, capture the full command line, and inspect for follow-on activity.'
  },
  async evaluate(event: StoredEvent): Promise<Detection | null> {
    const haystack = `${event.process.commandLine ?? ''} ${event.message ?? ''}`;
    if (!/(powershell|pwsh)/i.test(`${event.process.name ?? ''} ${haystack}`)) return null;
    if (!ENCODED_POWERSHELL_PATTERN.test(haystack)) return null;
    return {
      ruleId: 'PROC-ENCODED-POWERSHELL-001',
      title: 'Suspicious Encoded PowerShell',
      explanation: 'A PowerShell process used an encoded or Base64-decoded command pattern.',
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      hostName: event.host.name ?? undefined,
      userName: event.user.name ?? undefined,
      dedupeKey: `PROC-ENCODED-POWERSHELL-001:${event.host.name ?? 'unknown'}`
    };
  }
};

export const powershellDownloadExecRule: Rule = {
  metadata: {
    id: 'PROC-POWERSHELL-DOWNLOAD-EXEC-001',
    version: 1,
    name: 'PowerShell Download-and-Execute',
    description: 'Detects PowerShell or shell commands that download content and pipe it directly into execution.',
    ruleType: 'pattern',
    severity: 'critical',
    confidence: 88,
    requiredDataSources: ['windows-security', 'sysmon', 'linux-auth'],
    mitreTactics: ['Execution', 'Command and Control'],
    mitreTechniques: ['T1059', 'T1105'],
    groupingFields: ['hostName'],
    suppressionWindowSeconds: 300,
    falsePositiveGuidance: 'Legitimate configuration-management tools (e.g. bootstrap scripts) can match; allowlist known deployment hosts.',
    recommendedAction: 'Treat as likely compromise: isolate the host and inspect outbound connections and the downloaded payload.'
  },
  async evaluate(event: StoredEvent): Promise<Detection | null> {
    const haystack = `${event.process.commandLine ?? ''} ${event.message ?? ''}`;
    if (!POWERSHELL_DOWNLOAD_EXEC_PATTERN.test(haystack)) return null;
    return {
      ruleId: 'PROC-POWERSHELL-DOWNLOAD-EXEC-001',
      title: 'PowerShell Download-and-Execute',
      explanation: 'A download-and-execute command pattern was observed.',
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      hostName: event.host.name ?? undefined,
      userName: event.user.name ?? undefined,
      dedupeKey: `PROC-POWERSHELL-DOWNLOAD-EXEC-001:${event.host.name ?? 'unknown'}`
    };
  }
};

export const malwareKeywordRule: Rule = {
  metadata: {
    id: 'MALWARE-KEYWORD-001',
    version: 1,
    name: 'Malware or C2 Indicator',
    description: 'Detects a high-confidence malware or command-and-control keyword in event text.',
    ruleType: 'pattern',
    severity: 'critical',
    confidence: 90,
    requiredDataSources: ['any'],
    mitreTactics: ['Command and Control', 'Impact'],
    mitreTechniques: ['T1071'],
    groupingFields: ['hostName', 'sourceIp'],
    suppressionWindowSeconds: 120,
    falsePositiveGuidance: 'Security-tool logs that discuss malware (e.g. an AV product\'s own alert text) can match; exclude known security-tool sources.',
    recommendedAction: 'Treat as a likely true positive; isolate the affected host pending investigation.'
  },
  async evaluate(event: StoredEvent): Promise<Detection | null> {
    if (!MALWARE_KEYWORD_PATTERN.test(event.message ?? '')) return null;
    return {
      ruleId: 'MALWARE-KEYWORD-001',
      title: 'Malware or C2 Indicator',
      explanation: 'The event contains a high-confidence malware or command-and-control indicator.',
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      hostName: event.host.name ?? undefined,
      sourceIp: event.network.sourceIp ?? undefined,
      dedupeKey: `MALWARE-KEYWORD-001:${event.host.name ?? event.network.sourceIp ?? 'unknown'}`
    };
  }
};

export const localAdminCreatedRule: Rule = {
  metadata: {
    id: 'IAM-LOCAL-ADMIN-CREATED-001',
    version: 1,
    name: 'Local Administrator Account Created',
    description: 'Detects creation of a new local administrator account.',
    ruleType: 'pattern',
    severity: 'high',
    confidence: 75,
    requiredDataSources: ['windows-security', 'linux-auth'],
    mitreTactics: ['Persistence'],
    mitreTechniques: ['T1136'],
    groupingFields: ['hostName'],
    suppressionWindowSeconds: 120,
    falsePositiveGuidance: 'Legitimate provisioning during host setup can match; correlate with change-management records.',
    recommendedAction: 'Confirm the account was authorized; disable it immediately if not.'
  },
  async evaluate(event: StoredEvent): Promise<Detection | null> {
    const isUserCreated = event.event.action === 'user-created';
    const matchesText = LOCAL_ADMIN_CREATED_PATTERN.test(event.message ?? '');
    if (!isUserCreated && !matchesText) return null;
    return {
      ruleId: 'IAM-LOCAL-ADMIN-CREATED-001',
      title: 'Local Administrator Account Created',
      explanation: `A new local administrator-capable account was created${event.user.name ? ` (${event.user.name})` : ''}.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      hostName: event.host.name ?? undefined,
      userName: event.user.name ?? undefined,
      dedupeKey: `IAM-LOCAL-ADMIN-CREATED-001:${event.host.name ?? 'unknown'}:${event.user.name ?? 'unknown'}`
    };
  }
};

export const privilegedGroupAddedRule: Rule = {
  metadata: {
    id: 'IAM-PRIV-GROUP-ADDED-001',
    version: 1,
    name: 'User Added to Privileged Group',
    description: 'Detects a user being added to an administrative, sudo, or domain-admin group.',
    ruleType: 'pattern',
    severity: 'critical',
    confidence: 85,
    requiredDataSources: ['windows-security', 'linux-auth'],
    mitreTactics: ['Privilege Escalation', 'Persistence'],
    mitreTechniques: ['T1098'],
    groupingFields: ['userName'],
    suppressionWindowSeconds: 120,
    falsePositiveGuidance: 'Legitimate access-request workflows can match; correlate with an approved change ticket.',
    recommendedAction: 'Verify the change was authorized; revert immediately if not, and review the actor who made the change.'
  },
  async evaluate(event: StoredEvent): Promise<Detection | null> {
    const isKnownAction = event.event.action === 'added-to-privileged-group' || event.event.action === 'sudo';
    const matchesText = PRIV_GROUP_CHANGE_PATTERN.test(event.message ?? '');
    if (!isKnownAction && !matchesText) return null;
    return {
      ruleId: 'IAM-PRIV-GROUP-ADDED-001',
      title: 'User Added to Privileged Group',
      explanation: `A privileged-group membership change was observed${event.user.name ? ` for ${event.user.name}` : ''}.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      hostName: event.host.name ?? undefined,
      userName: event.user.name ?? undefined,
      dedupeKey: `IAM-PRIV-GROUP-ADDED-001:${event.user.name ?? event.host.name ?? 'unknown'}`
    };
  }
};

export const suspiciousServiceCreatedRule: Rule = {
  metadata: {
    id: 'PROC-SUSPICIOUS-SERVICE-001',
    version: 1,
    name: 'Suspicious Windows Service Creation',
    description: 'Detects a new Windows service being installed, a common persistence mechanism.',
    ruleType: 'pattern',
    severity: 'high',
    confidence: 70,
    requiredDataSources: ['windows-security', 'sysmon'],
    mitreTactics: ['Persistence', 'Privilege Escalation'],
    mitreTechniques: ['T1543.003'],
    groupingFields: ['hostName'],
    suppressionWindowSeconds: 120,
    falsePositiveGuidance: 'Routine software installation legitimately creates services; correlate with known change windows.',
    recommendedAction: 'Verify the service binary and publisher; remove if unrecognized.'
  },
  async evaluate(event: StoredEvent): Promise<Detection | null> {
    if (event.event.action !== 'service-installed') return null;
    return {
      ruleId: 'PROC-SUSPICIOUS-SERVICE-001',
      title: 'Suspicious Windows Service Creation',
      explanation: `A new service was installed on ${event.host.name ?? 'an unknown host'}.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      hostName: event.host.name ?? undefined,
      dedupeKey: `PROC-SUSPICIOUS-SERVICE-001:${event.host.name ?? 'unknown'}`
    };
  }
};

export const anonymizedSensitiveAccessRule: Rule = {
  metadata: {
    id: 'WEB-ANONYMIZED-SENSITIVE-ACCESS-001',
    version: 1,
    name: 'Anonymized Client Probing Sensitive Endpoint',
    description: 'Detects a failed request to an authentication or administration endpoint from explicitly identified Tor, proxy, or bot traffic.',
    ruleType: 'pattern',
    severity: 'high',
    confidence: 75,
    requiredDataSources: ['application-http', 'cdn-waf', 'abp-audit'],
    mitreTactics: ['Reconnaissance', 'Credential Access', 'Command and Control'],
    mitreTechniques: ['T1595', 'T1110', 'T1090'],
    groupingFields: ['sourceIp'],
    suppressionWindowSeconds: 180,
    falsePositiveGuidance:
      'Privacy tools, corporate proxies, uptime monitors, and approved security scanners can be legitimate. Confirm the source classification and request owner.',
    recommendedAction:
      'Review adjacent requests from the source, validate the CDN/WAF classification, rate-limit or challenge the client, and block it if malicious.'
  },
  async evaluate(event: StoredEvent): Promise<Detection | null> {
    const connectionType = event.network.connectionType;
    if (connectionType !== 'tor' && connectionType !== 'proxy' && connectionType !== 'bot') return null;
    const target = `${event.http.path ?? ''} ${event.http.url ?? ''}`.toLowerCase();
    if (!/(\/admin(?:\/|$)|\/connect\/token|\/login(?:\/|$)|\/sign[-_]?in(?:\/|$)|\/api\/auth(?:\/|$)|\/account(?:\/|$))/.test(target)) {
      return null;
    }
    const failed = event.event.outcome === 'failure'
      || event.http.statusCode === 401
      || event.http.statusCode === 403
      || (event.http.statusCode ?? 0) >= 400;
    if (!failed) return null;

    const actor = event.network.sourceIp ?? event.user.name ?? 'unknown actor';
    return {
      ruleId: 'WEB-ANONYMIZED-SENSITIVE-ACCESS-001',
      title: 'Anonymized Client Probing Sensitive Endpoint',
      explanation: `${actor} made a failed request to ${event.http.path ?? event.http.url ?? 'a sensitive endpoint'} using traffic classified as ${connectionType}.`,
      eventIds: [event.dbId],
      firstSeen: event.timestamp,
      lastSeen: event.timestamp,
      relatedEventCount: 1,
      sourceIp: event.network.sourceIp ?? undefined,
      userName: event.user.name ?? undefined,
      hostName: event.host.name ?? undefined,
      destinationIp: event.network.destinationIp ?? undefined,
      dedupeKey: `WEB-ANONYMIZED-SENSITIVE-ACCESS-001:${actor}:${connectionType}`
    };
  }
};

export const patternRules: Rule[] = [
  sqlInjectionRule,
  xssRule,
  traversalRule,
  commandInjectionRule,
  jndiRule,
  encodedPowershellRule,
  powershellDownloadExecRule,
  malwareKeywordRule,
  localAdminCreatedRule,
  privilegedGroupAddedRule,
  suspiciousServiceCreatedRule,
  anonymizedSensitiveAccessRule
];
