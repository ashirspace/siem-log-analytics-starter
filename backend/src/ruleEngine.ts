import { randomUUID } from 'node:crypto';
import type { Alert, LogEvent, Severity } from './types.js';

interface RuleContext {
  allEvents: LogEvent[];
  existingAlerts: Alert[];
}

interface Detection {
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  riskScore: number;
  mitreTactics: string[];
  mitreTechniques: string[];
  relatedEvents: LogEvent[];
  dedupeKey: string;
}

const FIVE_MINUTES = 5 * 60 * 1000;
const ONE_MINUTE = 60 * 1000;
const DEDUPE_WINDOW = 2 * 60 * 1000;

export function evaluateRules(event: LogEvent, context: RuleContext): Alert[] {
  const detections: Detection[] = [];
  const now = Date.parse(event.timestamp);
  const recent5m = context.allEvents.filter((item) => now - Date.parse(item.timestamp) <= FIVE_MINUTES);
  const recent1m = context.allEvents.filter((item) => now - Date.parse(item.timestamp) <= ONE_MINUTE);
  const message = event.message.toLowerCase();

  if (event.eventType === 'authentication' && event.outcome === 'failure') {
    const sameActor = recent5m.filter((item) =>
      item.eventType === 'authentication' &&
      item.outcome === 'failure' &&
      (event.sourceIp ? item.sourceIp === event.sourceIp : item.user === event.user)
    );
    if (sameActor.length >= 5) {
      detections.push({
        ruleId: 'AUTH-BRUTE-FORCE-001',
        title: 'Possible brute-force authentication attack',
        description: `${sameActor.length} failed login attempts were observed within five minutes.`,
        severity: sameActor.length >= 10 ? 'critical' : 'high',
        riskScore: Math.min(100, 55 + sameActor.length * 4),
        mitreTactics: ['Credential Access'],
        mitreTechniques: ['T1110 Brute Force'],
        relatedEvents: sameActor.slice(-20),
        dedupeKey: `AUTH-BRUTE-FORCE-001:${event.sourceIp ?? event.user ?? event.host ?? 'unknown'}`
      });
    }
  }

  if (
    event.eventType === 'iam' &&
    /(add(ed)? to (admin|sudo)|role.?change|privilege escalation|administrator granted|sudoers)/i.test(event.message)
  ) {
    detections.push({
      ruleId: 'IAM-PRIV-ESC-001',
      title: 'Privileged access change detected',
      description: 'A user or process appears to have received elevated privileges.',
      severity: 'critical',
      riskScore: 90,
      mitreTactics: ['Privilege Escalation', 'Persistence'],
      mitreTechniques: ['T1098 Account Manipulation'],
      relatedEvents: [event],
      dedupeKey: `IAM-PRIV-ESC-001:${event.user ?? event.host ?? 'unknown'}`
    });
  }

  if (
    event.eventType === 'process' &&
    /(powershell|cmd\.exe|bash|sh)/i.test(`${event.processName ?? ''} ${event.message}`) &&
    /(encodedcommand|frombase64string|curl\s+.*\|\s*(bash|sh)|wget\s+.*\|\s*(bash|sh)|-enc\b)/i.test(event.message)
  ) {
    detections.push({
      ruleId: 'PROC-SUSPICIOUS-001',
      title: 'Suspicious command execution',
      description: 'A shell or PowerShell process used an encoded or download-and-execute pattern.',
      severity: 'critical',
      riskScore: 95,
      mitreTactics: ['Execution', 'Defense Evasion'],
      mitreTechniques: ['T1059 Command and Scripting Interpreter', 'T1027 Obfuscated Files or Information'],
      relatedEvents: [event],
      dedupeKey: `PROC-SUSPICIOUS-001:${event.host ?? event.sourceIp ?? 'unknown'}`
    });
  }

  if (
    event.eventType === 'web' &&
    /(union\s+select|or\s+1=1|<script|\.\.\/\.\.\/|%2e%2e%2f|etc\/passwd|cmd=|jndi:ldap)/i.test(`${event.url ?? ''} ${event.message}`)
  ) {
    detections.push({
      ruleId: 'WEB-ATTACK-001',
      title: 'Possible web application attack',
      description: 'The request contains a pattern associated with SQL injection, XSS, traversal, command injection, or JNDI exploitation.',
      severity: 'high',
      riskScore: 82,
      mitreTactics: ['Initial Access'],
      mitreTechniques: ['T1190 Exploit Public-Facing Application'],
      relatedEvents: [event],
      dedupeKey: `WEB-ATTACK-001:${event.sourceIp ?? event.host ?? 'unknown'}`
    });
  }

  if (event.severity === 'high' || event.severity === 'critical') {
    const sameServiceErrors = recent1m.filter((item) =>
      (item.severity === 'high' || item.severity === 'critical') &&
      (item.service ?? item.source) === (event.service ?? event.source)
    );
    if (sameServiceErrors.length >= 8) {
      detections.push({
        ruleId: 'APP-ERROR-BURST-001',
        title: 'Application error burst',
        description: `${sameServiceErrors.length} high-severity events occurred for the same service within one minute.`,
        severity: 'high',
        riskScore: 70,
        mitreTactics: ['Impact'],
        mitreTechniques: ['Service Disruption / Availability Impact'],
        relatedEvents: sameServiceErrors.slice(-30),
        dedupeKey: `APP-ERROR-BURST-001:${event.service ?? event.source}`
      });
    }
  }

  if (/malware|ransomware|trojan|c2 beacon|command and control/i.test(message)) {
    detections.push({
      ruleId: 'MALWARE-KEYWORD-001',
      title: 'Malware-related event detected',
      description: 'The event contains a high-confidence malware or command-and-control indicator.',
      severity: 'critical',
      riskScore: 98,
      mitreTactics: ['Command and Control', 'Impact'],
      mitreTechniques: ['T1071 Application Layer Protocol'],
      relatedEvents: [event],
      dedupeKey: `MALWARE-KEYWORD-001:${event.host ?? event.sourceIp ?? event.source}`
    });
  }

  return detections
    .filter((detection) => !isRecentlyAlerted(detection.dedupeKey, context.existingAlerts))
    .map(toAlert);
}

function isRecentlyAlerted(dedupeKey: string, alerts: Alert[]): boolean {
  const cutoff = Date.now() - DEDUPE_WINDOW;
  return alerts.some((alert) =>
    `${alert.ruleId}:${alert.sourceIp ?? alert.user ?? alert.host ?? 'unknown'}` === dedupeKey &&
    Date.parse(alert.createdAt) >= cutoff
  );
}

function toAlert(detection: Detection): Alert {
  const latest = detection.relatedEvents.at(-1);
  const now = new Date().toISOString();
  return {
    id: randomUUID(),
    createdAt: now,
    updatedAt: now,
    ruleId: detection.ruleId,
    title: detection.title,
    description: detection.description,
    severity: detection.severity,
    status: 'open',
    riskScore: detection.riskScore,
    mitreTactics: detection.mitreTactics,
    mitreTechniques: detection.mitreTechniques,
    eventIds: detection.relatedEvents.map((item) => item.id),
    sourceIp: latest?.sourceIp,
    user: latest?.user,
    host: latest?.host,
    count: detection.relatedEvents.length
  };
}
