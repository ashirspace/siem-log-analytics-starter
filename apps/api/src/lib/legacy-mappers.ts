import type { schema } from '@siem/database';
import type { Alert, ConnectionType, Incident, LogEvent, Severity } from '../types.js';

type EventRow = typeof schema.events.$inferSelect;
type AlertRow = typeof schema.alerts.$inferSelect;
type IncidentRow = typeof schema.incidents.$inferSelect;

const canonicalToLegacySeverity: Record<string, Severity> = {
  informational: 'info',
  low: 'low',
  medium: 'medium',
  high: 'high',
  critical: 'critical'
};

function mapSeverity(value: string): Severity {
  return canonicalToLegacySeverity[value] ?? 'info';
}

function mapConnectionType(doc: Record<string, any>): ConnectionType {
  const value = String(
    doc.network?.connectionType
    ?? doc.labels?.connectionType
    ?? ''
  ).trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (value === 'direct') return 'direct';
  if (value === 'third_party') return 'third_party';
  if (value === 'vpn') return 'vpn';
  if (value === 'tor') return 'tor';
  if (value === 'bot') return 'bot';
  if (value === 'proxy') return 'proxy';

  const tags = Array.isArray(doc.tags)
    ? doc.tags.map((tag: unknown) => String(tag).toLowerCase())
    : [];
  if (tags.some((tag: string) => tag === 'vpn' || tag.startsWith('vpn:'))) return 'vpn';
  if (tags.some((tag: string) => tag === 'tor' || tag.startsWith('tor:'))) return 'tor';
  if (tags.some((tag: string) => tag === 'bot' || tag.startsWith('bot:'))) return 'bot';
  if (tags.some((tag: string) => tag === 'proxy' || tag.startsWith('proxy:'))) return 'proxy';
  if (tags.some((tag: string) => ['third-party', 'third_party'].includes(tag))) return 'third_party';

  // Dashboard-managed HTTP ingestion is a direct server-to-SentinelFlow connection.
  if (String(doc.integration ?? '').startsWith('website-http:')) return 'direct';
  return 'unknown';
}

function isPrivateOrLocalIp(ip: unknown): boolean {
  if (typeof ip !== 'string') return false;
  if (ip === '::1' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  return parts[0] === 10
    || parts[0] === 127
    || (parts[0] === 169 && parts[1] === 254)
    || (parts[0] === 172 && (parts[1] ?? 0) >= 16 && (parts[1] ?? 0) <= 31)
    || (parts[0] === 192 && parts[1] === 168);
}

/**
 * The canonical event (stored verbatim in events.document, and what's published on
 * siem.logs.normalized) carries every field the legacy LogEvent shape needs — this is the one
 * place both the GET /api/logs history read and the live Socket.IO push map through, so they
 * can never drift from each other.
 */
export function canonicalDocumentToLegacyLogEvent(doc: Record<string, any>): LogEvent {
  return {
    id: doc.id,
    timestamp: doc.timestamp,
    receivedAt: doc.receivedAt,
    source: doc.source,
    sourceType: doc.sourceType,
    host: doc.host?.name ?? undefined,
    service: doc.host?.businessService ?? doc.source,
    environment: doc.host?.environment ?? undefined,
    severity: mapSeverity(doc.event?.severity ?? 'informational'),
    eventType: doc.event?.type ?? doc.sourceType,
    action: doc.event?.action ?? undefined,
    outcome: doc.event?.outcome ?? undefined,
    user: doc.user?.name ?? undefined,
    sourceIp: doc.network?.sourceIp ?? undefined,
    destinationIp: doc.network?.destinationIp ?? undefined,
    connectionType: mapConnectionType(doc),
    country: doc.geo?.country ?? undefined,
    region: doc.geo?.region ?? (isPrivateOrLocalIp(doc.network?.sourceIp) ? 'Local network' : undefined),
    city: doc.geo?.city ?? undefined,
    geoAccuracyRadiusKm: doc.geo?.accuracyRadiusKm ?? undefined,
    processName: doc.process?.name ?? undefined,
    statusCode: doc.http?.statusCode ?? undefined,
    url: doc.http?.url ?? undefined,
    message: doc.message ?? '',
    raw: doc.rawMessage ?? undefined,
    tags: doc.tags ?? []
  };
}

export function eventRowToLegacyLogEvent(row: EventRow): LogEvent {
  return canonicalDocumentToLegacyLogEvent(row.document as Record<string, any>);
}

const legacyAlertStatus = (status: string): Alert['status'] => {
  if (status === 'open' || status === 'reopened') return 'open';
  if (status === 'resolved' || status === 'closed' || status === 'false_positive') return 'closed';
  return 'acknowledged';
};

/**
 * row.createdAt/updatedAt come back as real Date objects when read from Drizzle, but as plain
 * ISO strings when this same mapper is applied to a JSON-decoded NATS message (the live
 * alerts.created feed) — new Date(x) accepts either, so both call sites can share one mapper.
 */
function toIso(value: Date | string): string {
  return new Date(value).toISOString();
}

export function alertRowToLegacyAlert(row: AlertRow, ruleKey: string): Alert {
  return {
    id: row.id,
    createdAt: toIso(row.createdAt),
    updatedAt: toIso(row.updatedAt),
    ruleId: ruleKey,
    title: row.title,
    description: row.explanation,
    severity: mapSeverity(row.severity),
    status: legacyAlertStatus(row.status),
    riskScore: row.riskScore,
    mitreTactics: row.mitreTactics,
    mitreTechniques: row.mitreTechniques,
    // Not populated here — no current UI reads this field on the legacy route, and joining
    // alert_events per row would cost a query per alert for no observed consumer.
    eventIds: [],
    sourceIp: row.sourceIp ?? undefined,
    user: row.userName ?? undefined,
    host: row.hostName ?? undefined,
    count: row.eventCount
  };
}

const legacyToCanonicalAlertStatus: Record<Alert['status'], 'open' | 'acknowledged' | 'closed'> = {
  open: 'open',
  acknowledged: 'acknowledged',
  closed: 'closed'
};

export function legacyAlertStatusToCanonical(status: Alert['status']): 'open' | 'acknowledged' | 'closed' {
  return legacyToCanonicalAlertStatus[status];
}

const legacyToCanonicalSeverity: Record<Severity, string> = {
  info: 'informational',
  low: 'low',
  medium: 'medium',
  high: 'high',
  critical: 'critical'
};

export function legacySeverityToCanonical(severity: Severity): 'informational' | 'low' | 'medium' | 'high' | 'critical' {
  return legacyToCanonicalSeverity[severity] as 'informational' | 'low' | 'medium' | 'high' | 'critical';
}

export function incidentRowToLegacyIncident(row: IncidentRow, alertId: string | undefined): Incident {
  return {
    id: row.id,
    createdAt: toIso(row.createdAt),
    alertId: alertId ?? '',
    title: row.title,
    priority: mapSeverity(row.priority),
    status: row.status === 'new' ? 'new' : row.status === 'resolved' || row.status === 'closed' ? 'resolved' : 'investigating',
    owner: row.ownerId ?? undefined,
    notes: row.notes ?? undefined
  };
}
