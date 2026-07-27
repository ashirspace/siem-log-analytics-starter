import type { CanonicalEvent } from '@siem/event-schema';

/**
 * Maps the flat field names commonly used in Sigma rules (and in this project's own example
 * rules under rules/sigma/) onto the canonical event's nested structure. Unrecognized field
 * names still work via a best-effort flat lookup on the raw event object, but resolve to
 * `undefined` rather than throwing.
 */
const FIELD_ALIASES: Record<string, (event: CanonicalEvent) => unknown> = {
  eventType: (e) => e.event.type,
  action: (e) => e.event.action,
  outcome: (e) => e.event.outcome,
  severity: (e) => e.event.severity,
  eventCode: (e) => e.event.code,
  host: (e) => e.host.name,
  hostName: (e) => e.host.name,
  user: (e) => e.user.name,
  userName: (e) => e.user.name,
  sourceIp: (e) => e.network.sourceIp,
  destinationIp: (e) => e.network.destinationIp,
  processName: (e) => e.process.name,
  commandLine: (e) => e.process.commandLine,
  message: (e) => e.message,
  url: (e) => e.http.url,
  statusCode: (e) => e.http.statusCode,
  source: (e) => e.source,
  sourceType: (e) => e.sourceType
};

export function resolveField(event: CanonicalEvent, field: string): unknown {
  const resolver = FIELD_ALIASES[field];
  if (resolver) return resolver(event);
  return (event as unknown as Record<string, unknown>)[field];
}
