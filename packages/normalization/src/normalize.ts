import { randomUUID } from 'node:crypto';
import { canonicalEventSchema, computeFingerprint, normalizeSeverity, type CanonicalEvent } from '@siem/event-schema';
import type { ParsedFields } from '@siem/parsers';
import { validateIp } from './ip.js';
import { normalizeOutcome } from './outcome.js';

export interface NormalizeMeta {
  tenantId?: string;
  organizationId?: string;
  source: string;
  sourceType: string;
  collector?: string;
  integration?: string;
  parserName: string;
  parserVersion: string;
}

function toUtcIsoString(value?: string): string {
  if (value) {
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) return parsed.toISOString();
  }
  return new Date().toISOString();
}

function normalizeConnectionType(value?: string): 'direct' | 'third_party' | 'vpn' | 'proxy' | 'tor' | 'bot' | 'unknown' {
  if (!value) return 'unknown';
  const normalized = value.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (['direct', 'first_party', 'firstparty'].includes(normalized)) return 'direct';
  if (['third_party', 'thirdparty', 'service'].includes(normalized)) return 'third_party';
  if (['vpn', 'virtual_private_network'].includes(normalized)) return 'vpn';
  if (['proxy', 'anonymous_proxy', 'public_proxy'].includes(normalized)) return 'proxy';
  if (['tor', 'tor_exit', 'tor_exit_node'].includes(normalized)) return 'tor';
  if (['bot', 'crawler', 'spider', 'automated'].includes(normalized)) return 'bot';
  return 'unknown';
}

/**
 * Maps a parser's loosely-typed field bag onto the canonical, versioned event schema (spec
 * §11): UTC timestamps, the 5-level severity scale, validated IPs, a deterministic fingerprint,
 * and a fresh event id. Redaction is applied separately, by the caller, *after* this step —
 * normalization must not be the place secrets get scrubbed, because the raw archive writer
 * needs the redacted message this function returns as an input, not decide redaction itself.
 */
export function normalizeToCanonicalEvent(fields: ParsedFields, meta: NormalizeMeta): CanonicalEvent {
  const timestamp = toUtcIsoString(fields.timestamp);
  const receivedAt = new Date().toISOString();
  const sourceIp = validateIp(fields.sourceIp);
  const destinationIp = validateIp(fields.destinationIp);

  const fingerprint = computeFingerprint({
    source: fields.source ?? meta.source,
    sourceType: fields.sourceType ?? meta.sourceType,
    timestamp,
    message: fields.message,
    sourceIp,
    userName: fields.user,
    eventCode: fields.eventCode
  });

  const candidate = {
    schemaVersion: '1.0.0',
    id: randomUUID(),
    fingerprint,
    timestamp,
    receivedAt,
    processedAt: new Date().toISOString(),

    tenantId: meta.tenantId ?? 'default',
    organizationId: meta.organizationId ?? 'default',

    source: fields.source ?? meta.source,
    sourceType: fields.sourceType ?? meta.sourceType,
    collector: meta.collector ?? null,
    integration: meta.integration ?? null,

    parser: { name: meta.parserName, version: meta.parserVersion },

    host: {
      id: null,
      name: fields.host ?? null,
      ip: [],
      os: null,
      environment: fields.environment ?? null,
      criticality: null,
      owner: null,
      businessService: null,
      publicFacing: false
    },
    user: {
      id: fields.userId ?? null,
      name: fields.user ?? null,
      domain: fields.userDomain ?? null,
      email: null,
      department: null,
      role: null,
      privileged: false,
      accountStatus: null
    },
    network: {
      sourceIp: sourceIp ?? null,
      sourcePort: null,
      destinationIp: destinationIp ?? null,
      destinationPort: null,
      protocol: null,
      direction: null,
      connectionType: normalizeConnectionType(fields.connectionType)
    },
    http: {
      method: fields.httpMethod ?? null,
      url: fields.url ?? null,
      path: fields.url ? fields.url.split('?')[0] : null,
      statusCode: fields.statusCode ?? null,
      userAgent: fields.httpUserAgent ?? null
    },
    process: {
      name: fields.processName ?? null,
      path: null,
      pid: null,
      parentName: null,
      commandLine: fields.processCommandLine ?? null,
      hash: null
    },
    event: {
      category: fields.eventType ?? null,
      type: fields.eventType ?? null,
      action: fields.action ?? null,
      outcome: normalizeOutcome(fields.outcome),
      code: fields.eventCode ?? null,
      severity: normalizeSeverity(fields.severity),
      riskScore: 0
    },

    message: fields.message,
    rawMessage: typeof fields.raw === 'string' ? fields.raw : JSON.stringify(fields.raw),

    geo: {
      country: fields.country ?? null,
      region: fields.region ?? null,
      city: fields.city ?? null,
      latitude: null,
      longitude: null,
      accuracyRadiusKm: null
    },
    threat: { reputation: 'unknown', confidence: 0, matches: [] },
    mitre: { tactics: [], techniques: [] },
    security: { redacted: false, redactedFields: [] },

    labels: fields.labels ?? {},
    tags: fields.tags ?? [],
    traceId: fields.traceId ?? null,
    requestId: fields.requestId ?? null
  };

  return canonicalEventSchema.parse(candidate);
}
