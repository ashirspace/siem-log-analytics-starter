import { randomUUID } from 'node:crypto';
import { canonicalEventSchema, computeFingerprint, type CanonicalEvent, type Severity } from '@siem/event-schema';
import type { ParsedFields } from '@siem/parsers';
import { validateIp } from './ip.js';
import { normalizeOutcome } from './outcome.js';
import type { NormalizationConfiguration } from './config.js';

export interface NormalizeMeta {
  tenantId?: string;
  organizationId?: string;
  source: string;
  sourceType: string;
  collector?: string;
  integration?: string;
  parserName: string;
  parserVersion: string;
  requestId?: string;
}

function toUtcIsoString(value?: string): string {
  if (value) {
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) return parsed.toISOString();
  }
  return new Date().toISOString();
}

/**
 * Maps a parser's loosely-typed field bag onto the canonical, versioned event schema (spec
 * §11): UTC timestamps, the 5-level severity scale, validated IPs, a deterministic fingerprint,
 * and a fresh event id. Redaction is applied separately, by the caller, *after* this step —
 * normalization must not be the place secrets get scrubbed, because the raw archive writer
 * needs the redacted message this function returns as an input, not decide redaction itself.
 */
function normalizeConfiguredSeverity(value: string | number | undefined, config: NormalizationConfiguration): Severity {
  if (typeof value === 'number') {
    const match = [...config.numericSeverityThresholds]
      .sort((left, right) => right.minimum - left.minimum)
      .find((threshold) => value >= threshold.minimum);
    return match?.severity ?? config.defaultSeverity;
  }
  const normalized = value?.trim().toLowerCase();
  if (!normalized) return config.defaultSeverity;
  for (const [severity, aliases] of Object.entries(config.severityAliases)) {
    if (aliases.includes(normalized)) return severity as Severity;
  }
  return config.defaultSeverity;
}

export function normalizeToCanonicalEvent(
  fields: ParsedFields,
  meta: NormalizeMeta,
  config: NormalizationConfiguration
): CanonicalEvent {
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
    schemaVersion: config.schemaVersion,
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
      id: null,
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
      direction: null
    },
    http: {
      method: fields.httpMethod ?? null,
      url: fields.url ?? null,
      path: fields.url ? fields.url.split('?')[0] : null,
      statusCode: fields.statusCode ?? null,
      userAgent: null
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
      outcome: normalizeOutcome(fields.outcome, config),
      code: fields.eventCode ?? null,
      severity: normalizeConfiguredSeverity(fields.severity, config),
      riskScore: 0
    },

    message: fields.message,
    rawMessage: typeof fields.raw === 'string' ? fields.raw : JSON.stringify(fields.raw),

    geo: { country: null, region: null, city: null, latitude: null, longitude: null },
    threat: { reputation: 'unknown', confidence: 0, matches: [] },
    mitre: { tactics: [], techniques: [] },
    security: { redacted: false, redactedFields: [] },

    labels: {},
    tags: fields.tags ?? [],
    traceId: null,
    requestId: meta.requestId ?? null
  };

  return canonicalEventSchema.parse(candidate);
}
