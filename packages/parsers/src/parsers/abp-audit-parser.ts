import type { ParsedFields, Parser, ParserContext } from '../types.js';
import { ParseError } from '../types.js';

type RecordValue = Record<string, unknown>;

function isRecord(value: unknown): value is RecordValue {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function get(record: RecordValue, ...names: string[]): unknown {
  const wanted = new Set(names.map((name) => name.toLowerCase()));
  for (const [key, value] of Object.entries(record)) {
    if (wanted.has(key.toLowerCase()) && value !== undefined && value !== null) return value;
  }
  return undefined;
}

function text(value: unknown): string | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  return String(value);
}

function numberValue(value: unknown): number | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function bool(value: unknown): boolean {
  return value === true || String(value).toLowerCase() === 'true' || value === 1 || value === '1';
}

function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : value === undefined || value === null ? [] : [value];
}

function extraProperties(record: RecordValue): RecordValue {
  const value = get(record, 'ExtraProperties');
  return isRecord(value) ? value : {};
}

function classifyConnection(record: RecordValue): string | undefined {
  const extra = extraProperties(record);
  const explicit = text(get(extra, 'ConnectionType', 'NetworkType', 'ClientNetworkType'));
  if (explicit) return explicit;
  if (bool(get(extra, 'IsTor', 'Tor'))) return 'tor';
  if (bool(get(extra, 'IsVpn', 'Vpn'))) return 'vpn';
  if (bool(get(extra, 'IsProxy', 'Proxy'))) return 'proxy';
  if (bool(get(extra, 'IsBot', 'Bot'))) return 'bot';
  return undefined;
}

function firstAction(record: RecordValue): RecordValue {
  const action = list(get(record, 'Actions', 'AuditLogActions')).find(isRecord);
  return action ?? {};
}

function actionName(record: RecordValue): string | undefined {
  const action = firstAction(record);
  const service = text(get(action, 'ServiceName'));
  const method = text(get(action, 'MethodName'));
  return [service, method].filter(Boolean).join('.') || undefined;
}

function hasExceptions(record: RecordValue): boolean {
  return list(get(record, 'Exceptions', 'Exception')).some((value) => text(value));
}

function classifyEventType(url: string | undefined, action: string | undefined, entityChangeCount: number): string {
  const value = `${url ?? ''} ${action ?? ''}`.toLowerCase();
  if (/(login|logout|sign[-_]?in|auth|token|oauth|openid|connect\/token)/.test(value)) return 'authentication';
  if (entityChangeCount > 0) return 'change';
  return 'web';
}

function severityFor(status: number | undefined, exceptionPresent: boolean): string {
  if (exceptionPresent || (status ?? 0) >= 500) return 'high';
  if (status === 401 || status === 403) return 'medium';
  if ((status ?? 0) >= 400) return 'low';
  return 'informational';
}

/**
 * Parser for ABP Framework AuditLogInfo JSON. It accepts both the documented PascalCase
 * property names and the camelCase JSON produced by common ASP.NET serializers.
 */
export const abpAuditParser: Parser = {
  name: 'abp-audit',
  version: '1.0.0',

  canParse(input: unknown): boolean {
    if (!isRecord(input)) return false;
    const hasRequestIdentity = get(input, 'ExecutionTime') !== undefined
      && get(input, 'HttpMethod') !== undefined
      && get(input, 'Url') !== undefined;
    const hasAbpCollections = get(input, 'Actions', 'AuditLogActions', 'EntityChanges') !== undefined;
    return hasRequestIdentity && (hasAbpCollections || get(input, 'ApplicationName', 'ClientIpAddress') !== undefined);
  },

  parse(input: unknown, ctx: ParserContext): ParsedFields {
    if (!isRecord(input)) throw new ParseError('abp-audit', 'ABP audit input must be a JSON object');

    const applicationName = text(get(input, 'ApplicationName')) ?? ctx.source;
    const method = text(get(input, 'HttpMethod'));
    const url = text(get(input, 'Url'));
    const status = numberValue(get(input, 'HttpStatusCode'));
    const duration = numberValue(get(input, 'ExecutionDuration'));
    const userName = text(get(input, 'UserName'));
    const clientName = text(get(input, 'ClientName'));
    const action = actionName(input);
    const changes = list(get(input, 'EntityChanges'));
    const exceptionPresent = hasExceptions(input);
    const actor = userName ?? clientName;
    const summary = [
      method && url ? `${method.toUpperCase()} ${url}` : (action ?? url ?? method ?? 'ABP request'),
      status !== undefined ? `returned ${status}` : undefined,
      duration !== undefined ? `in ${duration} ms` : undefined,
      actor ? `by ${actor}` : undefined,
      exceptionPresent ? 'with an exception' : undefined
    ].filter(Boolean).join(' ');

    const labels: Record<string, string> = {};
    const labelValues: Array<[string, unknown]> = [
      ['abp.application_name', applicationName],
      ['abp.client_id', get(input, 'ClientId')],
      ['abp.client_name', clientName],
      ['abp.tenant_id', get(input, 'TenantId')],
      ['abp.tenant_name', get(input, 'TenantName')],
      ['abp.correlation_id', get(input, 'CorrelationId')],
      ['abp.execution_duration_ms', duration],
      ['abp.action', action],
      ['abp.entity_change_count', changes.length]
    ];
    for (const [key, value] of labelValues) {
      const normalized = text(value);
      if (normalized !== undefined) labels[key] = normalized;
    }

    return {
      timestamp: text(get(input, 'ExecutionTime')),
      source: applicationName,
      sourceType: 'abp-audit',
      host: applicationName,
      service: applicationName,
      severity: severityFor(status, exceptionPresent),
      eventType: classifyEventType(url, action, changes.length),
      action: action ?? method?.toLowerCase(),
      outcome: exceptionPresent || (status ?? 0) >= 400 ? 'failure' : 'success',
      userId: text(get(input, 'UserId')),
      user: actor,
      sourceIp: text(get(input, 'ClientIpAddress')),
      connectionType: classifyConnection(input),
      httpMethod: method,
      httpUserAgent: text(get(input, 'BrowserInfo')),
      statusCode: status,
      url,
      message: summary,
      labels,
      tags: [
        'abp-audit',
        ...(changes.length > 0 ? ['entity-changes'] : []),
        ...(exceptionPresent ? ['exception'] : [])
      ],
      traceId: text(get(input, 'CorrelationId')),
      requestId: text(get(extraProperties(input), 'RequestId')),
      raw: input
    };
  }
};
