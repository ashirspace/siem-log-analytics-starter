import type { Parser, ParsedFields, ParserContext } from '../types.js';
import { ParseError } from '../types.js';

function firstOf(record: Record<string, unknown>, keys: string[]): unknown {
  for (const key of keys) {
    if (record[key] !== undefined && record[key] !== null) return record[key];
  }
  return undefined;
}

function asString(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  return String(value);
}

function asNumber(value: unknown): number | undefined {
  if (value === undefined || value === null || value === '') return undefined;
  const num = Number(value);
  return Number.isNaN(num) ? undefined : num;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

/**
 * Handles structured JSON application logs (spec §9 "Node.js; Python; Java; REST APIs") and
 * doubles as the generic fallback for any already-parsed object body, since most sources this
 * project targets emit JSON one way or another.
 */
export const jsonParser: Parser = {
  name: 'json',
  version: '1.0.0',

  canParse(input: unknown): boolean {
    if (input && typeof input === 'object') return true;
    if (typeof input === 'string') {
      const trimmed = input.trim();
      return trimmed.startsWith('{') && trimmed.endsWith('}');
    }
    return false;
  },

  parse(input: unknown, ctx: ParserContext): ParsedFields {
    let record: Record<string, unknown>;
    if (typeof input === 'string') {
      try {
        const parsed = JSON.parse(input) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new ParseError('json', 'JSON input must be an object');
        }
        record = parsed as Record<string, unknown>;
      } catch (error) {
        if (error instanceof ParseError) throw error;
        throw new ParseError('json', 'Input is not valid JSON', error);
      }
    } else if (input && typeof input === 'object' && !Array.isArray(input)) {
      record = input as Record<string, unknown>;
    } else {
      throw new ParseError('json', 'Input is neither an object nor a JSON string');
    }

    const message = asString(firstOf(record, ['message', 'log', 'msg'])) ?? JSON.stringify(record);
    const network = asRecord(record.network);
    const geo = asRecord(record.geo);

    return {
      timestamp: asString(firstOf(record, ['timestamp', 'time', '@timestamp'])),
      source: asString(firstOf(record, ['source', 'service', 'host'])) ?? ctx.source,
      sourceType: asString(record.sourceType) ?? ctx.sourceType,
      host: asString(firstOf(record, ['host', 'hostname'])),
      service: asString(record.service),
      environment: asString(record.environment),
      severity: asString(firstOf(record, ['severity', 'level'])),
      eventType: asString(firstOf(record, ['eventType', 'category'])),
      action: asString(record.action),
      outcome: asString(record.outcome),
      eventCode: asString(firstOf(record, ['eventCode', 'code'])),
      user: asString(firstOf(record, ['user', 'username', 'userName'])),
      sourceIp: asString(firstOf(record, ['sourceIp', 'src_ip', 'clientIp', 'ip'])),
      destinationIp: asString(firstOf(record, ['destinationIp', 'dest_ip'])),
      connectionType: asString(
        firstOf(record, ['connectionType', 'connection_type', 'networkType'])
        ?? firstOf(network, ['connectionType', 'connection_type', 'type'])
      ),
      country: asString(record.country ?? geo.country),
      region: asString(record.region ?? geo.region),
      city: asString(record.city ?? geo.city),
      processName: asString(firstOf(record, ['processName', 'process'])),
      processCommandLine: asString(firstOf(record, ['commandLine', 'cmdline'])),
      httpMethod: asString(record.method),
      statusCode: asNumber(firstOf(record, ['statusCode', 'status'])),
      url: asString(record.url),
      message,
      tags: Array.isArray(record.tags) ? (record.tags as string[]) : undefined,
      raw: record
    };
  }
};
