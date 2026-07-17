import type { Parser, ParsedFields } from '../types.js';

const KV_PAIR = /([\w.-]+)=("(?:[^"\\]|\\.)*"|\S+)/g;

function unquote(value: string): string {
  if (value.startsWith('"') && value.endsWith('"')) return value.slice(1, -1).replace(/\\"/g, '"');
  return value;
}

/** Generic `key=value key2="value with spaces"` line format used by many application and
 * firewall logs when no more specific parser matches. */
export const genericKvParser: Parser = {
  name: 'generic-kv',
  version: '1.0.0',

  canParse(input: unknown): boolean {
    if (typeof input !== 'string') return false;
    const matches = input.match(KV_PAIR);
    return (matches?.length ?? 0) >= 2;
  },

  parse(input: unknown): ParsedFields {
    const line = String(input);
    const fields: Record<string, string> = {};
    for (const match of line.matchAll(KV_PAIR)) {
      const key = match[1];
      const value = match[2];
      if (key && value !== undefined) fields[key.toLowerCase()] = unquote(value);
    }

    return {
      timestamp: fields.timestamp ?? fields.time,
      host: fields.host ?? fields.hostname,
      severity: fields.severity ?? fields.level,
      eventType: fields.eventtype ?? fields.category,
      action: fields.action,
      outcome: fields.outcome ?? fields.result,
      user: fields.user ?? fields.username,
      sourceIp: fields.src_ip ?? fields.srcip ?? fields.sourceip,
      destinationIp: fields.dst_ip ?? fields.dstip ?? fields.destinationip,
      statusCode: fields.status ? Number(fields.status) : undefined,
      message: line,
      raw: fields
    };
  }
};
