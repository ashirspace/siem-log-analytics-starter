import type { Parser, ParsedFields, ParserContext } from '../types.js';
import { normalizeSeverity } from '@siem/event-schema';

// Combined log format: IP - user [date] "METHOD path HTTP/x.y" status size "referer" "user-agent"
const COMBINED_LOG =
  /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)")?(?:\s+"([^"]*)")?/;

function parseNginxTimestamp(raw: string): string | undefined {
  // 17/Jul/2026:10:00:00 +0000
  const match = raw.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?/);
  if (!match) return undefined;
  const [, day, monStr, year, hour, minute, second, tz] = match;
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const month = months.indexOf(monStr ?? '');
  if (month === -1) return undefined;
  const iso = `${year}-${String(month + 1).padStart(2, '0')}-${day}T${hour}:${minute}:${second}${tz ? `${tz.slice(0, 3)}:${tz.slice(3)}` : 'Z'}`;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function severityForStatus(status: number): string {
  if (status >= 500) return 'high';
  if (status >= 400) return 'medium';
  return 'informational';
}

/**
 * Handles the Nginx "combined" access-log format (spec §9). Error-log parsing is intentionally
 * out of scope for this pass — access logs are what the mandatory web-attack detections
 * (SQLi/XSS/traversal/command-injection/JNDI, spec §15) need, and are what `samples/` ships.
 */
export const nginxAccessParser: Parser = {
  name: 'nginx-access',
  version: '1.0.0',

  canParse(input: unknown, ctx: ParserContext): boolean {
    if (typeof input !== 'string') return false;
    if (ctx.integration === 'nginx-access-log' || ctx.sourceType === 'nginx') return true;
    return COMBINED_LOG.test(input);
  },

  parse(input: unknown): ParsedFields {
    const line = String(input);
    const match = line.match(COMBINED_LOG);
    if (!match) {
      return { sourceType: 'nginx', eventType: 'web', message: line, raw: line };
    }
    const [, sourceIp, user, dateStr, method, path, statusStr, , , userAgent] = match;
    const status = Number(statusStr);

    return {
      timestamp: parseNginxTimestamp(dateStr ?? ''),
      sourceType: 'nginx',
      eventType: 'web',
      severity: normalizeSeverity(severityForStatus(status)),
      outcome: status < 400 ? 'success' : 'failure',
      user: user && user !== '-' ? user : undefined,
      sourceIp,
      httpMethod: method,
      url: path,
      statusCode: status,
      message: line,
      raw: { userAgent, line }
    };
  }
};
