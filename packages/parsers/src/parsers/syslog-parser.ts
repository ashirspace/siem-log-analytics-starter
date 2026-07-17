import type { Parser, ParsedFields } from '../types.js';

const SYSLOG_PREFIX = /^(\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s+([\w.-]+)(?:\[(\d+)\])?:\s*(.*)$/;

/** Generic RFC3164-shaped syslog line that isn't sshd/sudo (those are handled more precisely
 * by the linux-auth parser, which runs first in the registry). */
export const syslogParser: Parser = {
  name: 'syslog',
  version: '1.0.0',

  canParse(input: unknown): boolean {
    return typeof input === 'string' && SYSLOG_PREFIX.test(input);
  },

  parse(input: unknown): ParsedFields {
    const line = String(input);
    const match = line.match(SYSLOG_PREFIX);
    if (!match) return { eventType: 'application', message: line, raw: line };
    const [, , host, process, , body] = match;
    return {
      sourceType: 'linux',
      host,
      processName: process,
      eventType: 'application',
      message: body || line,
      raw: line
    };
  }
};
