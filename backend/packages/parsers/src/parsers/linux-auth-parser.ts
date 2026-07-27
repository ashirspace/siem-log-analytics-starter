import type { Parser, ParsedFields, ParserContext } from '../types.js';

const SYSLOG_PREFIX = /^(\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s+([\w.-]+)(?:\[(\d+)\])?:\s*(.*)$/;
const FAILED_PASSWORD = /Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)/i;
const ACCEPTED_PASSWORD = /Accepted password for (\S+) from (\S+) port (\d+)/i;
const SUDO_COMMAND = /(\S+)\s*:\s*.*COMMAND=(.+)$/;
const USERADD = /new user:\s*name=(\S+)/i;

function currentYearTimestamp(syslogTime: string): string {
  const parsed = new Date(`${syslogTime} ${new Date().getUTCFullYear()} UTC`);
  return Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
}

/**
 * Handles classic Linux `/var/log/auth.log`-style syslog lines: sshd authentication and sudo
 * command invocations (spec §9 "Linux ... SSH failures and successes; sudo"). Generic syslog
 * lines that aren't sshd/sudo fall through to the plain syslog parser instead.
 */
export const linuxAuthParser: Parser = {
  name: 'linux-auth',
  version: '1.0.0',

  canParse(input: unknown, ctx: ParserContext): boolean {
    if (typeof input !== 'string') return false;
    if (ctx.integration === 'auth-log' || ctx.sourceType === 'linux') {
      return /sshd|sudo/i.test(input) || SYSLOG_PREFIX.test(input);
    }
    return /sshd(?:\[\d+\])?:/i.test(input) || /sudo:/i.test(input);
  },

  parse(input: unknown): ParsedFields {
    const line = String(input);
    const match = line.match(SYSLOG_PREFIX);
    const [, syslogTime, host, process, , rest] = match ?? [undefined, undefined, undefined, undefined, undefined, line];
    const body = rest ?? line;

    const failed = body.match(FAILED_PASSWORD);
    if (failed) {
      return {
        timestamp: syslogTime ? currentYearTimestamp(syslogTime) : undefined,
        sourceType: 'linux',
        host,
        processName: process,
        eventType: 'authentication',
        action: 'ssh-login',
        outcome: 'failure',
        severity: 'medium',
        user: failed[1],
        sourceIp: failed[2],
        message: line,
        raw: line
      };
    }

    const accepted = body.match(ACCEPTED_PASSWORD);
    if (accepted) {
      return {
        timestamp: syslogTime ? currentYearTimestamp(syslogTime) : undefined,
        sourceType: 'linux',
        host,
        processName: process,
        eventType: 'authentication',
        action: 'ssh-login',
        outcome: 'success',
        severity: 'informational',
        user: accepted[1],
        sourceIp: accepted[2],
        message: line,
        raw: line
      };
    }

    if (process === 'sudo') {
      const sudo = body.match(SUDO_COMMAND);
      return {
        timestamp: syslogTime ? currentYearTimestamp(syslogTime) : undefined,
        sourceType: 'linux',
        host,
        processName: process,
        eventType: 'iam',
        action: 'sudo',
        outcome: 'success',
        severity: 'medium',
        user: sudo?.[1],
        processCommandLine: sudo?.[2],
        message: line,
        raw: line
      };
    }

    const useradd = body.match(USERADD);
    if (useradd) {
      return {
        timestamp: syslogTime ? currentYearTimestamp(syslogTime) : undefined,
        sourceType: 'linux',
        host,
        processName: process,
        eventType: 'iam',
        action: 'user-created',
        outcome: 'success',
        severity: 'high',
        user: useradd[1],
        message: line,
        raw: line
      };
    }

    return {
      timestamp: syslogTime ? currentYearTimestamp(syslogTime) : undefined,
      sourceType: 'linux',
      host,
      processName: process,
      eventType: 'application',
      message: line,
      raw: line
    };
  }
};
