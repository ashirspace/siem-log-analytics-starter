import type { Parser, ParsedFields, ParserContext } from '../types.js';
import { ParseError } from '../types.js';

/** Common Windows Security / Sysmon event IDs this project can label out of the box. */
const EVENT_CODE_MAP: Record<string, { eventType: string; action: string; outcome: string; severity: string }> = {
  '4624': { eventType: 'authentication', action: 'login', outcome: 'success', severity: 'informational' },
  '4625': { eventType: 'authentication', action: 'login', outcome: 'failure', severity: 'medium' },
  '4634': { eventType: 'authentication', action: 'logoff', outcome: 'success', severity: 'informational' },
  '4648': { eventType: 'authentication', action: 'explicit-credential-logon', outcome: 'success', severity: 'medium' },
  '4672': { eventType: 'iam', action: 'special-privileges-assigned', outcome: 'success', severity: 'medium' },
  '4720': { eventType: 'iam', action: 'user-created', outcome: 'success', severity: 'high' },
  '4732': { eventType: 'iam', action: 'added-to-privileged-group', outcome: 'success', severity: 'critical' },
  '4728': { eventType: 'iam', action: 'added-to-privileged-group', outcome: 'success', severity: 'critical' },
  '4756': { eventType: 'iam', action: 'added-to-privileged-group', outcome: 'success', severity: 'critical' },
  '4697': { eventType: 'process', action: 'service-installed', outcome: 'success', severity: 'high' },
  '7045': { eventType: 'process', action: 'service-installed', outcome: 'success', severity: 'high' },
  '4778': { eventType: 'authentication', action: 'rdp-session-reconnect', outcome: 'success', severity: 'informational' },
  '4779': { eventType: 'authentication', action: 'rdp-session-disconnect', outcome: 'success', severity: 'informational' },
  '1': { eventType: 'process', action: 'process-created', outcome: 'success', severity: 'informational' } // Sysmon
};

function isWindowsShaped(record: Record<string, unknown>): boolean {
  return (
    'EventID' in record ||
    'EventId' in record ||
    'Provider' in record ||
    'Channel' in record ||
    'Computer' in record
  );
}

/**
 * Handles JSON representations of Windows Security / Sysmon / PowerShell-Operational events
 * (spec §9). No real Windows host is required for the local demo — `samples/` ships safe JSON
 * fixtures shaped like this parser expects.
 */
export const windowsEventParser: Parser = {
  name: 'windows-event-json',
  version: '1.0.0',

  canParse(input: unknown, ctx: ParserContext): boolean {
    if (ctx.integration === 'windows-event-log' || ctx.sourceType === 'windows') {
      if (typeof input === 'object' && input !== null) return true;
    }
    if (input && typeof input === 'object') return isWindowsShaped(input as Record<string, unknown>);
    return false;
  },

  parse(input: unknown): ParsedFields {
    if (!input || typeof input !== 'object') {
      throw new ParseError('windows-event-json', 'Input is not an object');
    }
    const record = input as Record<string, unknown>;
    const eventCode = String(record.EventID ?? record.EventId ?? '');
    const mapping = EVENT_CODE_MAP[eventCode];

    const targetUser = record.TargetUserName ?? record.SubjectUserName ?? record.User;
    const sourceIp = record.IpAddress ?? record.SourceAddress;

    const message =
      (record.Message as string | undefined) ??
      `Windows event ${eventCode} on ${record.Computer ?? 'unknown-host'}`;

    return {
      timestamp: (record.TimeCreated as string) ?? (record['@timestamp'] as string),
      sourceType: 'windows',
      host: record.Computer as string | undefined,
      severity: mapping?.severity,
      eventType: mapping?.eventType ?? 'application',
      action: mapping?.action ?? (record.EventType as string | undefined),
      outcome: mapping?.outcome,
      eventCode,
      user: targetUser as string | undefined,
      userDomain: record.TargetDomainName as string | undefined,
      sourceIp: sourceIp as string | undefined,
      processName: (record.NewProcessName as string) ?? (record.Image as string),
      processCommandLine: record.CommandLine as string | undefined,
      message,
      raw: record
    };
  }
};
