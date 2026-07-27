import { describe, expect, it } from 'vitest';
import { ParserRegistry, DEFAULT_PARSERS } from '../registry.js';
import { jsonParser } from '../parsers/json-parser.js';
import { windowsEventParser } from '../parsers/windows-event-parser.js';
import { linuxAuthParser } from '../parsers/linux-auth-parser.js';
import { nginxAccessParser } from '../parsers/nginx-access-parser.js';
import { genericKvParser } from '../parsers/generic-kv-parser.js';
import { fallbackTextParser } from '../parsers/fallback-text-parser.js';
import { abpAuditParser } from '../parsers/abp-audit-parser.js';

const registry = new ParserRegistry();

describe('json parser', () => {
  it('parses a structured application log object (positive)', () => {
    expect(jsonParser.canParse({ message: 'ok', severity: 'info' }, {})).toBe(true);
    const result = jsonParser.parse({ message: 'db timeout', severity: 'error', service: 'billing-api' }, {});
    expect(result.severity).toBe('error');
    expect(result.message).toBe('db timeout');
  });

  it('does not match a non-JSON string (negative)', () => {
    expect(jsonParser.canParse('plain text line', {})).toBe(false);
  });

  it('parses connection type and nested geographical metadata', () => {
    const result = jsonParser.parse(
      {
        message: 'authentication failed',
        network: { connectionType: 'vpn' },
        geo: { country: 'India', region: 'Karnataka', city: 'Bengaluru' }
      },
      {}
    );
    expect(result.connectionType).toBe('vpn');
    expect(result.country).toBe('India');
    expect(result.region).toBe('Karnataka');
    expect(result.city).toBe('Bengaluru');
  });
});

describe('ABP audit parser', () => {
  const audit = {
    ApplicationName: 'abp-live-api',
    UserId: '2fced914-0e5c-4f70-a1bc-acde200f9123',
    UserName: 'editor@example.test',
    TenantName: 'newsroom',
    ExecutionTime: '2026-07-24T12:30:00Z',
    ExecutionDuration: 184,
    ClientIpAddress: '198.51.100.20',
    CorrelationId: 'corr-123',
    BrowserInfo: 'Mozilla/5.0',
    HttpMethod: 'POST',
    HttpStatusCode: 401,
    Url: '/connect/token',
    Actions: [{ ServiceName: 'IdentitySessionAppService', MethodName: 'LoginAsync' }],
    EntityChanges: [],
    Exceptions: [],
    ExtraProperties: { ConnectionType: 'vpn', RequestId: 'req-123' }
  };

  it('preserves ABP request, actor, target, correlation and network facts', () => {
    expect(abpAuditParser.canParse(audit, {})).toBe(true);
    const result = abpAuditParser.parse(audit, {});
    expect(result).toMatchObject({
      source: 'abp-live-api',
      sourceType: 'abp-audit',
      eventType: 'authentication',
      action: 'IdentitySessionAppService.LoginAsync',
      outcome: 'failure',
      severity: 'medium',
      user: 'editor@example.test',
      sourceIp: '198.51.100.20',
      connectionType: 'vpn',
      httpMethod: 'POST',
      statusCode: 401,
      url: '/connect/token',
      traceId: 'corr-123',
      requestId: 'req-123'
    });
  });

  it('does not claim a generic JSON record is an ABP audit record', () => {
    expect(abpAuditParser.canParse({ message: 'ordinary application log', level: 'info' }, {})).toBe(false);
  });

  it('is selected before the generic JSON parser', () => {
    expect(registry.parse(audit, {}).parserName).toBe('abp-audit');
  });
});

describe('windows event parser', () => {
  it('maps EventID 4625 to a failed authentication (positive)', () => {
    const input = { EventID: 4625, Computer: 'WIN-DC01', TargetUserName: 'admin', IpAddress: '203.0.113.5' };
    expect(windowsEventParser.canParse(input, {})).toBe(true);
    const result = windowsEventParser.parse(input, {});
    expect(result.eventType).toBe('authentication');
    expect(result.outcome).toBe('failure');
    expect(result.user).toBe('admin');
    expect(result.sourceIp).toBe('203.0.113.5');
  });

  it('maps EventID 4732 to a critical privileged-group addition', () => {
    const input = { EventID: 4732, Computer: 'WIN-DC01', TargetUserName: 'newadmin' };
    const result = windowsEventParser.parse(input, {});
    expect(result.severity).toBe('critical');
    expect(result.action).toBe('added-to-privileged-group');
  });

  it('does not match a plain string (negative)', () => {
    expect(windowsEventParser.canParse('not windows', {})).toBe(false);
  });
});

describe('linux auth parser', () => {
  const failedLine = 'Jan 15 10:00:01 web-01 sshd[1234]: Failed password for admin from 203.0.113.9 port 51234';
  const acceptedLine = 'Jan 15 10:01:00 web-01 sshd[1234]: Accepted password for deploy from 10.0.0.5 port 51235';
  const sudoLine = 'Jan 15 10:02:00 web-01 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx';

  it('parses a failed SSH login (positive)', () => {
    expect(linuxAuthParser.canParse(failedLine, {})).toBe(true);
    const result = linuxAuthParser.parse(failedLine, {});
    expect(result.outcome).toBe('failure');
    expect(result.user).toBe('admin');
    expect(result.sourceIp).toBe('203.0.113.9');
  });

  it('parses a successful SSH login', () => {
    const result = linuxAuthParser.parse(acceptedLine, {});
    expect(result.outcome).toBe('success');
    expect(result.user).toBe('deploy');
  });

  it('parses a sudo command invocation', () => {
    const result = linuxAuthParser.parse(sudoLine, {});
    expect(result.eventType).toBe('iam');
    expect(result.action).toBe('sudo');
    expect(result.processCommandLine).toContain('systemctl restart nginx');
  });

  it('does not match an unrelated line (negative)', () => {
    expect(linuxAuthParser.canParse('this has nothing to do with auth', {})).toBe(false);
  });
});

describe('nginx access parser', () => {
  const line =
    '203.0.113.7 - - [17/Jul/2026:10:00:00 +0000] "GET /api/users?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 500 512 "-" "curl/8.0"';

  it('parses a combined-format access line (positive)', () => {
    expect(nginxAccessParser.canParse(line, {})).toBe(true);
    const result = nginxAccessParser.parse(line, {});
    expect(result.sourceIp).toBe('203.0.113.7');
    expect(result.statusCode).toBe(500);
    expect(result.httpMethod).toBe('GET');
    expect(result.severity).toBe('high');
  });

  it('marks 2xx/3xx responses as success outcome', () => {
    const okLine = '10.0.0.1 - - [17/Jul/2026:10:00:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "curl/8.0"';
    const result = nginxAccessParser.parse(okLine, {});
    expect(result.outcome).toBe('success');
    expect(result.severity).toBe('informational');
  });

  it('does not match an unrelated string (negative)', () => {
    expect(nginxAccessParser.canParse('not a log line at all', {})).toBe(false);
  });
});

describe('generic kv parser', () => {
  it('parses a key=value line (positive)', () => {
    const line = 'user=admin action=login result=success src_ip=10.1.1.1';
    expect(genericKvParser.canParse(line, {})).toBe(true);
    const result = genericKvParser.parse(line, {});
    expect(result.user).toBe('admin');
    expect(result.sourceIp).toBe('10.1.1.1');
  });

  it('does not match a line with fewer than two kv pairs (negative)', () => {
    expect(genericKvParser.canParse('single=pair', {})).toBe(false);
  });
});

describe('fallback text parser', () => {
  it('always matches, boundary case: empty-ish unstructured input', () => {
    expect(fallbackTextParser.canParse('???', {})).toBe(true);
    const result = fallbackTextParser.parse('???', {});
    expect(result.message).toBe('???');
    expect(result.eventType).toBe('application');
  });
});

describe('ParserRegistry selection order', () => {
  it('prefers windows-event-json over the generic json parser for Windows-shaped objects', () => {
    const outcome = registry.parse({ EventID: 4624, Computer: 'DC01' }, {});
    expect(outcome.parserName).toBe('windows-event-json');
  });

  it('prefers linux-auth over generic syslog for sshd lines', () => {
    const outcome = registry.parse(
      'Jan 15 10:00:01 web-01 sshd[1234]: Failed password for root from 203.0.113.9 port 22',
      {}
    );
    expect(outcome.parserName).toBe('linux-auth');
  });

  it('falls back to fallback-text when nothing else matches', () => {
    const outcome = registry.parse('###unparseable###', {});
    expect(outcome.parserName).toBe('fallback-text');
  });

  it('supports an explicit parser override', () => {
    const outcome = registry.parse({ message: 'hi' }, {}, 'json');
    expect(outcome.parserName).toBe('json');
  });

  it('every default parser reports a name and version', () => {
    for (const parser of DEFAULT_PARSERS) {
      expect(parser.name).toBeTruthy();
      expect(parser.version).toBeTruthy();
    }
  });
});
