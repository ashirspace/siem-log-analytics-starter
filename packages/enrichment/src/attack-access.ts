import type { CanonicalEvent } from '@siem/event-schema';
import { isPrivateOrReservedIp } from './ip-utils.js';
import type { ThreatMatch } from './threat-intel.js';

export interface AttackAccessAnalysis {
  access: CanonicalEvent['access'];
  client: CanonicalEvent['client'];
  attack: CanonicalEvent['attack'];
}

const AUTOMATION_AGENTS = [
  ['curl', 'curl'],
  ['wget', 'wget'],
  ['python-requests', 'Python requests'],
  ['python/', 'Python client'],
  ['postmanruntime', 'Postman'],
  ['insomnia', 'Insomnia'],
  ['httpie', 'HTTPie'],
  ['go-http-client', 'Go HTTP client'],
  ['powershell', 'PowerShell'],
  ['nmap', 'Nmap'],
  ['sqlmap', 'sqlmap'],
  ['nikto', 'Nikto']
] as const;

const BROWSER_AGENTS = [
  ['edg/', 'Microsoft Edge'],
  ['chrome/', 'Google Chrome'],
  ['firefox/', 'Mozilla Firefox'],
  ['safari/', 'Safari']
] as const;

function classifyClient(event: CanonicalEvent): CanonicalEvent['client'] {
  const agent = event.http.userAgent?.toLowerCase() ?? '';
  const clientId = event.labels.clientId ?? event.labels.client_id ?? null;
  const authType = event.labels.authType ?? event.labels.auth_type ?? null;

  if (clientId) {
    return { type: 'third-party-app', name: event.labels.clientName ?? event.labels.client_name ?? null, clientId, authType };
  }

  const automation = AUTOMATION_AGENTS.find(([needle]) => agent.includes(needle));
  if (automation) {
    const type = automation[0] === 'postmanruntime' || automation[0] === 'insomnia' ? 'api-client' : 'automation';
    return { type, name: automation[1], clientId: null, authType };
  }

  const browser = BROWSER_AGENTS.find(([needle]) => agent.includes(needle));
  if (browser) return { type: 'browser', name: browser[1], clientId: null, authType };

  return { type: 'unknown', name: event.http.userAgent || null, clientId: null, authType };
}

function classifyNetwork(sourceIp: string | null, matches: ThreatMatch[]): CanonicalEvent['access'] {
  const categories = matches.map((match) => match.category.toLowerCase());
  const sources = matches.map((match) => match.source);
  const category = (needle: string) => categories.some((value) => value.includes(needle));
  const isTor = category('tor');
  const isVpn = category('vpn');
  const isProxy = category('proxy');
  const isHosting = category('hosting') || category('datacenter') || category('cloud');
  const networkType = isTor
    ? 'tor'
    : isVpn
      ? 'vpn'
      : isProxy
        ? 'proxy'
        : isHosting
          ? 'hosting'
          : sourceIp
            ? isPrivateOrReservedIp(sourceIp)
              ? 'internal'
              : 'public'
            : 'unknown';

  return {
    channel: 'unknown',
    networkType,
    provider: sources[0] ?? null,
    isVpn,
    isProxy,
    isTor,
    isHosting
  };
}

function attackTechnique(event: CanonicalEvent): { method: string | null; technique: string | null } {
  const text = `${event.message ?? ''} ${event.http.url ?? ''} ${event.http.path ?? ''} ${event.process.commandLine ?? ''}`.toLowerCase();
  if (event.event.type === 'authentication' && event.event.outcome === 'failure') {
    return { method: 'credential-attack', technique: 'failed-login / possible brute force' };
  }
  if (event.event.type === 'authentication' && event.event.outcome === 'success') {
    return { method: 'credential-access', technique: 'successful-login' };
  }
  if (/union\s+select|or\s+1\s*=\s*1|sql injection/.test(text)) return { method: 'web-exploit', technique: 'sql-injection' };
  if (/<script|javascript:|onerror\s*=/.test(text)) return { method: 'web-exploit', technique: 'cross-site-scripting' };
  if (/\.\.\/|\.\.\\/.test(text)) return { method: 'web-exploit', technique: 'path-traversal' };
  if (/encodedcommand|downloadstring|invoke-webrequest/.test(text)) return { method: 'malicious-command', technique: 'suspicious-powershell' };
  if (event.event.type === 'iam' || /sudo|administrator|role.change|privilege/.test(text)) {
    return { method: 'privilege-escalation', technique: 'account-or-role-change' };
  }
  return { method: null, technique: null };
}

export function analyzeAttackAccess(event: CanonicalEvent, sourceIpThreat: ThreatMatch[]): AttackAccessAnalysis {
  const client = classifyClient(event);
  const access = classifyNetwork(event.network.sourceIp, sourceIpThreat);
  access.channel =
    client.type === 'browser'
      ? 'browser'
      : client.type === 'automation'
        ? 'automated-script'
        : client.type === 'third-party-app'
          ? 'third-party-app'
          : client.type === 'api-client'
            ? 'api-client'
            : 'unknown';

  const classified = attackTechnique(event);
  const evidence: string[] = [];
  if (event.network.sourceIp) evidence.push(`Source IP ${event.network.sourceIp}`);
  if (event.geo.country) evidence.push(`GeoIP country ${event.geo.country}`);
  if (access.networkType !== 'unknown') evidence.push(`Network classified as ${access.networkType}`);
  if (client.name) evidence.push(`Client identified as ${client.name}`);
  if (event.http.method || event.http.path || event.http.url) {
    evidence.push(`Request ${event.http.method ?? 'UNKNOWN'} ${event.http.path ?? event.http.url ?? ''}`.trim());
  }
  if (event.event.outcome) evidence.push(`Outcome ${event.event.outcome}`);
  for (const match of sourceIpThreat) evidence.push(`Threat intel: ${match.category} (${match.confidence}% via ${match.source})`);

  let confidence = classified.method ? 55 : 20;
  if (client.type !== 'unknown') confidence += 10;
  if (access.networkType !== 'unknown') confidence += 10;
  if (sourceIpThreat.length) confidence += 20;
  confidence = Math.min(confidence, 100);

  const initialAccess =
    event.event.outcome === 'success'
      ? classified.method === 'credential-access'
        ? 'possible'
        : 'confirmed'
      : event.event.outcome === 'failure'
        ? 'not-achieved'
        : classified.method
          ? 'attempted'
          : 'unknown';

  return {
    access,
    client,
    attack: {
      method: classified.method,
      technique: classified.technique,
      initialAccess,
      confidence,
      evidence
    }
  };
}
