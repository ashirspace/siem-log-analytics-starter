import { ConnectorError } from './types.js';

const SECRET_PATTERN = /(authorization|api[-_]?key|token|password|secret|credential)/i;

export function resolveCredential(reference: string | null | undefined, env: NodeJS.ProcessEnv = process.env): string | undefined {
  if (!reference) return undefined;
  const value = env[reference];
  if (!value) throw new ConnectorError('AUTHENTICATION_FAILED', `Credential reference "${reference}" is not configured`);
  return value;
}

export function authenticationHeaders(
  type: string,
  credential: string | undefined,
  config: Record<string, unknown>
): Record<string, string> {
  if (type === 'none') return {};
  if (!credential) throw new ConnectorError('AUTHENTICATION_FAILED', 'The connector credential is unavailable');
  if (type === 'bearer_token') return { authorization: `Bearer ${credential}` };
  if (type === 'api_key_header') {
    const headerName = String(config.headerName ?? 'x-api-key').trim().toLowerCase();
    if (!/^[a-z0-9-]+$/.test(headerName)) throw new ConnectorError('AUTHENTICATION_FAILED', 'The API-key header name is invalid');
    return { [headerName]: credential };
  }
  if (type === 'basic_auth') {
    const username = String(config.username ?? '').trim();
    let password = credential;
    let resolvedUsername = username;
    if (!username && credential.includes(':')) {
      [resolvedUsername, password] = credential.split(/:(.*)/s, 2) as [string, string];
    }
    if (!resolvedUsername) throw new ConnectorError('AUTHENTICATION_FAILED', 'Basic authentication requires a username');
    return { authorization: `Basic ${Buffer.from(`${resolvedUsername}:${password}`).toString('base64')}` };
  }
  if (type === 'custom_headers') {
    try {
      const headers = JSON.parse(credential) as unknown;
      if (!headers || typeof headers !== 'object' || Array.isArray(headers)) throw new Error('not an object');
      return Object.fromEntries(
        Object.entries(headers as Record<string, unknown>).map(([name, value]) => [name.toLowerCase(), String(value)])
      );
    } catch {
      throw new ConnectorError('AUTHENTICATION_FAILED', 'Custom-header credentials must be a JSON object');
    }
  }
  throw new ConnectorError('AUTHENTICATION_FAILED', 'The authentication type is unsupported');
}

export function redactSecrets(input: string, secrets: Array<string | undefined> = []): string {
  let output = input;
  for (const secret of secrets) {
    if (secret && secret.length >= 3) output = output.split(secret).join('[REDACTED]');
  }
  output = output
    .replace(/(bearer\s+)[^\s"',;]+/gi, '$1[REDACTED]')
    .replace(/((?:api[-_]?key|token|password|secret|authorization)[^:=]{0,20}[:=]\s*)[^\s"',;]+/gi, '$1[REDACTED]');
  return output.slice(0, 1000);
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(headers).map(([name, value]) => [name, SECRET_PATTERN.test(name) ? '[REDACTED]' : value]));
}
