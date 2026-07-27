import { describe, expect, it } from 'vitest';
import { authenticationHeaders, redactHeaders, redactSecrets, resolveCredential } from '../credentials.js';

describe('connector credentials', () => {
  it('builds supported authentication headers', () => {
    expect(authenticationHeaders('bearer_token', 'token-value', {})).toEqual({ authorization: 'Bearer token-value' });
    expect(authenticationHeaders('api_key_header', 'key-value', { headerName: 'X-Vendor-Key' })).toEqual({ 'x-vendor-key': 'key-value' });
    expect(authenticationHeaders('basic_auth', 'password', { username: 'collector' })).toEqual({
      authorization: `Basic ${Buffer.from('collector:password').toString('base64')}`
    });
    expect(authenticationHeaders('custom_headers', '{"X-Key":"secret","X-Account":"123"}', {})).toEqual({
      'x-key': 'secret',
      'x-account': '123'
    });
  });

  it('resolves only named environment values', () => {
    expect(resolveCredential('VENDOR_TOKEN', { VENDOR_TOKEN: 'abc123' })).toBe('abc123');
    expect(() => resolveCredential('MISSING_TOKEN', {})).toThrow(/not configured/i);
  });

  it('redacts explicit and header-shaped secrets', () => {
    const output = redactSecrets('Authorization: Bearer top-secret token=top-secret', ['top-secret']);
    expect(output).not.toContain('top-secret');
    expect(redactHeaders({ authorization: 'Bearer secret', accept: 'application/json' })).toEqual({
      authorization: '[REDACTED]',
      accept: 'application/json'
    });
  });
});
