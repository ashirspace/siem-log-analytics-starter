import { describe, expect, it } from 'vitest';
import { assertSafeUrl, isAlwaysBlockedAddress, isPrivateAddress } from '../ssrf.js';

const publicDns = async () => [{ address: '203.0.113.20', family: 4 }];

describe('connector SSRF protection', () => {
  it('allows a resolved HTTPS public host', async () => {
    await expect(assertSafeUrl('https://api.example.test/events', {
      allowPrivateNetworks: false,
      allowInsecureHttp: false,
      resolveAddresses: publicDns
    })).resolves.toBeInstanceOf(URL);
  });

  it('rejects unsupported protocols, localhost, cross-host URLs, and private DNS results', async () => {
    await expect(assertSafeUrl('file:///etc/passwd', { allowPrivateNetworks: false, allowInsecureHttp: false })).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    await expect(assertSafeUrl('https://localhost/events', { allowPrivateNetworks: true, allowInsecureHttp: false })).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    await expect(assertSafeUrl('https://evil.example.test/events', {
      allowPrivateNetworks: false,
      allowInsecureHttp: false,
      expectedHostname: 'api.example.test',
      resolveAddresses: publicDns
    })).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
    await expect(assertSafeUrl('https://api.example.test/events', {
      allowPrivateNetworks: false,
      allowInsecureHttp: false,
      resolveAddresses: async () => [{ address: '10.0.0.5', family: 4 }]
    })).rejects.toMatchObject({ code: 'SSRF_BLOCKED' });
  });

  it('never allows metadata or link-local addresses', () => {
    expect(isAlwaysBlockedAddress('169.254.169.254')).toBe(true);
    expect(isAlwaysBlockedAddress('127.0.0.1')).toBe(true);
    expect(isPrivateAddress('192.168.1.5')).toBe(true);
    expect(isPrivateAddress('8.8.8.8')).toBe(false);
  });
});
