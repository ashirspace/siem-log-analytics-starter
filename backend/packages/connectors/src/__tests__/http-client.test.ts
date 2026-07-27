import { createServer } from 'node:http';
import { networkInterfaces } from 'node:os';
import { describe, expect, it, vi } from 'vitest';
import { safeJsonRequest } from '../http-client.js';

const security = {
  allowPrivateNetworks: false,
  allowInsecureHttp: false,
  resolveAddresses: async () => [{ address: '203.0.113.20', family: 4 }]
};

function request(fetchImpl: typeof fetch, overrides: Partial<Parameters<typeof safeJsonRequest>[0]> = {}) {
  return safeJsonRequest({
    url: 'https://api.example.test/events',
    method: 'GET',
    headers: {},
    timeoutMs: 100,
    maxResponseBytes: 1024,
    maxRedirects: 2,
    retry: false,
    security,
    fetchImpl,
    ...overrides
  });
}

describe('safe connector HTTP client', () => {
  it('uses a local mock server while pinning the validated DNS address', async () => {
    const localAddress = Object.values(networkInterfaces())
      .flat()
      .find((entry) => entry?.family === 'IPv4' && !entry.internal)?.address;
    if (!localAddress) return;
    const server = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"data":{"events":[{"id":"mock-1"}]}}');
    });
    await new Promise<void>((resolve) => server.listen(0, '0.0.0.0', resolve));
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Mock server did not expose a TCP port');
      const result = await safeJsonRequest({
        url: `http://api.vendor.test:${address.port}/events`,
        method: 'GET',
        headers: {},
        timeoutMs: 1000,
        maxResponseBytes: 1024,
        maxRedirects: 0,
        retry: false,
        security: {
          allowPrivateNetworks: true,
          allowInsecureHttp: true,
          resolveAddresses: async () => [{ address: localAddress, family: 4 }]
        }
      });
      expect(result.body).toEqual({ data: { events: [{ id: 'mock-1' }] } });
    } finally {
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
  });

  it('parses JSON and records safe response metadata', async () => {
    const result = await request(vi.fn(async () => new Response('{"events":[]}', {
      status: 200,
      headers: { 'content-type': 'application/json' }
    })) as typeof fetch);
    expect(result).toMatchObject({ status: 200, contentType: 'application/json', body: { events: [] } });
  });

  it('categorizes authentication, rate-limit, non-JSON, malformed JSON, and oversized responses', async () => {
    await expect(request(vi.fn(async () => new Response('{}', { status: 401 })) as typeof fetch)).rejects.toMatchObject({ code: 'AUTHENTICATION_FAILED' });
    await expect(request(vi.fn(async () => new Response('{}', { status: 429 })) as typeof fetch)).rejects.toMatchObject({ code: 'RATE_LIMITED' });
    await expect(request(vi.fn(async () => new Response('plain', { status: 200, headers: { 'content-type': 'text/plain' } })) as typeof fetch)).rejects.toMatchObject({ code: 'INVALID_RESPONSE' });
    await expect(request(vi.fn(async () => new Response('{', { status: 200, headers: { 'content-type': 'application/json' } })) as typeof fetch)).rejects.toMatchObject({ code: 'INVALID_JSON' });
    await expect(request(
      vi.fn(async () => new Response('"0123456789"', { status: 200, headers: { 'content-type': 'application/json' } })) as typeof fetch,
      { maxResponseBytes: 4 }
    )).rejects.toMatchObject({ code: 'RESPONSE_TOO_LARGE' });
  });

  it('enforces request timeouts', async () => {
    const fetchImpl = vi.fn((_url: string | URL | Request, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
    })) as unknown as typeof fetch;
    await expect(request(fetchImpl, { timeoutMs: 5 })).rejects.toMatchObject({ code: 'CONNECTION_TIMEOUT' });
  });
});
