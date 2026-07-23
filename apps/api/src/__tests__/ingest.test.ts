import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { NextFunction, Request, Response } from 'express';
import { loadConfig, resetConfigCacheForTests } from '@siem/config';
import { buildRawLogMessage, createIngestAuthentication } from '../ingest.js';

const requiredConfig = {
  DATABASE_URL: 'postgres://test:test@localhost:5432/test',
  JWT_ACCESS_SECRET: 'test-access-secret-at-least-16',
  JWT_REFRESH_SECRET: 'test-refresh-secret-at-least-16'
};

function requestWith(headers: Record<string, string>, body: unknown = {}): Request {
  return {
    body,
    header(name: string) {
      return headers[name.toLowerCase()];
    }
  } as Request;
}

describe('HTTP ingestion boundary', () => {
  beforeEach(() => resetConfigCacheForTests());

  it('rejects an invalid API key and accepts a configured key', () => {
    const config = loadConfig({ ...requiredConfig, INGEST_API_KEYS: 'first-key,second-key' });
    const middleware = createIngestAuthentication(config);
    const json = vi.fn();
    const response = { status: vi.fn(() => ({ json })) } as unknown as Response;
    const next = vi.fn() as NextFunction;

    middleware(requestWith({ 'x-api-key': 'wrong' }), response, next);
    expect(response.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();

    middleware(requestWith({ 'x-api-key': 'second-key' }), response, next);
    expect(next).toHaveBeenCalledTimes(1);
  });

  it('builds a validated durable message from an envelope and configured headers', () => {
    const config = loadConfig({ ...requiredConfig, INGEST_API_KEY: 'test-key' });
    const request = requestWith(
      { 'x-log-source-type': 'api', 'x-log-integration': 'checkout' },
      {
        source: 'checkout-service',
        parserOverride: 'application-json',
        payload: { message: 'payment rejected', severity: 'warning' }
      }
    );

    expect(buildRawLogMessage(request.body, request, config, 'request-1')).toEqual({
      tenantId: 'default',
      source: 'checkout-service',
      sourceType: 'api',
      integration: 'checkout',
      collector: undefined,
      parserOverride: 'application-json',
      requestId: 'request-1',
      payload: { message: 'payment rejected', severity: 'warning' }
    });
  });
});
