import { describe, expect, it } from 'vitest';
import { connectorInputSchema } from '../types.js';

const valid = {
  name: 'Example connector',
  connectorType: 'http_pull',
  source: 'example',
  sourceType: 'saas',
  baseUrl: 'https://api.example.test/events'
};

describe('connector configuration validation', () => {
  it('applies safe defaults', () => {
    const result = connectorInputSchema.parse(valid);
    expect(result).toMatchObject({
      enabled: false,
      httpMethod: 'GET',
      timeoutMs: 10_000,
      paginationType: 'none',
      maxEventsPerRun: 1000,
      maxPagesPerRun: 20
    });
  });

  it('requires credential references instead of plaintext secrets', () => {
    expect(() => connectorInputSchema.parse({ ...valid, authenticationType: 'bearer_token' })).toThrow(/credential reference/i);
    expect(connectorInputSchema.parse({
      ...valid,
      authenticationType: 'bearer_token',
      credentialReference: 'VENDOR_API_TOKEN'
    }).credentialReference).toBe('VENDOR_API_TOKEN');
  });

  it('validates pagination-specific fields', () => {
    expect(() => connectorInputSchema.parse({ ...valid, paginationType: 'cursor' })).toThrow(/cursor/i);
    expect(() => connectorInputSchema.parse({ ...valid, paginationType: 'page_number' })).toThrow(/page/i);
    expect(() => connectorInputSchema.parse({ ...valid, paginationType: 'next_url' })).toThrow(/next-url/i);
    expect(() => connectorInputSchema.parse({ ...valid, paginationType: 'timestamp' })).toThrow(/timestamp/i);
  });

  it('rejects pagination on webhooks and requires signature secret references', () => {
    const webhook = { name: 'Webhook', connectorType: 'webhook', source: 'app', sourceType: 'application' };
    expect(() => connectorInputSchema.parse({ ...webhook, paginationType: 'cursor' })).toThrow(/pagination/i);
    expect(() => connectorInputSchema.parse({ ...webhook, webhookSignatureHeader: 'x-signature' })).toThrow(/credential reference/i);
  });
});
