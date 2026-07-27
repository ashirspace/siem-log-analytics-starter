import { describe, expect, it, beforeEach } from 'vitest';
import { loadConfig, resetConfigCacheForTests } from '../index.js';

const requiredConfig = {
  DATABASE_URL: 'mysql://test:test@localhost:3306/test',
  JWT_ACCESS_SECRET: 'test-access-secret-at-least-16',
  JWT_REFRESH_SECRET: 'test-refresh-secret-at-least-16',
  API_KEY_HASH_SECRET: 'test-api-key-hmac-secret-at-least-16'
};

describe('loadConfig', () => {
  beforeEach(() => resetConfigCacheForTests());

  it('applies the documented zero-cost defaults when unset', () => {
    const config = loadConfig(requiredConfig);
    expect(config.EVENT_STORE_PROVIDER).toBe('mysql');
    expect(config.ARCHIVE_PROVIDER).toBe('none');
    expect(config.CORRELATION_PROVIDER).toBe('mysql');
    expect(config.THREAT_INTEL_PROVIDER).toBe('local');
    expect(config.GEOIP_PROVIDER).toBe('none');
    expect(config.AI_PROVIDER).toBe('none');
    expect(config.N8N_ENABLED).toBe(false);
  });

  it('rejects an invalid enum value with a readable error', () => {
    expect(() => loadConfig({ ...requiredConfig, AI_PROVIDER: 'openai' })).toThrow(/AI_PROVIDER/);
  });

  it('coerces numeric ports from string env vars', () => {
    const config = loadConfig({ ...requiredConfig, API_PORT: '4100' });
    expect(config.API_PORT).toBe(4100);
  });

  it('caches the parsed result across calls until reset', () => {
    const first = loadConfig({ ...requiredConfig, API_PORT: '4100' });
    const second = loadConfig({ ...requiredConfig, API_PORT: '9999' });
    expect(second.API_PORT).toBe(first.API_PORT);
  });

  it('rejects missing or weak production secrets', () => {
    expect(() =>
      loadConfig({ ...requiredConfig, NODE_ENV: 'production', API_KEY_HASH_SECRET: 'sixteen-char-key!' })
    ).toThrow(/API_KEY_HASH_SECRET/);
    resetConfigCacheForTests();
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        INGEST_API_KEY: 'a-production-ingest-key',
        JWT_ACCESS_SECRET: 'a-unique-access-secret-that-is-long-enough',
        JWT_REFRESH_SECRET: 'a-unique-refresh-secret-that-is-long-enough',
        API_KEY_HASH_SECRET: 'a-unique-api-key-hmac-secret-that-is-long-enough'
      })
    ).toThrow(/DATABASE_URL/);
  });

  it('requires a webhook URL whenever n8n delivery is enabled', () => {
    expect(() => loadConfig({ ...requiredConfig, N8N_ENABLED: 'true' })).toThrow(/N8N_ALERT_WEBHOOK_URL/);
  });

  it('rejects bundled demonstration threat intelligence in production', () => {
    expect(() =>
      loadConfig({
        ...requiredConfig,
        NODE_ENV: 'production',
        DATABASE_URL: 'mysql://production-user:production-password@db.internal:3306/siem',
        INGEST_API_KEY: 'a-production-ingest-key',
        JWT_ACCESS_SECRET: 'a-unique-access-secret-that-is-long-enough',
        JWT_REFRESH_SECRET: 'a-unique-refresh-secret-that-is-long-enough',
        API_KEY_HASH_SECRET: 'a-unique-api-key-hmac-secret-that-is-long-enough',
        THREAT_INTEL_PROVIDER: 'local'
      })
    ).toThrow(/bundled local threat-intelligence fixtures/);
  });
});
