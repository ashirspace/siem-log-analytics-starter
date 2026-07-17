import { describe, expect, it, beforeEach } from 'vitest';
import { loadConfig, resetConfigCacheForTests } from '../index.js';

describe('loadConfig', () => {
  beforeEach(() => resetConfigCacheForTests());

  it('applies the documented zero-cost defaults when unset', () => {
    const config = loadConfig({});
    expect(config.EVENT_STORE_PROVIDER).toBe('postgres');
    expect(config.ARCHIVE_PROVIDER).toBe('filesystem');
    expect(config.CORRELATION_PROVIDER).toBe('postgres');
    expect(config.THREAT_INTEL_PROVIDER).toBe('local');
    expect(config.GEOIP_PROVIDER).toBe('none');
    expect(config.AI_PROVIDER).toBe('none');
    expect(config.N8N_ENABLED).toBe(false);
  });

  it('rejects an invalid enum value with a readable error', () => {
    expect(() => loadConfig({ AI_PROVIDER: 'openai' })).toThrow(/AI_PROVIDER/);
  });

  it('coerces numeric ports from string env vars', () => {
    const config = loadConfig({ API_PORT: '4100' });
    expect(config.API_PORT).toBe(4100);
  });

  it('caches the parsed result across calls until reset', () => {
    const first = loadConfig({ API_PORT: '4100' });
    const second = loadConfig({ API_PORT: '9999' });
    expect(second.API_PORT).toBe(first.API_PORT);
  });
});
