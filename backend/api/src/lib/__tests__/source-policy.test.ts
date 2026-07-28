import { describe, expect, it } from 'vitest';
import {
  assertSourceCapacity,
  MAX_ACTIVE_SOURCES_PER_TENANT,
  MAX_SOURCES_PER_TENANT,
  SourcePolicyError
} from '../source-policy.js';

describe('source policy', () => {
  it('allows creation while capacity remains', () => {
    expect(() => assertSourceCapacity(MAX_SOURCES_PER_TENANT - 1)).not.toThrow();
  });

  it('rejects creation at the three-source limit', () => {
    expect(() => assertSourceCapacity(MAX_SOURCES_PER_TENANT)).toThrow(SourcePolicyError);
  });

  it('defines one active source per tenant', () => {
    expect(MAX_ACTIVE_SOURCES_PER_TENANT).toBe(1);
  });
});
