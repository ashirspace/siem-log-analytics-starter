import { describe, expect, it } from 'vitest';
import { getMissingSeedEnvVars } from '../seed-helpers.js';

describe('getMissingSeedEnvVars', () => {
  it('returns an empty list when everything is set', () => {
    expect(
      getMissingSeedEnvVars({
        tenantName: 'default',
        adminEmail: 'admin@example.com',
        adminPassword: 'x',
        adminDisplayName: 'Admin'
      })
    ).toEqual([]);
  });

  it('names exactly the missing variables', () => {
    expect(
      getMissingSeedEnvVars({
        tenantName: 'default',
        adminEmail: undefined,
        adminPassword: undefined,
        adminDisplayName: 'Admin'
      })
    ).toEqual(['SEED_ADMIN_EMAIL', 'SEED_ADMIN_PASSWORD']);
  });
});
