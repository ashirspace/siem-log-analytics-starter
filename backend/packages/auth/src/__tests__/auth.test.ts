import { describe, expect, it } from 'vitest';
import { hashPassword, verifyPassword } from '../password.js';
import { generateRefreshToken, hashRefreshToken, signAccessToken, verifyAccessToken } from '../tokens.js';
import { hasPermission } from '../rbac.js';

describe('password hashing', () => {
  it('hashes and verifies a password without storing it in plaintext', async () => {
    const hash = await hashPassword('correct horse battery staple');
    expect(hash).not.toContain('correct horse battery staple');
    expect(await verifyPassword('correct horse battery staple', hash)).toBe(true);
    expect(await verifyPassword('wrong password', hash)).toBe(false);
  });
});

describe('access tokens', () => {
  it('round-trips claims through sign/verify', () => {
    const claims = { sub: 'user-1', tenantId: 'tenant-1', role: 'soc_analyst', email: 'a@example.com' };
    const token = signAccessToken(claims, 'test-secret-0000000000000000', '15m');
    expect(verifyAccessToken(token, 'test-secret-0000000000000000')).toMatchObject(claims);
  });

  it('rejects a token signed with a different secret', () => {
    const claims = { sub: 'user-1', tenantId: 'tenant-1', role: 'soc_analyst', email: 'a@example.com' };
    const token = signAccessToken(claims, 'secret-a-0000000000000000000', '15m');
    expect(() => verifyAccessToken(token, 'secret-b-0000000000000000000')).toThrow();
  });
});

describe('refresh tokens', () => {
  it('never stores the raw token, only a deterministic hash', () => {
    const { token, tokenHash } = generateRefreshToken();
    expect(tokenHash).toBe(hashRefreshToken(token));
    expect(tokenHash).not.toBe(token);
  });
});

describe('rbac', () => {
  it('grants integration_service only ingest, nothing else', () => {
    expect(hasPermission('integration_service', 'events:ingest')).toBe(true);
    expect(hasPermission('integration_service', 'alerts:write')).toBe(false);
  });

  it('grants read_only read permissions but never write', () => {
    expect(hasPermission('read_only', 'alerts:read')).toBe(true);
    expect(hasPermission('read_only', 'alerts:write')).toBe(false);
    expect(hasPermission('read_only', 'connectors:read')).toBe(true);
    expect(hasPermission('read_only', 'connectors:update')).toBe(false);
  });

  it('separates connector execution, update, and delete privileges', () => {
    expect(hasPermission('soc_analyst', 'connectors:execute')).toBe(true);
    expect(hasPermission('soc_analyst', 'connectors:update')).toBe(false);
    expect(hasPermission('soc_manager', 'connectors:update')).toBe(true);
    expect(hasPermission('soc_manager', 'connectors:delete')).toBe(false);
    expect(hasPermission('security_admin', 'connectors:delete')).toBe(true);
  });
});
