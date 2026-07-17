import { createHash, randomBytes } from 'node:crypto';
import jwt from 'jsonwebtoken';

export interface AccessTokenClaims {
  sub: string;
  tenantId: string;
  role: string;
  email: string;
}

export function signAccessToken(claims: AccessTokenClaims, secret: string, ttl: string): string {
  return jwt.sign(claims, secret, { expiresIn: ttl as jwt.SignOptions['expiresIn'] });
}

export function verifyAccessToken(token: string, secret: string): AccessTokenClaims {
  return jwt.verify(token, secret) as AccessTokenClaims;
}

/**
 * Refresh tokens are opaque random strings, not JWTs: only their SHA-256 hash is stored
 * (packages/database `refresh_tokens.token_hash`), so a database leak alone cannot be used to
 * mint new sessions. Rotation is enforced by the API layer marking the prior token revoked
 * whenever it is redeemed.
 */
export function generateRefreshToken(): { token: string; tokenHash: string } {
  const token = randomBytes(48).toString('hex');
  return { token, tokenHash: hashRefreshToken(token) };
}

export function hashRefreshToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}
