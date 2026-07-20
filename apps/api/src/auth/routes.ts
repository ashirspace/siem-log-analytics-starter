import type express from 'express';
import { z } from 'zod';
import { schema, type Database } from '@siem/database';
import {
  generateRefreshToken,
  hashPassword,
  hashRefreshToken,
  signAccessToken,
  verifyPassword,
  type Role
} from '@siem/auth';
import { eq, and, isNull, gt } from 'drizzle-orm';
import { requireAuth } from './middleware.js';
import { createRateLimiter } from './rate-limit.js';
import { authFailuresTotal } from '../metrics.js';

export interface AuthRoutesConfig {
  db: Database;
  accessSecret: string;
  refreshSecret: string;
  accessTtl: string;
  refreshTtlSeconds: number;
  maxFailedAttempts?: number;
  lockoutMinutes?: number;
  rateLimitWindowMs?: number;
  rateLimitMax?: number;
}

const loginSchema = z.object({ email: z.string().email(), password: z.string().min(1) });
const refreshSchema = z.object({ refreshToken: z.string().min(1) });
const changePasswordSchema = z.object({ currentPassword: z.string().min(1), newPassword: z.string().min(8) });

/**
 * Minimal but real auth surface (spec §19/§24): password verification with account lockout
 * after repeated failures, short-lived JWT access tokens, and rotating opaque refresh tokens
 * whose hash (never the raw value) is the only thing persisted.
 */
export function registerAuthRoutes(app: express.Express, config: AuthRoutesConfig): void {
  const maxFailedAttempts = config.maxFailedAttempts ?? 5;
  const lockoutMinutes = config.lockoutMinutes ?? 15;
  const loginRateLimiter = createRateLimiter({
    windowMs: config.rateLimitWindowMs ?? 5 * 60 * 1000,
    max: config.rateLimitMax ?? 20
  });

  app.post('/api/auth/login', loginRateLimiter, async (req, res, next) => {
    try {
      const { email, password } = loginSchema.parse(req.body);
      const [user] = await config.db.select().from(schema.users).where(eq(schema.users.email, email));

      if (!user || !user.active) {
        authFailuresTotal.inc();
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      if (user.lockedUntil && user.lockedUntil.getTime() > Date.now()) {
        return res.status(423).json({ error: `Account locked until ${user.lockedUntil.toISOString()}` });
      }

      const validPassword = await verifyPassword(password, user.passwordHash);
      if (!validPassword) {
        const attempts = Number(user.failedLoginAttempts) + 1;
        const lockedUntil = attempts >= maxFailedAttempts ? new Date(Date.now() + lockoutMinutes * 60_000) : null;
        await config.db
          .update(schema.users)
          .set({ failedLoginAttempts: String(attempts), lockedUntil })
          .where(eq(schema.users.id, user.id));
        authFailuresTotal.inc();
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      await config.db.update(schema.users).set({ failedLoginAttempts: '0', lockedUntil: null }).where(eq(schema.users.id, user.id));

      const accessToken = signAccessToken(
        { sub: user.id, tenantId: user.tenantId, role: user.role, email: user.email },
        config.accessSecret,
        config.accessTtl
      );
      const { token: refreshToken, tokenHash } = generateRefreshToken();
      await config.db.insert(schema.refreshTokens).values({
        userId: user.id,
        tokenHash,
        expiresAt: new Date(Date.now() + config.refreshTtlSeconds * 1000)
      });

      res.json({ accessToken, refreshToken, user: { id: user.id, email: user.email, role: user.role, tenantId: user.tenantId } });
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/auth/refresh', loginRateLimiter, async (req, res, next) => {
    try {
      const { refreshToken } = refreshSchema.parse(req.body);
      const tokenHash = hashRefreshToken(refreshToken);

      const [existing] = await config.db
        .select()
        .from(schema.refreshTokens)
        .where(and(eq(schema.refreshTokens.tokenHash, tokenHash), isNull(schema.refreshTokens.revokedAt), gt(schema.refreshTokens.expiresAt, new Date())));

      if (!existing) return res.status(401).json({ error: 'Invalid or expired refresh token' });

      const [user] = await config.db.select().from(schema.users).where(eq(schema.users.id, existing.userId));
      if (!user || !user.active) return res.status(401).json({ error: 'User no longer active' });

      await config.db.update(schema.refreshTokens).set({ revokedAt: new Date() }).where(eq(schema.refreshTokens.id, existing.id));

      const accessToken = signAccessToken(
        { sub: user.id, tenantId: user.tenantId, role: user.role, email: user.email },
        config.accessSecret,
        config.accessTtl
      );
      const { token: newRefreshToken, tokenHash: newHash } = generateRefreshToken();
      await config.db.insert(schema.refreshTokens).values({
        userId: user.id,
        tokenHash: newHash,
        rotatedFrom: existing.id,
        expiresAt: new Date(Date.now() + config.refreshTtlSeconds * 1000)
      });

      res.json({ accessToken, refreshToken: newRefreshToken });
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/auth/logout', async (req, res, next) => {
    try {
      const { refreshToken } = refreshSchema.parse(req.body);
      const tokenHash = hashRefreshToken(refreshToken);
      await config.db.update(schema.refreshTokens).set({ revokedAt: new Date() }).where(eq(schema.refreshTokens.tokenHash, tokenHash));
      res.status(204).send();
    } catch (error) {
      next(error);
    }
  });

  app.get('/api/auth/me', requireAuth(config.accessSecret), (req, res) => {
    res.json(req.user);
  });

  app.patch('/api/auth/me/password', requireAuth(config.accessSecret), async (req, res, next) => {
    try {
      const { currentPassword, newPassword } = changePasswordSchema.parse(req.body);
      const [user] = await config.db.select().from(schema.users).where(eq(schema.users.id, req.user!.sub));
      if (!user) return res.status(404).json({ error: 'User not found' });

      const validPassword = await verifyPassword(currentPassword, user.passwordHash);
      if (!validPassword) return res.status(401).json({ error: 'Current password is incorrect' });

      const passwordHash = await hashPassword(newPassword);
      await config.db.update(schema.users).set({ passwordHash, updatedAt: new Date() }).where(eq(schema.users.id, user.id));

      // A password change invalidates every other session — the caller's current access token
      // stays valid until it naturally expires (15m by default), but no refresh token can renew it.
      await config.db.update(schema.refreshTokens).set({ revokedAt: new Date() }).where(eq(schema.refreshTokens.userId, user.id));

      res.status(204).send();
    } catch (error) {
      next(error);
    }
  });
}

export type { Role };
