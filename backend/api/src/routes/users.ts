import type express from 'express';
import { z } from 'zod';
import { schema, type Database } from '@siem/database';
import { hashPassword, ROLES } from '@siem/auth';
import { eq, and } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware.js';
import { recordAudit } from '../lib/audit.js';

export interface UserRoutesConfig {
  db: Database;
  accessSecret: string;
}

const createUserSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  role: z.enum(ROLES),
  displayName: z.string().optional()
});

const updateUserSchema = z
  .object({
    role: z.enum(ROLES).optional(),
    active: z.boolean().optional(),
    displayName: z.string().optional()
  })
  .refine((value) => Object.keys(value).length > 0, { message: 'At least one field must be provided' });

const publicUserColumns = {
  id: schema.users.id,
  email: schema.users.email,
  role: schema.users.role,
  displayName: schema.users.displayName,
  active: schema.users.active,
  createdAt: schema.users.createdAt,
  updatedAt: schema.users.updatedAt
};

/**
 * Tenant user management — settings-page functionality gated behind the existing `users:manage`
 * permission (only `super_admin` per backend/packages/auth/src/rbac.ts). The password hash is never
 * selected or returned by any of these routes. Self-service password change (any authenticated
 * user, for their own account) is a separate endpoint: PATCH /api/auth/me/password.
 */
export function registerUserRoutes(app: express.Express, config: UserRoutesConfig): void {
  const auth = requireAuth(config.accessSecret);
  const manage = requirePermission('users:manage');

  app.get('/api/v2/users', auth, manage, async (req, res, next) => {
    try {
      const rows = await config.db.select(publicUserColumns).from(schema.users).where(eq(schema.users.tenantId, req.user!.tenantId));
      res.json(rows);
    } catch (error) {
      next(error);
    }
  });

  app.post('/api/v2/users', auth, manage, async (req, res, next) => {
    try {
      const input = createUserSchema.parse(req.body);

      const [existing] = await config.db.select({ id: schema.users.id }).from(schema.users).where(eq(schema.users.email, input.email));
      if (existing) return res.status(409).json({ error: 'A user with this email already exists' });

      const passwordHash = await hashPassword(input.password);
      const [createdId] = await config.db
        .insert(schema.users)
        .values({
          tenantId: req.user!.tenantId,
          email: input.email,
          passwordHash,
          role: input.role,
          displayName: input.displayName
        })
        .$returningId();
      const [created] = await config.db.select(publicUserColumns).from(schema.users).where(eq(schema.users.id, createdId.id));

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'user.created',
        targetType: 'user',
        targetId: created?.id,
        metadata: { email: input.email, role: input.role }
      });

      res.status(201).json(created);
    } catch (error) {
      next(error);
    }
  });

  app.patch('/api/v2/users/:id', auth, manage, async (req, res, next) => {
    try {
      const targetId = String(req.params.id);
      if (targetId === req.user!.sub) {
        return res.status(400).json({ error: 'Use the account settings page to change your own account, not this endpoint.' });
      }

      const patch = updateUserSchema.parse(req.body);
      const [existing] = await config.db
        .select({ id: schema.users.id })
        .from(schema.users)
        .where(and(eq(schema.users.id, targetId), eq(schema.users.tenantId, req.user!.tenantId)));
      if (!existing) return res.status(404).json({ error: 'User not found' });

      await config.db
        .update(schema.users)
        .set({ ...patch, updatedAt: new Date() })
        .where(eq(schema.users.id, targetId));
      const [updated] = await config.db.select(publicUserColumns).from(schema.users).where(eq(schema.users.id, targetId));

      await recordAudit(config.db, {
        tenantId: req.user!.tenantId,
        actorId: req.user!.sub,
        action: 'user.updated',
        targetType: 'user',
        targetId,
        metadata: patch
      });

      res.json(updated);
    } catch (error) {
      next(error);
    }
  });
}
