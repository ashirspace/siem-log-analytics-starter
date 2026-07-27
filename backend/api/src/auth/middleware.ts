import type { NextFunction, Request, Response } from 'express';
import { verifyAccessToken, hasPermission, type Permission, type Role } from '@siem/auth';

export interface AuthenticatedUser {
  sub: string;
  tenantId: string;
  role: Role;
  email: string;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
    }
  }
}

export function requireAuth(accessSecret: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    const header = req.header('authorization');
    if (!header?.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Missing or malformed Authorization header' });
    }
    try {
      const claims = verifyAccessToken(header.slice('Bearer '.length), accessSecret);
      req.user = claims as AuthenticatedUser;
      next();
    } catch {
      return res.status(401).json({ error: 'Invalid or expired access token' });
    }
  };
}

export function requirePermission(permission: Permission) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
    if (!hasPermission(req.user.role, permission)) {
      return res.status(403).json({ error: `Role "${req.user.role}" lacks permission "${permission}"` });
    }
    next();
  };
}
