// ============================================================
// SentinelAudit — Authentication & Tenant Authorization Middleware
// ============================================================

import type { Request, Response, NextFunction } from 'express';
import type { User, UserRole } from '@sentinelaudit/contracts';
import { config } from '../config/index.js';
import { authService } from './service.js';
import { getAuditById } from '../services/audit.js';

// Extend Express Request type to include authenticated user
declare global {
  namespace Express {
    interface Request {
      user?: User;
    }
  }
}

export const DEFAULT_LOCAL_USER: User = {
  id: '00000000-0000-0000-0000-000000000001',
  email: 'local-dev@sentinelaudit.local',
  role: 'admin',
  created_at: new Date(0).toISOString(),
  updated_at: new Date(0).toISOString(),
};

/**
 * Parses session token from Authorization header or HttpOnly Cookie.
 */
export function extractToken(req: Request): string | null {
  // 1. Authorization header: Bearer <token>
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.substring(7).trim();
  }

  // 2. Cookie header: sentinel_session=<token>
  const cookieHeader = req.headers.cookie;
  if (cookieHeader) {
    const cookies = cookieHeader.split(';').map((c) => c.trim());
    for (const cookie of cookies) {
      if (cookie.startsWith(`${config.auth.cookieName}=`)) {
        return cookie.substring(config.auth.cookieName.length + 1).trim();
      }
    }
  }

  return null;
}

/**
 * Authentication middleware.
 * In local development (AUTH_ENABLED=false), attaches DEFAULT_LOCAL_USER transparently.
 * In production/cloud mode, strictly requires valid authenticated session.
 */
export async function authenticateRequest(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  const isProd = config.isProduction || process.env.NODE_ENV === 'production';
  if (!isProd && !config.auth.enabled) {
    req.user = DEFAULT_LOCAL_USER;
    next();
    return;
  }

  const token = extractToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }

  try {
    const user = await authService.validateSession(token);
    if (!user) {
      res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
      return;
    }

    req.user = user;
    next();
  } catch (err) {
    next(err);
  }
}

/**
 * Role-based access control middleware.
 */
export function requireRole(allowedRoles: UserRole[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    if (!allowedRoles.includes(req.user.role)) {
      res.status(403).json({ error: 'Forbidden: Insufficient privileges.' });
      return;
    }

    next();
  };
}

export interface TenantScope {
  userId: string | null;
  isAdmin: boolean;
}

/**
 * Returns true when authentication/tenant isolation must be enforced (always in production,
 * or whenever AUTH_ENABLED=true).
 */
export function isAuthEnforced(): boolean {
  return config.isProduction || process.env.NODE_ENV === 'production' || config.auth.enabled;
}

/**
 * Resolves the verified tenant scope from the authenticated request.
 * Fails closed (returns null) when authentication is enforced and req.user is missing.
 */
export function resolveTenantScope(req: Request): TenantScope | null {
  if (!isAuthEnforced()) {
    return {
      userId: req.user?.id ?? DEFAULT_LOCAL_USER.id,
      isAdmin: true,
    };
  }
  if (!req.user || !req.user.id) {
    return null;
  }
  return {
    userId: req.user.id,
    isAdmin: req.user.role === 'admin',
  };
}

/**
 * Tenant ownership check middleware.
 * Checks authentication BEFORE querying the audit to avoid 401-vs-404 resource existence oracles.
 * Verifies that the authenticated user owns the requested audit, or is an admin.
 */
export async function requireAuditOwnership(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  const auditId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  if (!auditId) {
    res.status(400).json({ error: 'Audit ID required.' });
    return;
  }

  // Only allow auth bypass in non-production local dev when auth is explicitly disabled
  if (isAuthEnforced() && (!req.user || !req.user.id)) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  try {
    const audit = await getAuditById(auditId);
    if (!audit) {
      res.status(404).json({ error: 'Audit not found.' });
      return;
    }

    if (!isAuthEnforced()) {
      next();
      return;
    }

    // Admins can access all audits
    if (req.user!.role === 'admin') {
      next();
      return;
    }

    // Tenant check: non-admin users may only access audits they explicitly own
    if (!audit.user_id || audit.user_id !== req.user!.id) {
      res.status(404).json({ error: 'Audit not found.' }); // Return 404 to avoid leaking existence
      return;
    }

    next();
  } catch (err) {
    next(err);
  }
}
