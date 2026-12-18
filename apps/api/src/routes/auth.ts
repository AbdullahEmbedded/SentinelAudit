// ============================================================
// SentinelAudit — Authentication Routes
// ============================================================

import { Router } from 'express';
import type { Request, Response } from 'express';
import { z } from 'zod';
import {
  authService,
  AuthenticationError,
  BootstrapForbiddenError,
  INVALID_CREDENTIALS_MESSAGE,
} from '../auth/service.js';
import { authenticateRequest, extractToken } from '../auth/middleware.js';
import {
  authRateLimiter,
  getClientIpIdentity,
  type RateLimitDecision,
} from '../auth/rate-limit.js';
import { config } from '../config/index.js';

const router = Router();

const RATE_LIMITED_MESSAGE = 'Too many authentication attempts. Please try again later.';
const UNAVAILABLE_MESSAGE = 'Authentication is temporarily unavailable. Please try again later.';

function sendRateLimited(res: Response, decisions: RateLimitDecision[]): void {
  const retryAfter = Math.max(1, ...decisions.filter((d) => !d.allowed).map((d) => d.retryAfterSeconds));
  res.setHeader('Retry-After', String(retryAfter));
  res.status(429).json({ error: RATE_LIMITED_MESSAGE });
}

function sendUnavailable(res: Response): void {
  // Fail closed: never authenticate without a working rate-limit store.
  res.status(503).json({ error: UNAVAILABLE_MESSAGE });
}

const loginSchema = z.object({
  email: z.string().email('Valid email is required'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
});

const bootstrapSchema = z.object({
  email: z.string().email('Valid email is required'),
  password: z.string().min(12, 'Admin password must be at least 12 characters'),
  bootstrapSecret: z.string().optional(),
});

/**
 * POST /api/auth/bootstrap
 * Initial administrator creation. Allowed only once when no users exist, or with a valid secret.
 * Rate limited per source IP and globally (independent of the submitted email).
 */
router.post('/auth/bootstrap', async (req: Request, res: Response) => {
  const rl = config.auth.rateLimit;
  const ip = getClientIpIdentity(req);

  try {
    const ipDecision = await authRateLimiter.consume('bootstrap_ip', ip, rl.bootstrapIpMax, rl.bootstrapIpWindowMs);
    if (!ipDecision.allowed) return sendRateLimited(res, [ipDecision]);
    const globalDecision = await authRateLimiter.consume(
      'bootstrap_global',
      'global',
      rl.bootstrapGlobalMax,
      rl.bootstrapGlobalWindowMs
    );
    if (!globalDecision.allowed) return sendRateLimited(res, [globalDecision]);
  } catch {
    return sendUnavailable(res);
  }

  try {
    const parsed = bootstrapSchema.parse(req.body);
    const admin = await authService.bootstrapAdmin(parsed.email, parsed.password, parsed.bootstrapSecret);

    res.status(201).json({
      data: {
        message: 'Administrator account created successfully.',
        user: admin,
      },
    });
  } catch (err: unknown) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: err.errors.map((e) => e.message).join('; ') });
      return;
    }
    if (err instanceof BootstrapForbiddenError) {
      res.status(403).json({ error: err.message });
      return;
    }
    if (err instanceof Error && err.message === 'Bootstrap request could not be completed.') {
      res.status(400).json({ error: err.message });
      return;
    }
    sendUnavailable(res);
  }
});

/**
 * POST /api/auth/login
 * Authenticates user credentials and sets HttpOnly session cookie.
 *
 * Rate limits (all counted atomically BEFORE credentials are checked):
 *  - per source IP (successful attempts are refunded),
 *  - per (account, source IP) pair,
 *  - per account across all IPs (high ceiling).
 */
router.post('/auth/login', async (req: Request, res: Response) => {
  let parsed: z.infer<typeof loginSchema>;
  try {
    parsed = loginSchema.parse(req.body);
  } catch (err: unknown) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: err.errors.map((e) => e.message).join('; ') });
      return;
    }
    res.status(400).json({ error: 'Invalid request.' });
    return;
  }

  const rl = config.auth.rateLimit;
  const ip = getClientIpIdentity(req);
  const account = parsed.email.trim().toLowerCase();
  const accountIp = `${account}\u0000${ip}`;

  try {
    const ipDecision = await authRateLimiter.consume('login_ip', ip, rl.loginIpMax, rl.loginIpWindowMs);
    if (!ipDecision.allowed) return sendRateLimited(res, [ipDecision]);

    const pairDecision = await authRateLimiter.consume(
      'login_account_ip',
      accountIp,
      rl.loginAccountIpMax,
      rl.loginAccountIpWindowMs
    );
    const accountDecision = await authRateLimiter.consume(
      'login_account',
      account,
      rl.loginAccountMax,
      rl.loginAccountWindowMs
    );
    if (!pairDecision.allowed || !accountDecision.allowed) {
      return sendRateLimited(res, [pairDecision, accountDecision]);
    }
  } catch {
    return sendUnavailable(res);
  }

  try {
    const result = await authService.authenticate(parsed.email, parsed.password);

    // Successful login: clear this account's failure buckets and refund the IP attempt.
    try {
      await authRateLimiter.reset('login_account_ip', accountIp);
      await authRateLimiter.reset('login_account', account);
      await authRateLimiter.refund('login_ip', ip);
    } catch {
      // Counters remain conservative (higher); authentication already succeeded.
    }

    // Set secure HttpOnly cookie
    const isProd = config.isProduction;
    const maxAgeMs = config.auth.sessionExpiryDays * 24 * 60 * 60 * 1000;

    res.cookie(config.auth.cookieName, result.token, {
      httpOnly: true,
      secure: isProd,
      sameSite: 'lax',
      maxAge: maxAgeMs,
      path: '/',
    });

    res.json({
      data: {
        user: result.user,
        expiresAt: result.expiresAt,
      },
    });
  } catch (err: unknown) {
    if (err instanceof AuthenticationError) {
      res.status(401).json({ error: INVALID_CREDENTIALS_MESSAGE });
      return;
    }
    sendUnavailable(res);
  }
});

/**
 * POST /api/auth/logout
 * Revokes active session and clears session cookie.
 */
router.post('/auth/logout', authenticateRequest, async (req: Request, res: Response) => {
  // Extract token from Authorization header or HttpOnly cookie
  const token = extractToken(req) || '';

  if (token) {
    await authService.revokeSession(token).catch(() => {});
  }

  res.clearCookie(config.auth.cookieName, { path: '/' });
  res.json({ data: { message: 'Logged out successfully.' } });
});

/**
 * GET /api/auth/me
 * Returns the currently authenticated user session.
 */
router.get('/auth/me', authenticateRequest, (req: Request, res: Response) => {
  res.json({ data: req.user });
});

export default router;
