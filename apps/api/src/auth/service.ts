// ============================================================
// SentinelAudit — Multi-Tenant Authentication & Session Service
// ============================================================

import crypto from 'node:crypto';
import type { User, UserRole } from '@sentinelaudit/contracts';
import { getDatabaseAdapter } from '../db/index.js';
import { config } from '../config/index.js';
import { hashPassword, verifyPassword, generateSessionToken, hashSessionToken } from './crypto.js';

export interface AuthSessionResult {
  user: User;
  token: string;
  expiresAt: string;
}

/** Generic credential failure. Never reveals whether the account exists. */
export const INVALID_CREDENTIALS_MESSAGE = 'Invalid email or password.';

export class AuthenticationError extends Error {
  constructor() {
    super(INVALID_CREDENTIALS_MESSAGE);
    this.name = 'AuthenticationError';
  }
}

export const BOOTSTRAP_FORBIDDEN_MESSAGE =
  'FORBIDDEN: Administrative bootstrap is only allowed when no users exist, or with a valid bootstrap secret.';

export class BootstrapForbiddenError extends Error {
  constructor() {
    super(BOOTSTRAP_FORBIDDEN_MESSAGE);
    this.name = 'BootstrapForbiddenError';
  }
}

/** Seeded, non-loginable local development account (password_hash = 'disabled'). */
export const LOCAL_DEV_USER_ID = '00000000-0000-0000-0000-000000000001';

/** Dummy scrypt hash so unknown accounts take comparable time to verify (no timing oracle). */
let dummyHashPromise: Promise<string> | null = null;
function getDummyHash(): Promise<string> {
  if (!dummyHashPromise) {
    dummyHashPromise = hashPassword(crypto.randomBytes(32).toString('hex'));
  }
  return dummyHashPromise;
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hb = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(ha, hb);
}

export class AuthService {
  /**
   * Creates a new user record.
   */
  public async createUser(email: string, password: string, role: UserRole = 'auditor'): Promise<User> {
    const db = getDatabaseAdapter();
    const normalizedEmail = email.trim().toLowerCase();

    // Check if email already registered
    const existing = await db.get<{ id: string }>('SELECT id FROM users WHERE email = ?', [normalizedEmail]);
    if (existing) {
      throw new Error('An account with this email address already exists.');
    }

    const id = crypto.randomUUID();
    const passwordHash = await hashPassword(password);
    const now = new Date().toISOString();

    await db.run(
      'INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
      [id, normalizedEmail, passwordHash, role, now, now]
    );

    return {
      id,
      email: normalizedEmail,
      role,
      created_at: now,
      updated_at: now,
    };
  }

  /**
   * Authenticates user credentials and generates a secure session token.
   */
  public async authenticate(email: string, password: string): Promise<AuthSessionResult> {
    const db = getDatabaseAdapter();
    const normalizedEmail = email.trim().toLowerCase();

    const row = await db.get<{
      id: string;
      email: string;
      password_hash: string;
      role: string;
      created_at: string;
      updated_at: string;
    }>('SELECT * FROM users WHERE email = ?', [normalizedEmail]);

    if (!row) {
      await verifyPassword(password, await getDummyHash());
      throw new AuthenticationError();
    }

    const isMatch = await verifyPassword(password, row.password_hash);
    if (!isMatch) {
      throw new AuthenticationError();
    }

    const token = generateSessionToken();
    const tokenHash = hashSessionToken(token);
    const sessionId = crypto.randomUUID();
    const now = new Date();
    const expiresDate = new Date(now.getTime() + config.auth.sessionExpiryDays * 24 * 60 * 60 * 1000);
    const expiresAt = expiresDate.toISOString();

    await db.run(
      'INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)',
      [sessionId, row.id, tokenHash, expiresAt, now.toISOString()]
    );

    return {
      user: {
        id: row.id,
        email: row.email,
        role: row.role as UserRole,
        created_at: row.created_at,
        updated_at: row.updated_at,
      },
      token,
      expiresAt,
    };
  }

  /**
   * Validates an incoming session token and retrieves the associated user.
   */
  public async validateSession(token: string): Promise<User | null> {
    if (!token) return null;

    const db = getDatabaseAdapter();
    const tokenHash = hashSessionToken(token);
    const now = new Date().toISOString();

    const row = await db.get<{
      user_id: string;
      email: string;
      role: string;
      u_created_at: string;
      u_updated_at: string;
    }>(
      `SELECT s.user_id, u.email, u.role, u.created_at as u_created_at, u.updated_at as u_updated_at
       FROM sessions s
       JOIN users u ON s.user_id = u.id
       WHERE s.token_hash = ? AND s.expires_at > ?`,
      [tokenHash, now]
    );

    if (!row) {
      return null;
    }

    return {
      id: row.user_id,
      email: row.email,
      role: row.role as UserRole,
      created_at: row.u_created_at,
      updated_at: row.u_updated_at,
    };
  }

  /**
   * Revokes / invalidates a session token (logout).
   */
  public async revokeSession(token: string): Promise<void> {
    if (!token) return;
    const db = getDatabaseAdapter();
    const tokenHash = hashSessionToken(token);
    await db.run('DELETE FROM sessions WHERE token_hash = ?', [tokenHash]);
  }

  /**
   * Bootstraps the initial administrator account.
   *
   * Without a valid AUTH_BOOTSTRAP_SECRET, this is permitted exactly once: only when no
   * real users exist (the seeded non-loginable local-dev account is ignored) and the
   * single-row `auth_bootstrap_state` latch has never been set. The latch insert and the
   * admin insert happen in one transaction; the latch's primary key guarantees that
   * concurrent attempts create at most one administrator, and once set it stays set.
   *
   * With a valid AUTH_BOOTSTRAP_SECRET (constant-time comparison), an additional admin may
   * be created (pre-existing behaviour).
   */
  public async bootstrapAdmin(email: string, password: string, bootstrapSecret?: string): Promise<User> {
    const db = getDatabaseAdapter();
    const normalizedEmail = email.trim().toLowerCase();
    const secretValid =
      !!config.auth.bootstrapSecret &&
      typeof bootstrapSecret === 'string' &&
      timingSafeStringEqual(bootstrapSecret, config.auth.bootstrapSecret);

    // Hash outside the transaction so no slow async work runs while it is open.
    const passwordHash = await hashPassword(password);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();

    const outcome = await db.transaction(async (tx) => {
      if (!secretValid) {
        const latch = await tx.get<{ id: number }>('SELECT id FROM auth_bootstrap_state WHERE id = 1');
        if (latch) return 'forbidden' as const;

        const countRow = await tx.get<{ count: number | string }>(
          'SELECT COUNT(*) AS count FROM users WHERE id <> ?',
          [LOCAL_DEV_USER_ID]
        );
        if (Number(countRow?.count || 0) > 0) return 'forbidden_latch' as const;

        const claimed = await tx.run(
          'INSERT INTO auth_bootstrap_state (id, admin_user_id, completed_at) VALUES (1, ?, ?) ON CONFLICT (id) DO NOTHING',
          [id, now]
        );
        if (claimed.changes !== 1) return 'forbidden' as const;
      }

      const existing = await tx.get<{ id: string }>('SELECT id FROM users WHERE email = ?', [normalizedEmail]);
      if (existing) return 'conflict' as const;

      await tx.run(
        'INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
        [id, normalizedEmail, passwordHash, 'admin', now, now]
      );
      return 'created' as const;
    });

    if (outcome === 'forbidden_latch') {
      // Users already exist (e.g. pre-existing installation): permanently latch bootstrap off.
      await db.run(
        'INSERT INTO auth_bootstrap_state (id, admin_user_id, completed_at) VALUES (1, NULL, ?) ON CONFLICT (id) DO NOTHING',
        [now]
      );
      throw new BootstrapForbiddenError();
    }
    if (outcome === 'forbidden') throw new BootstrapForbiddenError();
    if (outcome === 'conflict') throw new Error('Bootstrap request could not be completed.');

    return { id, email: normalizedEmail, role: 'admin', created_at: now, updated_at: now };
  }

  /**
   * Returns total user count in the database.
   */
  public async countUsers(): Promise<number> {
    const db = getDatabaseAdapter();
    const row = await db.get<{ count: number | string }>('SELECT COUNT(*) as count FROM users');
    return Number(row?.count || 0);
  }
}

export const authService = new AuthService();
