// ============================================================
// SentinelAudit — Shared, Persistent Authentication Rate Limiter
//
// - Backed by the primary database (SQLite in development, PostgreSQL in
//   production) so that all API instances share the same counters.
// - Each attempt is counted with a single atomic UPSERT ... RETURNING
//   statement, so concurrent requests cannot bypass the counter.
// - Bucket keys are HMAC-SHA256 pseudonyms of (scope, identifier); raw IPs,
//   email addresses, passwords and session tokens are never stored.
// - Fails closed: if the store is unavailable, callers receive an error and
//   must reject the authentication request (HTTP 503).
// ============================================================

import crypto from 'node:crypto';
import net from 'node:net';
import type { Request } from 'express';
import type { IDatabaseClient } from '../db/adapter.js';
import { getDatabaseAdapter } from '../db/index.js';
import { config } from '../config/index.js';

export type RateLimitScope =
  | 'login_ip'
  | 'login_account_ip'
  | 'login_account'
  | 'bootstrap_ip'
  | 'bootstrap_global';

/** Scopes never evicted by the storage bound (they gate creation of other buckets). */
const PROTECTED_SCOPES: RateLimitScope[] = ['login_ip', 'bootstrap_ip', 'bootstrap_global'];

export interface RateLimitDecision {
  allowed: boolean;
  attempts: number;
  limit: number;
  retryAfterSeconds: number;
}

/** Thrown when the rate-limit store cannot be used. Message is intentionally generic. */
export class RateLimitStoreError extends Error {
  constructor() {
    super('Rate limit store unavailable.');
    this.name = 'RateLimitStoreError';
  }
}

const UPSERT_SQL = `
  INSERT INTO auth_rate_limits (bucket_key, scope, attempts, window_start_ms, expires_at_ms)
  VALUES (?, ?, 1, ?, ?)
  ON CONFLICT (bucket_key) DO UPDATE SET
    attempts = CASE WHEN auth_rate_limits.expires_at_ms <= ? THEN 1 ELSE auth_rate_limits.attempts + 1 END,
    window_start_ms = CASE WHEN auth_rate_limits.expires_at_ms <= ? THEN excluded.window_start_ms ELSE auth_rate_limits.window_start_ms END,
    expires_at_ms = CASE WHEN auth_rate_limits.expires_at_ms <= ? THEN excluded.expires_at_ms ELSE auth_rate_limits.expires_at_ms END
  RETURNING attempts, expires_at_ms
`;

const REFUND_SQL =
  'UPDATE auth_rate_limits SET attempts = attempts - 1 WHERE bucket_key = ? AND attempts > 0 AND expires_at_ms > ?';

const RESET_SQL = 'DELETE FROM auth_rate_limits WHERE bucket_key = ?';

const CLEANUP_EXPIRED_SQL = 'DELETE FROM auth_rate_limits WHERE expires_at_ms <= ?';

const COUNT_SQL = 'SELECT COUNT(*) AS count FROM auth_rate_limits';

const EVICT_SQL = `
  DELETE FROM auth_rate_limits WHERE bucket_key IN (
    SELECT bucket_key FROM auth_rate_limits
    WHERE scope NOT IN (${PROTECTED_SCOPES.map(() => '?').join(', ')})
    ORDER BY expires_at_ms ASC
    LIMIT ?
  )
`;

const SECRET_NAME = 'auth_rate_limit_hmac_v1';
const SECRET_INSERT_SQL =
  'INSERT INTO auth_secrets (name, secret_value, created_at) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING';
const SECRET_SELECT_SQL = 'SELECT secret_value FROM auth_secrets WHERE name = ?';

export class AuthRateLimiter {
  private keyPromise: Promise<Buffer> | null = null;
  private consumeCounter = 0;

  constructor(private readonly getClient: () => IDatabaseClient = getDatabaseAdapter) {}

  /** Atomically records one attempt and reports whether it is within the limit. */
  public async consume(
    scope: RateLimitScope,
    identifier: string,
    limit: number,
    windowMs: number,
    nowMs: number = Date.now()
  ): Promise<RateLimitDecision> {
    let attempts: number;
    let expiresAt: number;
    try {
      const key = await this.bucketKey(scope, identifier);
      const row = await this.getClient().get<{ attempts: number | string; expires_at_ms: number | string }>(
        UPSERT_SQL,
        [key, scope, nowMs, nowMs + windowMs, nowMs, nowMs, nowMs]
      );
      if (!row) throw new Error('no row');
      attempts = Number(row.attempts);
      expiresAt = Number(row.expires_at_ms);
      if (!Number.isFinite(attempts) || !Number.isFinite(expiresAt)) throw new Error('bad row');
    } catch {
      throw new RateLimitStoreError();
    }

    this.maybeCleanup(nowMs);

    const allowed = attempts <= limit;
    return {
      allowed,
      attempts,
      limit,
      retryAfterSeconds: allowed ? 0 : Math.max(1, Math.ceil((expiresAt - nowMs) / 1000)),
    };
  }

  /** Returns one previously consumed attempt (e.g. after a successful login). */
  public async refund(scope: RateLimitScope, identifier: string, nowMs: number = Date.now()): Promise<void> {
    try {
      const key = await this.bucketKey(scope, identifier);
      await this.getClient().run(REFUND_SQL, [key, nowMs]);
    } catch {
      throw new RateLimitStoreError();
    }
  }

  /** Clears a bucket entirely. */
  public async reset(scope: RateLimitScope, identifier: string): Promise<void> {
    try {
      const key = await this.bucketKey(scope, identifier);
      await this.getClient().run(RESET_SQL, [key]);
    } catch {
      throw new RateLimitStoreError();
    }
  }

  /** Deletes expired buckets and enforces the configured record bound. */
  public async cleanup(nowMs: number = Date.now()): Promise<void> {
    const client = this.getClient();
    await client.run(CLEANUP_EXPIRED_SQL, [nowMs]);
    const row = await client.get<{ count: number | string }>(COUNT_SQL);
    const total = Number(row?.count || 0);
    const max = config.auth.rateLimit.maxRecords;
    if (total > max) {
      await client.run(EVICT_SQL, [...PROTECTED_SCOPES, total - max]);
    }
  }

  /** Computes the pseudonymous bucket key. Exposed for tests. */
  public async bucketKey(scope: RateLimitScope, identifier: string): Promise<string> {
    const key = await this.getKey();
    return crypto.createHmac('sha256', key).update(`${scope}\u0000${identifier}`).digest('hex');
  }

  private maybeCleanup(nowMs: number): void {
    this.consumeCounter = (this.consumeCounter + 1) % config.auth.rateLimit.cleanupEvery;
    if (this.consumeCounter !== 0) return;
    this.cleanup(nowMs).catch(() => {
      // Generic message only; never log identifiers or keys.
      console.error('[SentinelAudit Auth] Rate-limit cleanup failed.');
    });
  }

  private getKey(): Promise<Buffer> {
    if (config.auth.rateLimitSecret) {
      return Promise.resolve(Buffer.from(config.auth.rateLimitSecret, 'utf8'));
    }
    if (!this.keyPromise) {
      this.keyPromise = this.loadOrCreateDatabaseKey().catch((err) => {
        this.keyPromise = null;
        throw err;
      });
    }
    return this.keyPromise;
  }

  /** Atomically creates (first writer wins) and loads a random 256-bit per-deployment key. */
  private async loadOrCreateDatabaseKey(): Promise<Buffer> {
    const client = this.getClient();
    const candidate = crypto.randomBytes(32).toString('hex');
    await client.run(SECRET_INSERT_SQL, [SECRET_NAME, candidate, new Date().toISOString()]);
    const row = await client.get<{ secret_value: string }>(SECRET_SELECT_SQL, [SECRET_NAME]);
    if (!row || !/^[0-9a-f]{64}$/.test(row.secret_value)) {
      throw new Error('rate-limit key unavailable');
    }
    return Buffer.from(row.secret_value, 'hex');
  }

  /** Test helper: forget the cached key. */
  public clearKeyCache(): void {
    this.keyPromise = null;
  }
}

export const authRateLimiter = new AuthRateLimiter();

/**
 * Returns the client network identity used for rate limiting.
 *
 * Uses Express `req.ip`, which honours `trust proxy` (config TRUST_PROXY_HOPS,
 * default 0). With the default, X-Forwarded-For is ignored and the TCP peer
 * address is used, so client-supplied headers cannot change the identity.
 * IPv4-mapped IPv6 addresses are unwrapped and IPv6 addresses are grouped by
 * /64 prefix so a single host cannot trivially rotate addresses.
 */
export function getClientIpIdentity(req: Request): string {
  let ip = req.ip || req.socket?.remoteAddress || '';
  if (ip.startsWith('::ffff:') && net.isIPv4(ip.slice(7))) {
    ip = ip.slice(7);
  }
  if (net.isIPv4(ip)) return ip;
  if (net.isIPv6(ip)) return ipv6Prefix64(ip);
  return 'unknown';
}

function ipv6Prefix64(ip: string): string {
  const addr = ip.split('%')[0];
  const [head, tail] = addr.includes('::') ? addr.split('::') : [addr, undefined];
  const headParts = head ? head.split(':') : [];
  let parts: string[];
  if (tail === undefined) {
    parts = headParts;
  } else {
    const tailParts = tail ? tail.split(':') : [];
    const fill = Math.max(0, 8 - headParts.length - tailParts.length);
    parts = [...headParts, ...Array(fill).fill('0'), ...tailParts];
  }
  return `${parts
    .slice(0, 4)
    .map((p) => (parseInt(p || '0', 16) || 0).toString(16))
    .join(':')}::/64`;
}
