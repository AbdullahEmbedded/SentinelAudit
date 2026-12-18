// ============================================================
// SentinelAudit — Phase B1: Authentication Rate Limiting & Bootstrap Hardening
// Runs against an isolated, throwaway SQLite database.
// ============================================================

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
import type { Express } from 'express';
import { normalizeSql } from './db/adapter.js';
import type { IDatabaseClient } from './db/adapter.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dbFile = path.resolve(here, '..', '..', '..', 'data', `test-auth-ratelimit-${crypto.randomBytes(6).toString('hex')}.db`);

let app: Express;
let config: typeof import('./config/index.js').config;
let authService: typeof import('./auth/service.js').authService;
let rateLimitMod: typeof import('./auth/rate-limit.js');
let dbMod: typeof import('./db/index.js');

type RL = Record<string, number>;
let savedRl: RL;

function rl(): RL {
  return config.auth.rateLimit as unknown as RL;
}

async function clearBuckets(): Promise<void> {
  await dbMod.getDatabaseAdapter().run('DELETE FROM auth_rate_limits');
}

beforeAll(async () => {
  process.env.DB_PATH = dbFile;
  delete process.env.DATABASE_URL;
  process.env.DB_TYPE = 'sqlite';
  vi.resetModules();
  config = (await import('./config/index.js')).config;
  dbMod = await import('./db/index.js');
  app = (await import('./app.js')).default as unknown as Express;
  authService = (await import('./auth/service.js')).authService;
  rateLimitMod = await import('./auth/rate-limit.js');
  (config.auth as { enabled: boolean }).enabled = true;
  savedRl = { ...rl() };
});

afterAll(() => {
  dbMod.closeDb();
  for (const suffix of ['', '-wal', '-shm']) {
    try {
      fs.unlinkSync(dbFile + suffix);
    } catch {
      // ignore
    }
  }
});

beforeEach(async () => {
  Object.assign(rl(), savedRl);
  app.set('trust proxy', 0);
  await clearBuckets();
});

afterEach(() => {
  vi.restoreAllMocks();
});

async function makeUser(password = 'CorrectHorse123!'): Promise<{ email: string; password: string; id: string }> {
  const email = `rl-${crypto.randomBytes(5).toString('hex')}@test.local`;
  const user = await authService.createUser(email, password, 'auditor');
  return { email, password, id: user.id };
}

describe('Login rate limiting', () => {
  it('blocks repeated failed logins per account+IP with 429, Retry-After, and generic error', async () => {
    const u = await makeUser();
    rl().loginAccountIpMax = 3;

    for (let i = 0; i < 3; i++) {
      const r = await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });
      expect(r.status).toBe(401);
      expect(r.body.error).toBe('Invalid email or password.');
    }

    const blocked = await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });
    expect(blocked.status).toBe(429);
    const retryAfter = Number(blocked.headers['retry-after']);
    expect(retryAfter).toBeGreaterThan(0);
    expect(retryAfter).toBeLessThanOrEqual(15 * 60);
    expect(blocked.body.error).toBe('Too many authentication attempts. Please try again later.');
    expect(JSON.stringify(blocked.body)).not.toContain(u.email);

    // Correct password is NOT evaluated while limited
    const stillBlocked = await request(app).post('/api/auth/login').send({ email: u.email, password: u.password });
    expect(stillBlocked.status).toBe(429);
    expect(stillBlocked.headers['set-cookie']).toBeUndefined();
  });

  it('gives identical responses for existing and non-existent accounts', async () => {
    const u = await makeUser();
    rl().loginAccountIpMax = 1;
    const ghost = `ghost-${crypto.randomBytes(4).toString('hex')}@test.local`;

    const a1 = await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });
    const b1 = await request(app).post('/api/auth/login').send({ email: ghost, password: 'WrongPass000!' });
    expect(a1.status).toBe(b1.status);
    expect(a1.body).toEqual(b1.body);

    const a2 = await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });
    const b2 = await request(app).post('/api/auth/login').send({ email: ghost, password: 'WrongPass000!' });
    expect(a2.status).toBe(429);
    expect(b2.status).toBe(429);
    expect(a2.body).toEqual(b2.body);
  });

  it('resets after the window expires', async () => {
    const u = await makeUser();
    rl().loginAccountIpMax = 2;
    for (let i = 0; i < 2; i++) {
      await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });
    }
    expect((await request(app).post('/api/auth/login').send({ email: u.email, password: u.password })).status).toBe(429);

    // Simulate window expiry
    await dbMod.getDatabaseAdapter().run('UPDATE auth_rate_limits SET expires_at_ms = ?', [Date.now() - 1]);

    const ok = await request(app).post('/api/auth/login').send({ email: u.email, password: u.password });
    expect(ok.status).toBe(200);
  });

  it('limiter window semantics: counts within window, restarts after expiry, never extends window', async () => {
    const limiter = rateLimitMod.authRateLimiter;
    const id = `unit-${crypto.randomBytes(4).toString('hex')}`;
    const t0 = 1_000_000_000_000;
    const d1 = await limiter.consume('login_account', id, 2, 1000, t0);
    const d2 = await limiter.consume('login_account', id, 2, 1000, t0 + 100);
    const d3 = await limiter.consume('login_account', id, 2, 1000, t0 + 900);
    expect([d1.allowed, d2.allowed, d3.allowed]).toEqual([true, true, false]);
    expect(d3.retryAfterSeconds).toBe(1);
    const d4 = await limiter.consume('login_account', id, 2, 1000, t0 + 1000);
    expect(d4.allowed).toBe(true);
    expect(d4.attempts).toBe(1);
  });

  it('successful login resets account buckets and refunds the IP attempt', async () => {
    const u = await makeUser();
    rl().loginAccountIpMax = 3;
    rl().loginIpMax = 3;
    await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });
    await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });
    expect((await request(app).post('/api/auth/login').send({ email: u.email, password: u.password })).status).toBe(200);
    // IP has 2 failures left counted; account buckets cleared
    expect((await request(app).post('/api/auth/login').send({ email: u.email, password: u.password })).status).toBe(200);
  });

  it('enforces a per-source-IP limit across different account identifiers', async () => {
    rl().loginIpMax = 3;
    for (let i = 0; i < 3; i++) {
      const r = await request(app)
        .post('/api/auth/login')
        .send({ email: `spray-${i}-${crypto.randomBytes(3).toString('hex')}@test.local`, password: 'WrongPass000!' });
      expect(r.status).toBe(401);
    }
    const r = await request(app).post('/api/auth/login').send({ email: 'another@test.local', password: 'WrongPass000!' });
    expect(r.status).toBe(429);
    expect(Number(r.headers['retry-after'])).toBeGreaterThan(0);
  });

  it('ignores spoofed X-Forwarded-For by default (trust proxy = 0)', async () => {
    rl().loginIpMax = 3;
    for (let i = 0; i < 3; i++) {
      await request(app)
        .post('/api/auth/login')
        .set('X-Forwarded-For', `203.0.113.${i + 1}`)
        .send({ email: `xff-${i}@test.local`, password: 'WrongPass000!' });
    }
    const r = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', '198.51.100.77')
      .send({ email: 'xff-final@test.local', password: 'WrongPass000!' });
    expect(r.status).toBe(429);
  });

  it('per-account limit applies across source IPs (when a trusted proxy supplies the IP)', async () => {
    app.set('trust proxy', 1);
    const u = await makeUser();
    rl().loginAccountMax = 3;
    for (let i = 0; i < 3; i++) {
      const r = await request(app)
        .post('/api/auth/login')
        .set('X-Forwarded-For', `203.0.113.${10 + i}`)
        .send({ email: u.email, password: 'WrongPass000!' });
      expect(r.status).toBe(401);
    }
    const r = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', '203.0.113.99')
      .send({ email: u.email, password: 'WrongPass000!' });
    expect(r.status).toBe(429);
  });

  it('an attacker on another IP cannot lock out the account+IP bucket of a legitimate user', async () => {
    app.set('trust proxy', 1);
    const u = await makeUser();
    rl().loginAccountIpMax = 3;
    for (let i = 0; i < 5; i++) {
      await request(app)
        .post('/api/auth/login')
        .set('X-Forwarded-For', '203.0.113.200')
        .send({ email: u.email, password: 'WrongPass000!' });
    }
    const victim = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', '198.51.100.5')
      .send({ email: u.email, password: u.password });
    expect(victim.status).toBe(200);
  });

  it('normalizes IPv4-mapped IPv6 and groups IPv6 by /64', () => {
    const mk = (ip: string) => ({ ip, socket: {} }) as never;
    expect(rateLimitMod.getClientIpIdentity(mk('::ffff:10.0.0.1'))).toBe('10.0.0.1');
    expect(rateLimitMod.getClientIpIdentity(mk('2001:db8:1:2:aaaa::1'))).toBe('2001:db8:1:2::/64');
    expect(rateLimitMod.getClientIpIdentity(mk('2001:db8:1:2:bbbb::9'))).toBe('2001:db8:1:2::/64');
    expect(rateLimitMod.getClientIpIdentity(mk('not-an-ip'))).toBe('unknown');
  });
});

describe('Rate limit store: atomicity, privacy, bounds, failures', () => {
  it('concurrent attempts cannot exceed the limit', async () => {
    const u = await makeUser();
    rl().loginAccountIpMax = 3;
    const results = await Promise.all(
      Array.from({ length: 12 }, () =>
        request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' })
      )
    );
    const statuses = results.map((r) => r.status);
    expect(statuses.filter((s) => s === 401).length).toBe(3);
    expect(statuses.filter((s) => s === 429).length).toBe(9);
  });

  it('stores only HMAC pseudonyms: no email, IP, password or token in records', async () => {
    const u = await makeUser();
    await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });
    const ok = await request(app).post('/api/auth/login').send({ email: u.email, password: u.password });
    const cookie = (ok.headers['set-cookie']?.[0] || '').split(';')[0].split('=')[1] || 'none';
    await request(app).post('/api/auth/login').send({ email: u.email, password: 'WrongPass000!' });

    const rows = await dbMod.getDatabaseAdapter().all<Record<string, unknown>>('SELECT * FROM auth_rate_limits');
    expect(rows.length).toBeGreaterThan(0);
    const dump = JSON.stringify(rows);
    for (const secret of [u.email, 'WrongPass000!', u.password, '127.0.0.1', cookie]) {
      expect(dump).not.toContain(secret);
    }
    for (const row of rows) {
      expect(String(row.bucket_key)).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('fails closed with 503 (no cookie) when the store errors', async () => {
    const u = await makeUser();
    const adapter = dbMod.getDatabaseAdapter();
    const origGet = adapter.get.bind(adapter);
    vi.spyOn(adapter, 'get').mockImplementation(async (sql: string, params?: unknown[]) => {
      if (sql.includes('auth_rate_limits')) throw new Error(`db down for ${String(params?.[0])}`);
      return origGet(sql, params);
    });
    const errSpy = vi.spyOn(console, 'error');

    const loginRes = await request(app).post('/api/auth/login').send({ email: u.email, password: u.password });
    expect(loginRes.status).toBe(503);
    expect(loginRes.headers['set-cookie']).toBeUndefined();
    expect(JSON.stringify(loginRes.body)).not.toMatch(/db down|auth_rate_limits/);

    const bootRes = await request(app)
      .post('/api/auth/bootstrap')
      .send({ email: 'boot-dbfail@test.local', password: 'BootstrapPass123!' });
    expect(bootRes.status).toBe(503);

    const logged = errSpy.mock.calls.flat().map(String).join('\n');
    expect(logged).not.toContain(u.email);
    expect(logged).not.toContain(u.password);
  });

  it('fails closed when RateLimitStoreError is thrown directly', async () => {
    vi.spyOn(rateLimitMod.authRateLimiter, 'consume').mockRejectedValue(new rateLimitMod.RateLimitStoreError());
    const r = await request(app).post('/api/auth/login').send({ email: 'x@test.local', password: 'WrongPass000!' });
    expect(r.status).toBe(503);
  });

  it('cleanup removes expired records and enforces the record bound without evicting IP buckets', async () => {
    const db = dbMod.getDatabaseAdapter();
    const now = Date.now();
    for (let i = 0; i < 5; i++) {
      await db.run(
        'INSERT INTO auth_rate_limits (bucket_key, scope, attempts, window_start_ms, expires_at_ms) VALUES (?, ?, 1, ?, ?)',
        [`expired-${i}`, 'login_account', now - 10_000, now - 1]
      );
    }
    for (let i = 0; i < 6; i++) {
      await db.run(
        'INSERT INTO auth_rate_limits (bucket_key, scope, attempts, window_start_ms, expires_at_ms) VALUES (?, ?, 1, ?, ?)',
        [`acct-${i}`, 'login_account', now, now + 1000 + i]
      );
    }
    await db.run(
      'INSERT INTO auth_rate_limits (bucket_key, scope, attempts, window_start_ms, expires_at_ms) VALUES (?, ?, 1, ?, ?)',
      ['ip-bucket', 'login_ip', now, now + 1]
    );
    rl().maxRecords = 4;
    await rateLimitMod.authRateLimiter.cleanup(now);
    const rows = await db.all<{ bucket_key: string }>('SELECT bucket_key FROM auth_rate_limits ORDER BY bucket_key');
    const keys = rows.map((r) => r.bucket_key);
    expect(keys.some((k) => k.startsWith('expired-'))).toBe(false);
    expect(keys).toContain('ip-bucket');
    expect(keys.length).toBe(4);
    expect(keys).toEqual(['acct-3', 'acct-4', 'acct-5', 'ip-bucket']);
  });

  it('migration is idempotent (re-running does not fail)', async () => {
    const { runMigrations } = await import('./db/migrations.js');
    expect(() => runMigrations(dbMod.getDb())).not.toThrow();
  });
});

describe('PostgreSQL query compatibility', () => {
  function fakePgClient(): { client: IDatabaseClient; calls: { sql: string; params: unknown[] }[] } {
    const calls: { sql: string; params: unknown[] }[] = [];
    const client: IDatabaseClient = {
      async query(sql, params = []) {
        calls.push({ sql: normalizeSql(sql, 'postgres'), params });
        return { rows: [], rowCount: 0 };
      },
      async get(sql: string, params: unknown[] = []) {
        const normalized = normalizeSql(sql, 'postgres');
        calls.push({ sql: normalized, params });
        if (sql.includes('auth_secrets')) return { secret_value: 'ab'.repeat(32) } as never;
        // pg returns BIGINT as string
        if (sql.includes('RETURNING')) return { attempts: '2', expires_at_ms: String((params[3] as number) ?? 0) } as never;
        return { count: '0' } as never;
      },
      async all() {
        return [];
      },
      async run(sql: string, params: unknown[] = []) {
        calls.push({ sql: normalizeSql(sql, 'postgres'), params });
        return { changes: 1 };
      },
      async exec() {},
    };
    return { client, calls };
  }

  it('emits $n placeholders matching parameter counts and parses BIGINT strings', async () => {
    const { client, calls } = fakePgClient();
    const limiter = new rateLimitMod.AuthRateLimiter(() => client);
    const d = await limiter.consume('login_ip', '10.0.0.1', 5, 60_000, 1_000);
    expect(d.attempts).toBe(2);
    expect(d.allowed).toBe(true);
    await limiter.refund('login_ip', '10.0.0.1', 1_000);
    await limiter.reset('login_ip', '10.0.0.1');
    rl().maxRecords = 1;
    (client as { get: IDatabaseClient['get'] }).get = async () => ({ count: '10' }) as never;
    await limiter.cleanup(1_000);

    for (const c of calls) {
      expect(c.sql).not.toContain('?');
      const placeholders = new Set((c.sql.match(/\$\d+/g) || []).map((p) => Number(p.slice(1))));
      expect(placeholders.size).toBe(c.params.length);
      if (c.params.length) expect(Math.max(...placeholders)).toBe(c.params.length);
    }
    const upsert = calls.find((c) => c.sql.includes('ON CONFLICT (bucket_key)'));
    expect(upsert?.sql).toMatch(/RETURNING attempts, expires_at_ms/);
    expect(upsert?.sql).toContain('excluded.window_start_ms');
  });

  it('PostgreSQL schema defines the rate-limit, secrets and bootstrap latch tables idempotently', () => {
    const sql = fs.readFileSync(path.resolve(here, 'db', 'schema-postgres.sql'), 'utf8');
    expect(sql).toMatch(/CREATE TABLE IF NOT EXISTS auth_rate_limits[\s\S]*expires_at_ms BIGINT NOT NULL/);
    expect(sql).toMatch(/CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_expires/);
    expect(sql).toMatch(/CREATE TABLE IF NOT EXISTS auth_secrets/);
    expect(sql).toMatch(/CREATE TABLE IF NOT EXISTS auth_bootstrap_state[\s\S]*CHECK \(id = 1\)/);
  });
});

describe('Bootstrap protection', () => {
  it('concurrent bootstrap attempts create exactly one administrator; latch then stays set', async () => {
    const db = dbMod.getDatabaseAdapter();
    // Fresh state: only the seeded local-dev account may exist.
    await db.run('DELETE FROM auth_bootstrap_state');
    await db.run('DELETE FROM sessions');
    await db.run("DELETE FROM users WHERE id <> '00000000-0000-0000-0000-000000000001'");
    rl().bootstrapIpMax = 100;
    rl().bootstrapGlobalMax = 100;

    const results = await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        request(app)
          .post('/api/auth/bootstrap')
          .send({ email: `admin-${i}@test.local`, password: 'BootstrapPass123!' })
      )
    );
    const created = results.filter((r) => r.status === 201);
    expect(created.length).toBe(1);
    expect(results.every((r) => [201, 403, 503].includes(r.status))).toBe(true);

    const admins = await db.get<{ count: number }>("SELECT COUNT(*) AS count FROM users WHERE role = 'admin' AND id <> '00000000-0000-0000-0000-000000000001'");
    expect(Number(admins?.count)).toBe(1);

    // Created admin can log in
    const adminEmail = created[0].body.data.user.email;
    expect((await request(app).post('/api/auth/login').send({ email: adminEmail, password: 'BootstrapPass123!' })).status).toBe(200);

    // Second bootstrap is forbidden
    const again = await request(app).post('/api/auth/bootstrap').send({ email: 'late@test.local', password: 'BootstrapPass123!' });
    expect(again.status).toBe(403);

    // Even if all users are deleted, secret-less bootstrap remains disabled
    await db.run('DELETE FROM sessions');
    await db.run("DELETE FROM users WHERE id <> '00000000-0000-0000-0000-000000000001'");
    const afterWipe = await request(app).post('/api/auth/bootstrap').send({ email: 'wipe@test.local', password: 'BootstrapPass123!' });
    expect(afterWipe.status).toBe(403);
  });

  it('latches bootstrap off when real users already exist (pre-existing installation)', async () => {
    const db = dbMod.getDatabaseAdapter();
    await db.run('DELETE FROM auth_bootstrap_state');
    await makeUser();
    const r = await request(app).post('/api/auth/bootstrap').send({ email: 'pre@test.local', password: 'BootstrapPass123!' });
    expect(r.status).toBe(403);
    const latch = await db.get('SELECT id FROM auth_bootstrap_state WHERE id = 1');
    expect(latch).not.toBeNull();
  });

  it('valid bootstrap secret still allows an additional admin; wrong secret does not', async () => {
    const prev = config.auth.bootstrapSecret;
    (config.auth as { bootstrapSecret: string }).bootstrapSecret = 'b'.repeat(40);
    try {
      const bad = await request(app)
        .post('/api/auth/bootstrap')
        .send({ email: `sec-bad-${crypto.randomBytes(3).toString('hex')}@test.local`, password: 'BootstrapPass123!', bootstrapSecret: 'wrong' });
      expect(bad.status).toBe(403);
      const good = await request(app)
        .post('/api/auth/bootstrap')
        .send({ email: `sec-ok-${crypto.randomBytes(3).toString('hex')}@test.local`, password: 'BootstrapPass123!', bootstrapSecret: 'b'.repeat(40) });
      expect(good.status).toBe(201);
    } finally {
      (config.auth as { bootstrapSecret: string }).bootstrapSecret = prev;
    }
  });

  it('rate limits bootstrap per IP regardless of changing email (and invalid bodies count)', async () => {
    rl().bootstrapIpMax = 3;
    for (let i = 0; i < 3; i++) {
      const r = await request(app)
        .post('/api/auth/bootstrap')
        .send({ email: `abuse-${i}@test.local`, password: 'BootstrapPass123!' });
      expect([403, 400]).toContain(r.status);
    }
    const r = await request(app).post('/api/auth/bootstrap').send({ email: 'abuse-new@test.local', password: 'BootstrapPass123!' });
    expect(r.status).toBe(429);
    expect(Number(r.headers['retry-after'])).toBeGreaterThan(0);
    const r2 = await request(app).post('/api/auth/bootstrap').send({});
    expect(r2.status).toBe(429);
  });

  it('global bootstrap limit cannot be bypassed by rotating IPs or identifiers', async () => {
    app.set('trust proxy', 1);
    rl().bootstrapIpMax = 100;
    rl().bootstrapGlobalMax = 3;
    for (let i = 0; i < 3; i++) {
      await request(app)
        .post('/api/auth/bootstrap')
        .set('X-Forwarded-For', `203.0.113.${50 + i}`)
        .send({ email: `rot-${i}@test.local`, password: 'BootstrapPass123!' });
    }
    const r = await request(app)
      .post('/api/auth/bootstrap')
      .set('X-Forwarded-For', '203.0.113.250')
      .send({ email: 'rot-x@test.local', password: 'BootstrapPass123!' });
    expect(r.status).toBe(429);
  });
});
