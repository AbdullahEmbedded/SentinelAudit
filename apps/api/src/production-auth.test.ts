import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import app from './app.js';
import { config, resolveAuthEnabled } from './config/index.js';
import { authenticateRequest, requireAuditOwnership } from './auth/middleware.js';
import { authService } from './auth/service.js';
import { getDatabaseAdapter } from './db/index.js';

describe('SentinelAudit — Production Authentication Fail-Closed Verification', () => {
  const origNodeEnv = process.env.NODE_ENV;
  const origAuthEnabled = process.env.AUTH_ENABLED;

  afterEach(() => {
    process.env.NODE_ENV = origNodeEnv;
    if (origAuthEnabled === undefined) {
      delete process.env.AUTH_ENABLED;
    } else {
      process.env.AUTH_ENABLED = origAuthEnabled;
    }
    vi.resetModules();
  });

  it('1. fails closed when NODE_ENV=production and AUTH_ENABLED=false (both helper and fresh config import)', async () => {
    expect(() => resolveAuthEnabled('production', 'false')).toThrow(
      /AUTH_ENABLED=false is prohibited/i
    );

    vi.resetModules();
    process.env.NODE_ENV = 'production';
    process.env.AUTH_ENABLED = 'false';

    await expect(import('./config/index.js')).rejects.toThrow(
      /AUTH_ENABLED=false is prohibited/i
    );
  });

  it('2. enables authentication when NODE_ENV=production and AUTH_ENABLED=true or unset', async () => {
    expect(resolveAuthEnabled('production', 'true')).toBe(true);
    expect(resolveAuthEnabled('production', undefined)).toBe(true);

    vi.resetModules();
    process.env.NODE_ENV = 'production';
    process.env.AUTH_ENABLED = 'true';
    const prodCfgMod = await import('./config/index.js');
    expect(prodCfgMod.config.isProduction).toBe(true);
    expect(prodCfgMod.config.auth.enabled).toBe(true);
  });

  it('3. preserves local single-user workflow when NODE_ENV=development and AUTH_ENABLED=false', async () => {
    expect(resolveAuthEnabled('development', 'false')).toBe(false);

    vi.resetModules();
    process.env.NODE_ENV = 'development';
    process.env.AUTH_ENABLED = 'false';
    const devCfgMod = await import('./config/index.js');
    expect(devCfgMod.config.isProduction).toBe(false);
    expect(devCfgMod.config.auth.enabled).toBe(false);

    const prevEnabled = config.auth.enabled;
    const prevIsProd = config.isProduction;
    (config.auth as { enabled: boolean }).enabled = false;
    (config as { isProduction: boolean }).isProduction = false;
    process.env.NODE_ENV = 'development';
    try {
      const res = await request(app).get('/api/auth/me');
      expect(res.status).toBe(200);
      expect(res.body.data.role).toBe('admin');
      expect(res.body.data.email).toBe('local-dev@sentinelaudit.local');
    } finally {
      (config.auth as { enabled: boolean }).enabled = prevEnabled;
      (config as { isProduction: boolean }).isProduction = prevIsProd;
    }
  });

  it('4 & 6. never creates DEFAULT_LOCAL_USER in production and rejects unauthenticated requests with 401', async () => {
    const prevEnabled = config.auth.enabled;
    const prevIsProd = config.isProduction;
    // Simulate defense-in-depth: even if config.auth.enabled were mutated to false,
    // NODE_ENV=production must still reject unauthenticated requests without attaching DEFAULT_LOCAL_USER.
    (config.auth as { enabled: boolean }).enabled = false;
    (config as { isProduction: boolean }).isProduction = true;
    process.env.NODE_ENV = 'production';

    try {
      const reqMock = { headers: {} } as unknown as Parameters<typeof authenticateRequest>[0];
      let statusCode = 0;
      let jsonBody: unknown = null;
      const resMock = {
        status(code: number) {
          statusCode = code;
          return this;
        },
        json(body: unknown) {
          jsonBody = body;
          return this;
        },
      } as unknown as Parameters<typeof authenticateRequest>[1];
      let nextCalled = false;

      await authenticateRequest(reqMock, resMock, () => {
        nextCalled = true;
      });

      expect(nextCalled).toBe(false);
      expect(statusCode).toBe(401);
      expect(reqMock.user).toBeUndefined();
      expect((jsonBody as { error: string }).error).toMatch(/authentication required/i);

      // End-to-end HTTP check against Express app
      const auditsRes = await request(app).get('/api/audits');
      expect(auditsRes.status).toBe(401);

      const meRes = await request(app).get('/api/auth/me');
      expect(meRes.status).toBe(401);

      // Direct check on requireAuditOwnership without req.user
      let ownerStatus = 0;
      const ownerResMock = {
        status(code: number) {
          ownerStatus = code;
          return this;
        },
        json() {
          return this;
        },
      } as unknown as Parameters<typeof requireAuditOwnership>[1];
      let ownerNext = false;
      await requireAuditOwnership(
        { params: { id: 'nonexistent-or-any' } } as unknown as Parameters<typeof requireAuditOwnership>[0],
        ownerResMock,
        () => {
          ownerNext = true;
        }
      );
      expect(ownerNext).toBe(false);
      expect(ownerStatus).toBe(401);
    } finally {
      (config.auth as { enabled: boolean }).enabled = prevEnabled;
      (config as { isProduction: boolean }).isProduction = prevIsProd;
    }
  });

  it('5. enforces cross-tenant isolation when authentication is enabled', async () => {
    const prevEnabled = config.auth.enabled;
    (config.auth as { enabled: boolean }).enabled = true;

    const suffix = crypto.randomBytes(4).toString('hex');
    const user1 = await authService.createUser(`prod-u1-${suffix}@test.local`, 'ProdPass123!', 'auditor');
    const user2 = await authService.createUser(`prod-u2-${suffix}@test.local`, 'ProdPass456!', 'auditor');
    const token1 = (await authService.authenticate(user1.email, 'ProdPass123!')).token;
    const token2 = (await authService.authenticate(user2.email, 'ProdPass456!')).token;

    let audit1Id = '';
    try {
      const createRes = await request(app)
        .post('/api/audits')
        .set('Authorization', `Bearer ${token1}`)
        .send({
          project_name: 'Prod Tenant 1',
          input_mode: 'url_only',
          target_url: 'https://prod-t1.example.com',
          authorization_confirmed: true,
          scope_description: 'Prod test',
        });
      expect(createRes.status).toBe(201);
      audit1Id = createRes.body.data.id;

      const crossRead = await request(app)
        .get(`/api/audits/${audit1Id}`)
        .set('Authorization', `Bearer ${token2}`);
      expect(crossRead.status).toBe(404);
    } finally {
      const db = getDatabaseAdapter();
      if (audit1Id) await db.run('DELETE FROM audits WHERE id = ?', [audit1Id]);
      await db.run('DELETE FROM sessions WHERE user_id IN (?, ?)', [user1.id, user2.id]);
      await db.run('DELETE FROM users WHERE id IN (?, ?)', [user1.id, user2.id]);
      (config.auth as { enabled: boolean }).enabled = prevEnabled;
    }
  });
});
