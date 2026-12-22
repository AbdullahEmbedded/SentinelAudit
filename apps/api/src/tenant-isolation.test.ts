import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import app from './app.js';
import { config } from './config/index.js';
import { authService } from './auth/service.js';
import { getDatabaseAdapter } from './db/index.js';

describe('SentinelAudit — Tenant Isolation, Auth & Authorization Verification', () => {
  const originalAuthEnabled = config.auth.enabled;
  let userAToken = '';
  let userAId = '';
  let userBToken = '';
  let userBId = '';
  let adminToken = '';
  let adminId = '';
  let userAAuditId = '';
  let userBAuditId = '';
  let unownedAuditId = '';

  beforeAll(async () => {
    (config.auth as { enabled: boolean }).enabled = true;

    const suffix = crypto.randomBytes(4).toString('hex');
    const userA = await authService.createUser(`tenant-a-${suffix}@test.local`, 'PasswordA123!', 'auditor');
    const userB = await authService.createUser(`tenant-b-${suffix}@test.local`, 'PasswordB123!', 'auditor');
    const admin = await authService.createUser(`admin-${suffix}@test.local`, 'AdminPassword123!', 'admin');

    userAId = userA.id;
    userBId = userB.id;
    adminId = admin.id;

    userAToken = (await authService.authenticate(userA.email, 'PasswordA123!')).token;
    userBToken = (await authService.authenticate(userB.email, 'PasswordB123!')).token;
    adminToken = (await authService.authenticate(admin.email, 'AdminPassword123!')).token;

    // Create an audit owned by User A
    const createRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`)
      .send({
        project_name: 'Tenant A Audit',
        input_mode: 'url_only',
        target_url: 'https://tenant-a.example.com',
        authorization_confirmed: true,
        scope_description: 'Tenant A scope',
      });
    expect(createRes.status).toBe(201);
    userAAuditId = createRes.body.data.id;

    // Create an audit owned by User B
    const createBRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${userBToken}`)
      .send({
        project_name: 'Tenant B Audit',
        input_mode: 'url_only',
        target_url: 'https://tenant-b.example.com',
        authorization_confirmed: true,
        scope_description: 'Tenant B scope',
      });
    expect(createBRes.status).toBe(201);
    userBAuditId = createBRes.body.data.id;

    // Insert an unowned legacy audit (user_id = NULL) to verify non-admins cannot access it
    unownedAuditId = crypto.randomUUID();
    const db = getDatabaseAdapter();
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO audits (id, project_name, input_mode, target_url, authorization_confirmed, scope_description, status, user_id, created_at, updated_at)
       VALUES (?, 'Unowned Legacy Audit', 'url_only', 'https://legacy.example.com', 1, '', 'created', NULL, ?, ?)`,
      [unownedAuditId, now, now]
    );
  });

  afterAll(async () => {
    const db = getDatabaseAdapter();
    await db.run('DELETE FROM audits WHERE id IN (?, ?, ?)', [userAAuditId, userBAuditId, unownedAuditId]);
    await db.run('DELETE FROM sessions WHERE user_id IN (?, ?, ?)', [userAId, userBId, adminId]);
    await db.run('DELETE FROM users WHERE id IN (?, ?, ?)', [userAId, userBId, adminId]);
    (config.auth as { enabled: boolean }).enabled = originalAuthEnabled;
  });

  it('rejects unauthenticated requests to protected endpoints with 401', async () => {
    const res = await request(app).get('/api/audits');
    expect(res.status).toBe(401);

    const meRes = await request(app).get('/api/auth/me');
    expect(meRes.status).toBe(401);

    const detailRes = await request(app).get(`/api/audits/${userAAuditId}`);
    expect(detailRes.status).toBe(401);
  });

  it('allows public endpoints (/api/health, /api/config) without auth', async () => {
    const healthRes = await request(app).get('/api/health');
    expect(healthRes.status).toBe(200);

    const configRes = await request(app).get('/api/config');
    expect(configRes.status).toBe(200);
    expect(typeof configRes.body.maxUploadBytes).toBe('number');
  });

  it('allows owner (User A) to list and access their own audit', async () => {
    const listRes = await request(app)
      .get('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(listRes.status).toBe(200);
    const ids = (listRes.body.data as { id: string }[]).map((a) => a.id);
    expect(ids).toContain(userAAuditId);
    expect(ids).not.toContain(unownedAuditId);

    const detailRes = await request(app)
      .get(`/api/audits/${userAAuditId}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(detailRes.status).toBe(200);
    expect(detailRes.body.data.id).toBe(userAAuditId);
  });

  it('blocks User B from reading or modifying User A audit across all audit-specific endpoints', async () => {
    const endpoints: Array<{ method: 'get' | 'post'; path: string }> = [
      { method: 'get', path: `/api/audits/${userAAuditId}` },
      { method: 'get', path: `/api/audits/${userAAuditId}/inspection` },
      { method: 'get', path: `/api/audits/${userAAuditId}/technologies` },
      { method: 'get', path: `/api/audits/${userAAuditId}/scan` },
      { method: 'get', path: `/api/audits/${userAAuditId}/findings` },
      { method: 'get', path: `/api/audits/${userAAuditId}/report?format=json` },
      { method: 'post', path: `/api/audits/${userAAuditId}/inspect` },
      { method: 'post', path: `/api/audits/${userAAuditId}/scan` },
    ];

    for (const ep of endpoints) {
      const res = await request(app)[ep.method](ep.path).set('Authorization', `Bearer ${userBToken}`);
      expect(res.status).toBe(404);
    }

    // User B also cannot see User A's audit or unowned audit in GET /api/audits
    const listRes = await request(app)
      .get('/api/audits')
      .set('Authorization', `Bearer ${userBToken}`);
    expect(listRes.status).toBe(200);
    const ids = (listRes.body.data as { id: string }[]).map((a) => a.id);
    expect(ids).not.toContain(userAAuditId);
    expect(ids).not.toContain(unownedAuditId);

    // User B cannot access unowned legacy audit by ID
    const unownedRes = await request(app)
      .get(`/api/audits/${unownedAuditId}`)
      .set('Authorization', `Bearer ${userBToken}`);
    expect(unownedRes.status).toBe(404);
  });

  it('allows admin to access another tenant audit and returns 404 for missing audit ID', async () => {
    const adminRes = await request(app)
      .get(`/api/audits/${userAAuditId}`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(adminRes.status).toBe(200);

    const missingRes = await request(app)
      .get(`/api/audits/${crypto.randomUUID()}`)
      .set('Authorization', `Bearer ${adminToken}`);
    expect(missingRes.status).toBe(404);
  });

  it('revokes cookie-based session on POST /api/auth/logout', async () => {
    const suffix = crypto.randomBytes(4).toString('hex');
    const tempUser = await authService.createUser(`cookie-${suffix}@test.local`, 'CookiePass123!', 'auditor');
    const loginRes = await request(app)
      .post('/api/auth/login')
      .send({ email: tempUser.email, password: 'CookiePass123!' });
    expect(loginRes.status).toBe(200);

    const setCookieHeader = loginRes.headers['set-cookie']?.[0] || '';
    const cookiePair = setCookieHeader.split(';')[0];
    expect(cookiePair).toContain(`${config.auth.cookieName}=`);

    const meBefore = await request(app).get('/api/auth/me').set('Cookie', cookiePair);
    expect(meBefore.status).toBe(200);

    const logoutRes = await request(app).post('/api/auth/logout').set('Cookie', cookiePair);
    expect(logoutRes.status).toBe(200);

    // Replaying the old cookie after logout must fail with 401
    const meAfter = await request(app).get('/api/auth/me').set('Cookie', cookiePair);
    expect(meAfter.status).toBe(401);

    const db = getDatabaseAdapter();
    await db.run('DELETE FROM sessions WHERE user_id = ?', [tempUser.id]);
    await db.run('DELETE FROM users WHERE id = ?', [tempUser.id]);
  });

  it('enforces authorization_confirmed === true on combined source_and_url upload', async () => {
    const zipBuf = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
    const res = await request(app)
      .post('/api/audits/upload')
      .set('Authorization', `Bearer ${userAToken}`)
      .field('project_name', 'Unconfirmed Hybrid')
      .field('input_mode', 'source_and_url')
      .field('target_url', 'https://hybrid.example.com')
      .field('authorization_confirmed', 'false')
      .attach('file', zipBuf, { filename: 'test.zip', contentType: 'application/zip' });

    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/authorization/i);
  });

  it('administrator sees all audits (User A, User B, and unowned legacy records) while normal users cannot escalate', async () => {
    // Admin sees User A, User B, and unowned legacy audit
    const adminListRes = await request(app)
      .get('/api/audits')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(adminListRes.status).toBe(200);
    const adminIds = (adminListRes.body.data as { id: string }[]).map((a) => a.id);
    expect(adminIds).toContain(userAAuditId);
    expect(adminIds).toContain(userBAuditId);
    expect(adminIds).toContain(unownedAuditId);

    // User A cannot escalate via unknown query params (rejected fail-closed with 400 by .strict() schema)
    const queryEscalationRes = await request(app)
      .get(`/api/audits?all=true&user_id=${userBId}&userId=${userBId}`)
      .set('Authorization', `Bearer ${userAToken}`)
      .set('x-user-role', 'admin')
      .set('x-user-id', adminId);
    expect(queryEscalationRes.status).toBe(400);

    // User A sees only User A's audit even when attempting header escalation
    const escalatedRes = await request(app)
      .get('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`)
      .set('x-user-role', 'admin')
      .set('x-user-id', adminId);
    expect(escalatedRes.status).toBe(200);
    const userAIds = (escalatedRes.body.data as { id: string }[]).map((a) => a.id);
    expect(userAIds).toContain(userAAuditId);
    expect(userAIds).not.toContain(userBAuditId);
    expect(userAIds).not.toContain(unownedAuditId);

    // User B sees only User B's audit
    const userBListRes = await request(app)
      .get('/api/audits')
      .set('Authorization', `Bearer ${userBToken}`);
    expect(userBListRes.status).toBe(200);
    const userBIds = (userBListRes.body.data as { id: string }[]).map((a) => a.id);
    expect(userBIds).toContain(userBAuditId);
    expect(userBIds).not.toContain(userAAuditId);
    expect(userBIds).not.toContain(unownedAuditId);
  });

  it('supports AUTH_ENABLED=false local dev mode for creating and retrieving unowned audits', async () => {
    (config.auth as { enabled: boolean }).enabled = false;
    let localAuditId = '';

    try {
      const createLocalRes = await request(app)
        .post('/api/audits')
        .send({
          project_name: 'Local Dev Audit',
          input_mode: 'url_only',
          target_url: 'https://local-dev.example.com',
          authorization_confirmed: true,
          scope_description: 'Local dev test',
        });
      expect(createLocalRes.status).toBe(201);
      localAuditId = createLocalRes.body.data.id;
      expect(createLocalRes.body.data.user_id ?? null).toBeNull();

      const listRes = await request(app).get('/api/audits');
      expect(listRes.status).toBe(200);
      const ids = (listRes.body.data as { id: string }[]).map((a) => a.id);
      expect(ids).toContain(localAuditId);
      expect(ids).toContain(unownedAuditId);

      const detailRes = await request(app).get(`/api/audits/${unownedAuditId}`);
      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.id).toBe(unownedAuditId);
    } finally {
      (config.auth as { enabled: boolean }).enabled = true;
      if (localAuditId) {
        const db = getDatabaseAdapter();
        await db.run('DELETE FROM audits WHERE id = ?', [localAuditId]);
      }
    }
  });
});
