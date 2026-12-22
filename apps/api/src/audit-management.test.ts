// ============================================================
// SentinelAudit — Audit Listing, Deletion & Saved Reports Tests
// Note: Separate regression suite (excluded from the 89-case Option D baseline).
// Statically authored & source-reviewed; unexecuted under current local execution hold.
// ============================================================

import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Express } from 'express';

const here = path.dirname(fileURLToPath(import.meta.url));
const dbFile = path.resolve(
  here,
  '..',
  '..',
  '..',
  'data',
  `test-audit-mgmt-${crypto.randomBytes(6).toString('hex')}.db`
);
const storageDir = path.resolve(
  here,
  '..',
  '..',
  '..',
  'data',
  `test-audit-mgmt-storage-${crypto.randomBytes(6).toString('hex')}`
);
const workspacesDir = path.resolve(
  here,
  '..',
  '..',
  '..',
  'data',
  `test-audit-mgmt-workspaces-${crypto.randomBytes(6).toString('hex')}`
);

let app: Express;
let config: typeof import('./config/index.js').config;
let dbMod: typeof import('./db/index.js');
let authService: typeof import('./auth/service.js').authService;
let storageMod: typeof import('./storage/index.js');
let reportMod: typeof import('./services/report.js');

let auditMod: typeof import('./services/audit.js');
let userAId = '';
let adminId = '';
let userAToken = '';
let userBToken = '';
let viewerToken = '';
let adminToken = '';

let auditA1Id = '';
let auditA2Id = '';
let auditB1Id = '';
let activeAuditId = '';

beforeAll(async () => {
  process.env.DB_PATH = dbFile;
  process.env.UPLOAD_DIR = storageDir;
  process.env.WORKSPACES_DIR = workspacesDir;
  process.env.DB_TYPE = 'sqlite';
  process.env.STORAGE_TYPE = 'local';
  delete process.env.DATABASE_URL;
  vi.resetModules();

  config = (await import('./config/index.js')).config;
  dbMod = await import('./db/index.js');
  storageMod = await import('./storage/index.js');
  reportMod = await import('./services/report.js');
  auditMod = await import('./services/audit.js');
  app = (await import('./app.js')).default as unknown as Express;
  authService = (await import('./auth/service.js')).authService;

  (config.auth as { enabled: boolean }).enabled = true;
  (config.quotas as { concurrentScansLimit: number }).concurrentScansLimit = 10;
  (config.quotas as { dailyScansLimit: number }).dailyScansLimit = 50;
  storageMod.resetStorageInstance();

  const suffix = crypto.randomBytes(4).toString('hex');
  const uA = await authService.createUser(`mgmt-a-${suffix}@test.local`, 'TenantAPass123!', 'auditor');
  const uB = await authService.createUser(`mgmt-b-${suffix}@test.local`, 'TenantBPass123!', 'auditor');
  const uV = await authService.createUser(`mgmt-v-${suffix}@test.local`, 'ViewerPass123!', 'viewer');
  const uAdm = await authService.createUser(`mgmt-adm-${suffix}@test.local`, 'AdminPass1234!', 'admin');

  userAId = uA.id;
  adminId = uAdm.id;
  userAToken = (await authService.authenticate(uA.email, 'TenantAPass123!')).token;
  userBToken = (await authService.authenticate(uB.email, 'TenantBPass123!')).token;
  viewerToken = (await authService.authenticate(uV.email, 'ViewerPass123!')).token;
  adminToken = (await authService.authenticate(uAdm.email, 'AdminPass1234!')).token;

  const resA1 = await request(app)
    .post('/api/audits')
    .set('Authorization', `Bearer ${userAToken}`)
    .send({
      project_name: 'Alpha Portal',
      input_mode: 'url_only',
      target_url: 'https://alpha-portal.example.invalid/private?token=SECRET_A',
      authorization_confirmed: true,
      scope_description: 'Portal review scope',
    });
  expect(resA1.status).toBe(201);
  auditA1Id = resA1.body.data.id;

  const resA2 = await request(app)
    .post('/api/audits')
    .set('Authorization', `Bearer ${userAToken}`)
    .send({
      project_name: 'Gamma Service',
      input_mode: 'url_only',
      target_url: 'https://gamma.example.invalid',
      authorization_confirmed: true,
      scope_description: 'Gamma scope',
    });
  expect(resA2.status).toBe(201);
  auditA2Id = resA2.body.data.id;

  const resB1 = await request(app)
    .post('/api/audits')
    .set('Authorization', `Bearer ${userBToken}`)
    .send({
      project_name: 'Beta Alpha Portal',
      input_mode: 'url_only',
      target_url: 'https://beta.example.invalid',
      authorization_confirmed: true,
      scope_description: 'Beta confidential',
    });
  expect(resB1.status).toBe(201);
  auditB1Id = resB1.body.data.id;

  const resActive = await request(app)
    .post('/api/audits')
    .set('Authorization', `Bearer ${userAToken}`)
    .send({
      project_name: 'Active Scan Audit',
      input_mode: 'url_only',
      target_url: 'https://active.example.invalid',
      authorization_confirmed: true,
      scope_description: 'Running scan guard fixture',
    });
  expect(resActive.status).toBe(201);
  activeAuditId = resActive.body.data.id;

  const db = dbMod.getDatabaseAdapter();
  await db.run('UPDATE audits SET status = ? WHERE id = ?', ['completed', auditA2Id]);
  await db.run('UPDATE audits SET status = ? WHERE id = ?', ['scanning', activeAuditId]);
});

afterAll(() => {
  dbMod.closeDb();
  for (const suffix of ['', '-wal', '-shm']) {
    try {
      fs.unlinkSync(dbFile + suffix);
    } catch {
      // ignore cleanup failures
    }
  }
  try {
    if (fs.existsSync(storageDir)) {
      fs.rmSync(storageDir, { recursive: true, force: true });
    }
    if (fs.existsSync(workspacesDir)) {
      fs.rmSync(workspacesDir, { recursive: true, force: true });
    }
  } catch {
    // ignore cleanup failures
  }
});

describe('GET /api/audits filtering, validation, and tenant isolation', () => {
  it('rejects unauthenticated requests with 401 and sets private no-store headers on authenticated responses', async () => {
    const unauth = await request(app).get('/api/audits');
    expect(unauth.status).toBe(401);

    const authRes = await request(app)
      .get('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(authRes.status).toBe(200);
    expect(authRes.headers['cache-control']).toContain('no-store');
    expect(authRes.headers['x-content-type-options']).toBe('nosniff');
  });

  it('escapes SQL LIKE wildcards and rejects NUL bytes in search queries', async () => {
    const percentRes = await request(app)
      .get('/api/audits?search=%25')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(percentRes.status).toBe(200);
    expect(percentRes.body.data).toEqual([]);

    const underscoreRes = await request(app)
      .get('/api/audits?search=_')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(underscoreRes.status).toBe(200);
    expect(underscoreRes.body.data).toEqual([]);

    const nulRes = await request(app)
      .get('/api/audits?search=abc%00def')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(nulRes.status).toBe(400);
  });

  it('filters by status, search, limit, and offset without leaking Tenant B rows', async () => {
    const searchRes = await request(app)
      .get('/api/audits?search=Portal')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(searchRes.status).toBe(200);
    const searchIds = (searchRes.body.data as Array<{ id: string }>).map((a) => a.id);
    expect(searchIds).toContain(auditA1Id);
    expect(searchIds).not.toContain(auditA2Id);
    expect(searchIds).not.toContain(auditB1Id);

    const statusRes = await request(app)
      .get('/api/audits?status=completed')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(statusRes.status).toBe(200);
    const statusIds = (statusRes.body.data as Array<{ id: string }>).map((a) => a.id);
    expect(statusIds).toEqual([auditA2Id]);

    const pagedRes = await request(app)
      .get('/api/audits?limit=1&offset=0')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(pagedRes.status).toBe(200);
    expect(pagedRes.body.data).toHaveLength(1);
    expect(pagedRes.body.meta).toEqual({
      total: 3,
      limit: 1,
      offset: 0,
      hasMore: true,
    });

    const page2Res = await request(app)
      .get('/api/audits?limit=1&offset=2')
      .set('Authorization', `Bearer ${userAToken}`);
    expect(page2Res.status).toBe(200);
    expect(page2Res.body.data).toHaveLength(1);
    expect(page2Res.body.meta).toEqual({
      total: 3,
      limit: 1,
      offset: 2,
      hasMore: false,
    });
  });

  it('rejects invalid query parameters and unknown keys with 400', async () => {
    const invalidQueries = [
      'status=invalid_state',
      'limit=0',
      'limit=201',
      'limit=abc',
      'offset=-1',
      'unknown=1',
      'status=created&status=completed',
    ];
    for (const qs of invalidQueries) {
      const res = await request(app)
        .get(`/api/audits?${qs}`)
        .set('Authorization', `Bearer ${userAToken}`);
      expect(res.status).toBe(400);
    }
  });

  it('allows admin to list across tenants with valid filters', async () => {
    const res = await request(app)
      .get('/api/audits?search=Portal')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(res.status).toBe(200);
    const ids = (res.body.data as Array<{ id: string }>).map((a) => a.id);
    expect(ids).toContain(auditA1Id);
    expect(ids).toContain(auditB1Id);
  });
});

describe('POST/GET/download /api/audits/:id/reports', () => {
  let savedMarkdownId = '';
  let savedJsonId = '';

  it('rejects viewer role and invalid format payloads', async () => {
    const viewerRes = await request(app)
      .post(`/api/audits/${auditA1Id}/reports`)
      .set('Authorization', `Bearer ${viewerToken}`)
      .send({ format: 'markdown' });
    expect(viewerRes.status).toBe(403);

    const badFormatRes = await request(app)
      .post(`/api/audits/${auditA1Id}/reports`)
      .set('Authorization', `Bearer ${userAToken}`)
      .send({ format: 'pdf' });
    expect(badFormatRes.status).toBe(400);

    const extraKeyRes = await request(app)
      .post(`/api/audits/${auditA1Id}/reports`)
      .set('Authorization', `Bearer ${userAToken}`)
      .send({ format: 'json', stored_key: 'override' });
    expect(extraKeyRes.status).toBe(400);
  });

  it('saves, lists, and downloads private snapshots without exposing stored_key or raw URL token', async () => {
    const mdSave = await request(app)
      .post(`/api/audits/${auditA1Id}/reports`)
      .set('Authorization', `Bearer ${userAToken}`)
      .send({ format: 'markdown' });
    expect(mdSave.status).toBe(201);
    expect(mdSave.headers['x-content-type-options']).toBe('nosniff');
    expect(mdSave.headers['cache-control']).toContain('no-store');
    expect(mdSave.body.data.audit_id).toBe(auditA1Id);
    expect(mdSave.body.data.format).toBe('markdown');
    expect(mdSave.body.data.size_bytes).toBeGreaterThan(0);
    expect(mdSave.body.data).not.toHaveProperty('stored_key');
    savedMarkdownId = mdSave.body.data.id;

    const jsonSave = await request(app)
      .post(`/api/audits/${auditA1Id}/reports`)
      .set('Authorization', `Bearer ${userAToken}`)
      .send({ format: 'json' });
    expect(jsonSave.status).toBe(201);
    expect(jsonSave.body.data).not.toHaveProperty('stored_key');
    savedJsonId = jsonSave.body.data.id;

    const listRes = await request(app)
      .get(`/api/audits/${auditA1Id}/reports`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(listRes.status).toBe(200);
    const list = listRes.body.data as Array<Record<string, unknown>>;
    expect(list).toHaveLength(2);
    for (const item of list) {
      expect(item).not.toHaveProperty('stored_key');
    }

    const downloadRes = await request(app)
      .get(`/api/audits/${auditA1Id}/reports/${savedMarkdownId}/download`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(downloadRes.status).toBe(200);
    expect(downloadRes.headers['x-content-type-options']).toBe('nosniff');
    expect(downloadRes.headers['cache-control']).toContain('no-store');
    expect(downloadRes.text).toContain('https://alpha-portal.example.invalid');
    expect(downloadRes.text).not.toContain('SECRET_A');

    // Cross-tenant listing, saving, and download return 404
    const crossList = await request(app)
      .get(`/api/audits/${auditA1Id}/reports`)
      .set('Authorization', `Bearer ${userBToken}`);
    expect(crossList.status).toBe(404);

    const crossSave = await request(app)
      .post(`/api/audits/${auditA1Id}/reports`)
      .set('Authorization', `Bearer ${userBToken}`)
      .send({ format: 'json' });
    expect(crossSave.status).toBe(404);

    const crossDownload = await request(app)
      .get(`/api/audits/${auditA1Id}/reports/${savedJsonId}/download`)
      .set('Authorization', `Bearer ${userBToken}`);
    expect(crossDownload.status).toBe(404);

    expect(userAId).toBeTruthy();
  });
});

describe('DELETE /api/audits/:id RBAC, isolation, active guard, and cleanup', () => {
  it('blocks viewer deletion, cross-tenant deletion, and deleting active scans', async () => {
    const viewerDel = await request(app)
      .delete(`/api/audits/${auditA1Id}`)
      .set('Authorization', `Bearer ${viewerToken}`);
    expect(viewerDel.status).toBe(403);

    const crossDel = await request(app)
      .delete(`/api/audits/${auditA1Id}`)
      .set('Authorization', `Bearer ${userBToken}`);
    expect(crossDel.status).toBe(404);

    const activeDel = await request(app)
      .delete(`/api/audits/${activeAuditId}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(activeDel.status).toBe(409);
  });

  it('deletes an owned idle audit along with its saved report files', async () => {
    const db = dbMod.getDatabaseAdapter();
    const reportRows = await db.all<{ stored_key: string }>(
      'SELECT stored_key FROM reports WHERE audit_id = ?',
      [auditA1Id]
    );
    expect(reportRows.length).toBe(2);

    const delRes = await request(app)
      .delete(`/api/audits/${auditA1Id}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(delRes.status).toBe(200);
    expect(delRes.body.data).toEqual({ id: auditA1Id, deleted: true });
    expect(delRes.headers['cache-control']).toContain('no-store');

    const getRes = await request(app)
      .get(`/api/audits/${auditA1Id}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(getRes.status).toBe(404);

    const storage = storageMod.getStorage();
    for (const row of reportRows) {
      expect(await storage.exists(row.stored_key)).toBe(false);
    }
  });

  it('blocks deletion with 409 when audit_inspections has a pending record', async () => {
    const createRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`)
      .send({
        project_name: 'Pending Inspection Audit',
        input_mode: 'url_only',
        target_url: 'https://pending.example.invalid',
        authorization_confirmed: true,
        scope_description: 'Pending guard test',
      });
    expect(createRes.status).toBe(201);
    const pendingAuditId = createRes.body.data.id as string;

    const db = dbMod.getDatabaseAdapter();
    await db.run(
      `INSERT INTO audit_inspections (id, audit_id, inspection_status, created_at)
       VALUES (?, ?, 'pending', ?)`,
      [crypto.randomUUID(), pendingAuditId, new Date().toISOString()]
    );

    const delRes = await request(app)
      .delete(`/api/audits/${pendingAuditId}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(delRes.status).toBe(409);
  });

  it('cleans up admin-saved report snapshots when the non-admin owner deletes their audit', async () => {
    const createRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`)
      .send({
        project_name: 'Owner Delete With Admin Snapshot',
        input_mode: 'url_only',
        target_url: 'https://admin-snap.example.invalid',
        authorization_confirmed: true,
        scope_description: 'Cascade storage cleanup test',
      });
    expect(createRes.status).toBe(201);
    const targetAuditId = createRes.body.data.id as string;

    const adminSave = await request(app)
      .post(`/api/audits/${targetAuditId}/reports`)
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ format: 'json' });
    expect(adminSave.status).toBe(201);

    const db = dbMod.getDatabaseAdapter();
    const rows = await db.all<{ stored_key: string }>(
      'SELECT stored_key FROM reports WHERE audit_id = ?',
      [targetAuditId]
    );
    expect(rows).toHaveLength(1);

    const delRes = await request(app)
      .delete(`/api/audits/${targetAuditId}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(delRes.status).toBe(200);

    const storage = storageMod.getStorage();
    expect(await storage.exists(rows[0].stored_key)).toBe(false);
  });

  it('enforces MAX_SAVED_REPORTS_PER_AUDIT cap with 409', async () => {
    const createRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`)
      .send({
        project_name: 'Report Cap Audit',
        input_mode: 'url_only',
        target_url: 'https://cap.example.invalid',
        authorization_confirmed: true,
        scope_description: 'Snapshot cap fixture',
      });
    expect(createRes.status).toBe(201);
    const capAuditId = createRes.body.data.id as string;

    const db = dbMod.getDatabaseAdapter();
    const now = new Date().toISOString();
    for (let i = 0; i < reportMod.MAX_SAVED_REPORTS_PER_AUDIT; i++) {
      await db.run(
        'INSERT INTO reports (id, audit_id, user_id, format, stored_key, size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        [crypto.randomUUID(), capAuditId, userAId, 'json', `tenants/${userAId}/cap-${i}.json`, 16, now]
      );
    }

    const overCap = await request(app)
      .post(`/api/audits/${capAuditId}/reports`)
      .set('Authorization', `Bearer ${userAToken}`)
      .send({ format: 'json' });
    expect(overCap.status).toBe(409);
  });

  it('deletes source archive and confined workspace directory on DELETE /api/audits/:id', async () => {
    const db = dbMod.getDatabaseAdapter();
    const storage = storageMod.getStorage();
    const srcAudit = await auditMod.createAudit({
      project_name: 'Archive Cleanup Audit',
      input_mode: 'source_code',
      original_filename: 'src.zip',
      stored_filename: `tenants/${userAId}/uploads/cleanup-test.zip`,
      uploaded_file_size: 16,
      authorization_confirmed: true,
      scope_description: 'Archive and workspace removal test',
      user_id: userAId,
    });
    await storage.put(srcAudit.stored_filename!, Buffer.from('PK\x03\x04dummy-zip-data'), {
      contentType: 'application/zip',
      ownerId: userAId,
      isPrivate: true,
    });
    const wsPath = path.join(config.uploads.workspacesDir, srcAudit.id);
    fs.mkdirSync(wsPath, { recursive: true });
    fs.writeFileSync(path.join(wsPath, 'marker.txt'), 'temp');

    const delRes = await request(app)
      .delete(`/api/audits/${srcAudit.id}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(delRes.status).toBe(200);
    expect(await storage.exists(srcAudit.stored_filename!)).toBe(false);
    expect(fs.existsSync(wsPath)).toBe(false);
    expect(await db.get('SELECT id FROM audits WHERE id = ?', [srcAudit.id])).toBeNull();
  });

  it('blocks deletion with 409 for active inspection_jobs, inspection_attempts, audit_scans, and scan_jobs', async () => {
    const db = dbMod.getDatabaseAdapter();
    const now = new Date().toISOString();

    const makeAudit = (name: string) =>
      auditMod.createAudit({
        project_name: name,
        input_mode: 'url_only',
        target_url: 'https://guard.example.invalid',
        authorization_confirmed: true,
        scope_description: name,
        user_id: userAId,
      });

    const aInspJob = await makeAudit('Guard inspection_jobs');
    await db.run(
      `INSERT INTO inspection_jobs (id, audit_id, user_id, status, retry_count, max_retries, timeout_seconds, created_at, updated_at)
       VALUES (?, ?, ?, 'queued', 0, 2, 300, ?, ?)`,
      [crypto.randomUUID(), aInspJob.id, userAId, now, now]
    );
    expect(
      (await request(app).delete(`/api/audits/${aInspJob.id}`).set('Authorization', `Bearer ${userAToken}`)).status
    ).toBe(409);

    const aAttempt = await makeAudit('Guard inspection_attempts');
    const inspId = crypto.randomUUID();
    await db.run(
      `INSERT INTO audit_inspections (id, audit_id, inspection_status, created_at) VALUES (?, ?, 'completed', ?)`,
      [inspId, aAttempt.id, now]
    );
    await db.run(
      `INSERT INTO inspection_attempts (attempt_id, audit_id, inspection_id, status, created_at, started_at, updated_at)
       VALUES (?, ?, ?, 'running', ?, ?, ?)`,
      [crypto.randomUUID(), aAttempt.id, inspId, now, now, now]
    );
    expect(
      (await request(app).delete(`/api/audits/${aAttempt.id}`).set('Authorization', `Bearer ${userAToken}`)).status
    ).toBe(409);

    const aScan = await makeAudit('Guard audit_scans');
    const scanId = crypto.randomUUID();
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
       VALUES (?, ?, 'scanning', 0, 'windows_job_object', ?)`,
      [scanId, aScan.id, now]
    );
    expect(
      (await request(app).delete(`/api/audits/${aScan.id}`).set('Authorization', `Bearer ${userAToken}`)).status
    ).toBe(409);

    const aScanJob = await makeAudit('Guard scan_jobs');
    const jobScanId = crypto.randomUUID();
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
       VALUES (?, ?, 'completed', 0, 'windows_job_object', ?)`,
      [jobScanId, aScanJob.id, now]
    );
    await db.run(
      `INSERT INTO scan_jobs (id, audit_id, scan_id, user_id, status, retry_count, max_retries, timeout_seconds, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'queued', 0, 2, 300, ?, ?)`,
      [crypto.randomUUID(), aScanJob.id, jobScanId, userAId, now, now]
    );
    expect(
      (await request(app).delete(`/api/audits/${aScanJob.id}`).set('Authorization', `Bearer ${userAToken}`)).status
    ).toBe(409);
  });

  it('cleans up a report row directly owned by adminId when the non-admin audit owner deletes the audit', async () => {
    const db = dbMod.getDatabaseAdapter();
    const storage = storageMod.getStorage();
    const ownedAudit = await auditMod.createAudit({
      project_name: 'Direct Admin Report Owner Cleanup',
      input_mode: 'url_only',
      target_url: 'https://direct-admin.example.invalid',
      authorization_confirmed: true,
      scope_description: 'Verify r.user_id = adminId key cleanup',
      user_id: userAId,
    });
    const key = `tenants/${adminId}/reports/${ownedAudit.id}/direct-admin.json`;
    await storage.put(key, Buffer.from('{"ok":true}'), {
      contentType: 'application/json',
      ownerId: adminId,
      isPrivate: true,
    });
    await db.run(
      'INSERT INTO reports (id, audit_id, user_id, format, stored_key, size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [crypto.randomUUID(), ownedAudit.id, adminId, 'json', key, 11, new Date().toISOString()]
    );

    const delRes = await request(app)
      .delete(`/api/audits/${ownedAudit.id}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(delRes.status).toBe(200);
    expect(await storage.exists(key)).toBe(false);
  });

  it('rolls back stored report object on DB insert failure and returns 429 when storage quota is exceeded', async () => {
    const db = dbMod.getDatabaseAdapter();
    const storage = storageMod.getStorage();
    const putKeys: string[] = [];
    const origPut = storage.put.bind(storage);
    const putSpy = vi.spyOn(storage, 'put').mockImplementation(async (key, data, meta) => {
      putKeys.push(key);
      return origPut(key, data, meta);
    });
    const origTx = db.transaction.bind(db);
    const txSpy = vi.spyOn(db, 'transaction').mockImplementation(async (fn) => {
      if (putKeys.length > 0) {
        throw new Error('SIMULATED_TX_FAILURE');
      }
      return origTx(fn);
    });
    try {
      await expect(
        reportMod.reportService.saveReportForTenant(auditA2Id, 'json', { userId: userAId, isAdmin: false })
      ).rejects.toThrow('SIMULATED_TX_FAILURE');
      expect(putKeys).toHaveLength(1);
      expect(await storage.exists(putKeys[0])).toBe(false);
    } finally {
      txSpy.mockRestore();
      putSpy.mockRestore();
    }

    const origMax = config.quotas.maxStorageBytes;
    (config.quotas as { maxStorageBytes: number }).maxStorageBytes = 10;
    try {
      const quotaRes = await request(app)
        .post(`/api/audits/${auditA2Id}/reports`)
        .set('Authorization', `Bearer ${userAToken}`)
        .send({ format: 'json' });
      expect(quotaRes.status).toBe(429);
    } finally {
      (config.quotas as { maxStorageBytes: number }).maxStorageBytes = origMax;
    }
  });
});

describe('PostgreSQL $n query parity for report listing and cleanup helpers', () => {
  it('emits $n placeholders with tenant ownership predicates and zero ? placeholders', async () => {
    const queries: Array<{ sql: string; params: unknown[] }> = [];
    const mockPgAdapter: import('./db/index.js').IDatabaseAdapter = {
      type: 'postgres',
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async get(sql, params = []) {
        queries.push({ sql: dbMod.normalizeSql(sql, 'postgres'), params });
        return null;
      },
      async all(sql, params = []) {
        queries.push({ sql: dbMod.normalizeSql(sql, 'postgres'), params });
        return [];
      },
      async run(sql, params = []) {
        queries.push({ sql: dbMod.normalizeSql(sql, 'postgres'), params });
        return { changes: 0 };
      },
      async exec() {},
      async close() {},
      async transaction(fn) {
        return fn(this);
      },
    };

    const spy = vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPgAdapter);
    try {
      const scope = { userId: userAId, isAdmin: false };
      await reportMod.reportService.listReportsForTenant(auditA2Id, scope);
      await reportMod.reportService.getReportStorageKeysForAudit(auditA2Id, scope);

      expect(queries).toHaveLength(2);
      for (const q of queries) {
        expect(q.sql).not.toContain('?');
        expect(q.sql).toMatch(/a\.user_id = \$\d+/);
        expect(q.params).toContain(userAId);
        const placeholders = new Set((q.sql.match(/\$\d+/g) || []).map((p) => Number(p.slice(1))));
        expect(placeholders.size).toBe(q.params.length);
      }
      expect(queries[0].sql).toMatch(/r\.user_id = \$\d+/);
      expect(queries[1].sql).not.toMatch(/r\.user_id = \$\d+/);

      queries.length = 0;
      const total = await auditMod.countAuditsForTenant(scope, { status: 'created', search: 'alpha_%' });
      expect(total).toBe(0);
      expect(queries).toHaveLength(1);
      expect(queries[0].sql).not.toContain('?');
      expect(queries[0].sql).toMatch(/user_id = \$1/);
      expect(queries[0].params[0]).toBe(userAId);
      expect(queries[0].params[2]).toBe('%alpha\\_\\%%');
    } finally {
      spy.mockRestore();
    }
  });

  it('acquires FOR UPDATE locks on users then audits in saveReportForTenant on PostgreSQL', async () => {
    const queries: Array<{ sql: string; params: unknown[] }> = [];
    const mockPgAdapter: import('./db/index.js').IDatabaseAdapter = {
      type: 'postgres',
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async get(sql, params = []) {
        const normalized = dbMod.normalizeSql(sql, 'postgres');
        queries.push({ sql: normalized, params });
        if (normalized.includes('SELECT COUNT(*)')) return { count: 0 };
        if (normalized.includes('COALESCE(SUM(')) return { total_bytes: 0 };
        if (normalized.includes('SELECT id FROM users')) return { id: userAId };
        if (normalized.includes('SELECT id FROM audits')) return { id: auditA2Id };
        return null;
      },
      async all(sql, params = []) {
        queries.push({ sql: dbMod.normalizeSql(sql, 'postgres'), params });
        return [];
      },
      async run(sql, params = []) {
        queries.push({ sql: dbMod.normalizeSql(sql, 'postgres'), params });
        return { changes: 1 };
      },
      async exec() {},
      async close() {},
      async transaction(fn) {
        return fn(this);
      },
    };

    const storage = storageMod.getStorage();
    const putSpy = vi.spyOn(storage, 'put').mockResolvedValue(undefined as never);
    const delSpy = vi.spyOn(storage, 'delete').mockResolvedValue(undefined as never);
    const dataSpy = vi.spyOn(reportMod.reportService, 'getReportDataForTenant').mockResolvedValue({
      audit: {
        id: auditA2Id,
        user_id: userAId,
        project_name: 'PG Lock Test',
        input_mode: 'url_only',
        target_url: 'https://pg.example.invalid',
        original_filename: null,
        stored_filename: null,
        uploaded_file_size: null,
        authorization_confirmed: true,
        scope_description: '',
        status: 'created',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      },
      inspection: null,
      scan: null,
      findings: [],
      generatedAt: new Date().toISOString(),
    } as never);
    const dbSpy = vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPgAdapter);
    try {
      const saved = await reportMod.reportService.saveReportForTenant(auditA2Id, 'json', {
        userId: userAId,
        isAdmin: false,
      });
      expect(saved).not.toBeNull();
      const userLockIdx = queries.findIndex((q) => q.sql.includes('SELECT id FROM users WHERE id = $1 FOR UPDATE'));
      const auditLockIdx = queries.findIndex((q) => q.sql.includes('SELECT id FROM audits WHERE id = $1 FOR UPDATE'));
      expect(userLockIdx).toBeGreaterThanOrEqual(0);
      expect(auditLockIdx).toBeGreaterThan(userLockIdx);
    } finally {
      dbSpy.mockRestore();
      dataSpy.mockRestore();
      delSpy.mockRestore();
      putSpy.mockRestore();
    }
  });
});
