// ============================================================
// SentinelAudit — Phase B4: Complete Tenant-Isolation Verification
// Tests API routes, DB repositories, background jobs, reports,
// storage traversal guards, role RBAC, and PostgreSQL query parity.
// ============================================================

import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Express, Request } from 'express';
import { normalizeSql, type IDatabaseAdapter } from './db/adapter.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dbFile = path.resolve(
  here,
  '..',
  '..',
  '..',
  'data',
  `test-b4-tenant-${crypto.randomBytes(6).toString('hex')}.db`
);
const storageDir = path.resolve(
  here,
  '..',
  '..',
  '..',
  'data',
  `test-b4-storage-${crypto.randomBytes(6).toString('hex')}`
);

let app: Express;
let config: typeof import('./config/index.js').config;
let dbMod: typeof import('./db/index.js');
let authService: typeof import('./auth/service.js').authService;
let authMiddleware: typeof import('./auth/middleware.js');
let auditService: typeof import('./services/audit.js');
let reportService: typeof import('./services/report.js').reportService;
let quotaService: typeof import('./services/quota.js').quotaService;
let ScanJobQueue: typeof import('./jobs/queue.js').ScanJobQueue;
let LocalStorageAdapter: typeof import('./storage/local-adapter.js').LocalStorageAdapter;

let userAId = '';
let userAToken = '';
let userBId = '';
let userBToken = '';
let viewerId = '';
let viewerToken = '';
let adminId = '';
let adminToken = '';

let auditAId = '';
let auditBId = '';
let unownedAuditId = '';
let scanAId = '';
let scanBId = '';
let jobAId = '';
let jobBId = '';
let reportAId = '';
let reportBId = '';

beforeAll(async () => {
  process.env.DB_PATH = dbFile;
  delete process.env.DATABASE_URL;
  process.env.DB_TYPE = 'sqlite';
  vi.resetModules();

  config = (await import('./config/index.js')).config;
  dbMod = await import('./db/index.js');
  app = (await import('./app.js')).default as unknown as Express;
  authService = (await import('./auth/service.js')).authService;
  authMiddleware = await import('./auth/middleware.js');
  auditService = await import('./services/audit.js');
  reportService = (await import('./services/report.js')).reportService;
  quotaService = (await import('./services/quota.js')).quotaService;
  ScanJobQueue = (await import('./jobs/queue.js')).ScanJobQueue;
  LocalStorageAdapter = (await import('./storage/local-adapter.js')).LocalStorageAdapter;

  (config.auth as { enabled: boolean }).enabled = true;

  const suffix = crypto.randomBytes(4).toString('hex');
  const uA = await authService.createUser(`b4-a-${suffix}@test.local`, 'TenantAPass123!', 'auditor');
  const uB = await authService.createUser(`b4-b-${suffix}@test.local`, 'TenantBPass123!', 'auditor');
  const uV = await authService.createUser(`b4-v-${suffix}@test.local`, 'ViewerPass123!', 'viewer');
  const uAdmin = await authService.createUser(`b4-adm-${suffix}@test.local`, 'AdminPass1234!', 'admin');

  userAId = uA.id;
  userBId = uB.id;
  viewerId = uV.id;
  adminId = uAdmin.id;

  userAToken = (await authService.authenticate(uA.email, 'TenantAPass123!')).token;
  userBToken = (await authService.authenticate(uB.email, 'TenantBPass123!')).token;
  viewerToken = (await authService.authenticate(uV.email, 'ViewerPass123!')).token;
  adminToken = (await authService.authenticate(uAdmin.email, 'AdminPass1234!')).token;

  // Create audits via API
  const resA = await request(app)
    .post('/api/audits')
    .set('Authorization', `Bearer ${userAToken}`)
    .send({
      project_name: 'Alpha Secret Project',
      input_mode: 'url_only',
      target_url: 'https://alpha.tenant.local',
      authorization_confirmed: true,
      scope_description: 'Alpha confidential scope',
    });
  expect(resA.status).toBe(201);
  auditAId = resA.body.data.id;

  const resB = await request(app)
    .post('/api/audits')
    .set('Authorization', `Bearer ${userBToken}`)
    .send({
      project_name: 'Beta Secret Project',
      input_mode: 'url_only',
      target_url: 'https://beta.tenant.local',
      authorization_confirmed: true,
      scope_description: 'Beta confidential scope',
    });
  expect(resB.status).toBe(201);
  auditBId = resB.body.data.id;

  const db = dbMod.getDatabaseAdapter();
  const now = new Date().toISOString();

  // Unowned legacy audit
  unownedAuditId = crypto.randomUUID();
  await db.run(
    `INSERT INTO audits (id, user_id, project_name, input_mode, authorization_confirmed, scope_description, status, created_at, updated_at)
     VALUES (?, NULL, 'Unowned Legacy', 'url_only', 1, 'Legacy', 'created', ?, ?)`,
    [unownedAuditId, now, now]
  );

  // Populate inspection, scan, execution, finding, job, and report for both Tenant A and Tenant B
  scanAId = crypto.randomUUID();
  scanBId = crypto.randomUUID();

  await db.run(
    `INSERT INTO audit_inspections (id, audit_id, inspection_status, detected_languages, created_at)
     VALUES (?, ?, 'completed', '["TypeScript"]', ?)`,
    [crypto.randomUUID(), auditAId, now]
  );
  await db.run(
    `INSERT INTO audit_inspections (id, audit_id, inspection_status, detected_languages, created_at)
     VALUES (?, ?, 'completed', '["Python"]', ?)`,
    [crypto.randomUUID(), auditBId, now]
  );

  await db.run(
    `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, high_count, isolation_type, created_at)
     VALUES (?, ?, 'completed', 1, 1, 'windows_job_object', ?)`,
    [scanAId, auditAId, now]
  );
  await db.run(
    `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, critical_count, isolation_type, created_at)
     VALUES (?, ?, 'completed', 1, 1, 'windows_job_object', ?)`,
    [scanBId, auditBId, now]
  );

  await db.run(
    `INSERT INTO scan_executions (id, scan_id, scanner_id, category, execution_status, duration_ms, findings_count, created_at)
     VALUES (?, ?, 'semgrep', 'sast', 'completed', 500, 1, ?)`,
    [crypto.randomUUID(), scanAId, now]
  );
  await db.run(
    `INSERT INTO scan_executions (id, scan_id, scanner_id, category, execution_status, duration_ms, findings_count, created_at)
     VALUES (?, ?, 'gitleaks', 'secrets', 'completed', 400, 1, ?)`,
    [crypto.randomUUID(), scanBId, now]
  );

  await db.run(
    `INSERT INTO vulnerability_findings (id, audit_id, scan_id, scanner_id, rule_id, category, severity, title, description, recommendation, fingerprint, created_at)
     VALUES (?, ?, ?, 'semgrep', 'r-a', 'sast', 'high', 'Tenant A Finding', 'Secret A detail', 'Fix A', 'fp-a', ?)`,
    [crypto.randomUUID(), auditAId, scanAId, now]
  );
  await db.run(
    `INSERT INTO vulnerability_findings (id, audit_id, scan_id, scanner_id, rule_id, category, severity, title, description, recommendation, fingerprint, created_at)
     VALUES (?, ?, ?, 'gitleaks', 'r-b', 'secrets', 'critical', 'Tenant B Finding', 'Secret B detail', 'Fix B', 'fp-b', ?)`,
    [crypto.randomUUID(), auditBId, scanBId, now]
  );

  const earlier = new Date(Date.now() - 5000).toISOString();
  const queuedScanAId = crypto.randomUUID();
  const queuedScanBId = crypto.randomUUID();
  await db.run(
    `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
     VALUES (?, ?, 'queued', 0, 'windows_job_object', ?)`,
    [queuedScanAId, auditAId, earlier]
  );
  await db.run(
    `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
     VALUES (?, ?, 'queued', 0, 'windows_job_object', ?)`,
    [queuedScanBId, auditBId, earlier]
  );

  const queue = new ScanJobQueue();
  const jobA = await queue.enqueue(auditAId, queuedScanAId, userAId, 'local_windows');
  const jobB = await queue.enqueue(auditBId, queuedScanBId, userBId, 'local_windows');
  jobAId = jobA.id;
  jobBId = jobB.id;

  const keyA = await reportService.saveReport(auditAId, 'json', userAId);
  const keyB = await reportService.saveReport(auditBId, 'json', userBId);
  expect(keyA).toContain(`tenants/${userAId}/reports/${auditAId}/`);
  expect(keyB).toContain(`tenants/${userBId}/reports/${auditBId}/`);

  const rowA = await db.get<{ id: string }>('SELECT id FROM reports WHERE audit_id = ?', [auditAId]);
  const rowB = await db.get<{ id: string }>('SELECT id FROM reports WHERE audit_id = ?', [auditBId]);
  reportAId = rowA!.id;
  reportBId = rowB!.id;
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
  try {
    if (fs.existsSync(storageDir)) {
      fs.rmSync(storageDir, { recursive: true, force: true });
    }
  } catch {
    // ignore
  }
});

describe('Phase B4: Complete Tenant-Isolation Verification', () => {
  it('1. positive control: Tenant A and Tenant B can access their own audits, scans, findings, executions, reports, quotas, and jobs', async () => {
    const aAudit = await request(app).get(`/api/audits/${auditAId}`).set('Authorization', `Bearer ${userAToken}`);
    expect(aAudit.status).toBe(200);
    expect(aAudit.body.data.user_id).toBe(userAId);

    const aScan = await request(app).get(`/api/audits/${auditAId}/scan`).set('Authorization', `Bearer ${userAToken}`);
    expect(aScan.status).toBe(200);
    expect(aScan.body.data.id).toBe(scanAId);

    const aFindings = await request(app)
      .get(`/api/audits/${auditAId}/findings`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(aFindings.status).toBe(200);
    expect(aFindings.body.data).toHaveLength(1);
    expect(aFindings.body.data[0].title).toBe('Tenant A Finding');

    const aExecs = await request(app)
      .get(`/api/audits/${auditAId}/scan/executions`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(aExecs.status).toBe(200);
    expect(aExecs.body.data).toHaveLength(1);

    const aReport = await request(app)
      .get(`/api/audits/${auditAId}/report?format=markdown`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(aReport.status).toBe(200);
    expect(aReport.text).toContain('Alpha Secret Project');
    expect(aReport.text).not.toContain('Beta Secret Project');

    const aQuota = await request(app).get('/api/user/quota').set('Authorization', `Bearer ${userAToken}`);
    expect(aQuota.status).toBe(200);
    expect(aQuota.body.data.dailyScansUsed).toBeGreaterThanOrEqual(1);

    const queue = new ScanJobQueue();
    const aScope = { userId: userAId, isAdmin: false };
    expect((await queue.getJobForTenant(jobAId, aScope))?.id).toBe(jobAId);
    expect((await reportService.downloadSavedReportForTenant(reportAId, aScope))?.record.id).toBe(reportAId);
  });

  it('2. cross-tenant audit, scan, execution, findings, and report endpoints return 404 without leaking Tenant B resources', async () => {
    const routes: Array<{ method: 'get' | 'post'; path: string }> = [
      { method: 'get', path: `/api/audits/${auditBId}` },
      { method: 'get', path: `/api/audits/${auditBId}/inspection` },
      { method: 'get', path: `/api/audits/${auditBId}/technologies` },
      { method: 'get', path: `/api/audits/${auditBId}/scan` },
      { method: 'get', path: `/api/audits/${auditBId}/scan/executions` },
      { method: 'get', path: `/api/audits/${auditBId}/findings` },
      { method: 'get', path: `/api/audits/${auditBId}/report?format=json` },
      { method: 'get', path: `/api/audits/${auditBId}/report?format=markdown` },
      { method: 'post', path: `/api/audits/${auditBId}/inspect` },
      { method: 'post', path: `/api/audits/${auditBId}/scan` },
      { method: 'get', path: `/api/audits/${unownedAuditId}` },
    ];

    for (const r of routes) {
      const res = await request(app)[r.method](r.path).set('Authorization', `Bearer ${userAToken}`);
      expect(res.status).toBe(404);
      expect(JSON.stringify(res.body)).not.toContain('Beta Secret Project');
      expect(JSON.stringify(res.body)).not.toContain('Secret B detail');
    }
  });

  it('3. background job isolation: Tenant A cannot read, list, enqueue, or cancel Tenant B jobs; worker rejects mismatched jobs', async () => {
    const queue = new ScanJobQueue();
    const scopeA = { userId: userAId, isAdmin: false };
    const scopeB = { userId: userBId, isAdmin: false };

    // Cross-tenant job lookup/listing/cancellation denied
    expect(await queue.getJobForTenant(jobBId, scopeA)).toBeNull();
    expect(await queue.getJobsForAuditForTenant(auditBId, scopeA)).toEqual([]);
    expect(await queue.cancelJobForTenant(jobBId, scopeA)).toBe(false);

    // Tenant B's job remains queued
    const stillQueued = await queue.getJobForTenant(jobBId, scopeB);
    expect(stillQueued?.status).toBe('queued');

    // Enqueueing a job for Tenant B's audit with Tenant A's user_id fails closed
    await expect(queue.enqueue(auditBId, scanBId, userAId, 'local_windows')).rejects.toThrow(/FORBIDDEN/i);
  });

  it('4 & 5. repository & report/storage isolation: Tenant A cannot delete Tenant B audit, download Tenant B report, or traverse local storage', async () => {
    const scopeA = { userId: userAId, isAdmin: false };
    const scopeB = { userId: userBId, isAdmin: false };

    // Delete & read blocked across tenants
    expect(await auditService.deleteAuditForTenant(auditBId, scopeA)).toBe(false);
    expect(await auditService.getAuditByIdForTenant(auditBId, scopeA)).toBeNull();
    expect(await reportService.getReportDataForTenant(auditBId, scopeA)).toBeNull();
    expect(await reportService.getReportRecordForTenant(reportBId, scopeA)).toBeNull();
    expect(await reportService.downloadSavedReportForTenant(reportBId, scopeA)).toBeNull();

    // Cross-tenant saveReport rejected
    await expect(reportService.saveReport(auditBId, 'json', userAId)).rejects.toThrow(/FORBIDDEN/i);

    // Tenant B's audit, findings, and report are still intact
    expect((await auditService.getAuditByIdForTenant(auditBId, scopeB))?.id).toBe(auditBId);
    expect((await reportService.downloadSavedReportForTenant(reportBId, scopeB))?.content.toString('utf8')).toContain(
      'Beta Secret Project'
    );

    // LocalStorageAdapter blocks path traversal & `....//` bypass
    const storage = new LocalStorageAdapter(storageDir);
    await expect(storage.put('../escape.txt', Buffer.from('x'))).rejects.toThrow(/traversal|escapes/i);
    await expect(storage.get('....//....//etc/passwd')).rejects.toThrow(/traversal|escapes/i);
    await expect(storage.put('C:\\Windows\\win.ini', Buffer.from('x'))).rejects.toThrow(/unsafe/i);
  });

  it('6. ignores client-supplied ownership fields/headers and enforces ownership across search and pagination', async () => {
    // Client attempts to spoof user_id, tenant_id, owner_id, and role on creation
    const createRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`)
      .set('x-user-id', userBId)
      .set('x-tenant-id', userBId)
      .set('x-user-role', 'admin')
      .send({
        project_name: 'Tampered Ownership Test',
        input_mode: 'url_only',
        target_url: 'https://tamper.example.com',
        authorization_confirmed: true,
        scope_description: 'Beta Secret Project', // Same keyword as Tenant B!
        user_id: userBId,
        tenant_id: userBId,
        owner_id: userBId,
      });
    expect(createRes.status).toBe(201);
    expect(createRes.body.data.user_id).toBe(userAId);
    const createdId = createRes.body.data.id;

    // Search & pagination never leak Tenant B's audit matching the same search term
    const scopeA = { userId: userAId, isAdmin: false };
    const searchResults = await auditService.listAuditsForTenant(scopeA, {
      search: 'Beta Secret Project',
      status: 'created',
      limit: 50,
      offset: 0,
    });
    expect(searchResults.map((a) => a.id)).toContain(createdId);
    expect(searchResults.map((a) => a.id)).not.toContain(auditBId);
    expect(searchResults.every((a) => a.user_id === userAId)).toBe(true);

    // Delete createdId before upload so userA stays within concurrentScansLimit=2
    await auditService.deleteAuditForTenant(createdId, scopeA);

    // Multipart upload also ignores spoofed ownership fields
    const zipBuf = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
    const uploadRes = await request(app)
      .post('/api/audits/upload')
      .set('Authorization', `Bearer ${userAToken}`)
      .field('project_name', 'Tampered Upload Ownership')
      .field('input_mode', 'source_code')
      .field('authorization_confirmed', 'true')
      .field('user_id', userBId)
      .field('tenant_id', userBId)
      .attach('file', zipBuf, { filename: 'safe.zip', contentType: 'application/zip' });
    expect(uploadRes.status).toBe(201);
    expect(uploadRes.body.data.user_id).toBe(userAId);

    // Cleanup uploaded audit
    await auditService.deleteAuditForTenant(uploadRes.body.data.id, scopeA);
  });

  it('7. enforces role checks: viewer role cannot create audits or trigger scans/inspections', async () => {
    const createRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${viewerToken}`)
      .send({
        project_name: 'Viewer Attempt',
        input_mode: 'url_only',
        target_url: 'https://viewer.example.com',
        authorization_confirmed: true,
      });
    expect(createRes.status).toBe(403);

    const scanRes = await request(app)
      .post(`/api/audits/${auditBId}/scan`)
      .set('Authorization', `Bearer ${viewerToken}`);
    expect(scanRes.status).toBe(403);

    const inspRes = await request(app)
      .post(`/api/audits/${auditBId}/inspect`)
      .set('Authorization', `Bearer ${viewerToken}`);
    expect(inspRes.status).toBe(403);
  });

  it('8. fails closed on missing authentication without resource-existence oracle', async () => {
    // Both existing and nonexistent audit IDs must return 401 when unauthenticated
    const rExisting = await request(app).get(`/api/audits/${auditBId}`);
    const rMissing = await request(app).get(`/api/audits/${crypto.randomUUID()}`);
    expect(rExisting.status).toBe(401);
    expect(rMissing.status).toBe(401);
    expect(rExisting.body).toEqual(rMissing.body);

    // Direct middleware check: unauthenticated request against nonexistent audit returns 401 before DB lookup
    const reqMock = { params: { id: crypto.randomUUID() } } as unknown as Request;
    let statusCalled = 0;
    let nextCalled = false;
    const resMock = {
      status(code: number) {
        statusCalled = code;
        return this;
      },
      json() {
        return this;
      },
    } as never;
    await authMiddleware.requireAuditOwnership(reqMock, resMock, () => {
      nextCalled = true;
    });
    expect(statusCalled).toBe(401);
    expect(nextCalled).toBe(false);

    // resolveTenantScope & quotaService fail closed without user identity
    expect(authMiddleware.resolveTenantScope({} as Request)).toBeNull();
    await expect(quotaService.getTenantQuota('anonymous')).rejects.toThrow(/AUTHENTICATION_REQUIRED/i);
  });

  it('9. PostgreSQL query-path parity: emits $n parameterized queries with strict ownership predicates', async () => {
    const queries: Array<{ sql: string; params: unknown[] }> = [];
    const mockPgAdapter: IDatabaseAdapter = {
      type: 'postgres',
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async get(sql, params = []) {
        queries.push({ sql: normalizeSql(sql, 'postgres'), params });
        return null;
      },
      async all(sql, params = []) {
        queries.push({ sql: normalizeSql(sql, 'postgres'), params });
        return [];
      },
      async run(sql, params = []) {
        queries.push({ sql: normalizeSql(sql, 'postgres'), params });
        return { changes: 0 };
      },
      async exec() {},
      async close() {},
      async transaction(fn) {
        return fn(this);
      },
    };

    const getAdapterSpy = vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPgAdapter);
    try {
      const scope = { userId: userAId, isAdmin: false };
      await auditService.listAuditsForTenant(scope, { status: 'created', search: 'alpha', limit: 10, offset: 0 });
      await auditService.getAuditByIdForTenant(auditAId, scope);
      await auditService.deleteAuditForTenant(auditAId, scope);
      const queue = new ScanJobQueue();
      await queue.getJobForTenant(jobAId, scope);
      await queue.getJobsForAuditForTenant(auditAId, scope);
      await reportService.getReportRecordForTenant(reportAId, scope);

      expect(queries).toHaveLength(6);
      for (const q of queries) {
        expect(q.sql).not.toContain('?');
        expect(q.sql).toMatch(/user_id = \$\d+/);
        expect(q.params).toContain(userAId);
        const placeholders = new Set((q.sql.match(/\$\d+/g) || []).map((p) => Number(p.slice(1))));
        expect(placeholders.size).toBe(q.params.length);
      }
    } finally {
      getAdapterSpy.mockRestore();
    }

    // Admin cross-tenant positive control
    const adminList = await request(app).get('/api/audits').set('Authorization', `Bearer ${adminToken}`);
    expect(adminList.status).toBe(200);
    const ids = (adminList.body.data as Array<{ id: string }>).map((a) => a.id);
    expect(ids).toContain(auditAId);
    expect(ids).toContain(auditBId);
  });
});
