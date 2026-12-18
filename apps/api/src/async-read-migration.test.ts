// ============================================================
// SentinelAudit — Asynchronous Read-Path Migration Tests
// Verifies SQLite async adapter reads, mocked PostgreSQL $n parity,
// fail-closed error handling, affected API routes, and tenant isolation.
// ============================================================

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Express, Request, Response, NextFunction } from 'express';
import { normalizeSql, type IDatabaseAdapter } from './db/adapter.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dbFile = path.resolve(
  here,
  '..',
  '..',
  '..',
  'data',
  `test-async-reads-${crypto.randomBytes(6).toString('hex')}.db`
);

let app: Express;
let config: typeof import('./config/index.js').config;
let dbMod: typeof import('./db/index.js');
let authService: typeof import('./auth/service.js').authService;
let authMiddleware: typeof import('./auth/middleware.js');
let auditService: typeof import('./services/audit.js');
let inspectionService: typeof import('./services/inspection.js');
let scanService: typeof import('./services/scan.js');

let userAId = '';
let userAToken = '';
let userBId = '';
let auditA1Id = '';
let auditA2Id = '';
let auditB1Id = '';
let scanOldId = '';
let scanNewId = '';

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
  inspectionService = await import('./services/inspection.js');
  scanService = await import('./services/scan.js');

  (config.auth as { enabled: boolean }).enabled = true;

  const suffix = crypto.randomBytes(4).toString('hex');
  const uA = await authService.createUser(`async-a-${suffix}@test.local`, 'AsyncReadA123!', 'auditor');
  const uB = await authService.createUser(`async-b-${suffix}@test.local`, 'AsyncReadB123!', 'auditor');
  userAId = uA.id;
  userBId = uB.id;
  userAToken = (await authService.authenticate(uA.email, 'AsyncReadA123!')).token;

  const a1 = await auditService.createAudit({
    project_name: 'Older Audit A1',
    input_mode: 'url_only',
    target_url: 'https://a1.async-test.local',
    authorization_confirmed: true,
    scope_description: 'First audit',
    user_id: userAId,
  });
  const a2 = await auditService.createAudit({
    project_name: 'Newer Audit A2',
    input_mode: 'source_code',
    original_filename: 'app.zip',
    stored_filename: 'deadbeef.zip',
    uploaded_file_size: 1024,
    authorization_confirmed: true,
    scope_description: 'Second audit with scan',
    user_id: userAId,
  });
  const b1 = await auditService.createAudit({
    project_name: 'Tenant B Secret Audit',
    input_mode: 'url_only',
    target_url: 'https://b1.async-test.local',
    authorization_confirmed: true,
    scope_description: 'Tenant B scope',
    user_id: userBId,
  });

  auditA1Id = a1.id;
  auditA2Id = a2.id;
  auditB1Id = b1.id;

  const adapter = dbMod.getDatabaseAdapter();
  await adapter.run('UPDATE audits SET created_at = ? WHERE id = ?', ['2026-01-01T00:00:00.000Z', auditA1Id]);
  await adapter.run('UPDATE audits SET created_at = ? WHERE id = ?', ['2026-01-02T00:00:00.000Z', auditA2Id]);
  await adapter.run('UPDATE audits SET created_at = ? WHERE id = ?', ['2026-01-03T00:00:00.000Z', auditB1Id]);

  const inspA2 = await inspectionService.createPendingInspection(auditA2Id);
  await adapter.run(
    `UPDATE audit_inspections
     SET inspection_status = 'completed',
         total_files = 12,
         detected_languages = ?,
         detected_frameworks = ?,
         completed_at = ?
     WHERE id = ?`,
    [JSON.stringify(['typescript']), JSON.stringify(['express']), '2026-01-02T00:01:00.000Z', inspA2.id]
  );

  scanOldId = crypto.randomUUID();
  scanNewId = crypto.randomUUID();

  await adapter.run(
    `INSERT INTO audit_scans (
      id, audit_id, scan_status, total_findings,
      critical_count, high_count, medium_count, low_count, info_count,
      scanners_run, scanners_failed, scanners_skipped,
      isolation_type, error_message, started_at, completed_at, created_at
    ) VALUES (?, ?, 'completed', 0, 0, 0, 0, 0, 0, '[]', '[]', '[]', 'windows_job_object', null, ?, ?, ?)`,
    [scanOldId, auditA2Id, '2026-01-02T00:02:00.000Z', '2026-01-02T00:02:10.000Z', '2026-01-02T00:02:00.000Z']
  );

  await adapter.run(
    `INSERT INTO audit_scans (
      id, audit_id, scan_status, total_findings,
      critical_count, high_count, medium_count, low_count, info_count,
      scanners_run, scanners_failed, scanners_skipped,
      isolation_type, error_message, started_at, completed_at, created_at
    ) VALUES (?, ?, 'completed', 2, 0, 1, 1, 0, 0, ?, '[]', '[]', 'windows_job_object', null, ?, ?, ?)`,
    [
      scanNewId,
      auditA2Id,
      JSON.stringify(['gitleaks']),
      '2026-01-02T00:05:00.000Z',
      '2026-01-02T00:05:10.000Z',
      '2026-01-02T00:05:00.000Z',
    ]
  );

  await adapter.run(
    `INSERT INTO scan_executions (
      id, scan_id, scanner_id, category, execution_status,
      duration_ms, findings_count, network_used, error_message, created_at
    ) VALUES (?, ?, 'gitleaks', 'secrets', 'completed', 120, 2, 0, null, ?)`,
    [crypto.randomUUID(), scanNewId, '2026-01-02T00:05:01.000Z']
  );
  await adapter.run(
    `INSERT INTO scan_executions (
      id, scan_id, scanner_id, category, execution_status,
      duration_ms, findings_count, network_used, error_message, created_at
    ) VALUES (?, ?, 'semgrep', 'sast', 'skipped', 0, 0, 0, 'Blocked', ?)`,
    [crypto.randomUUID(), scanNewId, '2026-01-02T00:05:02.000Z']
  );

  // Insert line 20 before line 10 to verify ORDER BY line_number ASC
  await adapter.run(
    `INSERT INTO vulnerability_findings (
      id, audit_id, scan_id, scanner_id, rule_id, category, severity,
      title, description, file_path, line_number, end_line_number,
      cve_id, cwe_ids, evidence, recommendation, confidence, fingerprint,
      correlated_findings, created_at
    ) VALUES (?, ?, ?, 'gitleaks', 'generic-api-key', 'secrets', 'medium', 'Later Line Finding', 'Desc', 'src/b.ts', 20, 20, null, ?, '[REDACTED_SECRET]', 'Rotate', 'high', 'fp-20', '[]', ?)`,
    [crypto.randomUUID(), auditA2Id, scanNewId, JSON.stringify(['CWE-798']), '2026-01-02T00:05:05.000Z']
  );
  await adapter.run(
    `INSERT INTO vulnerability_findings (
      id, audit_id, scan_id, scanner_id, rule_id, category, severity,
      title, description, file_path, line_number, end_line_number,
      cve_id, cwe_ids, evidence, recommendation, confidence, fingerprint,
      correlated_findings, created_at
    ) VALUES (?, ?, ?, 'gitleaks', 'private-key', 'secrets', 'high', 'Earlier Line Finding', 'Desc', 'src/a.ts', 10, 12, null, ?, '[REDACTED_SECRET]', 'Remove', 'high', 'fp-10', '[]', ?)`,
    [crypto.randomUUID(), auditA2Id, scanNewId, JSON.stringify(['CWE-321']), '2026-01-02T00:05:06.000Z']
  );
});

afterEach(() => {
  vi.restoreAllMocks();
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

describe('Asynchronous Read-Path Migration', () => {
  it('1. SQLite async reads preserve audit, inspection, scan, finding, and execution semantics', async () => {
    const audit = await auditService.getAuditById(auditA2Id);
    expect(audit?.id).toBe(auditA2Id);
    expect(audit?.user_id).toBe(userAId);
    expect(await auditService.getAuditById(crypto.randomUUID())).toBeNull();

    const userAAudits = await auditService.getAllAudits(userAId);
    expect(userAAudits.map((a) => a.id)).toEqual([auditA2Id, auditA1Id]);

    const allAudits = await auditService.getAllAudits();
    expect(allAudits.map((a) => a.id)).toEqual([auditB1Id, auditA2Id, auditA1Id]);

    const inspection = await inspectionService.getInspectionByAuditId(auditA2Id);
    expect(inspection?.inspection_status).toBe('completed');
    expect(inspection?.detected_languages).toEqual(['typescript']);
    expect(inspection?.detected_frameworks).toEqual(['express']);
    expect(await inspectionService.getInspectionByAuditId(crypto.randomUUID())).toBeNull();

    const latestScan = await scanService.getLatestScan(auditA2Id);
    expect(latestScan?.id).toBe(scanNewId);
    expect(latestScan?.scanners_run).toEqual(['gitleaks']);

    const olderScan = await scanService.getScanById(scanOldId);
    expect(olderScan?.id).toBe(scanOldId);
    expect(await scanService.getScanById(crypto.randomUUID())).toBeNull();

    const auditFindings = await scanService.getAuditFindings(auditA2Id);
    expect(auditFindings.map((f) => f.line_number)).toEqual([10, 20]);
    expect(auditFindings[0].cwe_ids).toEqual(['CWE-321']);

    const scanFindings = await scanService.getScanFindings(scanNewId);
    expect(scanFindings.map((f) => f.line_number)).toEqual([10, 20]);

    const executions = await scanService.getExecutionsForScan(scanNewId);
    expect(executions.map((e) => e.scanner_id)).toEqual(['gitleaks', 'semgrep']);
    expect(executions[0].network_used).toBe(false);
  });

  it('2. all migrated reads & requireAuditOwnership route through IDatabaseAdapter and emit Postgres $n SQL without calling getDb()', async () => {
    const queries: Array<{ method: 'get' | 'all'; sql: string; params: unknown[] }> = [];
    const getDbSpy = vi.spyOn(dbMod, 'getDb');

    const mockPgAdapter: IDatabaseAdapter = {
      type: 'postgres',
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async get<T>(sql: string, params: unknown[] = []): Promise<T | null> {
        const normalized = normalizeSql(sql, 'postgres');
        queries.push({ method: 'get', sql: normalized, params });

        if (normalized.includes('FROM audits WHERE id = $1')) {
          return {
            id: auditA2Id,
            user_id: userAId,
            project_name: 'Mock PG Audit',
            input_mode: 'source_code',
            target_url: null,
            original_filename: 'pg.zip',
            stored_filename: 'pg-stored.zip',
            uploaded_file_size: 2048,
            authorization_confirmed: true,
            scope_description: 'PG Scope',
            status: 'created',
            created_at: '2026-01-02T00:00:00.000Z',
            updated_at: '2026-01-02T00:00:00.000Z',
          } as T;
        }
        if (normalized.includes('FROM audit_inspections')) {
          return {
            id: 'insp-pg-1',
            audit_id: auditA2Id,
            inspection_status: 'completed',
            project_root_count: 1,
            total_files: 5,
            total_directories: 2,
            total_uncompressed_bytes: 500,
            total_extracted_bytes: 500,
            detected_languages: ['typescript'],
            detected_frameworks: [],
            detected_components: [],
            detected_technologies: [],
            dependency_manifests: ['package.json'],
            lockfiles: [],
            configuration_files: [],
            api_specifications: [],
            skipped_entries: [],
            error_code: null,
            error_message: null,
            started_at: null,
            completed_at: null,
            created_at: '2026-01-02T00:01:00.000Z',
          } as T;
        }
        if (normalized.includes('FROM audit_scans')) {
          return {
            id: scanNewId,
            audit_id: auditA2Id,
            scan_status: 'completed',
            total_findings: 1,
            critical_count: 0,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            scanners_run: ['gitleaks'],
            scanners_failed: [],
            scanners_skipped: [],
            isolation_type: 'linux_sandbox',
            error_message: null,
            started_at: null,
            completed_at: null,
            created_at: '2026-01-02T00:05:00.000Z',
          } as T;
        }
        return null;
      },
      async all<T>(sql: string, params: unknown[] = []): Promise<T[]> {
        const normalized = normalizeSql(sql, 'postgres');
        queries.push({ method: 'all', sql: normalized, params });

        if (normalized.includes('FROM audits')) {
          return [
            {
              id: auditA2Id,
              user_id: userAId,
              project_name: 'Mock PG Audit',
              input_mode: 'source_code',
              target_url: null,
              original_filename: 'pg.zip',
              stored_filename: 'pg-stored.zip',
              uploaded_file_size: 2048,
              authorization_confirmed: true,
              scope_description: 'PG Scope',
              status: 'created',
              created_at: '2026-01-02T00:00:00.000Z',
              updated_at: '2026-01-02T00:00:00.000Z',
            } as T,
          ];
        }
        if (normalized.includes('FROM vulnerability_findings')) {
          return [
            {
              id: 'f-pg-1',
              audit_id: auditA2Id,
              scan_id: scanNewId,
              scanner_id: 'gitleaks',
              rule_id: 'rule-1',
              category: 'secrets',
              severity: 'high',
              title: 'PG Finding',
              description: 'Desc',
              file_path: 'src/env.ts',
              line_number: 5,
              end_line_number: 5,
              cve_id: null,
              cwe_ids: ['CWE-798'],
              evidence: '[REDACTED_SECRET]',
              recommendation: 'Rotate',
              confidence: 'high',
              fingerprint: 'pg-fp-1',
              correlated_findings: [],
              created_at: '2026-01-02T00:05:05.000Z',
            } as T,
          ];
        }
        if (normalized.includes('FROM scan_executions')) {
          return [
            {
              id: 'exec-pg-1',
              scan_id: scanNewId,
              scanner_id: 'gitleaks',
              category: 'secrets',
              execution_status: 'completed',
              duration_ms: 42,
              findings_count: 1,
              network_used: false,
              error_message: null,
              created_at: '2026-01-02T00:05:01.000Z',
            } as T,
          ];
        }
        return [];
      },
      async run() {
        return { changes: 0 };
      },
      async exec() {},
      async close() {},
      async transaction(fn) {
        return fn(this);
      },
    };

    vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPgAdapter);

    const a = await auditService.getAuditById(auditA2Id);
    expect(a?.project_name).toBe('Mock PG Audit');

    const scopedAudits = await auditService.getAllAudits(userAId);
    expect(scopedAudits).toHaveLength(1);

    const unscopedAudits = await auditService.getAllAudits();
    expect(unscopedAudits).toHaveLength(1);

    const insp = await inspectionService.getInspectionByAuditId(auditA2Id);
    expect(insp?.dependency_manifests).toEqual(['package.json']);

    expect((await scanService.getScanById(scanNewId))?.isolation_type).toBe('linux_sandbox');
    expect((await scanService.getLatestScan(auditA2Id))?.id).toBe(scanNewId);
    expect((await scanService.getAuditFindings(auditA2Id))[0]?.cwe_ids).toEqual(['CWE-798']);
    expect((await scanService.getScanFindings(scanNewId))[0]?.id).toBe('f-pg-1');
    expect((await scanService.getExecutionsForScan(scanNewId))[0]?.duration_ms).toBe(42);

    // Owner allowed via requireAuditOwnership
    let ownerNext = false;
    await authMiddleware.requireAuditOwnership(
      {
        params: { id: auditA2Id },
        user: { id: userAId, email: 'a@test.local', role: 'auditor', created_at: '', updated_at: '' },
      } as unknown as Request,
      { status: () => ({ json: () => ({}) }) } as unknown as Response,
      (() => {
        ownerNext = true;
      }) as NextFunction
    );
    expect(ownerNext).toBe(true);

    // Cross-tenant denied with 404 via requireAuditOwnership
    let deniedStatus = 0;
    let deniedNext = false;
    await authMiddleware.requireAuditOwnership(
      {
        params: { id: auditA2Id },
        user: { id: userBId, email: 'b@test.local', role: 'auditor', created_at: '', updated_at: '' },
      } as unknown as Request,
      {
        status(code: number) {
          deniedStatus = code;
          return this;
        },
        json() {
          return this;
        },
      } as unknown as Response,
      (() => {
        deniedNext = true;
      }) as NextFunction
    );
    expect(deniedStatus).toBe(404);
    expect(deniedNext).toBe(false);

    // Zero direct synchronous getDb() reads occurred
    expect(getDbSpy).not.toHaveBeenCalled();

    // Every SQL statement uses Postgres $1 placeholders cleanly without raw '?'
    expect(queries.length).toBeGreaterThanOrEqual(10);
    for (const q of queries) {
      expect(q.sql).not.toContain('?');
    }
    expect(queries.some((q) => q.sql.includes('WHERE user_id = $1 ORDER BY created_at DESC'))).toBe(true);
    expect(queries.some((q) => q.sql.includes('FROM audit_inspections WHERE audit_id = $1'))).toBe(true);
    expect(queries.some((q) => q.sql.includes('FROM audit_scans WHERE id = $1'))).toBe(true);
    expect(queries.some((q) => q.sql.includes('FROM vulnerability_findings WHERE scan_id = $1'))).toBe(true);
    expect(queries.some((q) => q.sql.includes('FROM scan_executions WHERE scan_id = $1'))).toBe(true);
  });

  it('3. requireAuditOwnership fails closed and forwards database errors to next(err)', async () => {
    const dbFailure = new Error('Simulated Postgres outage');
    vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue({
      type: 'postgres',
      async query() {
        throw dbFailure;
      },
      async get() {
        throw dbFailure;
      },
      async all() {
        throw dbFailure;
      },
      async run() {
        throw dbFailure;
      },
      async exec() {},
      async close() {},
      async transaction(fn) {
        return fn(this);
      },
    });

    let forwardedErr: unknown = null;
    await authMiddleware.requireAuditOwnership(
      {
        params: { id: auditA2Id },
        user: { id: userAId, email: 'a@test.local', role: 'auditor', created_at: '', updated_at: '' },
      } as unknown as Request,
      { status: () => ({ json: () => ({}) }) } as unknown as Response,
      ((err?: unknown) => {
        forwardedErr = err ?? null;
      }) as NextFunction
    );
    expect(forwardedErr).toBe(dbFailure);
  });

  it('4. affected Express read routes work asynchronously and preserve tenant isolation', async () => {
    const listRes = await request(app).get('/api/audits').set('Authorization', `Bearer ${userAToken}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.data.map((a: { id: string }) => a.id)).toEqual([auditA2Id, auditA1Id]);

    const detailRes = await request(app)
      .get(`/api/audits/${auditA2Id}`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(detailRes.status).toBe(200);
    expect(detailRes.body.data.id).toBe(auditA2Id);

    const inspRes = await request(app)
      .get(`/api/audits/${auditA2Id}/inspection`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(inspRes.status).toBe(200);
    expect(inspRes.body.data.detected_languages).toEqual(['typescript']);

    const techRes = await request(app)
      .get(`/api/audits/${auditA2Id}/technologies`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(techRes.status).toBe(200);
    expect(techRes.body.data.languages).toEqual(['typescript']);

    const scanRes = await request(app)
      .get(`/api/audits/${auditA2Id}/scan`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(scanRes.status).toBe(200);
    expect(scanRes.body.data.id).toBe(scanNewId);

    const findingsRes = await request(app)
      .get(`/api/audits/${auditA2Id}/findings`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(findingsRes.status).toBe(200);
    expect(findingsRes.body.data.map((f: { line_number: number }) => f.line_number)).toEqual([10, 20]);

    const execRes = await request(app)
      .get(`/api/audits/${auditA2Id}/scan/executions`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(execRes.status).toBe(200);
    expect(execRes.body.data.map((e: { scanner_id: string }) => e.scanner_id)).toEqual(['gitleaks', 'semgrep']);

    // Cross-tenant reads across all affected routes return uniform 404
    const crossPaths = [
      `/api/audits/${auditB1Id}`,
      `/api/audits/${auditB1Id}/inspection`,
      `/api/audits/${auditB1Id}/technologies`,
      `/api/audits/${auditB1Id}/scan`,
      `/api/audits/${auditB1Id}/findings`,
      `/api/audits/${auditB1Id}/scan/executions`,
    ];
    for (const p of crossPaths) {
      const r = await request(app).get(p).set('Authorization', `Bearer ${userAToken}`);
      expect(r.status).toBe(404);
      expect(r.body).toEqual({ error: 'Audit not found.' });
    }

    // Unauthenticated read still fails closed with 401
    const unauth = await request(app).get(`/api/audits/${auditA2Id}`);
    expect(unauth.status).toBe(401);
  });
});
