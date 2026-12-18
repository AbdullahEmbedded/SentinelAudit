// ============================================================
// SentinelAudit — Asynchronous Write-Path Migration Tests
// Verifies SQLite async writes, mocked PostgreSQL $n + boolean parity,
// transaction atomicity/rollback, fail-closed Postgres config,
// zero getDb() calls during app writes, and error propagation.
// ============================================================

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Express } from 'express';
import { normalizeSql, type IDatabaseAdapter, type IDatabaseClient } from './db/adapter.js';
import type { ScannerAdapter } from '@sentinelaudit/contracts';

const here = path.dirname(fileURLToPath(import.meta.url));
const dbFile = path.resolve(
  here,
  '..',
  '..',
  '..',
  'data',
  `test-async-writes-${crypto.randomBytes(6).toString('hex')}.db`
);

let app: Express;
let config: typeof import('./config/index.js').config;
let dbMod: typeof import('./db/index.js');
let authService: typeof import('./auth/service.js').authService;
let auditService: typeof import('./services/audit.js');
let inspectionService: typeof import('./services/inspection.js');
let orchestratorMod: typeof import('./modules/scanners/orchestrator.js');
let registryMod: typeof import('./modules/scanners/registry.js');

let userAId = '';
let userAToken = '';
let userBId = '';
let viewerToken = '';

beforeAll(async () => {
  process.env.DB_PATH = dbFile;
  delete process.env.DATABASE_URL;
  process.env.DB_TYPE = 'sqlite';
  vi.resetModules();

  config = (await import('./config/index.js')).config;
  dbMod = await import('./db/index.js');
  app = (await import('./app.js')).default as unknown as Express;
  authService = (await import('./auth/service.js')).authService;
  auditService = await import('./services/audit.js');
  inspectionService = await import('./services/inspection.js');
  orchestratorMod = await import('./modules/scanners/orchestrator.js');
  registryMod = await import('./modules/scanners/registry.js');

  (config.auth as { enabled: boolean }).enabled = true;

  const suffix = crypto.randomBytes(4).toString('hex');
  const uA = await authService.createUser(`aw-a-${suffix}@test.local`, 'AsyncWriteA123!', 'auditor');
  const uB = await authService.createUser(`aw-b-${suffix}@test.local`, 'AsyncWriteB123!', 'auditor');
  const uV = await authService.createUser(`aw-v-${suffix}@test.local`, 'AsyncWriteV123!', 'viewer');

  userAId = uA.id;
  userBId = uB.id;
  userAToken = (await authService.authenticate(uA.email, 'AsyncWriteA123!')).token;
  viewerToken = (await authService.authenticate(uV.email, 'AsyncWriteV123!')).token;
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

describe('Asynchronous Write-Path Migration', () => {
  it('1. SQLite async writes preserve audit, inspection, update, and queueScan semantics without calling getDb()', async () => {
    const getDbSpy = vi.spyOn(dbMod, 'getDb');
    // Warm up the singleton adapter before asserting zero getDb() calls from application write paths
    const adapter = dbMod.getDatabaseAdapter();
    getDbSpy.mockClear();

    const created = await auditService.createAudit({
      project_name: 'SQLite Async Write Project',
      input_mode: 'source_code',
      original_filename: 'repo.zip',
      stored_filename: 'repo-hash.zip',
      uploaded_file_size: 4096,
      authorization_confirmed: true,
      scope_description: 'SQLite async write check',
      user_id: userAId,
    });
    expect(created.id).toBeTruthy();
    expect(created.status).toBe('created');
    expect(created.authorization_confirmed).toBe(true);
    expect(created.user_id).toBe(userAId);

    const fetched = await auditService.getAuditById(created.id);
    expect(fetched?.id).toBe(created.id);

    await auditService.updateAuditStatus(created.id, 'scanning');
    expect((await auditService.getAuditById(created.id))?.status).toBe('scanning');

    await expect(auditService.updateAuditStatus(crypto.randomUUID(), 'failed')).rejects.toThrow(
      /Audit not found/i
    );

    const insp1 = await inspectionService.createPendingInspection(created.id);
    const insp2 = await inspectionService.createPendingInspection(created.id);
    expect(insp2.id).not.toBe(insp1.id);

    const allInsps = await adapter.all<{ id: string }>(
      'SELECT id FROM audit_inspections WHERE audit_id = ?',
      [created.id]
    );
    expect(allInsps.map((r) => r.id)).toEqual([insp2.id]);

    // Mark inspection completed so queueScan succeeds
    await adapter.run("UPDATE audit_inspections SET inspection_status = 'completed' WHERE id = ?", [insp2.id]);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(created.id, userAId);
    const scanRow = await adapter.get<{ scan_status: string }>('SELECT scan_status FROM audit_scans WHERE id = ?', [
      scanId,
    ]);
    const jobRow = await adapter.get<{ status: string; scan_id: string }>(
      'SELECT status, scan_id FROM scan_jobs WHERE id = ?',
      [jobId]
    );
    expect(scanRow?.scan_status).toBe('queued');
    expect(jobRow).toEqual({ status: 'queued', scan_id: scanId });

    await auditService.updateAuditStatus(created.id, 'scan_complete');
    expect(getDbSpy).not.toHaveBeenCalled();
  });

  it('2. PostgreSQL adapter receives normalized $n SQL, booleans, and atomic transactions without PRAGMA or getDb()', async () => {
    const events: Array<{ kind: 'tx' | 'sql'; sql?: string; params?: unknown[] }> = [];
    const getDbSpy = vi.spyOn(dbMod, 'getDb');

    let syntheticAuditId = '';
    let syntheticInspectionId = '';
    let syntheticScanId = '';
    let syntheticScanStatus: 'queued' | 'scanning' | 'completed' = 'queued';

    const mockPgClient: IDatabaseClient = {
      async query(sql, params = []) {
        const normalized = normalizeSql(sql, 'postgres');
        events.push({ kind: 'sql', sql: normalized, params });
        return { rows: [], rowCount: 0 };
      },
      async get<T>(sql: string, params: unknown[] = []): Promise<T | null> {
        const normalized = normalizeSql(sql, 'postgres');
        events.push({ kind: 'sql', sql: normalized, params });

        if (normalized.includes('SELECT user_id FROM audits WHERE id = $1')) {
          return { user_id: userAId } as T;
        }
        if (normalized.includes('FROM audits WHERE id = $1')) {
          return {
            id: syntheticAuditId || params[0],
            user_id: userAId,
            project_name: 'Mock PG Write Audit',
            input_mode: 'source_code',
            target_url: null,
            original_filename: 'pg.zip',
            stored_filename: 'pg-stored.zip',
            uploaded_file_size: 1024,
            authorization_confirmed: true,
            scope_description: 'PG scope',
            status: 'scanning',
            created_at: '2026-01-01T00:00:00.000Z',
            updated_at: '2026-01-01T00:00:00.000Z',
          } as T;
        }
        if (normalized.includes('FROM audit_inspections WHERE audit_id = $1')) {
          return {
            id: syntheticInspectionId || 'insp-pg-write-1',
            audit_id: syntheticAuditId,
            inspection_status: 'completed',
            project_root_count: 1,
            total_files: 3,
            total_directories: 1,
            total_uncompressed_bytes: 100,
            total_extracted_bytes: 100,
            detected_languages: ['typescript'],
            detected_frameworks: [],
            detected_components: [],
            detected_technologies: [],
            dependency_manifests: [],
            lockfiles: [],
            configuration_files: [],
            api_specifications: [],
            skipped_entries: [],
            error_code: null,
            error_message: null,
            started_at: null,
            completed_at: null,
            created_at: '2026-01-01T00:00:00.000Z',
          } as T;
        }
        if (normalized.includes('FROM audit_scans WHERE id = $1')) {
          return {
            id: syntheticScanId || params[0],
            audit_id: syntheticAuditId,
            scan_status: syntheticScanStatus,
            total_findings: syntheticScanStatus === 'completed' ? 1 : 0,
            critical_count: 0,
            high_count: syntheticScanStatus === 'completed' ? 1 : 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            scanners_run: ['mock-scanner'],
            scanners_failed: [],
            scanners_skipped: [],
            isolation_type: 'linux_sandbox',
            error_message: null,
            started_at: null,
            completed_at: null,
            created_at: '2026-01-01T00:00:00.000Z',
          } as T;
        }
        if (normalized.includes('FROM scan_jobs WHERE id = $1')) {
          return {
            id: params[0],
            audit_id: syntheticAuditId,
            scan_id: syntheticScanId || 'scan-pg-1',
            user_id: userAId,
            status: 'queued',
            worker_id: null,
            environment: 'cloud_linux',
            retry_count: 0,
            max_retries: 2,
            timeout_seconds: 90,
            claimed_at: null,
            started_at: null,
            completed_at: null,
            heartbeat_at: null,
            error_message: null,
            created_at: '2026-01-01T00:00:00.000Z',
            updated_at: '2026-01-01T00:00:00.000Z',
          } as T;
        }
        return null;
      },
      async all() {
        return [];
      },
      async run(sql, params = []) {
        const normalized = normalizeSql(sql, 'postgres');
        events.push({ kind: 'sql', sql: normalized, params });
        if (normalized.startsWith('INSERT INTO audit_scans')) {
          syntheticScanId = String(params[0] ?? '');
          syntheticScanStatus = normalized.includes("'queued'") ? 'queued' : 'scanning';
        } else if (normalized.startsWith('UPDATE audit_scans')) {
          syntheticScanStatus = 'completed';
        }
        return { changes: 1 };
      },
      async exec() {},
    };

    const mockPgAdapter: IDatabaseAdapter = {
      type: 'postgres',
      ...mockPgClient,
      async transaction(fn) {
        events.push({ kind: 'tx', sql: 'BEGIN' });
        try {
          const out = await fn(mockPgClient);
          events.push({ kind: 'tx', sql: 'COMMIT' });
          return out;
        } catch (err) {
          events.push({ kind: 'tx', sql: 'ROLLBACK' });
          throw err;
        }
      },
      async close() {},
    };

    vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPgAdapter);

    const mockScanner: ScannerAdapter = {
      id: 'mock-scanner',
      name: 'Mock Scanner',
      category: 'secrets',
      supportedTechnologies: ['typescript'],
      async isAvailable() {
        return { available: true };
      },
      async scan(ctx) {
        return {
          scannerId: 'mock-scanner',
          status: 'completed',
          executionTimeMs: 12,
          rawFindingsCount: 1,
          networkUsed: false,
          findings: [
            {
              id: crypto.randomUUID(),
              audit_id: ctx.auditId,
              scan_id: ctx.scanId,
              scanner_id: 'mock-scanner',
              rule_id: 'mock-rule',
              category: 'secrets',
              severity: 'high',
              title: 'Mock Secret',
              description: 'Desc',
              file_path: 'src/config.ts',
              line_number: 4,
              end_line_number: 4,
              cve_id: null,
              cwe_ids: ['CWE-798'],
              evidence: '[REDACTED_SECRET]',
              recommendation: 'Rotate',
              confidence: 'high',
              fingerprint: 'fp-pg-mock',
              correlated_findings: [],
              created_at: new Date().toISOString(),
            },
          ],
        };
      },
    };
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([mockScanner]);

    const created = await auditService.createAudit({
      project_name: 'Mock PG Write Audit',
      input_mode: 'source_code',
      original_filename: 'pg.zip',
      stored_filename: 'pg-stored.zip',
      uploaded_file_size: 1024,
      authorization_confirmed: true,
      scope_description: 'PG scope',
      user_id: userAId,
    });
    syntheticAuditId = created.id;

    await auditService.updateAuditStatus(created.id, 'scanning');
    const pendingInsp = await inspectionService.createPendingInspection(created.id);
    syntheticInspectionId = pendingInsp.id;

    const queued = await orchestratorMod.scanOrchestrator.queueScan(created.id, userAId);
    expect(queued.scanId).toBeTruthy();
    expect(queued.jobId).toBeTruthy();

    const completedScan = await orchestratorMod.scanOrchestrator.runScan(created.id);
    expect(completedScan.total_findings).toBe(1);

    // Must never invoke getDb() or emit PRAGMA
    expect(getDbSpy).not.toHaveBeenCalled();

    const sqlEvents = events.filter((e) => e.kind === 'sql');
    for (const ev of sqlEvents) {
      expect(ev.sql).not.toMatch(/PRAGMA/i);
      expect(ev.sql).not.toContain('?');
    }

    // createAudit binds native boolean for PostgreSQL
    const insertAudit = sqlEvents.find((e) => e.sql?.startsWith('INSERT INTO audits'));
    expect(insertAudit).toBeDefined();
    expect(insertAudit!.params?.[7]).toBe(true);
    expect(typeof insertAudit!.params?.[7]).toBe('boolean');

    // scan_executions binds native boolean for network_used
    const insertExec = sqlEvents.find((e) => e.sql?.startsWith('INSERT INTO scan_executions'));
    const updateExec = sqlEvents.find((e) => e.sql?.startsWith('UPDATE scan_executions'));
    expect(insertExec!.params?.[4]).toBe(false);
    expect(typeof insertExec!.params?.[4]).toBe('boolean');
    expect(updateExec!.params?.[3]).toBe(false);
    expect(typeof updateExec!.params?.[3]).toBe('boolean');

    // Atomic transaction markers present for createPendingInspection, queueScan, and executeScan start & finish
    const txCommits = events.filter((e) => e.kind === 'tx' && e.sql === 'COMMIT');
    expect(txCommits.length).toBeGreaterThanOrEqual(4);
  });

  it('3. rolls back multi-step writes cleanly on failure (createPendingInspection & queueScan)', async () => {
    const adapter = dbMod.getDatabaseAdapter();

    const audit = await auditService.createAudit({
      project_name: 'Rollback Atomicity Test',
      input_mode: 'source_code',
      original_filename: 'rb.zip',
      stored_filename: 'rb-hash.zip',
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Atomicity test',
      user_id: userAId,
    });

    const initialInsp = await inspectionService.createPendingInspection(audit.id);

    // Force the INSERT step inside createPendingInspection's transaction to throw
    const origTx = adapter.transaction.bind(adapter);
    const txSpy = vi.spyOn(adapter, 'transaction').mockImplementationOnce(async (fn) => {
      return origTx(async (tx) => {
        const wrappedTx: IDatabaseClient = {
          query: tx.query.bind(tx),
          get: tx.get.bind(tx),
          all: tx.all.bind(tx),
          exec: tx.exec.bind(tx),
          async run(sql, params) {
            if (sql.includes('INSERT INTO audit_inspections')) {
              throw new Error('Simulated insert failure');
            }
            return tx.run(sql, params);
          },
        };
        return fn(wrappedTx);
      });
    });

    await expect(inspectionService.createPendingInspection(audit.id)).rejects.toThrow(/Simulated insert failure/);
    txSpy.mockRestore();

    // Verify DELETE was rolled back so the prior inspection record still exists intact
    const survivedInsp = await inspectionService.getInspectionByAuditId(audit.id);
    expect(survivedInsp?.id).toBe(initialInsp.id);

    // Mark inspection complete so queueScan enters its transaction, then pass mismatched tenant userId so enqueue() throws FORBIDDEN
    await adapter.run("UPDATE audit_inspections SET inspection_status = 'completed' WHERE id = ?", [initialInsp.id]);

    await expect(orchestratorMod.scanOrchestrator.queueScan(audit.id, userBId)).rejects.toThrow(/FORBIDDEN/);

    // Verify zero orphaned audit_scans or scan_jobs remain for this audit
    const scansCount = await adapter.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM audit_scans WHERE audit_id = ?', [
      audit.id,
    ]);
    const jobsCount = await adapter.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM scan_jobs WHERE audit_id = ?', [
      audit.id,
    ]);
    expect(Number(scansCount?.cnt)).toBe(0);
    expect(Number(jobsCount?.cnt)).toBe(0);

    await auditService.updateAuditStatus(audit.id, 'scan_complete');
  });

  it('4. propagates adapter write errors cleanly and never returns false-success HTTP 201', async () => {
    const adapter = dbMod.getDatabaseAdapter();
    vi.spyOn(adapter, 'run').mockRejectedValueOnce(
      new Error('password authentication failed for user "secret_user"')
    );

    const res = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`)
      .send({
        project_name: 'Fail Closed Route Test',
        input_mode: 'url_only',
        target_url: 'https://fail-closed.test.local',
        authorization_confirmed: true,
        scope_description: 'Should not succeed on DB error',
      });

    expect(res.status).toBe(500);
    expect(res.body.data).toBeUndefined();
    expect(JSON.stringify(res.body)).not.toContain('secret_user');
  });

  it('5. fails closed when DB_TYPE=postgres without DATABASE_URL instead of falling back to SQLite', async () => {
    const realAdapter = dbMod.getDatabaseAdapter();
    const prevType = config.db.type;
    const prevUrl = config.db.url;

    dbMod.closeDb();
    (config.db as { type: string; url: string }).type = 'postgres';
    (config.db as { type: string; url: string }).url = '';

    try {
      expect(() => dbMod.getDatabaseAdapter()).toThrow(/DB_MISCONFIGURED/);
      await expect(dbMod.initializeDatabase()).rejects.toThrow();
      expect(dbMod.getDatabaseInitError()).not.toBeNull();
    } finally {
      dbMod.closeDb();
      (config.db as { type: string; url: string }).type = prevType;
      (config.db as { type: string; url: string }).url = prevUrl;
      await dbMod.initializeDatabase();
      // Keep reference used cleanly
      expect(realAdapter.type).toBe('sqlite');
    }
  });

  it('6. preserves HTTP audit creation, role enforcement, and tenant ownership after write migration', async () => {
    // Viewer cannot create audits
    const viewerRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${viewerToken}`)
      .send({
        project_name: 'Viewer Blocked Audit',
        input_mode: 'url_only',
        target_url: 'https://viewer-blocked.local',
        authorization_confirmed: true,
        scope_description: 'Blocked',
      });
    expect(viewerRes.status).toBe(403);

    // Unauthenticated rejected with 401
    const unauthRes = await request(app).post('/api/audits').send({
      project_name: 'Anon Audit',
      input_mode: 'url_only',
      target_url: 'https://anon.local',
      authorization_confirmed: true,
      scope_description: 'Anon',
    });
    expect(unauthRes.status).toBe(401);

    // Owner creates audit via async route -> 201 and retrievable
    const ownerRes = await request(app)
      .post('/api/audits')
      .set('Authorization', `Bearer ${userAToken}`)
      .send({
        project_name: 'Authorized Async Audit',
        input_mode: 'url_only',
        target_url: 'https://authorized.local',
        authorization_confirmed: true,
        scope_description: 'Valid owner audit',
      });
    expect(ownerRes.status).toBe(201);
    const createdId = ownerRes.body.data.id as string;
    expect((await auditService.getAuditById(createdId))?.user_id).toBe(userAId);
  });
});
