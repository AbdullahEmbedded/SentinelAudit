// ============================================================
// SentinelAudit — Batch C4.2: Cloud Private-Blob Scan Workspace Hydration Tests
// ============================================================

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import type {
  ProjectInspection,
  ScannerAdapter,
  ScannerExecutionContext,
} from '@sentinelaudit/contracts';
import type { IStorageAdapter, StoredObjectStream } from './storage/adapter.js';
import { buildZipBuffer } from './test-helpers/zip-builder.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(here, '..', '..', '..', 'data');
const testId = crypto.randomBytes(6).toString('hex');
const dbFile = path.resolve(dataDir, `test-c42-hydration-${testId}.db`);
const workspacesRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c42-ws-${testId}-`));

interface Deferred<T = void> {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
}

function createDeferred<T = void>(): Deferred<T> {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

let config: typeof import('./config/index.js').config;
let dbMod: typeof import('./db/index.js');
let authService: typeof import('./auth/service.js').authService;
let auditService: typeof import('./services/audit.js');
let inspectionService: typeof import('./services/inspection.js');
let scanQueueMod: typeof import('./jobs/queue.js');
let orchestratorMod: typeof import('./modules/scanners/orchestrator.js');
let registryMod: typeof import('./modules/scanners/registry.js');
let scanWorkspaceMod: typeof import('./services/scan-workspace.js');
let workerMod: typeof import('./worker.js');

let userAId = '';
let userBId = '';
const createdAuditIds: string[] = [];

function createMockBlobStorage(
  objects: Map<string, { data?: Buffer; streamFactory?: () => StoredObjectStream }>,
  onGetStream?: (key: string) => void
): IStorageAdapter {
  return {
    type: 'vercel_blob',
    async put() {
      throw new Error('put() not expected during scan hydration');
    },
    async get() {
      throw new Error('Full-buffer get() prohibited for archive hydration');
    },
    async getStream(key: string): Promise<StoredObjectStream> {
      onGetStream?.(key);
      const entry = objects.get(key);
      if (!entry) {
        throw new Error(`Storage object not found: ${key}`);
      }
      if (entry.streamFactory) {
        return entry.streamFactory();
      }
      const data = entry.data!;
      return {
        stream: Readable.from([data]),
        contentType: 'application/zip',
        size: data.byteLength,
      };
    },
    async exists(key: string) {
      return objects.has(key);
    },
    async readHeadBytes() {
      return null;
    },
    async delete() {},
    async getMetadata() {
      return null;
    },
    async generateUploadToken() {
      throw new Error('not used');
    },
    async clearObjectTtl() {},
  };
}

function makeMockScannerAdapter(
  scanImpl: (
    ctx: ScannerExecutionContext
  ) => Promise<ReturnType<ScannerAdapter['scan']> extends Promise<infer R> ? R : never>
): ScannerAdapter {
  return {
    id: 'mock-c42-sast',
    name: 'Mock C4.2 SAST Scanner',
    category: 'sast',
    version: '1.0.0',
    async checkAvailability() {
      return {
        available: true,
        version: '1.0.0',
        networkRequired: false,
        offlineSupported: true,
      };
    },
    isApplicable() {
      return true;
    },
    scan: scanImpl,
  };
}

async function seedCompletedInspection(
  auditId: string,
  options?: {
    attemptId?: string | null;
    attemptStatus?: 'completed' | 'failed' | 'abandoned' | 'running';
    createLocalWorkspace?: boolean;
  }
): Promise<{ inspection: ProjectInspection; attemptId: string | null; localSourceDir: string | null }> {
  const db = dbMod.getDatabaseAdapter();
  const insp = await inspectionService.createPendingInspection(auditId);
  const attemptId =
    options?.attemptId === undefined ? `attempt-${crypto.randomBytes(4).toString('hex')}` : options.attemptId;
  let localSourceDir: string | null = null;
  const now = new Date().toISOString();

  if (attemptId) {
    await db.run(
      `INSERT INTO inspection_attempts (
        attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
        status, created_at, started_at, completed_at, updated_at
      ) VALUES (?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?)`,
      [
        attemptId,
        auditId,
        insp.id,
        crypto.randomUUID(),
        options?.attemptStatus ?? 'completed',
        now,
        now,
        (options?.attemptStatus ?? 'completed') === 'completed' ? now : null,
        now,
      ]
    );

    if (options?.createLocalWorkspace) {
      localSourceDir = path.join(config.uploads.workspacesDir, auditId, 'attempts', attemptId, 'source');
      fs.mkdirSync(localSourceDir, { recursive: true });
      fs.writeFileSync(path.join(localSourceDir, 'local-only.js'), 'const localSource = true;\n', 'utf8');
    }
  }

  await db.run(
    `UPDATE audit_inspections
     SET inspection_status = 'completed',
         authoritative_attempt_id = ?,
         project_root_count = 1,
         total_files = 1,
         detected_languages = ?,
         completed_at = ?
     WHERE id = ?`,
    [attemptId, JSON.stringify(['javascript']), now, insp.id]
  );

  const completed = await inspectionService.getInspectionByAuditId(auditId);
  return { inspection: completed!, attemptId, localSourceDir };
}

describe('Batch C4.2 — Private-Blob Workspace Hydration for Durable Scan Workers', () => {
  beforeAll(async () => {
    process.env.DB_PATH = dbFile;
    delete process.env.DATABASE_URL;
    process.env.DB_TYPE = 'sqlite';
    process.env.STORAGE_TYPE = 'local';
    process.env.WORKSPACES_DIR = workspacesRoot;
    vi.resetModules();

    config = (await import('./config/index.js')).config;
    dbMod = await import('./db/index.js');
    authService = (await import('./auth/service.js')).authService;
    auditService = await import('./services/audit.js');
    inspectionService = await import('./services/inspection.js');
    scanQueueMod = await import('./jobs/queue.js');
    orchestratorMod = await import('./modules/scanners/orchestrator.js');
    registryMod = await import('./modules/scanners/registry.js');
    scanWorkspaceMod = await import('./services/scan-workspace.js');
    workerMod = await import('./worker.js');

    (config.auth as { enabled: boolean }).enabled = true;
    await dbMod.ensureDatabaseReady();

    const suffix = crypto.randomBytes(4).toString('hex');
    const uA = await authService.createUser(`c42-a-${suffix}@test.local`, 'HydratePassA123!', 'auditor');
    const uB = await authService.createUser(`c42-b-${suffix}@test.local`, 'HydratePassB123!', 'auditor');
    userAId = uA.id;
    userBId = uB.id;
  });

  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    (config.storage as { type: string }).type = 'local';
    (config.db as { type: string }).type = 'sqlite';
    (config.jobs as { scanExecutionMode: string }).scanExecutionMode = 'local';

    const db = dbMod.getDatabaseAdapter();
    await db.run('DELETE FROM scan_executions');
    await db.run('DELETE FROM vulnerability_findings');
    await db.run('DELETE FROM scan_jobs');
    await db.run('DELETE FROM audit_scans');
    await db.run('DELETE FROM inspection_attempts');
    await db.run('DELETE FROM inspection_jobs');
    await db.run('DELETE FROM audit_inspections');
    await db.run('DELETE FROM audits');

    while (createdAuditIds.length > 0) {
      const id = createdAuditIds.pop()!;
      await fs.promises.rm(path.resolve(config.uploads.workspacesDir, id), { recursive: true, force: true }).catch(() => {});
    }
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
    fs.rmSync(workspacesRoot, { recursive: true, force: true });
  });

  it('1. hydrates absent cloud workspace from private Blob via stream, executes scan under single scan_id, and deletes temp workspace afterward', async () => {
    const key = `tenants/${userAId}/uploads/${crypto.randomBytes(6).toString('hex')}.zip`;
    const zipBuf = buildZipBuffer([
      { name: 'src/app.ts', content: 'export const apiKey = "hardcoded-test-secret";\n' },
      { name: 'package.json', content: '{"name":"hydrated-demo","version":"1.0.0"}\n' },
    ]);

    const audit = await auditService.createAudit({
      project_name: 'Cloud Blob Hydrate E2E',
      input_mode: 'source_code',
      original_filename: 'cloud-app.zip',
      stored_filename: key,
      uploaded_file_size: zipBuf.byteLength,
      authorization_confirmed: true,
      scope_description: 'C4.2 cloud hydration test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);

    const { attemptId } = await seedCompletedInspection(audit.id, { createLocalWorkspace: false });
    const localAttemptDir = path.join(config.uploads.workspacesDir, audit.id, 'attempts', attemptId!);
    expect(fs.existsSync(localAttemptDir)).toBe(false);

    const streamedKeys: string[] = [];
    const blobStorage = createMockBlobStorage(
      new Map([[key, { data: zipBuf }]]),
      (requestedKey) => streamedKeys.push(requestedKey)
    );

    let observedWorkspacePath = '';
    let observedScratchPath = '';
    let workspaceExistsDuringScan = false;
    let extractedFileContent = '';

    const mockAdapter = makeMockScannerAdapter(async (ctx) => {
      observedWorkspacePath = ctx.workspacePath;
      observedScratchPath = ctx.scratchPath;
      workspaceExistsDuringScan = fs.existsSync(ctx.workspacePath);
      extractedFileContent = fs.readFileSync(path.join(ctx.workspacePath, 'src', 'app.ts'), 'utf8');

      return {
        scannerId: 'mock-c42-sast',
        status: 'completed',
        executionTimeMs: 12,
        rawFindingsCount: 1,
        networkUsed: false,
        findings: [
          {
            id: crypto.randomUUID(),
            audit_id: ctx.auditId,
            scan_id: ctx.scanId,
            scanner_id: 'mock-c42-sast',
            rule_id: 'hardcoded-secret',
            category: 'sast',
            severity: 'high',
            title: 'Hardcoded secret',
            description: 'Secret detected in hydrated source workspace',
            file_path: 'src/app.ts',
            line_number: 1,
            end_line_number: 1,
            cve_id: null,
            cwe_ids: ['CWE-798'],
            evidence: '[REDACTED]',
            recommendation: 'Use env var',
            confidence: 'high',
            fingerprint: `fp-${ctx.scanId}-1`,
            correlated_findings: [],
            created_at: new Date().toISOString(),
          },
        ],
      };
    });
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([mockAdapter]);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'c42-cloud-worker',
      storage: blobStorage,
    });

    const res = await runtime.runOnce();
    expect(res).toEqual({ executed: 'scan', outcome: 'completed', jobId });

    expect(streamedKeys).toEqual([key]);
    expect(workspaceExistsDuringScan).toBe(true);
    expect(extractedFileContent).toContain('hardcoded-test-secret');

    // Hydrated workspace used scan-runs/<scanId>/lease-*/source and NOT authoritative attempts dir
    expect(observedWorkspacePath).toContain(path.join(audit.id, 'scan-runs', scanId));
    expect(observedWorkspacePath).not.toContain(path.join(audit.id, 'attempts'));
    expect(observedScratchPath).toContain(path.join(audit.id, 'scan-runs', scanId));

    // Must never create/overwrite immutable attempts/<attemptId>/source
    expect(fs.existsSync(localAttemptDir)).toBe(false);

    // Must clean up temp hydrated workspace + scan-runs directory immediately after scan finishes
    const scanRunsRoot = path.join(config.uploads.workspacesDir, audit.id, 'scan-runs');
    expect(fs.existsSync(observedWorkspacePath)).toBe(false);
    expect(fs.existsSync(path.dirname(observedWorkspacePath))).toBe(false);
    expect(fs.existsSync(scanRunsRoot)).toBe(false);

    // Verify DB state under the single authoritative scan_id
    const job = await scanQueueMod.scanJobQueue.getJobById(jobId);
    expect(job?.status).toBe('completed');
    const scan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(scan?.scan_status).toBe('completed');
    expect(scan?.total_findings).toBe(1);
    const findings = await orchestratorMod.scanOrchestrator.getFindingsByScanId(scanId);
    expect(findings).toHaveLength(1);
  });

  it('2. local mode reuses existing authoritative attempt workspace without requiring Blob storage and fails closed when local workspace is missing', async () => {
    const auditLocal = await auditService.createAudit({
      project_name: 'Local Present Scan',
      input_mode: 'source_code',
      original_filename: 'local.zip',
      stored_filename: 'local-archive.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Local workspace test',
      user_id: userAId,
    });
    createdAuditIds.push(auditLocal.id);

    const { localSourceDir } = await seedCompletedInspection(auditLocal.id, { createLocalWorkspace: true });
    let observedPath = '';
    const mockAdapter = makeMockScannerAdapter(async (ctx) => {
      observedPath = ctx.workspacePath;
      return {
        scannerId: 'mock-c42-sast',
        status: 'completed',
        executionTimeMs: 5,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
      };
    });
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([mockAdapter]);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(auditLocal.id, userAId);
    const localRuntime = workerMod.createWorkerRuntime({
      workerId: 'c42-local-worker',
    });
    const res = await localRuntime.runOnce();
    expect(res).toEqual({ executed: 'scan', outcome: 'completed', jobId });
    expect(observedPath).toBe(fs.realpathSync(localSourceDir!));
    expect(fs.existsSync(path.join(localSourceDir!, 'local-only.js'))).toBe(true);
    const completedScan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(completedScan?.scan_status).toBe('completed');

    // Now local mode with missing local workspace must fail closed (WORKSPACE_NOT_FOUND)
    const auditMissing = await auditService.createAudit({
      project_name: 'Local Missing Workspace',
      input_mode: 'source_code',
      original_filename: 'missing.zip',
      stored_filename: 'missing.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Missing local workspace test',
      user_id: userAId,
    });
    createdAuditIds.push(auditMissing.id);
    await seedCompletedInspection(auditMissing.id, { createLocalWorkspace: false });

    const { scanId: missingScanId, jobId: missingJobId } = await orchestratorMod.scanOrchestrator.queueScan(
      auditMissing.id,
      userAId
    );
    const failRes = await localRuntime.runOnce();
    expect(failRes).toEqual({ executed: 'scan', outcome: 'failed', jobId: missingJobId });
    const missingJob = await scanQueueMod.scanJobQueue.getJobById(missingJobId);
    expect(missingJob?.status).toBe('failed');
    expect(missingJob?.error_message).toContain('WORKSPACE_NOT_FOUND');
    const missingScan = await orchestratorMod.scanOrchestrator.getScanById(missingScanId);
    expect(missingScan?.scan_status).toBe('failed');
  });

  it('3. unique per-claim lease isolation: concurrent claims for same scanId get distinct temp dirs and cleanup of lease 1 leaves lease 2 intact', async () => {
    const key = `tenants/${userAId}/uploads/concurrent-${crypto.randomBytes(4).toString('hex')}.zip`;
    const zipBuf = buildZipBuffer([{ name: 'index.js', content: 'console.log("ok");\n' }]);

    const audit = await auditService.createAudit({
      project_name: 'Lease Isolation Scan',
      input_mode: 'source_code',
      original_filename: 'app.zip',
      stored_filename: key,
      uploaded_file_size: zipBuf.byteLength,
      authorization_confirmed: true,
      scope_description: 'Per-claim isolation',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);

    const { inspection } = await seedCompletedInspection(audit.id, { createLocalWorkspace: false });
    const blobStorage = createMockBlobStorage(new Map([[key, { data: zipBuf }]]));

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
    const db = dbMod.getDatabaseAdapter();
    const lease1 = 'worker-a:11111111-1111-1111-1111-111111111111';
    const lease2 = 'worker-b:22222222-2222-2222-2222-222222222222';

    await db.run(
      `UPDATE scan_jobs SET status = 'running', worker_id = ?, claimed_at = ?, started_at = ? WHERE id = ?`,
      [lease1, new Date().toISOString(), new Date().toISOString(), jobId]
    );

    const prep1 = await scanWorkspaceMod.prepareScanWorkspace({
      audit,
      inspection,
      scanId,
      jobId,
      leaseId: lease1,
      storage: blobStorage,
    });

    // Simulate job reclaim with new lease2 while lease1 cleanup runs later
    await db.run(`UPDATE scan_jobs SET worker_id = ? WHERE id = ?`, [lease2, jobId]);

    const prep2 = await scanWorkspaceMod.prepareScanWorkspace({
      audit,
      inspection,
      scanId,
      jobId,
      leaseId: lease2,
      storage: blobStorage,
    });

    expect(prep1.workspacePath).not.toBe(prep2.workspacePath);
    expect(prep1.runRoot).not.toBe(prep2.runRoot);
    expect(fs.existsSync(prep1.workspacePath)).toBe(true);
    expect(fs.existsSync(prep2.workspacePath)).toBe(true);

    // Verify Windows/POSIX safe directory name (no colons in lease folder segment)
    expect(path.basename(prep1.runRoot!)).not.toContain(':');
    expect(fs.existsSync(path.join(prep1.runRoot!, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME))).toBe(true);

    // Cleaning up lease 1 must not delete lease 2's active workspace
    await prep1.cleanup();
    expect(fs.existsSync(prep1.workspacePath)).toBe(false);
    expect(fs.existsSync(prep2.workspacePath)).toBe(true);
    expect(fs.readFileSync(path.join(prep2.workspacePath, 'index.js'), 'utf8')).toContain('ok');

    await prep2.cleanup();
    expect(fs.existsSync(prep2.workspacePath)).toBe(false);
  });

  it('4. fails closed before extraction on cross-tenant key, invalid key format, missing authoritative attempt, and uploaded_file_size mismatch', async () => {
    const db = dbMod.getDatabaseAdapter();
    const validZip = buildZipBuffer([{ name: 'main.js', content: 'export const x = 1;\n' }]);
    const storageAccessSpy = vi.fn();

    // 4a. Cross-tenant Blob key in stored_filename
    const crossKey = `tenants/${userBId}/uploads/stolen.zip`;
    const auditCross = await auditService.createAudit({
      project_name: 'Cross Tenant Key',
      input_mode: 'source_code',
      original_filename: 'stolen.zip',
      stored_filename: crossKey,
      uploaded_file_size: validZip.byteLength,
      authorization_confirmed: true,
      scope_description: 'Cross-tenant check',
      user_id: userAId,
    });
    createdAuditIds.push(auditCross.id);
    await seedCompletedInspection(auditCross.id, { createLocalWorkspace: false });

    const blobCross = createMockBlobStorage(new Map([[crossKey, { data: validZip }]]), storageAccessSpy);
    const { jobId: crossJobId } = await orchestratorMod.scanOrchestrator.queueScan(auditCross.id, userAId);
    const runtimeCross = workerMod.createWorkerRuntime({ workerId: 'c42-cross', storage: blobCross });
    expect(await runtimeCross.runOnce()).toEqual({ executed: 'scan', outcome: 'failed', jobId: crossJobId });
    expect(storageAccessSpy).not.toHaveBeenCalled();
    const crossJob = await scanQueueMod.scanJobQueue.getJobById(crossJobId);
    expect(crossJob?.status).toBe('failed');
    expect(crossJob?.error_message).toMatch(/TENANT_KEY_MISMATCH|tenant segment/i);

    // 4b. Non-completed inspection attempt referenced by authoritative_attempt_id
    const goodKey = `tenants/${userAId}/uploads/mismatch-${crypto.randomBytes(4).toString('hex')}.zip`;
    const auditBadAttempt = await auditService.createAudit({
      project_name: 'Non-completed Attempt',
      input_mode: 'source_code',
      original_filename: 'bad-attempt.zip',
      stored_filename: goodKey,
      uploaded_file_size: validZip.byteLength,
      authorization_confirmed: true,
      scope_description: 'Bad attempt state',
      user_id: userAId,
    });
    createdAuditIds.push(auditBadAttempt.id);
    await seedCompletedInspection(auditBadAttempt.id, {
      attemptStatus: 'abandoned',
      createLocalWorkspace: false,
    });
    const { jobId: badAttJobId } = await orchestratorMod.scanOrchestrator.queueScan(auditBadAttempt.id, userAId);
    const blobGood = createMockBlobStorage(new Map([[goodKey, { data: validZip }]]), storageAccessSpy);
    const runtimeBadAtt = workerMod.createWorkerRuntime({ workerId: 'c42-bad-att', storage: blobGood });
    expect(await runtimeBadAtt.runOnce()).toEqual({ executed: 'scan', outcome: 'failed', jobId: badAttJobId });
    expect(storageAccessSpy).not.toHaveBeenCalled();
    const badAttJob = await scanQueueMod.scanJobQueue.getJobById(badAttJobId);
    expect(badAttJob?.error_message).toContain('AUTHORITATIVE_ATTEMPT_NOT_COMPLETED');

    // 4c. Metadata uploaded_file_size mismatch vs downloaded stream
    const auditSizeMismatch = await auditService.createAudit({
      project_name: 'Size Mismatch',
      input_mode: 'source_code',
      original_filename: 'size-mismatch.zip',
      stored_filename: goodKey,
      uploaded_file_size: validZip.byteLength + 128,
      authorization_confirmed: true,
      scope_description: 'Size consistency test',
      user_id: userAId,
    });
    createdAuditIds.push(auditSizeMismatch.id);
    await seedCompletedInspection(auditSizeMismatch.id, { createLocalWorkspace: false });

    const scannerSpy = vi.fn();
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([
      makeMockScannerAdapter(scannerSpy),
    ]);

    const { jobId: sizeJobId } = await orchestratorMod.scanOrchestrator.queueScan(auditSizeMismatch.id, userAId);
    const runtimeSize = workerMod.createWorkerRuntime({ workerId: 'c42-size', storage: blobGood });
    expect(await runtimeSize.runOnce()).toEqual({ executed: 'scan', outcome: 'failed', jobId: sizeJobId });
    expect(scannerSpy).not.toHaveBeenCalled();

    const sizeJob = await scanQueueMod.scanJobQueue.getJobById(sizeJobId);
    expect(sizeJob?.status).toBe('failed');
    expect(sizeJob?.error_message).toContain('ARCHIVE_INTEGRITY_MISMATCH');
    expect(fs.existsSync(path.join(config.uploads.workspacesDir, auditSizeMismatch.id, 'scan-runs'))).toBe(false);

    // 4d. Missing authoritative_attempt_id in cloud mode
    const auditNullAtt = await auditService.createAudit({
      project_name: 'Null Authoritative Attempt',
      input_mode: 'source_code',
      original_filename: 'null-att.zip',
      stored_filename: goodKey,
      uploaded_file_size: validZip.byteLength,
      authorization_confirmed: true,
      scope_description: 'Missing attempt id check',
      user_id: userAId,
    });
    createdAuditIds.push(auditNullAtt.id);
    await seedCompletedInspection(auditNullAtt.id, { attemptId: null, createLocalWorkspace: false });
    const { jobId: nullAttJobId } = await orchestratorMod.scanOrchestrator.queueScan(auditNullAtt.id, userAId);
    const runtimeNullAtt = workerMod.createWorkerRuntime({ workerId: 'c42-null-att', storage: blobGood });
    expect(await runtimeNullAtt.runOnce()).toEqual({ executed: 'scan', outcome: 'failed', jobId: nullAttJobId });
    const nullAttJob = await scanQueueMod.scanJobQueue.getJobById(nullAttJobId);
    expect(nullAttJob?.error_message).toContain('AUTHORITATIVE_ATTEMPT_REQUIRED');
    void db;
  });

  it('5. rejects malicious archives (Zip Slip & symlink entries) via SecureArchiveExtractor and cleans up workspace cleanly', async () => {
    const keySlip = `tenants/${userAId}/uploads/slip-${crypto.randomBytes(4).toString('hex')}.zip`;
    const slipZip = buildZipBuffer([{ name: '../../escape.js', content: 'evil()' }]);

    const auditSlip = await auditService.createAudit({
      project_name: 'Zip Slip Cloud Scan',
      input_mode: 'source_code',
      original_filename: 'slip.zip',
      stored_filename: keySlip,
      uploaded_file_size: slipZip.byteLength,
      authorization_confirmed: true,
      scope_description: 'Zip Slip hydration check',
      user_id: userAId,
    });
    createdAuditIds.push(auditSlip.id);
    await seedCompletedInspection(auditSlip.id, { createLocalWorkspace: false });

    const scannerSpy = vi.fn();
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([
      makeMockScannerAdapter(scannerSpy),
    ]);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(auditSlip.id, userAId);
    const runtimeSlip = workerMod.createWorkerRuntime({
      workerId: 'c42-slip',
      storage: createMockBlobStorage(new Map([[keySlip, { data: slipZip }]])),
    });

    expect(await runtimeSlip.runOnce()).toEqual({ executed: 'scan', outcome: 'failed', jobId });
    expect(scannerSpy).not.toHaveBeenCalled();

    const job = await scanQueueMod.scanJobQueue.getJobById(jobId);
    expect(job?.status).toBe('failed');
    expect(job?.error_message).toContain('UNSAFE_ARCHIVE_PATH');
    const scan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(scan?.scan_status).toBe('failed');
    expect(fs.existsSync(path.join(config.uploads.workspacesDir, auditSlip.id, 'scan-runs'))).toBe(false);
    expect(fs.existsSync(path.resolve(config.uploads.workspacesDir, auditSlip.id, '..', '..', 'escape.js'))).toBe(false);

    // Also test symlink entry
    const keySymlink = `tenants/${userAId}/uploads/sym-${crypto.randomBytes(4).toString('hex')}.zip`;
    const symZip = buildZipBuffer([
      { name: 'link.txt', content: '/etc/passwd', externalAttr: (0o120777 << 16) >>> 0 },
    ]);
    const auditSym = await auditService.createAudit({
      project_name: 'Symlink Cloud Scan',
      input_mode: 'source_code',
      original_filename: 'sym.zip',
      stored_filename: keySymlink,
      uploaded_file_size: symZip.byteLength,
      authorization_confirmed: true,
      scope_description: 'Symlink hydration check',
      user_id: userAId,
    });
    createdAuditIds.push(auditSym.id);
    await seedCompletedInspection(auditSym.id, { createLocalWorkspace: false });

    const { jobId: symJobId } = await orchestratorMod.scanOrchestrator.queueScan(auditSym.id, userAId);
    const runtimeSym = workerMod.createWorkerRuntime({
      workerId: 'c42-sym',
      storage: createMockBlobStorage(new Map([[keySymlink, { data: symZip }]])),
    });
    expect(await runtimeSym.runOnce()).toEqual({ executed: 'scan', outcome: 'failed', jobId: symJobId });
    expect(scannerSpy).not.toHaveBeenCalled();
    const symJob = await scanQueueMod.scanJobQueue.getJobById(symJobId);
    expect(symJob?.error_message).toContain('SYMLINK_PROHIBITED');
    expect(fs.existsSync(path.join(config.uploads.workspacesDir, auditSym.id, 'scan-runs'))).toBe(false);
  });

  it('6. aborts slow private Blob hydration cleanly on worker shutdown/cancellation and removes partial workspaces', async () => {
    const key = `tenants/${userAId}/uploads/hang-${crypto.randomBytes(4).toString('hex')}.zip`;
    const streamStarted = createDeferred<void>();
    const streamAborted = createDeferred<void>();

    const audit = await auditService.createAudit({
      project_name: 'Hydration Abort Test',
      input_mode: 'source_code',
      original_filename: 'hang.zip',
      stored_filename: key,
      uploaded_file_size: 4096,
      authorization_confirmed: true,
      scope_description: 'Abort signal hydration test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await seedCompletedInspection(audit.id, { createLocalWorkspace: false });

    const hangingStorage = createMockBlobStorage(
      new Map([
        [
          key,
          {
            streamFactory: () => {
              const stream = new Readable({
                read() {
                  streamStarted.resolve();
                },
                destroy(err, cb) {
                  streamAborted.resolve();
                  cb(err);
                },
              });
              // Push valid ZIP magic prefix so header check starts then stalls cleanly
              stream.push(Buffer.from([0x50, 0x4b, 0x03, 0x04]));
              return { stream, contentType: 'application/zip', size: 4096 };
            },
          },
        ],
      ])
    );

    const scannerSpy = vi.fn();
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([
      makeMockScannerAdapter(scannerSpy),
    ]);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'c42-abort-worker',
      storage: hangingStorage,
    });

    const runPromise = runtime.runOnce();
    await streamStarted.promise;
    await runtime.requestShutdown();
    await streamAborted.promise;

    const result = await runPromise;
    expect(result).toEqual({ executed: 'scan', outcome: 'failed', jobId });
    expect(scannerSpy).not.toHaveBeenCalled();

    const job = await scanQueueMod.scanJobQueue.getJobById(jobId);
    expect(job?.status).toBe('queued'); // shutdown releases retryable job back to queue
    expect(job?.error_message).toContain('WORKER_SHUTDOWN');
    const scan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(scan?.scan_status).toBe('queued');
    expect(fs.existsSync(path.join(config.uploads.workspacesDir, audit.id, 'scan-runs'))).toBe(false);
  });

  it('7. aborts before running scanners if scan lease is lost during hydration and leaves no temp workspace behind', async () => {
    const key = `tenants/${userAId}/uploads/leaseloss-${crypto.randomBytes(4).toString('hex')}.zip`;
    const zipBuf = buildZipBuffer([{ name: 'index.js', content: 'export const ok = 1;\n' }]);
    const streamEntered = createDeferred<void>();
    const releaseStream = createDeferred<void>();

    const audit = await auditService.createAudit({
      project_name: 'Lease Loss During Hydration',
      input_mode: 'source_code',
      original_filename: 'leaseloss.zip',
      stored_filename: key,
      uploaded_file_size: zipBuf.byteLength,
      authorization_confirmed: true,
      scope_description: 'Post-hydration lease fence check',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await seedCompletedInspection(audit.id, { createLocalWorkspace: false });

    const controlledStorage = createMockBlobStorage(
      new Map([
        [
          key,
          {
            streamFactory: () => {
              const stream = new Readable({
                async read() {
                  streamEntered.resolve();
                  await releaseStream.promise;
                  this.push(zipBuf);
                  this.push(null);
                },
              });
              return { stream, contentType: 'application/zip', size: zipBuf.byteLength };
            },
          },
        ],
      ])
    );

    const scannerSpy = vi.fn();
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([
      makeMockScannerAdapter(scannerSpy),
    ]);

    const { jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'c42-stolen-worker',
      storage: controlledStorage,
    });

    const runPromise = runtime.runOnce();
    await streamEntered.promise;

    // Steal/cancel the running lease in DB while stream/extraction completes
    const db = dbMod.getDatabaseAdapter();
    await db.run(`UPDATE scan_jobs SET worker_id = 'different-worker:new-lease' WHERE id = ?`, [jobId]);
    releaseStream.resolve();

    const result = await runPromise;
    expect(result).toEqual({ executed: 'scan', outcome: 'lease_lost', jobId });
    expect(scannerSpy).not.toHaveBeenCalled();
    expect(fs.existsSync(path.join(config.uploads.workspacesDir, audit.id, 'scan-runs'))).toBe(false);
  });

  it('8. guarantees temporary workspace cleanup even when scanner execution throws an unhandled exception', async () => {
    const key = `tenants/${userAId}/uploads/scanner-err-${crypto.randomBytes(4).toString('hex')}.zip`;
    const zipBuf = buildZipBuffer([{ name: 'index.js', content: 'export const x = 2;\n' }]);

    const audit = await auditService.createAudit({
      project_name: 'Scanner Failure Cleanup',
      input_mode: 'source_code',
      original_filename: 'scanner-err.zip',
      stored_filename: key,
      uploaded_file_size: zipBuf.byteLength,
      authorization_confirmed: true,
      scope_description: 'Finally cleanup guarantee',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await seedCompletedInspection(audit.id, { createLocalWorkspace: false });

    const blobStorage = createMockBlobStorage(new Map([[key, { data: zipBuf }]]));
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockImplementation(() => {
      throw new Error('UNEXPECTED_REGISTRY_BOOM token=secret_value_should_sanitize');
    });

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'c42-cleanup-worker',
      storage: blobStorage,
    });

    expect(await runtime.runOnce()).toEqual({ executed: 'scan', outcome: 'failed', jobId });
    expect(fs.existsSync(path.join(config.uploads.workspacesDir, audit.id, 'scan-runs'))).toBe(false);
    const scan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(scan?.scan_status).toBe('queued'); // generic unexpected error retries first (max_retries=2)
  });

  it('9. aborts stalled header-stage Blob getStream on ScanTimeoutError and fails non-retryably on STORAGE_POLICY_VIOLATION', async () => {
    const db = dbMod.getDatabaseAdapter();
    const keyA = `tenants/${userAId}/uploads/header-timeout-${crypto.randomBytes(4).toString('hex')}.zip`;
    const auditTimeout = await auditService.createAudit({
      project_name: 'Header Stall Timeout Audit',
      input_mode: 'source_code',
      original_filename: 'stall.zip',
      stored_filename: keyA,
      uploaded_file_size: 2048,
      authorization_confirmed: true,
      scope_description: 'Header stall timeout test',
      user_id: userAId,
    });
    createdAuditIds.push(auditTimeout.id);
    await seedCompletedInspection(auditTimeout.id, { createLocalWorkspace: false });

    let observedSignal: AbortSignal | undefined;
    let cancelReasonObserved: unknown;
    const stallStorage: IStorageAdapter = {
      ...createMockBlobStorage(new Map()),
      async getStream(_k, opts) {
        observedSignal = opts?.signal;
        return new Promise<StoredObjectStream>((_resolve, reject) => {
          if (opts?.signal?.aborted) {
            cancelReasonObserved = opts.signal.reason;
            reject(opts.signal.reason);
            return;
          }
          opts?.signal?.addEventListener(
            'abort',
            () => {
              cancelReasonObserved = opts.signal?.reason;
              reject(opts.signal?.reason ?? new Error('aborted'));
            },
            { once: true }
          );
        });
      },
    };

    const { scanId: scanIdT, jobId: jobIdT } = await orchestratorMod.scanOrchestrator.queueScan(auditTimeout.id, userAId);
    await db.run('UPDATE scan_jobs SET timeout_seconds = 1 WHERE id = ?', [jobIdT]);

    const timeoutRuntime = workerMod.createWorkerRuntime({
      workerId: 'c421-header-timeout-worker',
      storage: stallStorage,
      heartbeatIntervalMs: 5000,
    });

    const timeoutOutcome = await timeoutRuntime.runOnce();
    expect(timeoutOutcome).toEqual({ executed: 'scan', outcome: 'failed', jobId: jobIdT });
    expect(observedSignal).toBeDefined();
    expect(observedSignal?.aborted).toBe(true);
    expect(cancelReasonObserved).toBeInstanceOf(orchestratorMod.ScanTimeoutError);
    expect(fs.existsSync(path.join(config.uploads.workspacesDir, auditTimeout.id, 'scan-runs'))).toBe(false);

    const jobRowT = await scanQueueMod.scanJobQueue.getJobById(jobIdT);
    expect(jobRowT?.error_message).toMatch(/JOB_EXECUTION_TIMEOUT/i);
    const scanRowT = await orchestratorMod.scanOrchestrator.getScanById(scanIdT);
    expect(scanRowT?.scan_status).toBe('queued'); // timed out job retries up to max_retries

    // Cancel re-queued jobIdT so Part B's worker runtime claims jobIdP directly
    await db.run("UPDATE scan_jobs SET status = 'cancelled' WHERE id = ?", [jobIdT]);

    // Part B: STORAGE_POLICY_VIOLATION from storage adapter is treated as non-retryable terminal failure
    const keyB = `tenants/${userAId}/uploads/policy-fail-${crypto.randomBytes(4).toString('hex')}.zip`;
    const auditPolicy = await auditService.createAudit({
      project_name: 'Storage Policy NonRetry Audit',
      input_mode: 'source_code',
      original_filename: 'policy.zip',
      stored_filename: keyB,
      uploaded_file_size: 2048,
      authorization_confirmed: true,
      scope_description: 'Policy failure test',
      user_id: userAId,
    });
    createdAuditIds.push(auditPolicy.id);
    await seedCompletedInspection(auditPolicy.id, { createLocalWorkspace: false });

    const policyStorage: IStorageAdapter = {
      ...createMockBlobStorage(new Map()),
      async getStream() {
        throw new Error('STORAGE_POLICY_VIOLATION: Public or untrusted Blob object URL is prohibited.');
      },
    };

    const { scanId: scanIdP, jobId: jobIdP } = await orchestratorMod.scanOrchestrator.queueScan(auditPolicy.id, userAId);
    const policyRuntime = workerMod.createWorkerRuntime({
      workerId: 'c421-policy-fail-worker',
      storage: policyStorage,
    });

    expect(await policyRuntime.runOnce()).toEqual({ executed: 'scan', outcome: 'failed', jobId: jobIdP });
    const jobRowP = await scanQueueMod.scanJobQueue.getJobById(jobIdP);
    expect(jobRowP?.status).toBe('failed');
    expect(jobRowP?.retry_count).toBe(0);
    const scanRowP = await orchestratorMod.scanOrchestrator.getScanById(scanIdP);
    expect(scanRowP?.scan_status).toBe('failed');
    expect(fs.existsSync(path.join(config.uploads.workspacesDir, auditPolicy.id, 'scan-runs'))).toBe(false);
  }, 15000);

  it('10. blocks intermediate symlink/junction escapes in workspace creation, local reuse, and safeRemoveContainedDir', async () => {
    const tempBase = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-c421-symlink-'));
    const rootDir = path.join(tempBase, 'workspaces');
    const outsideVictimDir = path.join(tempBase, 'outside-victim');
    fs.mkdirSync(rootDir, { recursive: true });
    fs.mkdirSync(outsideVictimDir, { recursive: true });
    fs.writeFileSync(path.join(outsideVictimDir, 'preserve.txt'), 'DO_NOT_DELETE', 'utf8');

    const linkType = process.platform === 'win32' ? 'junction' : 'dir';
    const makeLink = (target: string, linkPath: string) => {
      fs.mkdirSync(path.dirname(linkPath), { recursive: true });
      fs.symlinkSync(target, linkPath, linkType);
    };

    try {
      // 1) Valid nested workspace chain passes verifyCanonicalPathChainSync
      const cleanSource = path.join(rootDir, 'audit-ok', 'scan-runs', 'scan-ok', 'lease-0123456789abcdef', 'source');
      fs.mkdirSync(cleanSource, { recursive: true });
      const okVerified = scanWorkspaceMod.verifyCanonicalPathChainSync(cleanSource, rootDir, {
        requireTargetExists: true,
        requireTargetDirectory: true,
      });
      expect(okVerified.expectedCanonicalTarget).toBe(fs.realpathSync(cleanSource));

      // 2) Intermediate junction/symlink at each segment fails verifyCanonicalPathChainSync
      const cases = [
        {
          name: 'auditId segment link',
          linkPath: path.join(rootDir, 'audit-sym'),
          targetCheck: path.join(rootDir, 'audit-sym', 'scan-runs', 's1', 'lease-1', 'source'),
        },
        {
          name: 'scan-runs segment link',
          linkPath: path.join(rootDir, 'audit-sr', 'scan-runs'),
          targetCheck: path.join(rootDir, 'audit-sr', 'scan-runs', 's1', 'lease-1', 'source'),
        },
        {
          name: 'scanId segment link',
          linkPath: path.join(rootDir, 'audit-sc', 'scan-runs', 'scan-sym'),
          targetCheck: path.join(rootDir, 'audit-sc', 'scan-runs', 'scan-sym', 'lease-1', 'source'),
        },
        {
          name: 'leaseDir segment link',
          linkPath: path.join(rootDir, 'audit-ld', 'scan-runs', 's1', 'lease-sym'),
          targetCheck: path.join(rootDir, 'audit-ld', 'scan-runs', 's1', 'lease-sym', 'source'),
        },
        {
          name: 'final source leaf link',
          linkPath: path.join(rootDir, 'audit-sf', 'scan-runs', 's1', 'lease-1', 'source'),
          targetCheck: path.join(rootDir, 'audit-sf', 'scan-runs', 's1', 'lease-1', 'source'),
        },
      ];

      for (const c of cases) {
        makeLink(outsideVictimDir, c.linkPath);
        expect(() =>
          scanWorkspaceMod.verifyCanonicalPathChainSync(c.targetCheck, rootDir, {
            requireTargetExists: true,
            requireTargetDirectory: true,
          })
        ).toThrow(/UNSAFE_WORKSPACE_PATH/i);
      }

      // 3) Cross-audit junction (auditA -> auditB inside rootDir) rejected for local reuse & safeRemoveContainedDir
      const auditBAttemptSource = path.join(rootDir, 'audit-b', 'attempts', 'att-b', 'source');
      fs.mkdirSync(auditBAttemptSource, { recursive: true });
      fs.writeFileSync(path.join(auditBAttemptSource, 'tenant-b-secret.ts'), 'export const s = 1;\n', 'utf8');

      makeLink(path.join(rootDir, 'audit-b', 'attempts'), path.join(rootDir, 'audit-a', 'attempts'));
      expect(() =>
        scanWorkspaceMod.verifyCanonicalPathChainSync(
          path.join(rootDir, 'audit-a', 'attempts', 'att-b', 'source'),
          rootDir,
          { requireTargetExists: true, requireTargetDirectory: true }
        )
      ).toThrow(/UNSAFE_WORKSPACE_PATH/i);

      // 4) safeRemoveContainedDir rejects intermediate junction (both when subpath exists AND when subpath is missing)
      // while legitimate nonexistent targets under real directories return false
      const victimNestedSub = path.join(outsideVictimDir, 's1', 'lease-1');
      fs.mkdirSync(victimNestedSub, { recursive: true });
      fs.writeFileSync(path.join(victimNestedSub, 'victim-sub.txt'), 'PRESERVE_NESTED', 'utf8');
      await expect(
        scanWorkspaceMod.safeRemoveContainedDir(
          path.join(rootDir, 'audit-sr', 'scan-runs', 's1', 'lease-1'),
          path.join(rootDir, 'audit-sr', 'scan-runs'),
          rootDir
        )
      ).rejects.toThrow(/UNSAFE_CLEANUP_TARGET/i);
      expect(fs.readFileSync(path.join(victimNestedSub, 'victim-sub.txt'), 'utf8')).toBe('PRESERVE_NESTED');
      expect(fs.readFileSync(path.join(outsideVictimDir, 'preserve.txt'), 'utf8')).toBe('DO_NOT_DELETE');

      await expect(
        scanWorkspaceMod.safeRemoveContainedDir(
          path.join(rootDir, 'audit-sr', 'scan-runs', 's1', 'lease-missing'),
          path.join(rootDir, 'audit-sr', 'scan-runs'),
          rootDir
        )
      ).rejects.toThrow(/UNSAFE_CLEANUP_TARGET/i);

      await expect(
        scanWorkspaceMod.safeRemoveContainedDir(
          path.join(rootDir, 'audit-ok', 'scan-runs', 'scan-missing', 'lease-missing'),
          path.join(rootDir, 'audit-ok', 'scan-runs'),
          rootDir
        )
      ).resolves.toBe(false);

      const auditBCrossLeaseTarget = path.join(rootDir, 'audit-b', 'attempts', 'protected-dir');
      fs.mkdirSync(auditBCrossLeaseTarget, { recursive: true });
      fs.writeFileSync(path.join(auditBCrossLeaseTarget, 'keep.txt'), 'KEEP_B', 'utf8');
      await expect(
        scanWorkspaceMod.safeRemoveContainedDir(
          path.join(rootDir, 'audit-a', 'attempts', 'protected-dir'),
          path.join(rootDir, 'audit-a', 'attempts'),
          rootDir
        )
      ).rejects.toThrow(/UNSAFE_CLEANUP_TARGET/i);
      expect(fs.readFileSync(path.join(auditBCrossLeaseTarget, 'keep.txt'), 'utf8')).toBe('KEEP_B');

      // 5) prepareScanWorkspace refuses to hydrate through an intermediate junction at <auditId>/scan-runs
      const key = `tenants/${userAId}/uploads/escape-${crypto.randomBytes(4).toString('hex')}.zip`;
      const zipBuf = buildZipBuffer([{ name: 'index.js', content: 'export const x = 1;\n' }]);
      const auditSym = await auditService.createAudit({
        project_name: 'Junction Hydration Escape',
        input_mode: 'source_code',
        original_filename: 'escape.zip',
        stored_filename: key,
        uploaded_file_size: zipBuf.byteLength,
        authorization_confirmed: true,
        scope_description: 'Junction escape test',
        user_id: userAId,
      });
      createdAuditIds.push(auditSym.id);
      const { inspection: symInsp } = await seedCompletedInspection(auditSym.id, { createLocalWorkspace: false });

      const customRoot = path.join(tempBase, 'prepare-ws-root');
      fs.mkdirSync(path.join(customRoot, auditSym.id), { recursive: true });
      makeLink(outsideVictimDir, path.join(customRoot, auditSym.id, 'scan-runs'));

      (config.storage as { type: string }).type = 'vercel_blob';
      const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(auditSym.id, userAId);
      const claimed = await scanQueueMod.scanJobQueue.claimNext('c421-sym-worker');
      expect(claimed?.id).toBe(jobId);
      await scanQueueMod.scanJobQueue.startJob(jobId, 'c421-sym-worker');

      const blobStorage = createMockBlobStorage(new Map([[key, { data: zipBuf }]]));
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit: auditSym,
          inspection: symInsp,
          scanId,
          jobId,
          leaseId: 'c421-sym-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/UNSAFE_WORKSPACE_PATH/i);
      expect(fs.existsSync(path.join(outsideVictimDir, scanId))).toBe(false);
      expect(fs.readFileSync(path.join(outsideVictimDir, 'preserve.txt'), 'utf8')).toBe('DO_NOT_DELETE');
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });

  it('11. enforces authoritative attempt identity (inspection_id, audit_id, status, run_id vs active_run_id) while preserving null active_run_id compatibility', async () => {
    const db = dbMod.getDatabaseAdapter();
    const customRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-c421-auth-'));
    try {
      const key = `tenants/${userAId}/uploads/auth-attempt-${crypto.randomBytes(4).toString('hex')}.zip`;
      const zipBuf = buildZipBuffer([{ name: 'app.js', content: 'export const ok = 1;\n' }]);
      const auditA = await auditService.createAudit({
        project_name: 'Authoritative Identity A',
        input_mode: 'source_code',
        original_filename: 'auth-a.zip',
        stored_filename: key,
        uploaded_file_size: zipBuf.byteLength,
        authorization_confirmed: true,
        scope_description: 'Attempt fencing test',
        user_id: userAId,
      });
      createdAuditIds.push(auditA.id);

      const auditOther = await auditService.createAudit({
        project_name: 'Authoritative Identity Other',
        input_mode: 'source_code',
        original_filename: 'other.zip',
        stored_filename: `tenants/${userAId}/uploads/other-${crypto.randomBytes(4).toString('hex')}.zip`,
        uploaded_file_size: zipBuf.byteLength,
        authorization_confirmed: true,
        scope_description: 'Other audit',
        user_id: userAId,
      });
      createdAuditIds.push(auditOther.id);

      const { inspection: otherInsp } = await seedCompletedInspection(auditOther.id, { createLocalWorkspace: false });
      const { inspection, attemptId } = await seedCompletedInspection(auditA.id, { createLocalWorkspace: false });

      const attRow = await db.get<{ run_id: string | null }>(
        'SELECT run_id FROM inspection_attempts WHERE attempt_id = ?',
        [attemptId]
      );
      expect(attRow?.run_id).toBeTruthy();
      expect(attemptId).not.toBe(attRow!.run_id);

      (config.storage as { type: string }).type = 'vercel_blob';
      const blobStorage = createMockBlobStorage(new Map([[key, { data: zipBuf }]]));
      const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(auditA.id, userAId);
      const claimed = await scanQueueMod.scanJobQueue.claimNext('c421-auth-worker');
      expect(claimed?.id).toBe(jobId);
      await scanQueueMod.scanJobQueue.startJob(jobId, 'c421-auth-worker');

      // 1) Legacy active_run_id = NULL compatibility passes
      const legacyPrep = await scanWorkspaceMod.prepareScanWorkspace({
        audit: auditA,
        inspection,
        scanId,
        jobId,
        leaseId: 'c421-auth-worker',
        storage: blobStorage,
        workspacesDir: customRoot,
      });
      expect(legacyPrep.hydrated).toBe(true);
      await legacyPrep.cleanup();

      // 2) Distinct attempt_id and run_id matching active_run_id passes
      await db.run('UPDATE audit_inspections SET active_run_id = ? WHERE id = ?', [attRow!.run_id, inspection.id]);
      const matchPrep = await scanWorkspaceMod.prepareScanWorkspace({
        audit: auditA,
        inspection,
        scanId,
        jobId,
        leaseId: 'c421-auth-worker',
        storage: blobStorage,
        workspacesDir: customRoot,
      });
      expect(matchPrep.hydrated).toBe(true);
      await matchPrep.cleanup();

      // 3) Wrong run_id vs active_run_id fails AUTHORITATIVE_ATTEMPT_RUN_MISMATCH
      await db.run('UPDATE audit_inspections SET active_run_id = ? WHERE id = ?', [
        `run-mismatch-${crypto.randomUUID()}`,
        inspection.id,
      ]);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit: auditA,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-auth-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/AUTHORITATIVE_ATTEMPT_RUN_MISMATCH/i);

      // 4) Missing run_id (NULL) when active_run_id is non-null fails AUTHORITATIVE_ATTEMPT_RUN_MISMATCH
      await db.run('UPDATE audit_inspections SET active_run_id = ? WHERE id = ?', [attRow!.run_id, inspection.id]);
      await db.run('UPDATE inspection_attempts SET run_id = NULL WHERE attempt_id = ?', [attemptId]);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit: auditA,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-auth-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/AUTHORITATIVE_ATTEMPT_RUN_MISMATCH/i);
      await db.run('UPDATE inspection_attempts SET run_id = ? WHERE attempt_id = ?', [attRow!.run_id, attemptId]);

      // 5) Wrong inspection_id on attemptRow fails AUTHORITATIVE_ATTEMPT_INSPECTION_MISMATCH
      await db.run('UPDATE inspection_attempts SET inspection_id = ? WHERE attempt_id = ?', [otherInsp.id, attemptId]);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit: auditA,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-auth-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/AUTHORITATIVE_ATTEMPT_INSPECTION_MISMATCH/i);
      await db.run('UPDATE inspection_attempts SET inspection_id = ? WHERE attempt_id = ?', [inspection.id, attemptId]);

      // 6) Non-completed attempt status fails AUTHORITATIVE_ATTEMPT_NOT_COMPLETED
      await db.run("UPDATE inspection_attempts SET status = 'running' WHERE attempt_id = ?", [attemptId]);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit: auditA,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-auth-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/AUTHORITATIVE_ATTEMPT_NOT_COMPLETED/i);
      await db.run("UPDATE inspection_attempts SET status = 'completed' WHERE attempt_id = ?", [attemptId]);

      // 7) Wrong audit_id on attemptRow fails AUTHORITATIVE_ATTEMPT_MISMATCH
      await db.run('UPDATE inspection_attempts SET audit_id = ? WHERE attempt_id = ?', [auditOther.id, attemptId]);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit: auditA,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-auth-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/AUTHORITATIVE_ATTEMPT_MISMATCH/i);
      await db.run('UPDATE inspection_attempts SET audit_id = ? WHERE attempt_id = ?', [auditA.id, attemptId]);

      // 8) Incomplete DB inspection status fails AUTHORITATIVE_ATTEMPT_STALE even with stale caller object
      await db.run("UPDATE audit_inspections SET inspection_status = 'running' WHERE id = ?", [inspection.id]);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit: auditA,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-auth-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/AUTHORITATIVE_ATTEMPT_STALE/i);
    } finally {
      fs.rmSync(customRoot, { recursive: true, force: true });
    }
  });

  it('12. enforces active scan lease freshness, worker_id, audit/scan binding, and tenant user ownership on both local reuse and Blob hydration', async () => {
    const db = dbMod.getDatabaseAdapter();
    const customRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-c421-lease-'));
    try {
      const key = `tenants/${userAId}/uploads/lease-verify-${crypto.randomBytes(4).toString('hex')}.zip`;
      const zipBuf = buildZipBuffer([{ name: 'index.js', content: 'export const x = 1;\n' }]);
      const audit = await auditService.createAudit({
        project_name: 'Lease Verification Audit',
        input_mode: 'source_code',
        original_filename: 'lease.zip',
        stored_filename: key,
        uploaded_file_size: zipBuf.byteLength,
        authorization_confirmed: true,
        scope_description: 'Lease freshness & ownership',
        user_id: userAId,
      });
      createdAuditIds.push(audit.id);
      const { inspection, attemptId } = await seedCompletedInspection(audit.id, { createLocalWorkspace: false });

      const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
      const claimed = await scanQueueMod.scanJobQueue.claimNext('c421-lease-worker');
      expect(claimed?.id).toBe(jobId);
      await scanQueueMod.scanJobQueue.startJob(jobId, 'c421-lease-worker');

      // Test local reuse path first
      const localAttemptSource = path.join(customRoot, audit.id, 'attempts', attemptId!, 'source');
      fs.mkdirSync(localAttemptSource, { recursive: true });
      fs.writeFileSync(path.join(localAttemptSource, 'local.js'), 'export const l = 1;\n', 'utf8');

      // Wrong worker/lease ID rejects on local reuse
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit,
          inspection,
          scanId,
          jobId,
          leaseId: 'wrong-worker-lease',
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/lease|SCAN_LEASE_LOST/i);

      // Wrong owner user_id fails TENANT_OWNERSHIP_MISMATCH
      await db.run('UPDATE scan_jobs SET user_id = ? WHERE id = ?', [userBId, jobId]);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-lease-worker',
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/TENANT_OWNERSHIP_MISMATCH/i);
      await db.run('UPDATE scan_jobs SET user_id = ? WHERE id = ?', [userAId, jobId]);

      // Expired heartbeat fails ScanLeaseLostError on local reuse
      const expiredNowMs = Date.now() + (Math.max(10, Number(config.jobs.claimTimeoutSeconds) || 300) + 60) * 1000;
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-lease-worker',
          nowMs: expiredNowMs,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/expired|stale heartbeat/i);

      // Missing jobId / wrong scanId / terminal status all fail closed
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit,
          inspection,
          scanId,
          jobId: 'non-existent-job-id',
          leaseId: 'c421-lease-worker',
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/lease/i);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit,
          inspection,
          scanId: 'wrong-scan-id',
          jobId,
          leaseId: 'c421-lease-worker',
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/lease/i);

      // Test Blob hydration path with stale heartbeat / claimed_at fallback
      fs.rmSync(path.join(customRoot, audit.id), { recursive: true, force: true });
      (config.storage as { type: string }).type = 'vercel_blob';
      const blobStorage = createMockBlobStorage(new Map([[key, { data: zipBuf }]]));

      // Fresh lease succeeds in Blob mode
      const freshBlobPrep = await scanWorkspaceMod.prepareScanWorkspace({
        audit,
        inspection,
        scanId,
        jobId,
        leaseId: 'c421-lease-worker',
        storage: blobStorage,
        workspacesDir: customRoot,
      });
      expect(freshBlobPrep.hydrated).toBe(true);
      await freshBlobPrep.cleanup();

      // Null heartbeat_at falls back to claimed_at; expired nowMs rejects without fetching stream
      await db.run('UPDATE scan_jobs SET heartbeat_at = NULL WHERE id = ?', [jobId]);
      const getStreamSpy = vi.spyOn(blobStorage, 'getStream');
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-lease-worker',
          storage: blobStorage,
          nowMs: expiredNowMs,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/expired|stale heartbeat/i);
      expect(getStreamSpy).not.toHaveBeenCalled();

      // Terminal job status rejected
      await db.run("UPDATE scan_jobs SET status = 'completed' WHERE id = ?", [jobId]);
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-lease-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/lease/i);
    } finally {
      fs.rmSync(customRoot, { recursive: true, force: true });
    }
  });

  it('13. requires valid recorded uploaded_file_size in Blob mode, rejects mismatched sizes, and preserves null-size compatibility in local mode', async () => {
    const customRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-c421-size-'));
    try {
      const key = `tenants/${userAId}/uploads/size-policy-${crypto.randomBytes(4).toString('hex')}.zip`;
      const zipBuf = buildZipBuffer([{ name: 'index.js', content: 'export const size = 42;\n' }]);
      const auditBase = await auditService.createAudit({
        project_name: 'Upload Size Policy Audit',
        input_mode: 'source_code',
        original_filename: 'size.zip',
        stored_filename: key,
        uploaded_file_size: zipBuf.byteLength,
        authorization_confirmed: true,
        scope_description: 'Size metadata policy test',
        user_id: userAId,
      });
      createdAuditIds.push(auditBase.id);
      const { inspection, attemptId } = await seedCompletedInspection(auditBase.id, { createLocalWorkspace: false });

      const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(auditBase.id, userAId);
      const claimed = await scanQueueMod.scanJobQueue.claimNext('c421-size-worker');
      expect(claimed?.id).toBe(jobId);
      await scanQueueMod.scanJobQueue.startJob(jobId, 'c421-size-worker');

      (config.storage as { type: string }).type = 'vercel_blob';
      const blobStorage = createMockBlobStorage(new Map([[key, { data: zipBuf }]]));
      const getStreamSpy = vi.spyOn(blobStorage, 'getStream');

      // Null and non-positive sizes fail closed before hitting Blob storage
      for (const badSize of [null, 0, -5] as Array<number | null>) {
        await expect(
          scanWorkspaceMod.prepareScanWorkspace({
            audit: { ...auditBase, uploaded_file_size: badSize },
            inspection,
            scanId,
            jobId,
            leaseId: 'c421-size-worker',
            storage: blobStorage,
            workspacesDir: customRoot,
          })
        ).rejects.toThrow(/ARCHIVE_SIZE_METADATA_MISSING/i);
      }
      expect(getStreamSpy).not.toHaveBeenCalled();

      // Mismatched recorded size vs actual stream length rejects & cleans up
      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit: { ...auditBase, uploaded_file_size: zipBuf.byteLength + 128 },
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-size-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/ARCHIVE_INTEGRITY_MISMATCH/i);
      expect(fs.existsSync(path.join(customRoot, auditBase.id, 'scan-runs'))).toBe(false);

      // Exact matching size succeeds
      const okPrep = await scanWorkspaceMod.prepareScanWorkspace({
        audit: auditBase,
        inspection,
        scanId,
        jobId,
        leaseId: 'c421-size-worker',
        storage: blobStorage,
        workspacesDir: customRoot,
      });
      expect(okPrep.hydrated).toBe(true);
      await okPrep.cleanup();

      // Local mode with uploaded_file_size = null reuses local authoritative workspace cleanly
      (config.storage as { type: string }).type = 'local';
      const localStorageStub: IStorageAdapter = { ...createMockBlobStorage(new Map()), type: 'local' };
      const localAttemptDir = path.join(customRoot, auditBase.id, 'attempts', attemptId!, 'source');
      fs.mkdirSync(localAttemptDir, { recursive: true });
      fs.writeFileSync(path.join(localAttemptDir, 'local.js'), 'export const local = true;\n', 'utf8');

      const localNullSizePrep = await scanWorkspaceMod.prepareScanWorkspace({
        audit: { ...auditBase, uploaded_file_size: null },
        inspection,
        scanId,
        jobId,
        leaseId: 'c421-size-worker',
        storage: localStorageStub,
        workspacesDir: customRoot,
      });
      expect(localNullSizePrep.hydrated).toBe(false);
      expect(localNullSizePrep.workspacePath).toBe(fs.realpathSync(localAttemptDir));
    } finally {
      fs.rmSync(customRoot, { recursive: true, force: true });
    }
  });

  it('14. retries workspace cleanup reliably after transient failure, propagates temp archive cleanup errors, and isolates custom workspacesDir', async () => {
    const customRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-c421-clean-'));
    try {
      const key = `tenants/${userAId}/uploads/clean-retry-${crypto.randomBytes(4).toString('hex')}.zip`;
      const zipBuf = buildZipBuffer([{ name: 'index.js', content: 'export const c = 1;\n' }]);
      const audit = await auditService.createAudit({
        project_name: 'Cleanup Reliability & Custom Root Audit',
        input_mode: 'source_code',
        original_filename: 'clean.zip',
        stored_filename: key,
        uploaded_file_size: zipBuf.byteLength,
        authorization_confirmed: true,
        scope_description: 'Cleanup retry & custom root isolation',
        user_id: userAId,
      });
      createdAuditIds.push(audit.id);
      const { inspection } = await seedCompletedInspection(audit.id, { createLocalWorkspace: false });

      const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
      const claimed = await scanQueueMod.scanJobQueue.claimNext('c421-clean-worker');
      expect(claimed?.id).toBe(jobId);
      await scanQueueMod.scanJobQueue.startJob(jobId, 'c421-clean-worker');

      (config.storage as { type: string }).type = 'vercel_blob';
      const blobStorage = createMockBlobStorage(new Map([[key, { data: zipBuf }]]));

      // 1) Custom workspacesDir extracts strictly inside customRoot & never touches config.uploads.workspacesDir
      const prepared = await scanWorkspaceMod.prepareScanWorkspace({
        audit,
        inspection,
        scanId,
        jobId,
        leaseId: 'c421-clean-worker',
        storage: blobStorage,
        workspacesDir: customRoot,
      });
      expect(prepared.hydrated).toBe(true);
      expect(prepared.runRoot).toBeTruthy();
      expect(fs.existsSync(prepared.workspacePath)).toBe(true);
      expect(prepared.workspacePath.startsWith(fs.realpathSync(customRoot))).toBe(true);
      expect(fs.existsSync(path.join(config.uploads.workspacesDir, audit.id))).toBe(false);

      // 2) Transient runRoot removal failure keeps cleaned = false so second call succeeds
      const origRm = fs.promises.rm.bind(fs.promises);
      const canonicalRunRootLower = path.resolve(fs.realpathSync(prepared.runRoot!)).toLowerCase();
      let failOnceOnRunRoot = true;
      const rmSpy = vi.spyOn(fs.promises, 'rm').mockImplementation(async (target, opts) => {
        if (failOnceOnRunRoot && path.resolve(String(target)).toLowerCase() === canonicalRunRootLower) {
          failOnceOnRunRoot = false;
          throw new Error('EPERM_TRANSIENT_CLEANUP');
        }
        return origRm(target, opts);
      });

      await expect(prepared.cleanup()).rejects.toThrow(/EPERM_TRANSIENT_CLEANUP/);
      expect(fs.existsSync(prepared.runRoot!)).toBe(true);

      await prepared.cleanup();
      expect(fs.existsSync(prepared.runRoot!)).toBe(false);
      rmSpy.mockRestore();

      // 3) retrieved.cleanup() failure on normal success path fails with TEMP_ARCHIVE_CLEANUP_FAILED and removes runRoot
      let trappedTempZipPath: string | null = null;
      const rmSpyTemp = vi.spyOn(fs.promises, 'rm').mockImplementation(async (target, opts) => {
        const targetStr = String(target);
        if (targetStr.includes('sentinelaudit-blob-')) {
          trappedTempZipPath = targetStr;
          throw new Error('EACCES_TEMP_ZIP');
        }
        return origRm(target, opts);
      });

      await expect(
        scanWorkspaceMod.prepareScanWorkspace({
          audit,
          inspection,
          scanId,
          jobId,
          leaseId: 'c421-clean-worker',
          storage: blobStorage,
          workspacesDir: customRoot,
        })
      ).rejects.toThrow(/TEMP_ARCHIVE_CLEANUP_FAILED/i);
      rmSpyTemp.mockRestore();

      // runRoot must have been cleaned up on TEMP_ARCHIVE_CLEANUP_FAILED
      const scanRunsDir = path.join(customRoot, audit.id, 'scan-runs', scanId);
      const remainingEntries = fs.existsSync(scanRunsDir) ? fs.readdirSync(scanRunsDir) : [];
      expect(remainingEntries).toEqual([]);

      // Clean up the trapped temp file we prevented rm() from deleting in the mock
      if (trappedTempZipPath) {
        fs.rmSync(trappedTempZipPath, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(customRoot, { recursive: true, force: true });
    }
  });
});
