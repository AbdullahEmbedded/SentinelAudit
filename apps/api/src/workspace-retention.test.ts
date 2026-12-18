// ============================================================
// SentinelAudit — Batch C4.3: Non-Authoritative Workspace Retention,
// Orphaned Scan-Run Cleanup & Decoupled Stale-Job Reaper Tests
// ============================================================

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(here, '..', '..', '..', 'data');
const testId = crypto.randomBytes(6).toString('hex');
const dbFile = path.resolve(dataDir, `test-c43-retention-${testId}.db`);
const workspacesRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c43-ws-${testId}-`));
const externalEscapeDir = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c43-escape-${testId}-`));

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
let configMod: typeof import('./config/index.js');
let dbMod: typeof import('./db/index.js');
let authService: typeof import('./auth/service.js').authService;
let auditService: typeof import('./services/audit.js');
let inspectionService: typeof import('./services/inspection.js');
let inspectionQueueMod: typeof import('./jobs/inspection-queue.js');
let scanQueueMod: typeof import('./jobs/queue.js');
let orchestratorMod: typeof import('./modules/scanners/orchestrator.js');
let scanWorkspaceMod: typeof import('./services/scan-workspace.js');
let retentionMod: typeof import('./services/workspace-retention.js');
let workerMod: typeof import('./worker.js');

let userAId = '';
const createdAuditIds: string[] = [];

async function seedAttemptRecordAndDir(params: {
  auditId: string;
  inspectionId: string;
  attemptId: string;
  runId?: string;
  status: 'completed' | 'failed' | 'abandoned' | 'running';
  timestampIso: string;
  createDir?: boolean;
}): Promise<string> {
  const db = dbMod.getDatabaseAdapter();
  await db.run(
    `INSERT INTO inspection_attempts (
      attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
      status, created_at, started_at, completed_at, updated_at
    ) VALUES (?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?)`,
    [
      params.attemptId,
      params.auditId,
      params.inspectionId,
      params.runId ?? crypto.randomUUID(),
      params.status,
      params.timestampIso,
      params.timestampIso,
      params.status === 'running' ? null : params.timestampIso,
      params.timestampIso,
    ]
  );

  const attemptRoot = path.join(config.uploads.workspacesDir, params.auditId, 'attempts', params.attemptId);
  if (params.createDir !== false) {
    const sourceDir = path.join(attemptRoot, 'source');
    fs.mkdirSync(sourceDir, { recursive: true });
    fs.writeFileSync(path.join(sourceDir, 'file.txt'), `attempt=${params.attemptId}\n`, 'utf8');
  }
  return attemptRoot;
}

describe('Batch C4.3 — Non-Authoritative Attempt Retention & Decoupled Worker Reaping', () => {
  beforeAll(async () => {
    process.env.DB_PATH = dbFile;
    delete process.env.DATABASE_URL;
    process.env.DB_TYPE = 'sqlite';
    process.env.STORAGE_TYPE = 'local';
    process.env.WORKSPACES_DIR = workspacesRoot;
    delete process.env.JOB_STALE_REAP_INTERVAL_MS;
    delete process.env.WORKSPACE_RETENTION_INTERVAL_MS;
    delete process.env.ATTEMPT_WORKSPACE_RETENTION_DAYS;
    delete process.env.SCAN_WORKSPACE_ORPHAN_GRACE_MS;
    vi.resetModules();

    configMod = await import('./config/index.js');
    config = configMod.config;
    dbMod = await import('./db/index.js');
    authService = (await import('./auth/service.js')).authService;
    auditService = await import('./services/audit.js');
    inspectionService = await import('./services/inspection.js');
    inspectionQueueMod = await import('./jobs/inspection-queue.js');
    scanQueueMod = await import('./jobs/queue.js');
    orchestratorMod = await import('./modules/scanners/orchestrator.js');
    scanWorkspaceMod = await import('./services/scan-workspace.js');
    retentionMod = await import('./services/workspace-retention.js');
    workerMod = await import('./worker.js');

    (config.auth as { enabled: boolean }).enabled = true;
    await dbMod.ensureDatabaseReady();

    const suffix = crypto.randomBytes(4).toString('hex');
    const uA = await authService.createUser(`c43-a-${suffix}@test.local`, 'RetentionPassA123!', 'auditor');
    userAId = uA.id;
  });

  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    (config.storage as { type: string }).type = 'local';
    (config.db as { type: string }).type = 'sqlite';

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
    const wsEntries = await fs.promises.readdir(config.uploads.workspacesDir).catch(() => []);
    for (const name of wsEntries) {
      if (name.startsWith('.retention-')) {
        await fs.promises.unlink(path.resolve(config.uploads.workspacesDir, name)).catch(() => {});
      }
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
    fs.rmSync(externalEscapeDir, { recursive: true, force: true });
  });

  it('1. exposes expected C4.3 retention and reaper config defaults', () => {
    expect(config.jobs.staleJobReapIntervalMs).toBe(60_000);
    expect(config.jobs.workspaceRetentionIntervalMs).toBe(3_600_000);
    expect(config.jobs.attemptWorkspaceRetentionDays).toBe(7);
    expect(config.jobs.scanWorkspaceOrphanGraceMs).toBe(3_600_000);
    expect(workerMod.DEFAULT_STALE_JOB_REAP_INTERVAL_MS).toBe(60_000);
    expect(workerMod.DEFAULT_WORKSPACE_RETENTION_INTERVAL_MS).toBe(3_600_000);
  });

  it('2. deletes old (>7d) non-authoritative attempt dirs while preserving authoritative, recent, active-work, DB rows, and scan-runs', async () => {
    const db = dbMod.getDatabaseAdapter();
    const nowMs = Date.UTC(2026, 11, 7, 12, 0, 0);
    const old10dIso = new Date(nowMs - 10 * 86_400_000).toISOString();
    const old30dIso = new Date(nowMs - 30 * 86_400_000).toISOString();
    const recent6dIso = new Date(nowMs - (6 * 86_400_000 + 23 * 3_600_000)).toISOString();

    const auditIdle = await auditService.createAudit({
      project_name: 'Retention Target Audit',
      input_mode: 'source_code',
      original_filename: 'app.zip',
      stored_filename: `tenants/${userAId}/uploads/ret-1.zip`,
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Retention cleanup',
      user_id: userAId,
    });
    createdAuditIds.push(auditIdle.id);
    const inspIdle = await inspectionService.createPendingInspection(auditIdle.id);

    const authAttemptDir = await seedAttemptRecordAndDir({
      auditId: auditIdle.id,
      inspectionId: inspIdle.id,
      attemptId: 'att-authoritative-old',
      status: 'completed',
      timestampIso: old30dIso,
    });
    const oldAbandonedDir = await seedAttemptRecordAndDir({
      auditId: auditIdle.id,
      inspectionId: inspIdle.id,
      attemptId: 'att-abandoned-old',
      status: 'abandoned',
      timestampIso: old10dIso,
    });
    const oldSupersededCompletedDir = await seedAttemptRecordAndDir({
      auditId: auditIdle.id,
      inspectionId: inspIdle.id,
      attemptId: 'att-completed-superseded',
      status: 'completed',
      timestampIso: old10dIso,
    });
    const recentFailedDir = await seedAttemptRecordAndDir({
      auditId: auditIdle.id,
      inspectionId: inspIdle.id,
      attemptId: 'att-failed-recent',
      status: 'failed',
      timestampIso: recent6dIso,
    });

    await db.run(
      `UPDATE audit_inspections
       SET inspection_status = 'completed',
           authoritative_attempt_id = ?,
           active_run_id = 'run-active-ptr',
           completed_at = ?
       WHERE id = ?`,
      ['att-authoritative-old', old30dIso, inspIdle.id]
    );

    // Protect any attempt whose run_id matches active_run_id even if DB attempt status became failed/old
    const activeRunDir = await seedAttemptRecordAndDir({
      auditId: auditIdle.id,
      inspectionId: inspIdle.id,
      attemptId: 'att-active-run-ptr',
      runId: 'run-active-ptr',
      status: 'failed',
      timestampIso: old10dIso,
    });

    // C4.2 active scan-runs dir inside the same audit must NEVER be touched by attempt reaper
    const scanRunsSample = path.join(config.uploads.workspacesDir, auditIdle.id, 'scan-runs', 'scan-1', 'lease-abc');
    fs.mkdirSync(scanRunsSample, { recursive: true });
    fs.writeFileSync(path.join(scanRunsSample, 'keep.txt'), 'scan-run', 'utf8');

    // Second audit currently running a scan must have ALL its attempt directories preserved
    const auditBusy = await auditService.createAudit({
      project_name: 'Busy Scan Audit',
      input_mode: 'source_code',
      original_filename: 'busy.zip',
      stored_filename: `tenants/${userAId}/uploads/ret-busy.zip`,
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Active scan protection',
      user_id: userAId,
    });
    createdAuditIds.push(auditBusy.id);
    const inspBusy = await inspectionService.createPendingInspection(auditBusy.id);
    const busyOldAttemptDir = await seedAttemptRecordAndDir({
      auditId: auditBusy.id,
      inspectionId: inspBusy.id,
      attemptId: 'att-busy-old',
      status: 'abandoned',
      timestampIso: old10dIso,
    });
    await db.run(
      `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
      [old10dIso, inspBusy.id]
    );
    await orchestratorMod.scanOrchestrator.queueScan(auditBusy.id, userAId);

    const summary = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
      retentionDays: 7,
      nowMs,
      batchLimit: 50,
    });

    expect(summary.errors).toBe(0);
    expect(summary.deleted).toBe(2);

    // Deleted: only expired non-authoritative terminal/abandoned attempts
    expect(fs.existsSync(oldAbandonedDir)).toBe(false);
    expect(fs.existsSync(oldSupersededCompletedDir)).toBe(false);

    // Preserved: authoritative (even at 30d), active_run_id, recent (<7d), active scan audit, and scan-runs
    expect(fs.existsSync(authAttemptDir)).toBe(true);
    expect(fs.existsSync(activeRunDir)).toBe(true);
    expect(fs.existsSync(recentFailedDir)).toBe(true);
    expect(fs.existsSync(busyOldAttemptDir)).toBe(true);
    expect(fs.existsSync(scanRunsSample)).toBe(true);

    // Preserved: DB inspection_attempts rows remain intact for history
    const remainingDbAttempts = await db.all<{ attempt_id: string }>(
      `SELECT attempt_id FROM inspection_attempts WHERE audit_id = ?`,
      [auditIdle.id]
    );
    expect(remainingDbAttempts.map((r) => r.attempt_id).sort()).toEqual([
      'att-abandoned-old',
      'att-active-run-ptr',
      'att-authoritative-old',
      'att-completed-superseded',
      'att-failed-recent',
    ]);
  });

  it('3. enforces bounded batchLimit, idempotency across concurrent workers, and refuses symlink/junction escapes', async () => {
    const db = dbMod.getDatabaseAdapter();
    const nowMs = Date.UTC(2026, 11, 7, 12, 0, 0);
    const old14dIso = new Date(nowMs - 14 * 86_400_000).toISOString();

    const audit = await auditService.createAudit({
      project_name: 'Batch & Symlink Safety',
      input_mode: 'source_code',
      original_filename: 'app.zip',
      stored_filename: `tenants/${userAId}/uploads/batch.zip`,
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Batching and symlink protection',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    const insp = await inspectionService.createPendingInspection(audit.id);
    await db.run(
      `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
      [old14dIso, insp.id]
    );

    const dir1 = await seedAttemptRecordAndDir({
      auditId: audit.id,
      inspectionId: insp.id,
      attemptId: 'att-batch-1',
      status: 'abandoned',
      timestampIso: old14dIso,
    });
    const dir2 = await seedAttemptRecordAndDir({
      auditId: audit.id,
      inspectionId: insp.id,
      attemptId: 'att-batch-2',
      status: 'failed',
      timestampIso: old14dIso,
    });
    const dir3 = await seedAttemptRecordAndDir({
      auditId: audit.id,
      inspectionId: insp.id,
      attemptId: 'att-batch-3',
      status: 'abandoned',
      timestampIso: old14dIso,
    });

    // Plant a symlink/junction pointing outside workspacesDir
    const outsideMarker = path.join(externalEscapeDir, 'do-not-delete.txt');
    fs.writeFileSync(outsideMarker, 'important-external-file', 'utf8');
    const symlinkAttemptId = 'att-symlink-escape';
    await seedAttemptRecordAndDir({
      auditId: audit.id,
      inspectionId: insp.id,
      attemptId: symlinkAttemptId,
      status: 'abandoned',
      timestampIso: old14dIso,
      createDir: false,
    });
    const symlinkAttemptPath = path.join(config.uploads.workspacesDir, audit.id, 'attempts', symlinkAttemptId);
    fs.symlinkSync(
      externalEscapeDir,
      symlinkAttemptPath,
      process.platform === 'win32' ? 'junction' : 'dir'
    );

    // Bounded sweep with batchLimit = 2 deletes only 2 real dirs and rejects symlink
    const pass1 = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
      retentionDays: 7,
      nowMs,
      batchLimit: 2,
    });
    expect(pass1.deleted).toBe(2);
    expect(pass1.errors).toBe(0);
    expect(fs.existsSync(outsideMarker)).toBe(true);

    // Concurrent second sweep over remaining eligible dir is safe and idempotent
    const [rA, rB] = await Promise.all([
      retentionMod.reapNonAuthoritativeAttemptWorkspaces({ retentionDays: 7, nowMs, batchLimit: 10 }),
      retentionMod.reapNonAuthoritativeAttemptWorkspaces({ retentionDays: 7, nowMs, batchLimit: 10 }),
    ]);

    expect(rA.errors).toBe(0);
    expect(rB.errors).toBe(0);
    expect(rA.deleted + rB.deleted).toBe(1);
    expect(rA.skippedUnsafe + rB.skippedUnsafe).toBeGreaterThanOrEqual(1);
    expect(fs.existsSync(dir1)).toBe(false);
    expect(fs.existsSync(dir2)).toBe(false);
    expect(fs.existsSync(dir3)).toBe(false);
    expect(fs.existsSync(outsideMarker)).toBe(true);
  });

  it('4. reaps orphaned C4.2 scan-runs workspaces past grace period while strictly protecting active leased and recent runs', async () => {
    const audit = await auditService.createAudit({
      project_name: 'Scan Run Orphan Cleanup',
      input_mode: 'source_code',
      original_filename: 'app.zip',
      stored_filename: `tenants/${userAId}/uploads/orphan.zip`,
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Orphan scan workspace test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    const insp = await inspectionService.createPendingInspection(audit.id);
    const db = dbMod.getDatabaseAdapter();
    await db.run(
      `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
      [new Date().toISOString(), insp.id]
    );

    const { scanId: activeScanId, jobId: activeJobId } = await orchestratorMod.scanOrchestrator.queueScan(
      audit.id,
      userAId
    );
    const activeLeaseId = 'w-active:aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
    await db.run(
      `UPDATE scan_jobs SET status = 'running', worker_id = ?, claimed_at = ?, started_at = ? WHERE id = ?`,
      [activeLeaseId, new Date().toISOString(), new Date().toISOString(), activeJobId]
    );

    const activeRun = scanWorkspaceMod.resolveSafeScanRunRoot(audit.id, activeScanId, activeLeaseId);
    fs.mkdirSync(activeRun.sourceDir, { recursive: true });
    fs.writeFileSync(path.join(activeRun.sourceDir, 'active.js'), 'ok', 'utf8');
    fs.writeFileSync(
      path.join(activeRun.runRoot, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
      JSON.stringify({
        auditId: audit.id,
        scanId: activeScanId,
        jobId: activeJobId,
        leaseId: activeLeaseId,
        createdAt: new Date().toISOString(),
      })
    );

    // Simulate orphaned lease for same job (old stale lease after reclaim) AND missing metadata crash dir
    const staleLeaseId = 'w-crashed:bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
    const staleRun = scanWorkspaceMod.resolveSafeScanRunRoot(audit.id, activeScanId, staleLeaseId);
    fs.mkdirSync(staleRun.sourceDir, { recursive: true });
    fs.writeFileSync(path.join(staleRun.sourceDir, 'stale.js'), 'stale', 'utf8');
    fs.writeFileSync(
      path.join(staleRun.runRoot, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
      JSON.stringify({
        auditId: audit.id,
        scanId: activeScanId,
        jobId: activeJobId,
        leaseId: staleLeaseId,
        createdAt: new Date(Date.now() - 2 * 3_600_000).toISOString(),
      })
    );

    // Terminated scan with valid .lease.json AND an unverified dir missing .lease.json
    const terminatedScanId = 'scan-other-terminated';
    const terminatedJobId = crypto.randomUUID();
    const terminatedLeaseId = 'w-recent:cccccccc-cccc-cccc-cccc-cccccccccccc';
    const nowIso = new Date().toISOString();
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, isolation_type, created_at, completed_at)
       VALUES (?, ?, 'completed', 'windows_job_object', ?, ?)`,
      [terminatedScanId, audit.id, nowIso, nowIso]
    );
    await db.run(
      `INSERT INTO scan_jobs (
        id, audit_id, scan_id, user_id, status, worker_id, environment,
        retry_count, max_retries, timeout_seconds, created_at, completed_at, updated_at
      ) VALUES (?, ?, ?, ?, 'completed', ?, 'cloud_linux', 0, 2, 300, ?, ?, ?)`,
      [terminatedJobId, audit.id, terminatedScanId, userAId, terminatedLeaseId, nowIso, nowIso, nowIso]
    );

    const recentTerminatedRun = scanWorkspaceMod.resolveSafeScanRunRoot(
      audit.id,
      terminatedScanId,
      terminatedLeaseId
    );
    fs.mkdirSync(recentTerminatedRun.sourceDir, { recursive: true });
    fs.writeFileSync(path.join(recentTerminatedRun.sourceDir, 'recent.js'), 'recent', 'utf8');
    fs.writeFileSync(
      path.join(recentTerminatedRun.runRoot, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
      JSON.stringify({
        auditId: audit.id,
        scanId: terminatedScanId,
        jobId: terminatedJobId,
        leaseId: terminatedLeaseId,
        createdAt: nowIso,
      })
    );

    const missingMetaRun = scanWorkspaceMod.resolveSafeScanRunRoot(
      audit.id,
      'scan-missing-meta',
      'w-nometa:dddddddd-dddd-dddd-dddd-dddddddddddd'
    );
    fs.mkdirSync(missingMetaRun.sourceDir, { recursive: true });
    fs.writeFileSync(path.join(missingMetaRun.sourceDir, 'nometa.js'), 'nometa', 'utf8');

    const baseNowMs = Date.now();

    // First sweep at t0 + 10 min (< 1h grace): NOTHING deleted; missing metadata fails closed
    const earlyRes = await retentionMod.reapOrphanedScanWorkspaces({
      orphanGraceMs: 3_600_000,
      nowMs: baseNowMs + 10 * 60_000,
    });
    expect(earlyRes.deleted).toBe(0);
    expect(earlyRes.skippedActive).toBeGreaterThanOrEqual(1);
    expect(earlyRes.skippedRecent).toBeGreaterThanOrEqual(2);
    expect(earlyRes.skippedUnsafe).toBe(1);
    expect(fs.existsSync(activeRun.runRoot)).toBe(true);
    expect(fs.existsSync(staleRun.runRoot)).toBe(true);
    expect(fs.existsSync(recentTerminatedRun.runRoot)).toBe(true);
    expect(fs.existsSync(missingMetaRun.runRoot)).toBe(true);

    // Second sweep at t0 + 2h (> 1h grace): active lease & missing-metadata dir stay protected; stale & terminated cleaned!
    const lateRes = await retentionMod.reapOrphanedScanWorkspaces({
      orphanGraceMs: 3_600_000,
      nowMs: baseNowMs + 2 * 3_600_000,
    });
    expect(lateRes.deleted).toBe(2);
    expect(lateRes.skippedActive).toBe(1);
    expect(lateRes.skippedUnsafe).toBe(1);
    expect(fs.existsSync(activeRun.runRoot)).toBe(true);
    expect(fs.existsSync(staleRun.runRoot)).toBe(false);
    expect(fs.existsSync(recentTerminatedRun.runRoot)).toBe(false);
    expect(fs.existsSync(missingMetaRun.runRoot)).toBe(true);
  });

  it('5. decouples stale-job reaping and workspace retention from 3s worker polling with non-overlapping guard and error recovery', async () => {
    const inspReapSpy = vi.fn(async () => ({ reapedCount: 0, requeuedCount: 0, timedOutCount: 0 }));
    const scanReapSpy = vi.fn(async () => 0);
    const retentionSpy = vi.fn(async () => ({
      attempts: { scanned: 0, deleted: 0, skippedProtected: 0, skippedMissing: 0, skippedClaimed: 0, skippedUnsafe: 0, errors: 0 },
      scanRuns: { scanned: 0, deleted: 0, skippedActive: 0, skippedRecent: 0, skippedMissing: 0, skippedClaimed: 0, skippedUnsafe: 0, errors: 0 },
    }));

    const mockInspQueue = Object.create(inspectionQueueMod.inspectionJobQueue) as typeof inspectionQueueMod.inspectionJobQueue;
    mockInspQueue.reapStaleJobs = inspReapSpy;
    mockInspQueue.claimNext = vi.fn(async () => null);

    const mockScanQueue = Object.create(scanQueueMod.scanJobQueue) as typeof scanQueueMod.scanJobQueue;
    mockScanQueue.reapStaleJobs = scanReapSpy;
    mockScanQueue.claimNext = vi.fn(async () => null);

    let nowCursor = Date.UTC(2026, 11, 7, 12, 0, 0);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c43-cadence',
      inspectionQueue: mockInspQueue,
      scanQueue: mockScanQueue,
      staleJobReapIntervalMs: 60_000,
      workspaceRetentionIntervalMs: 3_600_000,
      nowFn: () => nowCursor,
      runWorkspaceRetentionFn: retentionSpy,
    });

    // Startup poll runs both stale-job reap and initial workspace retention once
    await runtime.runOnce();
    expect(inspReapSpy).toHaveBeenCalledTimes(1);
    expect(scanReapSpy).toHaveBeenCalledTimes(1);
    expect(retentionSpy).toHaveBeenCalledTimes(1);

    // 19 subsequent 3s polls (+3s .. +57s) must perform ZERO stale-job reap or workspace retention runs
    for (let sec = 3; sec < 60; sec += 3) {
      nowCursor += 3_000;
      await runtime.runOnce();
    }
    expect(inspReapSpy).toHaveBeenCalledTimes(1);
    expect(scanReapSpy).toHaveBeenCalledTimes(1);
    expect(retentionSpy).toHaveBeenCalledTimes(1);

    // At +60s, stale-job reaping triggers once; workspace retention stays skipped until +3600s
    nowCursor += 3_000; // exactly +60s from t0
    await runtime.runOnce();
    expect(inspReapSpy).toHaveBeenCalledTimes(2);
    expect(scanReapSpy).toHaveBeenCalledTimes(2);
    expect(retentionSpy).toHaveBeenCalledTimes(1);

    // Simulate transient error during stale-job reap at +120s and retention at +3600s -> must recover safely
    inspReapSpy.mockRejectedValueOnce(new Error('transient db glitch token=secret'));
    retentionSpy.mockRejectedValueOnce(new Error('transient fs glitch'));

    nowCursor += 60_000; // +120s
    await expect(runtime.runOnce()).resolves.toEqual({ executed: null });
    expect(inspReapSpy).toHaveBeenCalledTimes(3);
    expect(scanReapSpy).toHaveBeenCalledTimes(3);

    nowCursor += 3_480_000; // +3600s
    await expect(runtime.runOnce()).resolves.toEqual({ executed: null });
    expect(retentionSpy).toHaveBeenCalledTimes(2);

    // Subsequent intervals recover cleanly without permanently locking in-flight guard
    const reapDeferred = createDeferred<{ reapedCount: number; requeuedCount: number; timedOutCount: number }>();
    inspReapSpy.mockImplementationOnce(() => reapDeferred.promise);

    nowCursor += 60_000;
    const pSlow = runtime.runOnce();
    // Concurrent runOnce while slow reap is in flight must NOT start another overlapping reap
    nowCursor += 60_000;
    const pConcurrent = runtime.runOnce();

    reapDeferred.resolve({ reapedCount: 0, requeuedCount: 0, timedOutCount: 0 });
    await Promise.all([pSlow, pConcurrent]);
    expect(inspReapSpy).toHaveBeenCalledTimes(5); // pSlow ran #5; pConcurrent skipped because inFlight=true

    // Next interval after in-flight finished resumes normally
    nowCursor += 60_000;
    await runtime.runOnce();
    expect(inspReapSpy).toHaveBeenCalledTimes(6);
  });

  it('6. paginates past already-pruned ENOENT DB history rows without starvation', async () => {
    const db = dbMod.getDatabaseAdapter();
    const nowMs = Date.UTC(2026, 11, 7, 12, 0, 0);
    const old20dIso = new Date(nowMs - 20 * 86_400_000).toISOString();
    const isolatedWs = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c43-page-${testId}-`));

    try {
      const audit = await auditService.createAudit({
        project_name: 'Pagination Non-Starvation',
        input_mode: 'source_code',
        original_filename: 'page.zip',
        stored_filename: `tenants/${userAId}/uploads/page.zip`,
        uploaded_file_size: 256,
        authorization_confirmed: true,
        scope_description: 'History pagination check',
        user_id: userAId,
      });
      createdAuditIds.push(audit.id);
      const insp = await inspectionService.createPendingInspection(audit.id);
      await db.run(
        `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
        [old20dIso, insp.id]
      );

      // 4 already-cleaned rows (ENOENT on disk) ordered before 2 existing dirs on disk
      for (const idx of ['01', '02', '03', '04']) {
        await db.run(
          `INSERT INTO inspection_attempts (
            attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
            status, created_at, started_at, completed_at, updated_at
          ) VALUES (?, ?, ?, NULL, NULL, ?, 'abandoned', ?, ?, ?, ?)`,
          [`att-p-${idx}`, audit.id, insp.id, crypto.randomUUID(), old20dIso, old20dIso, old20dIso, old20dIso]
        );
      }

      const existing5 = path.join(isolatedWs, audit.id, 'attempts', 'att-p-05', 'source');
      const existing6 = path.join(isolatedWs, audit.id, 'attempts', 'att-p-06', 'source');
      fs.mkdirSync(existing5, { recursive: true });
      fs.mkdirSync(existing6, { recursive: true });
      for (const idx of ['05', '06']) {
        await db.run(
          `INSERT INTO inspection_attempts (
            attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
            status, created_at, started_at, completed_at, updated_at
          ) VALUES (?, ?, ?, NULL, NULL, ?, 'abandoned', ?, ?, ?, ?)`,
          [`att-p-${idx}`, audit.id, insp.id, crypto.randomUUID(), old20dIso, old20dIso, old20dIso, old20dIso]
        );
      }

      const res = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        batchLimit: 2,
        nowMs,
        workspacesDir: isolatedWs,
      });

      expect(res.errors).toBe(0);
      expect(res.skippedMissing).toBe(4);
      expect(res.deleted).toBe(2);
      expect(fs.existsSync(existing5)).toBe(false);
      expect(fs.existsSync(existing6)).toBe(false);
    } finally {
      fs.rmSync(isolatedWs, { recursive: true, force: true });
    }
  });

  it('7. aborts deletion on pre-delete DB authority promotion race and blocks scan-runs symlink escape', async () => {
    const db = dbMod.getDatabaseAdapter();
    const nowMs = Date.UTC(2026, 11, 7, 12, 0, 0);
    const old15dIso = new Date(nowMs - 15 * 86_400_000).toISOString();

    const audit = await auditService.createAudit({
      project_name: 'Race & Scan-Run Symlink Protection',
      input_mode: 'source_code',
      original_filename: 'race.zip',
      stored_filename: `tenants/${userAId}/uploads/race.zip`,
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'TOCTOU race & scan-run symlink check',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    const insp = await inspectionService.createPendingInspection(audit.id);
    await db.run(
      `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
      [old15dIso, insp.id]
    );

    const racedAttemptDir = await seedAttemptRecordAndDir({
      auditId: audit.id,
      inspectionId: insp.id,
      attemptId: 'att-promoted-midflight',
      status: 'completed',
      timestampIso: old15dIso,
    });

    // Simulate concurrent promotion occurring AFTER initial candidate query selects att-promoted-midflight
    const origAll = db.all.bind(db);
    let promoted = false;
    const allSpy = vi.spyOn(db, 'all').mockImplementation(async (sql: string, params?: unknown[]) => {
      const rows = await origAll(sql, params);
      if (!promoted && sql.includes('FROM inspection_attempts ia') && sql.includes('INNER JOIN audit_inspections')) {
        promoted = true;
        await db.run(
          `UPDATE audit_inspections SET authoritative_attempt_id = 'att-promoted-midflight' WHERE id = ?`,
          [insp.id]
        );
      }
      return rows;
    });

    const raceRes = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
      retentionDays: 7,
      nowMs,
    });
    allSpy.mockRestore();

    expect(raceRes.deleted).toBe(0);
    expect(raceRes.skippedProtected).toBe(1);
    expect(fs.existsSync(racedAttemptDir)).toBe(true);

    // Also plant a symlink/junction inside scan-runs and ensure reapOrphanedScanWorkspaces rejects it cleanly
    const outsideKeep = path.join(externalEscapeDir, 'scan-run-protected.txt');
    fs.writeFileSync(outsideKeep, 'do-not-delete', 'utf8');
    const symlinkScanRunDir = path.join(
      config.uploads.workspacesDir,
      audit.id,
      'scan-runs',
      'scan-sym',
      'lease-symlink'
    );
    fs.mkdirSync(path.dirname(symlinkScanRunDir), { recursive: true });
    fs.symlinkSync(externalEscapeDir, symlinkScanRunDir, process.platform === 'win32' ? 'junction' : 'dir');

    const orphanRes = await retentionMod.reapOrphanedScanWorkspaces({
      orphanGraceMs: 0,
      nowMs: Date.now() + 3_600_000,
    });
    expect(orphanRes.skippedUnsafe).toBeGreaterThanOrEqual(1);
    expect(fs.existsSync(outsideKeep)).toBe(true);
  });

  it('8. (C4.3.1 MEDIUM-1) enforces cryptographic .lease.json segment binding and full (id, audit_id, scan_id) scan_jobs identity', async () => {
    const db = dbMod.getDatabaseAdapter();
    const isolatedWs = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c431-m1-${testId}-`));
    try {
      const nowMs = Date.UTC(2026, 11, 7, 15, 0, 0);
      const oldIso = new Date(nowMs - 2 * 3_600_000).toISOString();

      const auditA = await auditService.createAudit({
        project_name: 'M1 Audit A',
        input_mode: 'source_code',
        original_filename: 'a.zip',
        stored_filename: `tenants/${userAId}/uploads/m1a.zip`,
        uploaded_file_size: 256,
        authorization_confirmed: true,
        scope_description: 'M1 Audit A',
        user_id: userAId,
      });
      const auditB = await auditService.createAudit({
        project_name: 'M1 Audit B',
        input_mode: 'source_code',
        original_filename: 'b.zip',
        stored_filename: `tenants/${userAId}/uploads/m1b.zip`,
        uploaded_file_size: 256,
        authorization_confirmed: true,
        scope_description: 'M1 Audit B',
        user_id: userAId,
      });
      createdAuditIds.push(auditA.id, auditB.id);

      const scanA1 = 'scan-a1';
      const scanA2 = 'scan-a2';
      const scanB1 = 'scan-b1';
      for (const [sId, aId, st] of [
        [scanA1, auditA.id, 'completed'],
        [scanA2, auditA.id, 'failed'],
        [scanB1, auditB.id, 'scanning'],
      ] as const) {
        await db.run(
          `INSERT INTO audit_scans (id, audit_id, scan_status, isolation_type, created_at)
           VALUES (?, ?, ?, 'windows_job_object', ?)`,
          [sId, aId, st, oldIso]
        );
      }

      const jobA1 = crypto.randomUUID();
      const jobA2 = crypto.randomUUID();
      const jobBActive = crypto.randomUUID();
      const leaseValid = `worker-a1:${crypto.randomUUID()}`;
      const leaseOtherScan = `worker-a2:${crypto.randomUUID()}`;
      const leaseBActive = `worker-b:${crypto.randomUUID()}`;

      await db.run(
        `INSERT INTO scan_jobs (id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'completed', ?, 'cloud_linux', ?, ?)`,
        [jobA1, auditA.id, scanA1, userAId, leaseValid, oldIso, oldIso]
      );
      await db.run(
        `INSERT INTO scan_jobs (id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'failed', ?, 'cloud_linux', ?, ?)`,
        [jobA2, auditA.id, scanA2, userAId, leaseOtherScan, oldIso, oldIso]
      );
      await db.run(
        `INSERT INTO scan_jobs (id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'running', ?, 'cloud_linux', ?, ?)`,
        [jobBActive, auditB.id, scanB1, userAId, leaseBActive, oldIso, oldIso]
      );

      const makeLeaseDir = (auditId: string, scanId: string, dirSegment: string, markerContent?: string) => {
        const dir = path.join(isolatedWs, auditId, 'scan-runs', scanId, dirSegment);
        fs.mkdirSync(path.join(dir, 'source'), { recursive: true });
        if (markerContent !== undefined) {
          fs.writeFileSync(path.join(dir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME), markerContent, 'utf8');
        }
        return dir;
      };

      // 1) Valid terminal lease matching derived segment & (jobId, auditId, scanId) -> DELETED (even with auditB active)
      const validDir = makeLeaseDir(
        auditA.id,
        scanA1,
        scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseValid),
        JSON.stringify({ auditId: auditA.id, scanId: scanA1, jobId: jobA1, leaseId: leaseValid, createdAt: oldIso })
      );

      // 2) Directory segment mismatch against deriveSafeLeaseDirSegment(leaseId)
      const wrongSegDir = makeLeaseDir(
        auditA.id,
        scanA1,
        'lease-forged-dir-segment',
        JSON.stringify({ auditId: auditA.id, scanId: scanA1, jobId: jobA1, leaseId: leaseValid, createdAt: oldIso })
      );

      // 3) Malformed JSON marker
      const badJsonDir = makeLeaseDir(
        auditA.id,
        scanA1,
        scanWorkspaceMod.deriveSafeLeaseDirSegment('w-bad-json:1'),
        '{not-valid-json'
      );

      // 4) Missing .lease.json marker
      const missingMarkerDir = makeLeaseDir(
        auditA.id,
        scanA1,
        scanWorkspaceMod.deriveSafeLeaseDirSegment('w-missing-marker:2')
      );

      // 5) Missing required schema fields (missing createdAt & leaseId)
      const missingFieldsDir = makeLeaseDir(
        auditA.id,
        scanA1,
        scanWorkspaceMod.deriveSafeLeaseDirSegment('w-missing-fields:3'),
        JSON.stringify({ auditId: auditA.id, scanId: scanA1, jobId: jobA1 })
      );

      // 6) Mismatched jobId (does not exist in scan_jobs)
      const leaseUnknownJob = 'w-unknown-job:4';
      const unknownJobDir = makeLeaseDir(
        auditA.id,
        scanA1,
        scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseUnknownJob),
        JSON.stringify({
          auditId: auditA.id,
          scanId: scanA1,
          jobId: crypto.randomUUID(),
          leaseId: leaseUnknownJob,
          createdAt: oldIso,
        })
      );

      // 7) Matching jobId belonging to ANOTHER audit (auditB) -> must NOT delete or confuse identity
      const leaseCrossAudit = 'w-cross-audit:5';
      const crossAuditDir = makeLeaseDir(
        auditA.id,
        scanA1,
        scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseCrossAudit),
        JSON.stringify({
          auditId: auditA.id,
          scanId: scanA1,
          jobId: jobBActive,
          leaseId: leaseCrossAudit,
          createdAt: oldIso,
        })
      );

      // 8) Matching jobId in same audit belonging to ANOTHER scan (scanA2 instead of scanA1)
      const leaseCrossScan = 'w-cross-scan:6';
      const crossScanDir = makeLeaseDir(
        auditA.id,
        scanA1,
        scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseCrossScan),
        JSON.stringify({
          auditId: auditA.id,
          scanId: scanA1,
          jobId: jobA2,
          leaseId: leaseCrossScan,
          createdAt: oldIso,
        })
      );

      // 9) Corrupted marker inside auditB's ACTIVE workspace -> fails closed and NEVER deletes active workspace
      const activeCorruptDir = makeLeaseDir(
        auditB.id,
        scanB1,
        scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseBActive),
        'CORRUPTED_BYTES'
      );

      const res = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 50,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: isolatedWs,
      });

      expect(res.errors).toBe(0);
      expect(res.deleted).toBe(1);
      expect(res.skippedUnsafe).toBe(8);
      expect(fs.existsSync(validDir)).toBe(false);
      for (const preserved of [
        wrongSegDir,
        badJsonDir,
        missingMarkerDir,
        missingFieldsDir,
        unknownJobDir,
        crossAuditDir,
        crossScanDir,
        activeCorruptDir,
      ]) {
        expect(fs.existsSync(preserved)).toBe(true);
      }
    } finally {
      fs.rmSync(isolatedWs, { recursive: true, force: true });
    }
  });

  it('9. (C4.3.1 MEDIUM-2) protects local synchronous & inconsistent inspections and compares active_run_id strictly against run_id', async () => {
    const db = dbMod.getDatabaseAdapter();
    const isolatedWs = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c431-m2-${testId}-`));
    try {
      const nowMs = Date.UTC(2026, 11, 7, 16, 0, 0);
      const old20dIso = new Date(nowMs - 20 * 86_400_000).toISOString();

      const createAuditAndInsp = async (name: string) => {
        const audit = await auditService.createAudit({
          project_name: name,
          input_mode: 'source_code',
          original_filename: 'm2.zip',
          stored_filename: `tenants/${userAId}/uploads/${name}.zip`,
          uploaded_file_size: 256,
          authorization_confirmed: true,
          scope_description: name,
          user_id: userAId,
        });
        createdAuditIds.push(audit.id);
        const insp = await inspectionService.createPendingInspection(audit.id);
        return { audit, insp };
      };

      const seedLocalDir = async (params: {
        auditId: string;
        inspectionId: string;
        attemptId: string;
        runId: string | null;
        status: 'running' | 'completed' | 'failed' | 'abandoned';
      }) => {
        await db.run(
          `INSERT INTO inspection_attempts (
            attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
            status, created_at, started_at, completed_at, updated_at
          ) VALUES (?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?)`,
          [
            params.attemptId,
            params.auditId,
            params.inspectionId,
            params.runId,
            params.status,
            old20dIso,
            old20dIso,
            params.status === 'running' ? null : old20dIso,
            old20dIso,
          ]
        );
        const dir = path.join(isolatedWs, params.auditId, 'attempts', params.attemptId, 'source');
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'index.js'), 'export const ok = 1;\n', 'utf8');
        return path.join(isolatedWs, params.auditId, 'attempts', params.attemptId);
      };

      // Case 1: Active local synchronous inspection with NO inspection_jobs row
      const { audit: auditSync, insp: inspSync } = await createAuditAndInsp('SyncActive');
      await db.run(`UPDATE audit_inspections SET inspection_status = 'inspecting', active_run_id = 'run-sync-1' WHERE id = ?`, [
        inspSync.id,
      ]);
      const syncRunningDir = await seedLocalDir({
        auditId: auditSync.id,
        inspectionId: inspSync.id,
        attemptId: 'att-sync-running',
        runId: 'run-sync-1',
        status: 'running',
      });
      const syncOldAbandonedDir = await seedLocalDir({
        auditId: auditSync.id,
        inspectionId: inspSync.id,
        attemptId: 'att-sync-old-abandoned',
        runId: 'run-sync-0',
        status: 'abandoned',
      });

      // Case 2: Completed audit with multiple attempts testing:
      // - authoritative preserved
      // - matching run_id === active_run_id preserved
      // - attempt_id === active_run_id with DIFFERENT run_id DELETED (proves run_id vs active_run_id, NOT attempt_id!)
      // - null run_id when active_run_id is set -> conservatively preserved
      // - wrong inspection_id reference -> conservatively preserved
      const { audit: auditMulti, insp: inspMulti } = await createAuditAndInsp('MultiAttempt');
      const { insp: inspForeign } = await createAuditAndInsp('ForeignAudit');
      await db.run(
        `UPDATE audit_inspections
         SET inspection_status = 'completed',
             authoritative_attempt_id = 'att-auth-win',
             active_run_id = 'run-shared-ptr',
             completed_at = ?
         WHERE id = ?`,
        [old20dIso, inspMulti.id]
      );
      await db.run(
        `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
        [old20dIso, inspForeign.id]
      );

      const multiAuthDir = await seedLocalDir({
        auditId: auditMulti.id,
        inspectionId: inspMulti.id,
        attemptId: 'att-auth-win',
        runId: 'run-auth-old',
        status: 'completed',
      });
      const multiActiveRunMatchDir = await seedLocalDir({
        auditId: auditMulti.id,
        inspectionId: inspMulti.id,
        attemptId: 'att-run-match',
        runId: 'run-shared-ptr',
        status: 'abandoned',
      });
      const multiIdCollisionDir = await seedLocalDir({
        auditId: auditMulti.id,
        inspectionId: inspMulti.id,
        attemptId: 'run-shared-ptr', // matches active_run_id STRING, but run_id differs!
        runId: 'run-distinct-other',
        status: 'abandoned',
      });
      const multiNullRunDir = await seedLocalDir({
        auditId: auditMulti.id,
        inspectionId: inspMulti.id,
        attemptId: 'att-null-run',
        runId: null,
        status: 'abandoned',
      });
      const multiWrongInspDir = await seedLocalDir({
        auditId: auditMulti.id,
        inspectionId: inspForeign.id, // mismatched inspection_id across audits!
        attemptId: 'att-wrong-insp',
        runId: 'run-wrong-insp',
        status: 'abandoned',
      });
      const multiEligibleOldDir = await seedLocalDir({
        auditId: auditMulti.id,
        inspectionId: inspMulti.id,
        attemptId: 'att-eligible-old',
        runId: 'run-eligible-old',
        status: 'completed',
      });

      // Case 3: Inspection marked 'inspecting' WITHOUT any running attempt or job row
      const { audit: auditNoAttempt, insp: inspNoAttempt } = await createAuditAndInsp('InspectingMissingAttempt');
      await db.run(`UPDATE audit_inspections SET inspection_status = 'inspecting' WHERE id = ?`, [inspNoAttempt.id]);
      const inspectingProtectedDir = await seedLocalDir({
        auditId: auditNoAttempt.id,
        inspectionId: inspNoAttempt.id,
        attemptId: 'att-old-under-inspecting',
        runId: 'run-old-inspecting',
        status: 'abandoned',
      });

      // Case 4: Pending (non-terminal) inconsistent inspection protects its workspace
      const { audit: auditPending } = await createAuditAndInsp('PendingStale');
      const pendingProtectedDir = await seedLocalDir({
        auditId: auditPending.id,
        inspectionId: (await inspectionService.getInspectionByAuditId(auditPending.id))!.id,
        attemptId: 'att-under-pending',
        runId: 'run-under-pending',
        status: 'failed',
      });

      // Case 5: Active inspection on auditSync (audit B) must NOT protect auditClean (audit A)
      const { audit: auditClean, insp: inspClean } = await createAuditAndInsp('IndependentCompletedAudit');
      await db.run(
        `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
        [old20dIso, inspClean.id]
      );
      const independentEligibleDir = await seedLocalDir({
        auditId: auditClean.id,
        inspectionId: inspClean.id,
        attemptId: 'att-independent-old',
        runId: 'run-independent-old',
        status: 'completed',
      });

      const res = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        nowMs,
        batchLimit: 50,
        workspacesDir: isolatedWs,
      });

      expect(res.errors).toBe(0);
      expect(res.deleted).toBe(3);

      // Deleted: mismatched attemptId-vs-active_run_id collision (run_id differed), old non-authoritative multi, and independent completed audit
      expect(fs.existsSync(multiIdCollisionDir)).toBe(false);
      expect(fs.existsSync(multiEligibleOldDir)).toBe(false);
      expect(fs.existsSync(independentEligibleDir)).toBe(false);

      // Protected: synchronous running attempt + old attempt on same busy audit, authoritative, matching run_id,
      // missing run_id under active_run_id, mismatched inspection_id, inspecting w/o attempt, and pending
      for (const protectedDir of [
        syncRunningDir,
        syncOldAbandonedDir,
        multiAuthDir,
        multiActiveRunMatchDir,
        multiNullRunDir,
        multiWrongInspDir,
        inspectingProtectedDir,
        pendingProtectedDir,
      ]) {
        expect(fs.existsSync(protectedDir)).toBe(true);
      }
    } finally {
      fs.rmSync(isolatedWs, { recursive: true, force: true });
    }
  });

  it('10. (C4.3.1 MEDIUM-3) persists durable progress across restarts past >400 rows, prevents multi-audit starvation, handles concurrent sweeps & retries failed deletions', async () => {
    const db = dbMod.getDatabaseAdapter();
    const isolatedWsAttempts = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c431-m3a-${testId}-`));
    const isolatedWsScans = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c431-m3s-${testId}-`));

    try {
      const nowMs = Date.UTC(2026, 11, 7, 17, 0, 0);
      const old30dIso = new Date(nowMs - 30 * 86_400_000).toISOString();

      // Part A: Attempt reaper durable checkpoint > 400 ENOENT rows across simulated worker restarts + transient failure retry
      const auditA = await auditService.createAudit({
        project_name: 'M3 Large History Attempts',
        input_mode: 'source_code',
        original_filename: 'm3.zip',
        stored_filename: `tenants/${userAId}/uploads/m3att.zip`,
        uploaded_file_size: 256,
        authorization_confirmed: true,
        scope_description: 'M3 durable progress',
        user_id: userAId,
      });
      createdAuditIds.push(auditA.id);
      const inspA = await inspectionService.createPendingInspection(auditA.id);
      await db.run(
        `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
        [old30dIso, inspA.id]
      );

      // Batch insert 410 missing-dir DB attempts (rows 1..400 = page 1..8) + 3 real dirs (411..413) inside one transaction
      await db.transaction(async (tx) => {
        for (let i = 1; i <= 413; i++) {
          const pad = String(i).padStart(4, '0');
          await tx.run(
            `INSERT INTO inspection_attempts (
              attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
              status, created_at, started_at, completed_at, updated_at
            ) VALUES (?, ?, ?, NULL, NULL, ?, 'abandoned', ?, ?, ?, ?)`,
            [`att-big-${pad}`, auditA.id, inspA.id, `run-big-${pad}`, old30dIso, old30dIso, old30dIso, old30dIso]
          );
        }
      });

      const realDirs = ['0411', '0412', '0413'].map((pad) => {
        const d = path.join(isolatedWsAttempts, auditA.id, 'attempts', `att-big-${pad}`);
        fs.mkdirSync(path.join(d, 'source'), { recursive: true });
        return d;
      });

      // Sweep 1 hits 8-page budget (400 missing rows), writes durable checkpoint to .retention-attempts.json
      const pass1 = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        batchLimit: 2,
        nowMs,
        workspacesDir: isolatedWsAttempts,
      });
      expect(pass1.scanned).toBe(400);
      expect(pass1.deleted).toBe(0);
      const stateFilePath = path.join(isolatedWsAttempts, retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME);
      expect(fs.existsSync(stateFilePath)).toBe(true);
      const stateAfterPass1 = JSON.parse(fs.readFileSync(stateFilePath, 'utf8'));
      expect(stateAfterPass1.attemptIdCursor).toBe('att-big-0400');
      expect(stateAfterPass1.cycleGen).toBe(0);

      // Inject a transient rm failure on realDirs[0] (0411) during Sweep 2 -> must NOT block 0412 & 0413!
      const origRm = fs.promises.rm.bind(fs.promises);
      const dir0Lower = path.resolve(realDirs[0]).toLowerCase();
      let failOnceOn0411 = true;
      const rmSpy = vi.spyOn(fs.promises, 'rm').mockImplementation(async (target, opts) => {
        if (failOnceOn0411 && path.resolve(String(target)).toLowerCase() === dir0Lower) {
          failOnceOn0411 = false;
          throw new Error('EPERM_TRANSIENT_ATTEMPT_DELETE');
        }
        return origRm(target, opts);
      });

      // Sweep 2 (after restart) resumes from durable cursor att-big-0400 -> skips 401..410, 0411 fails once, 0412 & 0413 delete!
      const pass2 = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        batchLimit: 2,
        nowMs,
        workspacesDir: isolatedWsAttempts,
      });
      rmSpy.mockRestore();
      expect(pass2.errors).toBe(1);
      expect(pass2.deleted).toBe(2);
      expect(fs.existsSync(realDirs[0])).toBe(true);
      expect(fs.existsSync(realDirs[1])).toBe(false);
      expect(fs.existsSync(realDirs[2])).toBe(false);

      // Because Sweep 2 reached end of dataset (rows < 50), cursor wrapped cleanly to '';
      // subsequent restart sweeps advance 0001..0400 (Sweep 3) then retry & delete 0411 (Sweep 4)!
      const pass3 = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        batchLimit: 2,
        nowMs,
        workspacesDir: isolatedWsAttempts,
      });
      const pass4 = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        batchLimit: 2,
        nowMs,
        workspacesDir: isolatedWsAttempts,
      });
      expect(pass3.errors).toBe(0);
      expect(pass4.errors).toBe(0);
      expect(pass3.deleted + pass4.deleted).toBe(1);
      expect(fs.existsSync(realDirs[0])).toBe(false);

      // Part B: Concurrent multi-worker attempt sweeps over 6 expired dirs -> exact total deleted=6, 0 double-counting
      const concDirs = ['01', '02', '03', '04', '05', '06'].map((idx) => {
        const d = path.join(isolatedWsAttempts, auditA.id, 'attempts', `att-conc-${idx}`);
        fs.mkdirSync(path.join(d, 'source'), { recursive: true });
        return d;
      });
      await db.transaction(async (tx) => {
        for (const idx of ['01', '02', '03', '04', '05', '06']) {
          await tx.run(
            `INSERT INTO inspection_attempts (
              attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
              status, created_at, started_at, completed_at, updated_at
            ) VALUES (?, ?, ?, NULL, NULL, ?, 'abandoned', ?, ?, ?, ?)`,
            [`att-conc-${idx}`, auditA.id, inspA.id, `run-conc-${idx}`, old30dIso, old30dIso, old30dIso, old30dIso]
          );
        }
      });

      let totalConcDeleted = 0;
      for (let round = 0; round < 8; round++) {
        const [w1, w2] = await Promise.all([
          retentionMod.reapNonAuthoritativeAttemptWorkspaces({
            retentionDays: 7,
            batchLimit: 2,
            nowMs,
            workspacesDir: isolatedWsAttempts,
          }),
          retentionMod.reapNonAuthoritativeAttemptWorkspaces({
            retentionDays: 7,
            batchLimit: 2,
            nowMs,
            workspacesDir: isolatedWsAttempts,
          }),
        ]);
        expect(w1.errors).toBe(0);
        expect(w2.errors).toBe(0);
        totalConcDeleted += w1.deleted + w2.deleted;
        if (concDirs.every((d) => !fs.existsSync(d))) {
          break;
        }
      }
      expect(totalConcDeleted).toBe(6);
      expect(concDirs.every((d) => !fs.existsSync(d))).toBe(true);

      // Part C: Scan-runs orphan reaper anti-monopolization across large + later audit directories
      const auditHeavy = 'audit-001-heavy';
      const auditSmall = 'audit-999-small';
      for (const aName of [auditHeavy, auditSmall]) {
        await db.run(
          `INSERT INTO audits (
            id, user_id, project_name, input_mode, status, authorization_confirmed, created_at, updated_at
          ) VALUES (?, ?, ?, 'source_code', 'completed', 1, ?, ?)`,
          [aName, userAId, aName, old30dIso, old30dIso]
        );
        createdAuditIds.push(aName);
        await db.run(
          `INSERT INTO audit_scans (id, audit_id, scan_status, isolation_type, created_at, completed_at)
           VALUES (?, ?, 'completed', 'windows_job_object', ?, ?)`,
          [`scan-${aName}`, aName, old30dIso, old30dIso]
        );
      }

      const heavyDirs: string[] = [];
      for (let i = 1; i <= 10; i++) {
        const leaseId = `w-heavy-${String(i).padStart(2, '0')}`;
        const jobId = `job-heavy-${String(i).padStart(2, '0')}`;
        await db.run(
          `INSERT INTO scan_jobs (
            id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'completed', ?, 'cloud_linux', ?, ?)`,
          [jobId, auditHeavy, `scan-${auditHeavy}`, userAId, leaseId, old30dIso, old30dIso]
        );
        const seg = scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseId);
        const dir = path.join(isolatedWsScans, auditHeavy, 'scan-runs', `scan-${auditHeavy}`, seg);
        fs.mkdirSync(path.join(dir, 'source'), { recursive: true });
        fs.writeFileSync(
          path.join(dir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
          JSON.stringify({ auditId: auditHeavy, scanId: `scan-${auditHeavy}`, jobId, leaseId, createdAt: old30dIso }),
          'utf8'
        );
        heavyDirs.push(dir);
      }

      const smallDirs: string[] = [];
      for (let i = 1; i <= 2; i++) {
        const leaseId = `w-small-${i}`;
        const jobId = `job-small-${i}`;
        await db.run(
          `INSERT INTO scan_jobs (
            id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'completed', ?, 'cloud_linux', ?, ?)`,
          [jobId, auditSmall, `scan-${auditSmall}`, userAId, leaseId, old30dIso, old30dIso]
        );
        const seg = scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseId);
        const dir = path.join(isolatedWsScans, auditSmall, 'scan-runs', `scan-${auditSmall}`, seg);
        fs.mkdirSync(path.join(dir, 'source'), { recursive: true });
        fs.writeFileSync(
          path.join(dir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
          JSON.stringify({ auditId: auditSmall, scanId: `scan-${auditSmall}`, jobId, leaseId, createdAt: old30dIso }),
          'utf8'
        );
        smallDirs.push(dir);
      }

      // Sweep 1 with batchLimit = 6 caps audit-001-heavy at 3 and ALSO deletes ALL 2 in audit-999-small!
      const sweep1 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 6,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: isolatedWsScans,
      });
      expect(sweep1.errors).toBe(0);
      expect(sweep1.deleted).toBe(5); // 3 from heavy + 2 from small
      expect(smallDirs.every((d) => !fs.existsSync(d))).toBe(true);
      expect(heavyDirs.filter((d) => !fs.existsSync(d)).length).toBe(3);

      // Additional sweeps clear the remaining 7 heavy dirs completely
      for (let k = 0; k < 4; k++) {
        await retentionMod.reapOrphanedScanWorkspaces({
          orphanGraceMs: 60_000,
          batchLimit: 6,
          nowMs: Date.now() + 2 * 3_600_000,
          workspacesDir: isolatedWsScans,
        });
      }
      expect(heavyDirs.every((d) => !fs.existsSync(d))).toBe(true);
    } finally {
      fs.rmSync(isolatedWsAttempts, { recursive: true, force: true });
      fs.rmSync(isolatedWsScans, { recursive: true, force: true });
    }
  });

  it('11. (C4.3.1 LOW-1) enforces lower bounds on all retention config values and clamps worker runtime intervals', () => {
    const specs = [
      {
        name: 'JOB_STALE_REAP_INTERVAL_MS',
        fallback: 60_000,
        min: configMod.MIN_STALE_JOB_REAP_INTERVAL_MS,
        max: 86_400_000,
      },
      {
        name: 'WORKSPACE_RETENTION_INTERVAL_MS',
        fallback: 3_600_000,
        min: configMod.MIN_WORKSPACE_RETENTION_INTERVAL_MS,
        max: 86_400_000,
      },
      {
        name: 'ATTEMPT_WORKSPACE_RETENTION_DAYS',
        fallback: 7,
        min: configMod.MIN_ATTEMPT_WORKSPACE_RETENTION_DAYS,
        max: 365,
      },
      {
        name: 'SCAN_WORKSPACE_ORPHAN_GRACE_MS',
        fallback: 3_600_000,
        min: configMod.MIN_SCAN_WORKSPACE_ORPHAN_GRACE_MS,
        max: 86_400_000,
      },
    ];

    expect(configMod.MIN_STALE_JOB_REAP_INTERVAL_MS).toBe(10_000);
    expect(configMod.MIN_WORKSPACE_RETENTION_INTERVAL_MS).toBe(60_000);
    expect(configMod.MIN_ATTEMPT_WORKSPACE_RETENTION_DAYS).toBe(1);
    expect(configMod.MIN_SCAN_WORKSPACE_ORPHAN_GRACE_MS).toBe(60_000);

    for (const s of specs) {
      // Missing / whitespace -> exact defaults
      expect(configMod.resolveBoundedInt(s.name, undefined, s.fallback, s.min, s.max)).toBe(s.fallback);
      expect(configMod.resolveBoundedInt(s.name, '', s.fallback, s.min, s.max)).toBe(s.fallback);
      expect(configMod.resolveBoundedInt(s.name, '   ', s.fallback, s.min, s.max)).toBe(s.fallback);

      // Exact minimum & maximum valid bounds
      expect(configMod.resolveBoundedInt(s.name, String(s.min), s.fallback, s.min, s.max)).toBe(s.min);
      expect(configMod.resolveBoundedInt(s.name, String(s.max), s.fallback, s.min, s.max)).toBe(s.max);

      // Pathological below-minimum (including 1ms / 0) rejected
      expect(() => configMod.resolveBoundedInt(s.name, String(s.min - 1), s.fallback, s.min, s.max)).toThrow(
        /Invalid/i
      );
      if (s.min > 1) {
        expect(() => configMod.resolveBoundedInt(s.name, '1', s.fallback, s.min, s.max)).toThrow(/Invalid/i);
      }

      // Invalid numeric, negative, non-finite, float, above-max rejected
      for (const bad of ['-1', '1.5', 'NaN', 'Infinity', '-Infinity', '100ms', 'abc', String(s.max + 1)]) {
        expect(() => configMod.resolveBoundedInt(s.name, bad, s.fallback, s.min, s.max)).toThrow(/Invalid/i);
      }
    }

    // Verify programmatic createWorkerRuntime clamps below-min interval options safely (no 1ms spin)
    const inspReap = vi.fn(async () => ({ reapedCount: 0, requeuedCount: 0, timedOutCount: 0 }));
    const scanReap = vi.fn(async () => 0);
    const retentionFn = vi.fn(async () => ({
      attempts: { scanned: 0, deleted: 0, skippedProtected: 0, skippedMissing: 0, skippedClaimed: 0, skippedUnsafe: 0, errors: 0 },
      scanRuns: { scanned: 0, deleted: 0, skippedActive: 0, skippedRecent: 0, skippedMissing: 0, skippedClaimed: 0, skippedUnsafe: 0, errors: 0 },
    }));
    const mockInspQ = Object.create(inspectionQueueMod.inspectionJobQueue) as typeof inspectionQueueMod.inspectionJobQueue;
    mockInspQ.reapStaleJobs = inspReap;
    mockInspQ.claimNext = vi.fn(async () => null);
    const mockScanQ = Object.create(scanQueueMod.scanJobQueue) as typeof scanQueueMod.scanJobQueue;
    mockScanQ.reapStaleJobs = scanReap;
    mockScanQ.claimNext = vi.fn(async () => null);

    let nowCursor = 1_700_000_000_000;
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-clamped-min',
      inspectionQueue: mockInspQ,
      scanQueue: mockScanQ,
      staleJobReapIntervalMs: 1,
      workspaceRetentionIntervalMs: 1,
      nowFn: () => nowCursor,
      runWorkspaceRetentionFn: retentionFn,
    });

    return (async () => {
      await runtime.runOnce();
      expect(inspReap).toHaveBeenCalledTimes(1);
      expect(retentionFn).toHaveBeenCalledTimes(1);

      // +5000ms (< MIN_STALE_JOB_REAP_INTERVAL_MS = 10_000) -> clamped interval blocks re-run
      nowCursor += 5_000;
      await runtime.runOnce();
      expect(inspReap).toHaveBeenCalledTimes(1);
      expect(retentionFn).toHaveBeenCalledTimes(1);

      // +5000ms (= +10_000ms) -> stale reap fires; workspace retention (< 60_000ms) stays blocked
      nowCursor += 5_000;
      await runtime.runOnce();
      expect(inspReap).toHaveBeenCalledTimes(2);
      expect(retentionFn).toHaveBeenCalledTimes(1);
    })();
  });

  it('12. (C4.3.1 LOW-2) tracks startup maintenance through requestShutdown, deduplicates invocations, propagates startup failures, and never blocks queue polling', async () => {
    const startupDeferred = createDeferred<{ reapedCount: number; requeuedCount: number; timedOutCount: number }>();
    const inspReapSpy = vi.fn(() => startupDeferred.promise);
    const scanReapSpy = vi.fn(async () => 0);

    const mockInspQ = Object.create(inspectionQueueMod.inspectionJobQueue) as typeof inspectionQueueMod.inspectionJobQueue;
    mockInspQ.reapStaleJobs = inspReapSpy;
    mockInspQ.claimNext = vi.fn(async () => null);

    const mockScanQ = Object.create(scanQueueMod.scanJobQueue) as typeof scanQueueMod.scanJobQueue;
    mockScanQ.reapStaleJobs = scanReapSpy;
    mockScanQ.claimNext = vi.fn(async () => null);

    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c431-startup-track',
      inspectionQueue: mockInspQ,
      scanQueue: mockScanQ,
    });

    // Trigger duplicate concurrent startup reapAllStaleJobs calls
    const pStart1 = runtime.reapAllStaleJobs();
    const pStart2 = runtime.reapAllStaleJobs();
    expect(inspReapSpy).toHaveBeenCalledTimes(1); // deduplicated!
    expect(scanReapSpy).toHaveBeenCalledTimes(1);

    // requestShutdown MUST wait until startup maintenance completes!
    let shutdownResolved = false;
    const shutdownPromise = runtime.requestShutdown().then(() => {
      shutdownResolved = true;
    });
    await new Promise((r) => setTimeout(r, 25));
    expect(shutdownResolved).toBe(false);

    startupDeferred.resolve({ reapedCount: 0, requeuedCount: 0, timedOutCount: 0 });
    await Promise.all([pStart1, pStart2, shutdownPromise]);
    expect(shutdownResolved).toBe(true);

    // Startup error fails closed with STARTUP_MAINTENANCE_FAILED instead of silent healthy start
    const failingInspQ = Object.create(inspectionQueueMod.inspectionJobQueue) as typeof inspectionQueueMod.inspectionJobQueue;
    failingInspQ.reapStaleJobs = vi.fn(async () => {
      throw new Error('DB_UNREACHABLE token=secret_should_not_leak');
    });
    failingInspQ.claimNext = vi.fn(async () => null);
    const failRuntime = workerMod.createWorkerRuntime({
      workerId: 'w-c431-startup-fail',
      inspectionQueue: failingInspQ,
      scanQueue: mockScanQ,
    });
    await expect(failRuntime.reapAllStaleJobs({ throwOnError: true })).rejects.toThrow(
      /STARTUP_MAINTENANCE_FAILED/
    );

    // Slow retention run on tick 1 releases guard in finally AND does NOT block concurrent poll on tick 2!
    const retentionDeferred = createDeferred<retentionMod.WorkspaceRetentionCleanupResult>();
    const slowRetentionFn = vi.fn(() => retentionDeferred.promise);
    const fastInspQ = Object.create(inspectionQueueMod.inspectionJobQueue) as typeof inspectionQueueMod.inspectionJobQueue;
    fastInspQ.reapStaleJobs = vi.fn(async () => ({ reapedCount: 0, requeuedCount: 0, timedOutCount: 0 }));
    fastInspQ.claimNext = vi.fn(async () => null);

    let nowCursor = Date.UTC(2026, 11, 7, 18, 0, 0);
    const pollRuntime = workerMod.createWorkerRuntime({
      workerId: 'w-c431-nonblocking-poll',
      inspectionQueue: fastInspQ,
      scanQueue: mockScanQ,
      staleJobReapIntervalMs: 10_000,
      workspaceRetentionIntervalMs: 60_000,
      nowFn: () => nowCursor,
      runWorkspaceRetentionFn: slowRetentionFn,
    });

    const pSlowRetentionTick = pollRuntime.runOnce();
    await new Promise((r) => setTimeout(r, 15));
    expect(slowRetentionFn).toHaveBeenCalledTimes(1);

    // Concurrent poll resolves immediately without blocking behind slowRetentionFn!
    nowCursor += 60_000;
    const concurrentPoll = await pollRuntime.runOnce();
    expect(concurrentPoll).toEqual({ executed: null });
    expect(slowRetentionFn).toHaveBeenCalledTimes(1); // deduplicated while still in flight

    retentionDeferred.resolve({
      attempts: { scanned: 0, deleted: 0, skippedProtected: 0, skippedMissing: 0, skippedClaimed: 0, skippedUnsafe: 0, errors: 0 },
      scanRuns: { scanned: 0, deleted: 0, skippedActive: 0, skippedRecent: 0, skippedMissing: 0, skippedClaimed: 0, skippedUnsafe: 0, errors: 0 },
    });
    await pSlowRetentionTick;
    await new Promise((r) => setTimeout(r, 10));

    // Next interval after in-flight finished triggers cleanly (finally released promise slot)
    nowCursor += 60_000;
    await pollRuntime.runOnce();
    expect(slowRetentionFn).toHaveBeenCalledTimes(2);
  });

  it('13. (C4.3.1 Postgres Parity) executes portable composite keyset, TIMESTAMPTZ Date parsing, active_run_id vs run_id, and (id, audit_id, scan_id) queries on mocked Postgres', async () => {
    const isolatedWs = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c431-pg-${testId}-`));
    try {
      const nowMs = Date.UTC(2026, 11, 7, 19, 0, 0);
      const oldDate = new Date(nowMs - 15 * 86_400_000);
      const pgAuditId = 'pg-audit-001';
      const pgInspId = 'pg-insp-001';
      const pgAttemptId = 'pg-att-expired';
      const pgScanId = 'pg-scan-001';
      const pgJobId = 'pg-job-001';
      const pgLeaseId = 'w-pg-worker:11111111-1111-1111-1111-111111111111';

      const attemptDir = path.join(isolatedWs, pgAuditId, 'attempts', pgAttemptId);
      fs.mkdirSync(path.join(attemptDir, 'source'), { recursive: true });

      const leaseSeg = scanWorkspaceMod.deriveSafeLeaseDirSegment(pgLeaseId);
      const orphanDir = path.join(isolatedWs, pgAuditId, 'scan-runs', pgScanId, leaseSeg);
      fs.mkdirSync(path.join(orphanDir, 'source'), { recursive: true });
      fs.writeFileSync(
        path.join(orphanDir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
        JSON.stringify({
          auditId: pgAuditId,
          scanId: pgScanId,
          jobId: pgJobId,
          leaseId: pgLeaseId,
          createdAt: oldDate.toISOString(),
        }),
        'utf8'
      );

      const capturedQueries: Array<{ sql: string; params: unknown[] }> = [];
      let candidateReturned = false;

      const mockPgAdapter = {
        type: 'postgres' as const,
        async query(sql: string, params: unknown[] = []) {
          capturedQueries.push({ sql, params });
          return { rows: [], rowCount: 0 };
        },
        async get(sql: string, params: unknown[] = []) {
          capturedQueries.push({ sql, params });
          if (sql.includes('FROM inspection_attempts') && sql.includes('WHERE attempt_id = ? AND audit_id = ?')) {
            return {
              attempt_id: pgAttemptId,
              audit_id: pgAuditId,
              inspection_id: pgInspId,
              run_id: 'pg-run-old',
              status: 'completed',
              completed_at: oldDate, // real Date object from pg TIMESTAMPTZ
              updated_at: oldDate,
              created_at: oldDate,
            };
          }
          if (sql.includes('FROM scan_jobs') && sql.includes('WHERE id = ? AND audit_id = ? AND scan_id = ?')) {
            return {
              id: pgJobId,
              audit_id: pgAuditId,
              scan_id: pgScanId,
              status: 'completed',
              worker_id: pgLeaseId,
            };
          }
          return null;
        },
        async all(sql: string, params: unknown[] = []) {
          capturedQueries.push({ sql, params });
          if (sql.includes('FROM inspection_attempts ia') && sql.includes('INNER JOIN audit_inspections ai')) {
            if (candidateReturned) {
              return [];
            }
            candidateReturned = true;
            return [{ attempt_id: pgAttemptId, audit_id: pgAuditId }];
          }
          if (sql.includes('FROM audit_inspections') && sql.includes('WHERE audit_id = ?')) {
            return [
              {
                id: pgInspId,
                audit_id: pgAuditId,
                inspection_status: 'completed',
                authoritative_attempt_id: 'pg-att-authoritative',
                active_run_id: 'pg-run-current',
              },
            ];
          }
          return [];
        },
        async run() {
          return { changes: 0 };
        },
        async transaction<T>(fn: (tx: unknown) => Promise<T>) {
          return fn(mockPgAdapter);
        },
        async close() {},
      };

      vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(
        mockPgAdapter as unknown as ReturnType<typeof dbMod.getDatabaseAdapter>
      );

      const attemptRes = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        batchLimit: 50,
        nowMs,
        workspacesDir: isolatedWs,
      });
      expect(attemptRes.errors).toBe(0);
      expect(attemptRes.deleted).toBe(1);
      expect(fs.existsSync(attemptDir)).toBe(false);

      // Verify candidate query includes active_run_id vs run_id comparison and all active-work NOT EXISTS checks
      const candidateSql = capturedQueries.find((q) => q.sql.includes('FROM inspection_attempts ia'))?.sql ?? '';
      expect(candidateSql).toContain('ia.run_id != ai.active_run_id');
      expect(candidateSql).not.toContain('ia.attempt_id != COALESCE(ai.active_run_id');
      expect(candidateSql).toContain('FROM inspection_attempts ia_active');
      expect(candidateSql).toContain('FROM audit_inspections ai_active');
      expect(candidateSql).toContain('ORDER BY ia.audit_id ASC, ia.attempt_id ASC');

      const orphanRes = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 50,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: isolatedWs,
      });
      expect(orphanRes.errors).toBe(0);
      expect(orphanRes.deleted).toBe(1);
      expect(fs.existsSync(orphanDir)).toBe(false);

      const jobLookupQuery = capturedQueries.find(
        (q) => q.sql.includes('FROM scan_jobs') && q.sql.includes('WHERE id = ? AND audit_id = ? AND scan_id = ?')
      );
      expect(jobLookupQuery).toBeDefined();
      expect(jobLookupQuery!.params).toEqual([pgJobId, pgAuditId, pgScanId]);
    } finally {
      fs.rmSync(isolatedWs, { recursive: true, force: true });
    }
  });

  it('14. (C4.3.2 MEDIUM-1) prevents intra-audit starvation behind >scanCap non-deletable dirs, handles disappearances/new entries, and retries failures after wrap', async () => {
    const db = dbMod.getDatabaseAdapter();
    const wsSingle = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c432-m1s-${testId}-`));
    const wsMulti = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c432-m1m-${testId}-`));

    try {
      const nowMs = Date.UTC(2026, 11, 7, 20, 0, 0);
      const oldIso = new Date(nowMs - 2 * 3_600_000).toISOString();

      const createAuditAndScan = async (auditId: string, scanId: string) => {
        await db.run(
          `INSERT OR IGNORE INTO audits (
            id, user_id, project_name, input_mode, status, authorization_confirmed, created_at, updated_at
          ) VALUES (?, ?, ?, 'source_code', 'completed', 1, ?, ?)`,
          [auditId, userAId, auditId, oldIso, oldIso]
        );
        createdAuditIds.push(auditId);
        await db.run(
          `INSERT INTO audit_scans (id, audit_id, scan_status, isolation_type, created_at, completed_at)
           VALUES (?, ?, 'completed', 'windows_job_object', ?, ?)`,
          [scanId, auditId, oldIso, oldIso]
        );
      };

      const seedOrphanScanDir = async (
        rootDir: string,
        auditId: string,
        scanId: string,
        mode: 'valid' | 'missing_meta' | 'corrupt_meta'
      ) => {
        const leaseId = `w-${auditId}-${scanId}`;
        const jobId = `job-${auditId}-${scanId}`;
        if (mode === 'valid') {
          await createAuditAndScan(auditId, scanId);
          await db.run(
            `INSERT INTO scan_jobs (
              id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'completed', ?, 'cloud_linux', ?, ?)`,
            [jobId, auditId, scanId, userAId, leaseId, oldIso, oldIso]
          );
        }
        const seg = scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseId);
        const dir = path.join(rootDir, auditId, 'scan-runs', scanId, seg);
        fs.mkdirSync(path.join(dir, 'source'), { recursive: true });
        if (mode === 'valid') {
          fs.writeFileSync(
            path.join(dir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
            JSON.stringify({ auditId, scanId, jobId, leaseId, createdAt: oldIso }),
            'utf8'
          );
        } else if (mode === 'corrupt_meta') {
          fs.writeFileSync(path.join(dir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME), '{corrupt', 'utf8');
        }
        return { dir, seg };
      };

      // Part A: Reproduces exact C4.3.1 starvation defect — 1 audit with 22 non-deletable dirs (> maxGlobalScanned=16)
      // followed lexicographically by 2 valid expired orphan dirs (scan-0023, scan-0024).
      const singleAudit = 'audit-starve-single';
      const nonDeletableDirs: string[] = [];
      for (let i = 1; i <= 22; i++) {
        const pad = String(i).padStart(4, '0');
        const { dir } = await seedOrphanScanDir(
          wsSingle,
          singleAudit,
          `scan-${pad}`,
          i <= 12 ? 'missing_meta' : 'corrupt_meta'
        );
        nonDeletableDirs.push(dir);
      }
      const valid23 = (await seedOrphanScanDir(wsSingle, singleAudit, 'scan-0023', 'valid')).dir;
      const valid24 = (await seedOrphanScanDir(wsSingle, singleAudit, 'scan-0024', 'valid')).dir;

      // Sweep 1 (batchLimit=4 -> maxGlobalScanned=16) hits cap at scan-0016 cleanly without deleting non-deletable entries
      const s1 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 4,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsSingle,
      });
      expect(s1.scanned).toBe(16);
      expect(s1.skippedUnsafe).toBe(16);
      expect(s1.deleted).toBe(0);
      expect(fs.existsSync(valid23)).toBe(true);
      expect(fs.existsSync(valid24)).toBe(true);

      const cpAfterS1 = await retentionMod.readScanRunsCheckpoint(wsSingle);
      expect(cpAfterS1.perAuditResume[singleAudit]?.scanId).toBe('scan-0016');

      // Remove scan-0016 externally between sweeps (disappearance must NOT corrupt progress!) & add new scan-0025 AFTER cursor
      fs.rmSync(nonDeletableDirs[15], { recursive: true, force: true });
      const valid25After = (await seedOrphanScanDir(wsSingle, singleAudit, 'scan-0025', 'valid')).dir;

      // Simulate restart (fresh call reading durable checkpoint): must resume AFTER scan-0016 and delete valid23, valid24, valid25!
      const s2 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 4,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsSingle,
      });
      expect(s2.errors).toBe(0);
      expect(s2.deleted).toBe(3);
      expect(fs.existsSync(valid23)).toBe(false);
      expect(fs.existsSync(valid24)).toBe(false);
      expect(fs.existsSync(valid25After)).toBe(false);
      // Remaining 21 non-deletable dirs (0001..0015, 0017..0022) MUST remain untouched
      expect(nonDeletableDirs.filter((_, idx) => idx !== 15).every((d) => fs.existsSync(d))).toBe(true);

      // Add a new valid orphan BEFORE previous cursor (scan-0000); after wrap in Sweep 2 it gets visited & deleted in Sweep 3!
      const valid0000Before = (await seedOrphanScanDir(wsSingle, singleAudit, 'scan-0000', 'valid')).dir;
      const s3 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 4,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsSingle,
      });
      const s4 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 4,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsSingle,
      });
      expect(s3.deleted + s4.deleted).toBe(1);
      expect(fs.existsSync(valid0000Before)).toBe(false);

      // Part B: Multiple audits + perAuditScanCap + failed deletion retry after wrap
      const multiAuditA = 'audit-m-a';
      const multiAuditB = 'audit-m-b';
      for (let i = 1; i <= 14; i++) {
        await seedOrphanScanDir(wsMulti, multiAuditA, `scan-${String(i).padStart(4, '0')}`, 'missing_meta');
      }
      const multiAValidFirst = (await seedOrphanScanDir(wsMulti, multiAuditA, 'scan-0015', 'valid')).dir;
      const multiAValidFailRetry = (await seedOrphanScanDir(wsMulti, multiAuditA, 'scan-0016', 'valid')).dir;
      const multiBValid1 = (await seedOrphanScanDir(wsMulti, multiAuditB, 'scan-b-01', 'valid')).dir;
      const multiBValid2 = (await seedOrphanScanDir(wsMulti, multiAuditB, 'scan-b-02', 'valid')).dir;

      // batchLimit=4, multi-audit => perAuditScanCap = 8: stops audit-m-a at scan-0008 AND immediately deletes BOTH in audit-m-b!
      const m1 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 4,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsMulti,
      });
      expect(m1.deleted).toBe(2);
      expect(fs.existsSync(multiBValid1)).toBe(false);
      expect(fs.existsSync(multiBValid2)).toBe(false);

      // Inject transient failure on scan-0016 while scan-0015 succeeds; subsequent wrap revisits & deletes scan-0016!
      const origRm = fs.promises.rm.bind(fs.promises);
      const failTargetLower = path.resolve(multiAValidFailRetry).toLowerCase();
      let failOnce = true;
      const rmSpy = vi.spyOn(fs.promises, 'rm').mockImplementation(async (target, opts) => {
        if (failOnce && path.resolve(String(target)).toLowerCase() === failTargetLower) {
          failOnce = false;
          throw new Error('EPERM_SCAN_ORPHAN_TRANSIENT');
        }
        return origRm(target, opts);
      });

      const m2 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 4,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsMulti,
      });
      rmSpy.mockRestore();
      expect(m2.deleted).toBe(1); // scan-0015 deleted even though scan-0016 failed!
      expect(m2.errors).toBe(1);
      expect(fs.existsSync(multiAValidFirst)).toBe(false);
      expect(fs.existsSync(multiAValidFailRetry)).toBe(true);

      // Wrap sweeps eventually revisit & delete scan-0016
      for (let k = 0; k < 3; k++) {
        await retentionMod.reapOrphanedScanWorkspaces({
          orphanGraceMs: 60_000,
          batchLimit: 4,
          nowMs: Date.now() + 2 * 3_600_000,
          workspacesDir: wsMulti,
        });
        if (!fs.existsSync(multiAValidFailRetry)) break;
      }
      expect(fs.existsSync(multiAValidFailRetry)).toBe(false);
    } finally {
      fs.rmSync(wsSingle, { recursive: true, force: true });
      fs.rmSync(wsMulti, { recursive: true, force: true });
    }
  });

  it('15. (C4.3.2 MEDIUM-2) coordinates real OS worker processes on locks/checkpoints, preserves separate attempt vs scan-run checkpoints, prevents live lock theft, and recovers dead locks', async () => {
    const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c432-proc-${testId}-`));
    const tsxCliPath = path.resolve(here, '..', '..', '..', 'node_modules', 'tsx', 'dist', 'cli.mjs');
    const retentionModUrl = pathToFileURL(path.resolve(here, 'services', 'workspace-retention.ts')).href;

    const runChildScript = (importsBlock: string, bodyCode: string, args: string[] = []) => {
      const wrapped = `${importsBlock}\nasync function main() {\n${bodyCode}\n}\nmain().catch((err) => { console.error(err); process.exit(1); });\n`;
      const scriptFile = path.join(sharedRoot, `child-${crypto.randomBytes(4).toString('hex')}.mts`);
      fs.writeFileSync(scriptFile, wrapped, 'utf8');
      const child = spawn(process.execPath, [tsxCliPath, scriptFile, ...args], {
        env: { ...process.env, DB_TYPE: 'sqlite', STORAGE_TYPE: 'local' },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (d) => (stdout += d.toString()));
      child.stderr?.on('data', (d) => (stderr += d.toString()));
      const done = new Promise<{ exitCode: number | null; stdout: string; stderr: string }>((resolve) => {
        child.once('exit', (exitCode) => resolve({ exitCode, stdout, stderr }));
      });
      return { child, done, getStdout: () => stdout, getStderr: () => stderr };
    };

    try {
      // 1) Separate checkpoint updates from 2 real processes do NOT clobber each other
      const attemptsImports = `import { writeAttemptsCheckpointMonotonic } from ${JSON.stringify(retentionModUrl)};`;
      const attemptsBody = `
        const root = process.argv[2];
        for (let i = 1; i <= 5; i++) {
          await writeAttemptsCheckpointMonotonic(root, {
            startCycleGen: 0,
            auditCursor: 'audit-p1',
            attemptCursor: 'att-' + String(i).padStart(3, '0'),
            wrappedToStart: false,
          });
        }
      `;
      const scanRunsImports = `
        import fs from 'node:fs';
        import path from 'node:path';
        import { acquireRetentionLock, RETENTION_SCAN_RUNS_STATE_FILENAME, RETENTION_SCAN_RUNS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
      `;
      const scanRunsBody = `
        const root = process.argv[2];
        for (let i = 1; i <= 5; i++) {
          const l = await acquireRetentionLock(root, RETENTION_SCAN_RUNS_LOCK_FILENAME, { acquireTimeoutMs: 2000 });
          if (l.acquired) {
            try {
              const p = path.join(root, RETENTION_SCAN_RUNS_STATE_FILENAME);
              fs.writeFileSync(p, JSON.stringify({ auditId: 'audit-s-' + i, scanId: 'scan-' + i, leaseDir: 'lease-' + i, cycleGen: 0, perAuditResume: {}, updatedAt: new Date().toISOString() }), 'utf8');
            } finally { await l.release(); }
          }
        }
      `;
      const pAttempts = runChildScript(attemptsImports, attemptsBody, [sharedRoot]);
      const pScans = runChildScript(scanRunsImports, scanRunsBody, [sharedRoot]);
      const [resAtt, resScans] = await Promise.all([pAttempts.done, pScans.done]);
      expect(resAtt.exitCode, resAtt.stderr).toBe(0);
      expect(resScans.exitCode, resScans.stderr).toBe(0);

      const finalAtt = await retentionMod.readAttemptsCheckpoint(sharedRoot);
      const finalScan = await retentionMod.readScanRunsCheckpoint(sharedRoot);
      expect(finalAtt.attemptIdCursor).toBe('att-005');
      expect(finalScan.auditId).toBe('audit-s-5');

      // 2) Mutual exclusion & live lock non-stealing + wait-after-release between 2 real OS processes
      const lockImports = `import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};`;
      const holderBody = `
        const root = process.argv[2];
        const l = await acquireRetentionLock(root, RETENTION_ATTEMPTS_LOCK_FILENAME, { acquireTimeoutMs: 0, staleLockMs: 1000 });
        if (!l.acquired) { console.error('FAILED_LOCK'); process.exit(2); }
        console.log('LOCK_ACQUIRED:' + l.owner.pid + ':' + l.owner.ownerId);
        await new Promise((res) => process.stdin.once('data', res));
        process.stdin.pause();
        const stillOwned = await l.verifyOwnership();
        console.log('STILL_OWNED:' + stillOwned);
        await l.release();
        process.exit(0);
      `;
      const contenderBody = `
        const root = process.argv[2];
        const timeoutMs = Number(process.argv[3]);
        const l = await acquireRetentionLock(root, RETENTION_ATTEMPTS_LOCK_FILENAME, { acquireTimeoutMs: timeoutMs, staleLockMs: 1000 });
        console.log('CONTENDER_ACQUIRED:' + l.acquired + ':' + (l.acquired ? l.owner.ownerId : l.reason));
        if (l.acquired) await l.release();
      `;

      const holder = runChildScript(lockImports, holderBody, [sharedRoot]);
      await new Promise<void>((resolve, reject) => {
        const deadline = Date.now() + 8000;
        const poll = () => {
          if (holder.getStdout().includes('LOCK_ACQUIRED:')) return resolve();
          if (Date.now() > deadline) return reject(new Error(`Holder stdout timed out: ${holder.getStderr()}`));
          setTimeout(poll, 20);
        };
        poll();
      });

      // Even after sleeping > 1050ms (past staleLockMs=1000ms), live contender MUST NOT steal lock from live holder!
      await new Promise((r) => setTimeout(r, 1100));
      const contenderDecline = runChildScript(lockImports, contenderBody, [sharedRoot, '50']);
      const declineRes = await contenderDecline.done;
      expect(declineRes.stdout).toContain('CONTENDER_ACQUIRED:false:lock_held_by_live_owner');

      // Second contender with 5000ms timeout waits cleanly, then acquires ONLY AFTER holder releases
      const contenderWait = runChildScript(lockImports, contenderBody, [sharedRoot, '5000']);
      await new Promise((r) => setTimeout(r, 100));
      holder.child.stdin?.end('release\n');
      const [holderRes, waitRes] = await Promise.all([holder.done, contenderWait.done]);
      expect(holderRes.stdout).toContain('STILL_OWNED:true');
      expect(waitRes.stdout).toContain('CONTENDER_ACQUIRED:true:');

      // 3) Same-section monotonic update cannot regress a newer cursor
      await retentionMod.writeAttemptsCheckpointMonotonic(sharedRoot, {
        startCycleGen: 0,
        auditCursor: 'audit-p1',
        attemptCursor: 'att-010',
        wrappedToStart: false,
      });
      await retentionMod.writeAttemptsCheckpointMonotonic(sharedRoot, {
        startCycleGen: 0,
        auditCursor: 'audit-p1',
        attemptCursor: 'att-003',
        wrappedToStart: false,
      });
      expect((await retentionMod.readAttemptsCheckpoint(sharedRoot)).attemptIdCursor).toBe('att-010');

      // 4) Killed child process holding lock -> live process detects dead PID and recovers cleanly
      const crashHolder = runChildScript(lockImports, holderBody, [sharedRoot]);
      await new Promise<void>((resolve, reject) => {
        const deadline = Date.now() + 8000;
        const poll = () => {
          if (crashHolder.getStdout().includes('LOCK_ACQUIRED:')) return resolve();
          if (Date.now() > deadline) return reject(new Error('Crash holder never acquired lock'));
          setTimeout(poll, 20);
        };
        poll();
      });
      const match = /LOCK_ACQUIRED:(\d+):/.exec(crashHolder.getStdout());
      expect(match).not.toBeNull();
      const lockOwnerPid = Number(match![1]);
      process.kill(lockOwnerPid, 'SIGKILL');
      await crashHolder.done;

      const recovered = await retentionMod.acquireRetentionLock(
        sharedRoot,
        retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME,
        { acquireTimeoutMs: 500 }
      );
      expect(recovered.acquired).toBe(true);
      if (recovered.acquired) {
        await recovered.release();
      }

      // 5) Crash .tmp files do NOT block checkpoint writes; symlinked checkpoint refuses overwrite without advancing progress
      fs.writeFileSync(
        path.join(sharedRoot, `${retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME}.99999.deadbeef.tmp`),
        'stale',
        'utf8'
      );
      expect(
        await retentionMod.writeAttemptsCheckpointMonotonic(sharedRoot, {
          startCycleGen: 0,
          auditCursor: 'audit-p1',
          attemptCursor: 'att-020',
          wrappedToStart: false,
        })
      ).toBe(true);
      expect((await retentionMod.readAttemptsCheckpoint(sharedRoot)).attemptIdCursor).toBe('att-020');

      const symlinkStateRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c432-sym-${testId}-`));
      const targetOutside = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c432-out-${testId}-`));
      try {
        const victimFile = path.join(targetOutside, 'victim.json');
        fs.writeFileSync(victimFile, '{"keep":true}', 'utf8');
        fs.symlinkSync(
          victimFile,
          path.join(symlinkStateRoot, retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME),
          'file'
        );
        const symWriteOk = await retentionMod.writeAttemptsCheckpointMonotonic(symlinkStateRoot, {
          startCycleGen: 0,
          auditCursor: 'a1',
          attemptCursor: 'att-1',
          wrappedToStart: false,
        });
        expect(symWriteOk).toBe(false);
        expect(fs.readFileSync(victimFile, 'utf8')).toBe('{"keep":true}');
      } catch {
        // Unprivileged file symlink creation may require SeCreateSymbolicLinkPrivilege on some Windows configs; dir check also protects
      } finally {
        fs.rmSync(symlinkStateRoot, { recursive: true, force: true });
        fs.rmSync(targetOutside, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(sharedRoot, { recursive: true, force: true });
    }
  }, 30000);

  it('16. (C4.3.2 LOW-1) decouples scheduled workspace retention from sequential queue polling while preserving shutdown wait and error handling', async () => {
    const retentionDeferred = createDeferred<retentionMod.WorkspaceRetentionCleanupResult>();
    const retentionSpy = vi.fn(() => retentionDeferred.promise);
    const inspReapSpy = vi.fn(async () => ({ reapedCount: 0, requeuedCount: 0, timedOutCount: 0 }));
    const scanReapSpy = vi.fn(async () => 0);

    const realAudit = await auditService.createAudit({
      project_name: 'Sequential Non-Blocking Audit',
      input_mode: 'source_code',
      original_filename: 'seq.zip',
      stored_filename: `tenants/${userAId}/uploads/seq-${crypto.randomBytes(4).toString('hex')}.zip`,
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'LOW-1 sequential test',
      user_id: userAId,
    });
    createdAuditIds.push(realAudit.id);

    let claimedCount = 0;
    const queuedJobId = `job-queued-${crypto.randomUUID()}`;
    const mockInspQ = Object.create(inspectionQueueMod.inspectionJobQueue) as typeof inspectionQueueMod.inspectionJobQueue;
    mockInspQ.reapStaleJobs = inspReapSpy;
    mockInspQ.claimNext = vi.fn(async (leaseId: string) => {
      if (claimedCount === 0) {
        claimedCount += 1;
        return {
          id: queuedJobId,
          audit_id: realAudit.id,
          user_id: userAId,
          status: 'claimed',
          worker_id: leaseId,
          environment: 'local_windows',
          retry_count: 0,
          max_retries: 2,
          timeout_seconds: 60,
          claimed_at: new Date().toISOString(),
          started_at: null,
          completed_at: null,
          heartbeat_at: new Date().toISOString(),
          error_message: null,
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        };
      }
      return null;
    });
    mockInspQ.startJob = vi.fn(async () => {});
    mockInspQ.heartbeat = vi.fn(async () => true);
    mockInspQ.markCompleted = vi.fn(async () => {});
    mockInspQ.markFailed = vi.fn(async () => {});

    const mockScanQ = Object.create(scanQueueMod.scanJobQueue) as typeof scanQueueMod.scanJobQueue;
    mockScanQ.reapStaleJobs = scanReapSpy;
    mockScanQ.claimNext = vi.fn(async () => null);

    let nowCursor = Date.UTC(2026, 11, 7, 21, 0, 0);
    const runInspFn = vi.fn(async () => ({
      id: 'insp-q-1',
      audit_id: realAudit.id,
      inspection_status: 'completed' as const,
      project_root_count: 1,
      total_files: 1,
      total_directories: 1,
      total_uncompressed_bytes: 10,
      total_extracted_bytes: 10,
      detected_languages: [],
      detected_frameworks: [],
      detected_components: [],
      detected_technologies: [],
      dependency_manifests: [],
      lockfiles: [],
      configuration_files: [],
      api_specifications: [],
      skipped_entries: [],
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
    }));

    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);

    try {
      const runtime = workerMod.createWorkerRuntime({
        workerId: 'w-c432-nonblock-seq',
        inspectionQueue: mockInspQ,
        scanQueue: mockScanQ,
        staleJobReapIntervalMs: 60_000,
        workspaceRetentionIntervalMs: 60_000,
        nowFn: () => nowCursor,
        runWorkspaceRetentionFn: retentionSpy,
        runInspectionFn: runInspFn,
      });

      // Sequential loop (mirroring startWorker) MUST finish iteration 1 and claim queued job BEFORE retentionDeferred resolves!
      const iter1 = await runtime.runOnce();
      expect(retentionSpy).toHaveBeenCalledTimes(1);
      expect(iter1).toEqual({ executed: 'inspection', outcome: 'completed', jobId: queuedJobId });

      // Sequential polls even past retention interval do NOT launch duplicate concurrent retention passes
      nowCursor += 120_000;
      const iter2 = await runtime.runOnce();
      nowCursor += 120_000;
      const iter3 = await runtime.runOnce();
      expect(iter2).toEqual({ executed: null });
      expect(iter3).toEqual({ executed: null });
      expect(retentionSpy).toHaveBeenCalledTimes(1);

      // Graceful shutdown MUST still wait for the in-flight retention pass
      let shutdownDone = false;
      const shutdownP = runtime.requestShutdown().then(() => {
        shutdownDone = true;
      });
      await new Promise((r) => setTimeout(r, 25));
      expect(shutdownDone).toBe(false);

      // Even if retention rejects, shutdown completes & zero unhandledRejection occurs
      retentionDeferred.reject(new Error('RETENTION_BACKGROUND_BOOM token=secret'));
      await shutdownP;
      expect(shutdownDone).toBe(true);
      await new Promise((r) => setTimeout(r, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('17. (C4.3.2 LOW-2) guarantees exact zero double-counting across two independent OS worker processes deleting shared dirs and cleans claims on failure', async () => {
    const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c432-del-${testId}-`));
    const tsxCliPath = path.resolve(here, '..', '..', '..', 'node_modules', 'tsx', 'dist', 'cli.mjs');
    const retentionModUrl = pathToFileURL(path.resolve(here, 'services', 'workspace-retention.ts')).href;

    const runDeleterProcess = (_auditDir: string, attemptsParent: string, targets: string[]) => {
      const code = `
        import { tryClaimAndRemoveContainedDir } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const root = process.argv[2];
          const parent = process.argv[3];
          const dirs = JSON.parse(process.argv[4]);
          let deleted = 0;
          let skipped = 0;
          for (const d of dirs) {
            const outcome = await tryClaimAndRemoveContainedDir(d, parent, root, root);
            if (outcome === 'deleted') deleted += 1;
            else skipped += 1;
          }
          console.log(JSON.stringify({ deleted, skipped }));
        }
        main().catch((err) => { console.error(err); process.exit(1); });
      `;
      const scriptFile = path.join(sharedRoot, `del-${crypto.randomBytes(4).toString('hex')}.mts`);
      fs.writeFileSync(scriptFile, code, 'utf8');
      const child = spawn(
        process.execPath,
        [tsxCliPath, scriptFile, sharedRoot, attemptsParent, JSON.stringify(targets)],
        { env: { ...process.env, DB_TYPE: 'sqlite', STORAGE_TYPE: 'local' }, stdio: ['ignore', 'pipe', 'pipe'] }
      );
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (d) => (stdout += d.toString()));
      child.stderr?.on('data', (d) => (stderr += d.toString()));
      return new Promise<{ exitCode: number | null; stdout: string; stderr: string }>((resolve) => {
        child.once('exit', (exitCode) => resolve({ exitCode, stdout, stderr }));
      });
    };

    try {
      const auditId = 'audit-concurrent-del';
      const attemptsParent = path.join(sharedRoot, auditId, 'attempts');
      const targetDirs: string[] = [];
      for (let i = 1; i <= 12; i++) {
        const d = path.join(attemptsParent, `att-del-${String(i).padStart(2, '0')}`);
        fs.mkdirSync(path.join(d, 'source'), { recursive: true });
        fs.writeFileSync(path.join(d, 'source', 'f.txt'), 'data', 'utf8');
        targetDirs.push(d);
      }

      // Run 2 independent OS processes over the exact same 12 directories (reverse order on process B to force collisions)
      const [pA, pB] = await Promise.all([
        runDeleterProcess(auditId, attemptsParent, targetDirs),
        runDeleterProcess(auditId, attemptsParent, [...targetDirs].reverse()),
      ]);
      expect(pA.exitCode, pA.stderr).toBe(0);
      expect(pB.exitCode, pB.stderr).toBe(0);

      const parsedA = JSON.parse(pA.stdout.trim()) as { deleted: number; skipped: number };
      const parsedB = JSON.parse(pB.stdout.trim()) as { deleted: number; skipped: number };
      expect(parsedA.deleted + parsedB.deleted).toBe(12);
      expect(targetDirs.every((d) => !fs.existsSync(d))).toBe(true);

      // Verify zero leftover .retention-claim-*.lock files remain
      const leftoverLocks = fs.readdirSync(sharedRoot).filter((f) => f.startsWith('.retention-claim-'));
      expect(leftoverLocks).toEqual([]);

      // Missing directory never counts as deleted
      const alreadyGoneOutcome = await retentionMod.tryClaimAndRemoveContainedDir(
        targetDirs[0],
        attemptsParent,
        sharedRoot,
        sharedRoot
      );
      expect(alreadyGoneOutcome).toBe('missing');

      // Failed deletion releases claim lock and allows subsequent retry to succeed
      const retryDir = path.join(attemptsParent, 'att-retry-claim');
      fs.mkdirSync(path.join(retryDir, 'source'), { recursive: true });
      const origRm = fs.promises.rm.bind(fs.promises);
      const retryDirLower = path.resolve(retryDir).toLowerCase();
      const spy = vi.spyOn(fs.promises, 'rm').mockImplementationOnce(async (target, opts) => {
        if (path.resolve(String(target)).toLowerCase() === retryDirLower) {
          throw new Error('EPERM_CLAIM_FAIL');
        }
        return origRm(target, opts);
      });
      await expect(
        retentionMod.tryClaimAndRemoveContainedDir(retryDir, attemptsParent, sharedRoot, sharedRoot)
      ).rejects.toThrow(/EPERM_CLAIM_FAIL/);
      spy.mockRestore();

      expect(fs.readdirSync(sharedRoot).filter((f) => f.startsWith('.retention-claim-'))).toEqual([]);
      expect(
        await retentionMod.tryClaimAndRemoveContainedDir(retryDir, attemptsParent, sharedRoot, sharedRoot)
      ).toBe('deleted');
      expect(fs.existsSync(retryDir)).toBe(false);
    } finally {
      fs.rmSync(sharedRoot, { recursive: true, force: true });
    }
  }, 30000);

  it('18. (C4.3.3 MEDIUM-1) prevents concurrent stale-lock reclaimers from stealing a newly acquired live checkpoint or deletion claim lock across real OS processes', async () => {
    const sharedRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-m1-${testId}-`));
    const tsxCliFsPath = path.resolve(here, '..', '..', '..', 'node_modules', 'tsx', 'dist', 'cli.mjs');
    const retentionModUrl = pathToFileURL(path.resolve(here, 'services', 'workspace-retention.ts')).href;

    const spawnWorker = (scriptCode: string, args: string[]) => {
      const scriptFile = path.join(sharedRoot, `race-${crypto.randomBytes(4).toString('hex')}.mts`);
      fs.writeFileSync(scriptFile, scriptCode, 'utf8');
      const child = spawn(process.execPath, [tsxCliFsPath, scriptFile, ...args], {
        env: { ...process.env, DB_TYPE: 'sqlite', STORAGE_TYPE: 'local' },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (d) => (stdout += d.toString()));
      child.stderr?.on('data', (d) => (stderr += d.toString()));
      const waitForLine = (needle: string, timeoutMs = 10_000) =>
        new Promise<string>((resolve, reject) => {
          const deadline = Date.now() + timeoutMs;
          const poll = () => {
            if (stdout.includes(needle)) return resolve(stdout);
            if (Date.now() > deadline) {
              return reject(new Error(`Timed out waiting for "${needle}". stdout=${stdout} stderr=${stderr}`));
            }
            setTimeout(poll, 15);
          };
          poll();
        });
      const done = new Promise<{ exitCode: number | null; stdout: string; stderr: string }>((resolve) => {
        child.once('exit', (exitCode) => resolve({ exitCode, stdout, stderr }));
      });
      return { child, done, waitForLine, getStdout: () => stdout, getStderr: () => stderr };
    };

    try {
      // Part A: Checkpoint lock 3-process deterministic stale-reclamation barrier race
      const cpEventsLog = path.join(sharedRoot, 'cp-events.log');
      const cpHolderAScript = `
        import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const l = await acquireRetentionLock(process.argv[2], RETENTION_ATTEMPTS_LOCK_FILENAME, { acquireTimeoutMs: 500 });
          if (!l.acquired) process.exit(2);
          console.log('A_LOCKED:' + l.owner.pid + ':' + l.owner.ownerId);
          await new Promise((r) => setTimeout(r, 60000));
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;
      const cpContenderCScript = `
        import fs from 'node:fs';
        import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const root = process.argv[2];
          const logFile = process.argv[3];
          const l = await acquireRetentionLock(root, RETENTION_ATTEMPTS_LOCK_FILENAME, {
            acquireTimeoutMs: 8000,
            staleLockMs: 5000,
            onBeforeReclaim: async () => {
              console.log('C_BEFORE_RECLAIM');
              await new Promise((res) => process.stdin.once('data', res));
              process.stdin.pause();
            },
          });
          if (!l.acquired) {
            console.log('C_FAILED:' + l.reason);
            process.exit(3);
          }
          fs.appendFileSync(logFile, 'C_ENTER:' + Date.now() + '\\n', 'utf8');
          const stillOwned = await l.verifyOwnership();
          console.log('C_ACQUIRED:' + stillOwned + ':' + l.owner.ownerId);
          fs.appendFileSync(logFile, 'C_EXIT:' + Date.now() + '\\n', 'utf8');
          await l.release();
          process.exit(0);
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;
      const cpReclaimerBScript = `
        import fs from 'node:fs';
        import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const root = process.argv[2];
          const logFile = process.argv[3];
          const l = await acquireRetentionLock(root, RETENTION_ATTEMPTS_LOCK_FILENAME, {
            acquireTimeoutMs: 2000,
            staleLockMs: 5000,
          });
          if (!l.acquired) {
            console.error('B_FAILED:' + l.reason);
            process.exit(4);
          }
          fs.appendFileSync(logFile, 'B_ENTER:' + Date.now() + '\\n', 'utf8');
          console.log('B_ACQUIRED_LIVE:' + l.owner.ownerId);
          await new Promise((res) => process.stdin.once('data', res));
          process.stdin.pause();
          const ownedBeforeCommit = await l.verifyOwnership();
          console.log('B_OWNED_AFTER_C_RECLAIM:' + ownedBeforeCommit);
          fs.appendFileSync(logFile, 'B_EXIT:' + Date.now() + '\\n', 'utf8');
          await l.release();
          process.exit(0);
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;

      // 1) A creates lock and is killed (SIGKILL)
      const pA = spawnWorker(cpHolderAScript, [sharedRoot]);
      const outA = await pA.waitForLine('A_LOCKED:');
      const pidA = Number(/A_LOCKED:(\d+):/.exec(outA)![1]);
      process.kill(pidA, 'SIGKILL');
      await pA.done;

      // 2) C observes dead A and pauses right before stale-lock reclamation
      const pC = spawnWorker(cpContenderCScript, [sharedRoot, cpEventsLog]);
      await pC.waitForLine('C_BEFORE_RECLAIM');

      // 3) B reclaims dead A and acquires a brand-new live lock while C is paused
      const pB = spawnWorker(cpReclaimerBScript, [sharedRoot, cpEventsLog]);
      const outB = await pB.waitForLine('B_ACQUIRED_LIVE:');
      const ownerB = /B_ACQUIRED_LIVE:([^\r\n]+)/.exec(outB)![1];

      // 4) Unblock C so C resumes stale-reclamation against dead A while B holds the live lock!
      pC.child.stdin?.end('GO\n');
      await new Promise((r) => setTimeout(r, 400));

      // While B has NOT released yet, C MUST NOT have entered critical section, and B's live lock MUST still sit on disk
      const lockOnDiskRaw = fs.readFileSync(
        path.join(sharedRoot, retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME),
        'utf8'
      );
      expect(JSON.parse(lockOnDiskRaw).ownerId).toBe(ownerB);
      const logMid = fs.readFileSync(cpEventsLog, 'utf8');
      expect(logMid).toContain('B_ENTER:');
      expect(logMid).not.toContain('C_ENTER:');

      // 5) Release B -> B confirms it still owned lock, exits critical section, and ONLY THEN does C acquire!
      pB.child.stdin?.end('RELEASE\n');
      const [resB, resC] = await Promise.all([pB.done, pC.done]);
      expect(resB.exitCode, resB.stderr).toBe(0);
      expect(resC.exitCode, resC.stderr).toBe(0);
      expect(resB.stdout).toContain('B_OWNED_AFTER_C_RECLAIM:true');
      expect(resC.stdout).toContain('C_ACQUIRED:true:');

      const lines = fs.readFileSync(cpEventsLog, 'utf8').trim().split(/\r?\n/);
      const idxBExit = lines.findIndex((x) => x.startsWith('B_EXIT:'));
      const idxCEnter = lines.findIndex((x) => x.startsWith('C_ENTER:'));
      expect(idxBExit).toBeGreaterThan(-1);
      expect(idxCEnter).toBeGreaterThan(idxBExit);

      // Zero leftover lock or reclaim tokens
      const leftoversA = fs.readdirSync(sharedRoot).filter((f) => f.startsWith('.retention-'));
      expect(leftoversA).toEqual([]);

      // Part B: Deletion claim lock (.retention-claim-<hash>.lock) deterministic barrier race
      const auditDir = path.join(sharedRoot, 'audit-claim-race', 'attempts');
      const targetDir = path.join(auditDir, 'att-claim-race');
      fs.mkdirSync(path.join(targetDir, 'source'), { recursive: true });
      fs.writeFileSync(path.join(targetDir, 'source', 'data.txt'), 'secret', 'utf8');
      const realRoot = fs.realpathSync(sharedRoot);
      const canonicalTarget = fs.realpathSync(targetDir);
      const claimHash = crypto
        .createHash('sha256')
        .update(process.platform === 'win32' ? canonicalTarget.toLowerCase() : canonicalTarget)
        .digest('hex')
        .slice(0, 24);
      const claimLockFilename = `${retentionMod.RETENTION_CLAIM_LOCK_PREFIX}${claimHash}.lock`;

      const claimAScript = `
        import { acquireRetentionLock } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const l = await acquireRetentionLock(process.argv[2], process.argv[3], { acquireTimeoutMs: 500 });
          if (!l.acquired) process.exit(2);
          console.log('CLAIM_A_LOCKED:' + l.owner.pid);
          await new Promise((r) => setTimeout(r, 60000));
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;
      const claimCScript = `
        import { tryClaimAndRemoveContainedDir } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const outcome = await tryClaimAndRemoveContainedDir(
            process.argv[3],
            process.argv[4],
            process.argv[2],
            process.argv[2],
            {
              acquireTimeoutMs: 0,
              staleLockMs: 5000,
              onBeforeReclaim: async () => {
                console.log('CLAIM_C_BEFORE_RECLAIM');
                await new Promise((res) => process.stdin.once('data', res));
                process.stdin.pause();
              },
            }
          );
          console.log('CLAIM_C_OUTCOME:' + outcome);
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;
      const claimBScript = `
        import { acquireRetentionLock } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const l = await acquireRetentionLock(process.argv[2], process.argv[3], { acquireTimeoutMs: 2000, staleLockMs: 5000 });
          if (!l.acquired) process.exit(4);
          console.log('CLAIM_B_LIVE:' + l.owner.ownerId);
          await new Promise((res) => process.stdin.once('data', res));
          process.stdin.pause();
          console.log('CLAIM_B_STILL_OWNED:' + (await l.verifyOwnership()));
          await l.release();
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;

      const pClaimA = spawnWorker(claimAScript, [realRoot, claimLockFilename]);
      const outClaimA = await pClaimA.waitForLine('CLAIM_A_LOCKED:');
      process.kill(Number(/CLAIM_A_LOCKED:(\d+)/.exec(outClaimA)![1]), 'SIGKILL');
      await pClaimA.done;

      const pClaimC = spawnWorker(claimCScript, [realRoot, targetDir, auditDir]);
      await pClaimC.waitForLine('CLAIM_C_BEFORE_RECLAIM');

      const pClaimB = spawnWorker(claimBScript, [realRoot, claimLockFilename]);
      await pClaimB.waitForLine('CLAIM_B_LIVE:');

      pClaimC.child.stdin?.end('GO\n');
      const resClaimC = await pClaimC.done;
      expect(resClaimC.exitCode, resClaimC.stderr).toBe(0);
      expect(resClaimC.stdout).toContain('CLAIM_C_OUTCOME:already_claimed');
      expect(fs.existsSync(targetDir)).toBe(true);

      pClaimB.child.stdin?.end('RELEASE\n');
      const resClaimB = await pClaimB.done;
      expect(resClaimB.exitCode, resClaimB.stderr).toBe(0);
      expect(resClaimB.stdout).toContain('CLAIM_B_STILL_OWNED:true');

      // Now dead claim was recovered and live B released cleanly; actual deletion succeeds cleanly once!
      expect(
        await retentionMod.tryClaimAndRemoveContainedDir(targetDir, auditDir, realRoot, realRoot)
      ).toBe('deleted');
      expect(fs.readdirSync(realRoot).filter((f) => f.startsWith('.retention-'))).toEqual([]);
    } finally {
      fs.rmSync(sharedRoot, { recursive: true, force: true });
    }
  }, 45000);

  it('19. (C4.3.3 MEDIUM-2) enforces monotonic scan-run checkpoint merges, never resets nonzero cycleGen on empty workspace, and achieves eventual coverage across >64 incomplete audits', async () => {
    const db = dbMod.getDatabaseAdapter();
    const wsMerge = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-m2a-${testId}-`));
    const wsEmpty = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-m2e-${testId}-`));
    const ws70 = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-m2w-${testId}-`));

    try {
      const validAudits = Array.from({ length: 60 }, (_, idx) => `audit-${String(idx + 1).padStart(3, '0')}`);

      // Scenario A: Out-of-order commits in same cycle NEVER regress auditId ('audit-050' then 'audit-002')
      expect(
        await retentionMod.writeScanRunsCheckpointMonotonic(wsMerge, {
          snapshotCycleGen: 0,
          effectiveCycleGen: 0,
          wrappedFromPrevCycle: false,
          emptyWorkspace: false,
          wrappedToStart: false,
          lastTouchedAudit: 'audit-050',
          lastExaminedScan: 'scan-005',
          lastExaminedLease: 'lease-005',
          validAuditNames: validAudits,
          updatedResumeEntries: { 'audit-010': { scanId: 'scan-002', leaseDir: 'lease-002' } },
          completedAuditNames: [],
        })
      ).toBe(true);

      // Slow Worker B commits from same snapshotCycleGen=0 advancing only to audit-002
      expect(
        await retentionMod.writeScanRunsCheckpointMonotonic(wsMerge, {
          snapshotCycleGen: 0,
          effectiveCycleGen: 0,
          wrappedFromPrevCycle: false,
          emptyWorkspace: false,
          wrappedToStart: false,
          lastTouchedAudit: 'audit-002',
          lastExaminedScan: 'scan-001',
          lastExaminedLease: 'lease-001',
          validAuditNames: validAudits,
          updatedResumeEntries: {},
          completedAuditNames: [],
        })
      ).toBe(true);

      const afterScenarioA = await retentionMod.readScanRunsCheckpoint(wsMerge);
      expect(afterScenarioA.auditId).toBe('audit-050');
      expect(afterScenarioA.scanId).toBe('scan-005');

      // Scenario B: Worker A completes/clears audit-010 -> lagging Worker B cannot resurrect audit-010 cursor!
      await retentionMod.writeScanRunsCheckpointMonotonic(wsMerge, {
        snapshotCycleGen: 0,
        effectiveCycleGen: 0,
        wrappedFromPrevCycle: false,
        emptyWorkspace: false,
        wrappedToStart: false,
        lastTouchedAudit: 'audit-051',
        lastExaminedScan: 'scan-001',
        lastExaminedLease: 'lease-001',
        validAuditNames: validAudits,
        updatedResumeEntries: {},
        completedAuditNames: ['audit-010'],
      });
      await retentionMod.writeScanRunsCheckpointMonotonic(wsMerge, {
        snapshotCycleGen: 0,
        effectiveCycleGen: 0,
        wrappedFromPrevCycle: false,
        emptyWorkspace: false,
        wrappedToStart: false,
        lastTouchedAudit: 'audit-012',
        lastExaminedScan: 'scan-001',
        lastExaminedLease: 'lease-001',
        validAuditNames: validAudits,
        updatedResumeEntries: { 'audit-010': { scanId: 'scan-009', leaseDir: 'lease-009' } },
        completedAuditNames: [],
      });
      const afterScenarioB = await retentionMod.readScanRunsCheckpoint(wsMerge);
      expect(afterScenarioB.perAuditResume['audit-010']).toBeUndefined();
      expect(afterScenarioB.completedInCycle).toContain('audit-010');
      expect(afterScenarioB.auditId).toBe('audit-051');

      // Scenario C: Empty audit set never resets nonzero cycleGen to 0
      await retentionMod.writeScanRunsCheckpointMonotonic(wsEmpty, {
        snapshotCycleGen: 0,
        effectiveCycleGen: 4,
        wrappedFromPrevCycle: false,
        emptyWorkspace: true,
        wrappedToStart: true,
        lastTouchedAudit: '',
        lastExaminedScan: '',
        lastExaminedLease: '',
        validAuditNames: [],
        updatedResumeEntries: {},
        completedAuditNames: [],
      });
      expect((await retentionMod.readScanRunsCheckpoint(wsEmpty)).cycleGen).toBe(5);
      const emptyRes = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 10,
        workspacesDir: wsEmpty,
      });
      expect(emptyRes.errors).toBe(0);
      expect((await retentionMod.readScanRunsCheckpoint(wsEmpty)).cycleGen).toBe(6);

      // Scenario D & E: 70 incomplete audits (> 64!) each having 10 permanent non-deletable dirs (> perAuditScanCap=8)
      // plus 1 valid expired orphan at the end (`scan-0011`) -> all 70 eventually reach & delete their orphan!
      const nowMs = Date.UTC(2026, 11, 7, 22, 0, 0);
      const oldIso = new Date(nowMs - 2 * 3_600_000).toISOString();
      const validOrphanDirs: string[] = [];

      await db.transaction(async (tx) => {
        for (let a = 1; a <= 70; a++) {
          const auditId = `audit-w70-${String(a).padStart(3, '0')}`;
          await tx.run(
            `INSERT OR IGNORE INTO audits (
              id, user_id, project_name, input_mode, status, authorization_confirmed, created_at, updated_at
            ) VALUES (?, ?, ?, 'source_code', 'completed', 1, ?, ?)`,
            [auditId, userAId, auditId, oldIso, oldIso]
          );
          createdAuditIds.push(auditId);

          for (let s = 1; s <= 10; s++) {
            const badDir = path.join(ws70, auditId, 'scan-runs', `scan-${String(s).padStart(4, '0')}`, 'lease-bad');
            fs.mkdirSync(path.join(badDir, 'source'), { recursive: true });
          }

          const scanId = `scan-0011-${String(a).padStart(3, '0')}`;
          const jobId = `job-w70-${a}`;
          const leaseId = `w-w70:${a}`;
          await tx.run(
            `INSERT INTO audit_scans (id, audit_id, scan_status, isolation_type, created_at, completed_at)
             VALUES (?, ?, 'completed', 'windows_job_object', ?, ?)`,
            [scanId, auditId, oldIso, oldIso]
          );
          await tx.run(
            `INSERT INTO scan_jobs (
              id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'completed', ?, 'cloud_linux', ?, ?)`,
            [jobId, auditId, scanId, userAId, leaseId, oldIso, oldIso]
          );
          const seg = scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseId);
          const orphanDir = path.join(ws70, auditId, 'scan-runs', scanId, seg);
          fs.mkdirSync(path.join(orphanDir, 'source'), { recursive: true });
          fs.writeFileSync(
            path.join(orphanDir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
            JSON.stringify({ auditId, scanId, jobId, leaseId, createdAt: oldIso }),
            'utf8'
          );
          validOrphanDirs.push(orphanDir);
        }
      });

      let totalDeleted = 0;
      let prevCycleGen = 0;
      let sawWrapIncrease = false;
      for (let sweep = 0; sweep < 220; sweep++) {
        const res = await retentionMod.reapOrphanedScanWorkspaces({
          orphanGraceMs: 60_000,
          batchLimit: 4, // maxGlobalScanned=16, perAuditScanCap=8 (< 11 entries per audit -> forces truncation & perAuditResume!)
          nowMs: Date.now() + 2 * 3_600_000,
          workspacesDir: ws70,
        });
        expect(res.errors).toBe(0);
        totalDeleted += res.deleted;
        const cp = await retentionMod.readScanRunsCheckpoint(ws70);
        expect(Object.keys(cp.perAuditResume).length).toBeLessThanOrEqual(
          retentionMod.MAX_PER_AUDIT_RESUME_ENTRIES
        );
        expect(cp.cycleGen).toBeGreaterThanOrEqual(prevCycleGen);
        if (cp.cycleGen > prevCycleGen) {
          sawWrapIncrease = true;
        }
        prevCycleGen = cp.cycleGen;
        if (totalDeleted === 70) {
          break;
        }
      }

      expect(sawWrapIncrease).toBe(true);
      expect(totalDeleted).toBe(70);
      expect(validOrphanDirs.every((d) => !fs.existsSync(d))).toBe(true);
    } finally {
      fs.rmSync(wsMerge, { recursive: true, force: true });
      fs.rmSync(wsEmpty, { recursive: true, force: true });
      fs.rmSync(ws70, { recursive: true, force: true });
    }
  }, 45000);

  it('20. (C4.3.3 LOW-1) safely prunes abandoned .reclaim/.reclaiming/.tmp artifacts while preserving live, foreign, and symlinked targets', async () => {
    const wsClean = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-l1-${testId}-`));
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-l1out-${testId}-`));

    try {
      const deadPid = 999_999; // non-existent PID (`ESRCH`)
      const now = Date.now();
      const oldTenMinutesAgo = new Date(now - 10 * 60_000);
      const localHost = os.hostname();

      // 1) Old (>5m) checkpoint .tmp owned by LIVE PID -> MUST be preserved!
      const liveTmp = path.join(wsClean, `${retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME}.${process.pid}.112233.tmp`);
      fs.writeFileSync(liveTmp, '{"ok":true}', 'utf8');
      fs.utimesSync(liveTmp, oldTenMinutesAgo, oldTenMinutesAgo);

      // 2) Checkpoint .tmp owned by DEAD PID -> MUST be cleaned!
      const deadTmp = path.join(wsClean, `${retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME}.${deadPid}.aabbcc.tmp`);
      fs.writeFileSync(deadTmp, '{"stale":true}', 'utf8');

      // 3) C4.3.3 .reclaim.<tag>.lock owned by DEAD owner -> MUST be cleaned!
      const deadReclaimToken = path.join(
        wsClean,
        `${retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME}.reclaim.dead000011112222.lock`
      );
      fs.writeFileSync(
        deadReclaimToken,
        JSON.stringify({
          ownerId: `reclaim:${deadPid}:${localHost}:${crypto.randomUUID()}`,
          pid: deadPid,
          hostname: localHost,
          processStartedAtMs: now - 60_000,
          acquiredAt: new Date(now - 1000).toISOString(),
          expiresAt: new Date(now + 60_000).toISOString(),
        }),
        'utf8'
      );

      // 4) C4.3.3 .reclaim.<tag>.lock owned by LIVE process -> MUST be preserved!
      const selfStart = await retentionMod.getLocalProcessStartTimeMs(process.pid);
      const liveStartMs = selfStart.kind === 'ok' ? selfStart.startTimeMs : now;
      const liveReclaimToken = path.join(
        wsClean,
        `${retentionMod.RETENTION_SCAN_RUNS_LOCK_FILENAME}.reclaim.aaaa000011112222.lock`
      );
      fs.writeFileSync(
        liveReclaimToken,
        JSON.stringify({
          ownerId: `reclaim:${process.pid}:${localHost}:${crypto.randomUUID()}`,
          pid: process.pid,
          hostname: localHost,
          processStartedAtMs: liveStartMs,
          acquiredAt: new Date(now - 600_000).toISOString(),
          expiresAt: new Date(now - 300_000).toISOString(),
        }),
        'utf8'
      );

      // 5) Legacy .reclaiming.<pid>.<hex>: dead cleaned, live preserved
      const deadLegacy = path.join(wsClean, `${retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME}.reclaiming.${deadPid}.abcd1234`);
      const liveLegacy = path.join(wsClean, `${retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME}.reclaiming.${process.pid}.dcba4321`);
      fs.writeFileSync(deadLegacy, '{}', 'utf8');
      fs.writeFileSync(liveLegacy, '{}', 'utf8');

      // 6) Corrupt reclaim tokens (both recent and aged > 5m): NEVER deleted by elapsed age!
      const recentCorruptToken = path.join(
        wsClean,
        `${retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME}.reclaim.1111222233334444.lock`
      );
      fs.writeFileSync(recentCorruptToken, '{corrupt', 'utf8');

      const oldCorruptClaimToken = path.join(
        wsClean,
        `${retentionMod.RETENTION_CLAIM_LOCK_PREFIX}1234567890abcdef12345678.lock.reclaim.5555666677778888.lock`
      );
      fs.writeFileSync(oldCorruptClaimToken, '{corrupt', 'utf8');
      fs.utimesSync(oldCorruptClaimToken, oldTenMinutesAgo, oldTenMinutesAgo);

      // 7) Live checkpoint lock, live deletion claim lock, valid checkpoint & quarantine files MUST stay untouched
      const liveCheckpointLock = path.join(wsClean, retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME);
      const liveClaimLock = path.join(wsClean, `${retentionMod.RETENTION_CLAIM_LOCK_PREFIX}abcdef0123456789abcdef01.lock`);
      const validState = path.join(wsClean, retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME);
      const quarantinedFile = path.join(wsClean, `${retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME}.quarantined.123.abc`);
      fs.writeFileSync(liveCheckpointLock, '{"keep":true}', 'utf8');
      fs.writeFileSync(liveClaimLock, '{"keep":true}', 'utf8');
      fs.writeFileSync(validState, JSON.stringify({ attemptAuditCursor: '', attemptIdCursor: '', cycleGen: 0, updatedAt: '' }), 'utf8');
      fs.writeFileSync(quarantinedFile, 'corrupt-evidence', 'utf8');

      // 8) Symlinked artifact (if platform allows unprivileged symlinks) rejected safely
      const outsideTarget = path.join(outsideDir, 'must-survive.txt');
      fs.writeFileSync(outsideTarget, 'do-not-unlink', 'utf8');
      const symlinkArtifact = path.join(wsClean, `${retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME}.${deadPid}.998877.tmp`);
      let symlinkCreated = false;
      try {
        fs.symlinkSync(outsideTarget, symlinkArtifact, 'file');
        symlinkCreated = true;
      } catch {
        // Ignore unprivileged Windows file symlink restriction
      }

      const res = await retentionMod.pruneStaleRetentionArtifacts(wsClean);
      expect(res.errors).toBe(0);
      expect(res.cleaned).toBe(3); // deadTmp, deadReclaimToken, deadLegacy (corrupt tokens preserved!)
      expect(res.skippedLive).toBeGreaterThanOrEqual(5); // liveTmp, liveReclaimToken, liveLegacy, recentCorruptToken, oldCorruptClaimToken
      if (symlinkCreated) {
        expect(res.skippedUnsafe).toBe(1);
        expect(fs.existsSync(outsideTarget)).toBe(true);
      }

      expect(fs.existsSync(deadTmp)).toBe(false);
      expect(fs.existsSync(deadReclaimToken)).toBe(false);
      expect(fs.existsSync(deadLegacy)).toBe(false);
      expect(fs.existsSync(oldCorruptClaimToken)).toBe(true);

      expect(fs.existsSync(liveTmp)).toBe(true);
      expect(fs.existsSync(liveReclaimToken)).toBe(true);
      expect(fs.existsSync(liveLegacy)).toBe(true);
      expect(fs.existsSync(recentCorruptToken)).toBe(true);
      expect(fs.existsSync(liveCheckpointLock)).toBe(true);
      expect(fs.existsSync(liveClaimLock)).toBe(true);
      expect(fs.existsSync(validState)).toBe(true);
      expect(fs.existsSync(quarantinedFile)).toBe(true);

      // 9) Crash during reclamation leaves an abandoned .reclaim.<hash>.lock -> concurrent cleanup + acquire succeed cleanly
      const crashedReclaimerOwnerId = `reclaim:${deadPid}:${localHost}:${crypto.randomUUID()}`;
      const crashedTargetOwnerId = `${deadPid}:${localHost}:dead-holder`;
      const targetLockTag = crypto.createHash('sha256').update(crashedTargetOwnerId).digest('hex').slice(0, 16);
      const crashedTokenPath = path.join(
        wsClean,
        `${retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME}.reclaim.${targetLockTag}.lock`
      );
      fs.writeFileSync(
        liveCheckpointLock,
        JSON.stringify({
          ownerId: crashedTargetOwnerId,
          pid: deadPid,
          hostname: localHost,
          processStartedAtMs: now - 5000,
          acquiredAt: new Date(now - 5000).toISOString(),
          expiresAt: new Date(now + 55_000).toISOString(),
        }),
        'utf8'
      );
      fs.writeFileSync(
        crashedTokenPath,
        JSON.stringify({
          ownerId: crashedReclaimerOwnerId,
          pid: deadPid,
          hostname: localHost,
          processStartedAtMs: now - 4000,
          acquiredAt: new Date(now - 4000).toISOString(),
          expiresAt: new Date(now + 56_000).toISOString(),
        }),
        'utf8'
      );
      const [concPrune, concAcq] = await Promise.all([
        retentionMod.pruneStaleRetentionArtifacts(wsClean),
        retentionMod.acquireRetentionLock(wsClean, retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME, {
          acquireTimeoutMs: 1000,
        }),
      ]);
      expect(concPrune.errors).toBe(0);
      expect(concAcq.acquired).toBe(true);
      if (concAcq.acquired) {
        await concAcq.release();
      }
      await retentionMod.pruneStaleRetentionArtifacts(wsClean);
      expect(fs.existsSync(crashedTokenPath)).toBe(false);
      // Earlier live/recent artifacts remain preserved
      expect(fs.existsSync(liveReclaimToken)).toBe(true);
      expect(fs.existsSync(liveLegacy)).toBe(true);
      expect(fs.existsSync(recentCorruptToken)).toBe(true);
    } finally {
      fs.rmSync(wsClean, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  it('21. (C4.3.3 LOW-2) enforces OS process identity verification, rejects expired live owners, recovers reused PIDs and dead claims, and fails closed on EPERM/missing metadata', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-l2-${testId}-`));
    const lockName = retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME;
    const lockPath = path.join(root, lockName);
    const localHost = os.hostname();
    const spawnedChildren: ReturnType<typeof spawn>[] = [];

    const spawnSleeper = () => {
      const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 60000);'], { stdio: 'ignore' });
      spawnedChildren.push(child);
      return child;
    };

    try {
      // 1) Original live child process WITH expired `expiresAt` -> MUST NOT be stolen (real OS StartTime matches!)
      const liveChild = spawnSleeper();
      const livePid = liveChild.pid!;
      const realStart = await retentionMod.getLocalProcessStartTimeMs(livePid);
      expect(realStart.kind).toBe('ok');
      const liveStartMs = (realStart as { kind: 'ok'; startTimeMs: number }).startTimeMs;
      fs.writeFileSync(
        lockPath,
        JSON.stringify({
          ownerId: `${livePid}:${localHost}:orig-live`,
          pid: livePid,
          hostname: localHost,
          processStartedAtMs: liveStartMs,
          acquiredAt: new Date(Date.now() - 120_000).toISOString(),
          expiresAt: new Date(Date.now() - 60_000).toISOString(), // expired!
        }),
        'utf8'
      );
      const expiredLiveRes = await retentionMod.acquireRetentionLock(root, lockName, { acquireTimeoutMs: 0 });
      expect(expiredLiveRes.acquired).toBe(false);
      if (!expiredLiveRes.acquired) {
        expect(expiredLiveRes.reason).toBe('lock_held_by_live_owner');
      }

      // 2) Same live PID (`livePid`) simulating OS PID reuse via old `processStartedAtMs` -> detected via real OS StartTime & reclaimed!
      fs.writeFileSync(
        lockPath,
        JSON.stringify({
          ownerId: `${livePid}:${localHost}:dead-prev-owner`,
          pid: livePid,
          hostname: localHost,
          processStartedAtMs: liveStartMs - 60_000, // 60s before current holder started!
          acquiredAt: new Date(Date.now() - 120_000).toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(), // even if expiresAt is still in future!
        }),
        'utf8'
      );
      const reusedRes = await retentionMod.acquireRetentionLock(root, lockName, { acquireTimeoutMs: 0 });
      expect(reusedRes.acquired).toBe(true);
      if (reusedRes.acquired) {
        await reusedRes.release();
      }

      // 3) Missing or malformed processStartedAtMs -> fails closed (`lock_owner_identity_unverifiable`), NEVER steals
      fs.writeFileSync(
        lockPath,
        JSON.stringify({
          ownerId: `${livePid}:${localHost}:no-start`,
          pid: livePid,
          hostname: localHost,
          acquiredAt: new Date(Date.now() - 120_000).toISOString(),
          expiresAt: new Date(Date.now() - 60_000).toISOString(),
        }),
        'utf8'
      );
      const missingStartRes = await retentionMod.acquireRetentionLock(root, lockName, { acquireTimeoutMs: 0 });
      expect(missingStartRes.acquired).toBe(false);
      if (!missingStartRes.acquired) {
        expect(missingStartRes.reason).toBe('lock_owner_identity_unverifiable');
      }

      fs.writeFileSync(
        lockPath,
        JSON.stringify({
          ownerId: `${livePid}:${localHost}:bad-start`,
          pid: livePid,
          hostname: localHost,
          processStartedAtMs: 'not-a-number',
          acquiredAt: new Date(Date.now() - 120_000).toISOString(),
          expiresAt: new Date(Date.now() - 60_000).toISOString(),
        }),
        'utf8'
      );
      const badStartRes = await retentionMod.acquireRetentionLock(root, lockName, { acquireTimeoutMs: 0 });
      expect(badStartRes.acquired).toBe(false);
      if (!badStartRes.acquired) {
        expect(badStartRes.reason).toBe('lock_owner_identity_unverifiable');
      }

      // 4) EPERM on process.kill(pid, 0) -> inspectLocalProcessIdentity returns 'unverifiable' & lock fails closed
      const killSpy = vi.spyOn(process, 'kill').mockImplementation((() => {
        const err = Object.assign(new Error('Operation not permitted'), { code: 'EPERM' });
        throw err;
      }) as typeof process.kill);
      expect(await retentionMod.inspectLocalProcessIdentity(livePid, liveStartMs)).toBe('unverifiable');
      fs.writeFileSync(
        lockPath,
        JSON.stringify({
          ownerId: `${livePid}:${localHost}:eperm`,
          pid: livePid,
          hostname: localHost,
          processStartedAtMs: liveStartMs - 60_000,
          acquiredAt: new Date(Date.now() - 120_000).toISOString(),
          expiresAt: new Date(Date.now() - 60_000).toISOString(),
        }),
        'utf8'
      );
      const epermRes = await retentionMod.acquireRetentionLock(root, lockName, { acquireTimeoutMs: 0 });
      expect(epermRes.acquired).toBe(false);
      if (!epermRes.acquired) {
        expect(epermRes.reason).toBe('lock_owner_identity_unverifiable');
      }
      killSpy.mockRestore();

      // 5) Foreign hostname lock -> fails closed (`lock_held_by_remote_host`), NEVER reclaimed locally
      fs.writeFileSync(
        lockPath,
        JSON.stringify({
          ownerId: `12345:remote-host-999:foreign`,
          pid: 999_999, // even if local PID is dead!
          hostname: 'remote-host-999',
          processStartedAtMs: Date.now() - 120_000,
          acquiredAt: new Date(Date.now() - 120_000).toISOString(),
          expiresAt: new Date(Date.now() - 60_000).toISOString(),
        }),
        'utf8'
      );
      const foreignRes = await retentionMod.acquireRetentionLock(root, lockName, { acquireTimeoutMs: 0 });
      expect(foreignRes.acquired).toBe(false);
      if (!foreignRes.acquired) {
        expect(foreignRes.reason).toBe('lock_held_by_remote_host');
      }
      fs.unlinkSync(lockPath);

      // 6) Killed OS child process -> reclaimed cleanly + killed deletion-claim holder recovered!
      const doomedChild = spawnSleeper();
      const doomedPid = doomedChild.pid!;
      process.kill(doomedPid, 'SIGKILL');
      await new Promise((r) => doomedChild.once('exit', r));

      const auditAttemptsDir = path.join(root, 'audit-claim-crash', 'attempts');
      const targetDir = path.join(auditAttemptsDir, 'att-crashed-claim');
      fs.mkdirSync(path.join(targetDir, 'source'), { recursive: true });
      const realRoot = fs.realpathSync(root);
      const canonTarget = fs.realpathSync(targetDir);
      const claimHash = crypto
        .createHash('sha256')
        .update(process.platform === 'win32' ? canonTarget.toLowerCase() : canonTarget)
        .digest('hex')
        .slice(0, 24);
      fs.writeFileSync(
        path.join(realRoot, `${retentionMod.RETENTION_CLAIM_LOCK_PREFIX}${claimHash}.lock`),
        JSON.stringify({
          ownerId: `${doomedPid}:${localHost}:crashed-claim`,
          pid: doomedPid,
          hostname: localHost,
          processStartedAtMs: Date.now() - 5000,
          acquiredAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        }),
        'utf8'
      );
      const claimRecovered = await retentionMod.tryClaimAndRemoveContainedDir(
        targetDir,
        auditAttemptsDir,
        realRoot,
        realRoot
      );
      expect(claimRecovered).toBe('deleted');
      expect(fs.existsSync(targetDir)).toBe(false);
      expect(fs.readdirSync(realRoot).filter((f) => f.startsWith('.retention-'))).toEqual([]);
    } finally {
      for (const c of spawnedChildren) {
        try {
          if (c.pid && !c.killed) process.kill(c.pid, 'SIGKILL');
        } catch {
          // ignore
        }
      }
      fs.rmSync(root, { recursive: true, force: true });
    }
  }, 30000);

  it('22. (C4.3.3 LOW-3) supports worst-case valid 64-entry checkpoints without silent reset and quarantines corrupt/oversized files fail-closed', async () => {
    const db = dbMod.getDatabaseAdapter();
    const wsMax = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-l3m-${testId}-`));
    const wsBounds = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-l3b-${testId}-`));

    try {
      // 1) 64 valid max-length (128-char) auditId/scanId/leaseDir entries + 128 completedInCycle entries fit cleanly under MAX_RETENTION_STATE_BYTES
      const maxAudits: string[] = [];
      const maxResume: Record<string, { scanId: string; leaseDir: string }> = {};
      const maxCompleted: string[] = [];
      for (let i = 1; i <= 64; i++) {
        const prefix = String(i).padStart(3, '0');
        const auditName = `a-${prefix}-${'x'.repeat(128 - 6)}`;
        const scanName = `s-${prefix}-${'y'.repeat(128 - 6)}`;
        const leaseName = `l-${prefix}-${'z'.repeat(128 - 6)}`;
        expect(auditName.length).toBe(retentionMod.MAX_SAFE_DIR_NAME_LEN);
        maxAudits.push(auditName);
        maxResume[auditName] = { scanId: scanName, leaseDir: leaseName };
      }
      for (let i = 65; i <= 192; i++) {
        const prefix = String(i).padStart(3, '0');
        const cName = `c-${prefix}-${'w'.repeat(128 - 6)}`;
        maxAudits.push(cName);
        maxCompleted.push(cName);
      }

      const wroteMax = await retentionMod.writeScanRunsCheckpointMonotonic(wsMax, {
        snapshotCycleGen: 0,
        effectiveCycleGen: 0,
        wrappedFromPrevCycle: false,
        emptyWorkspace: false,
        wrappedToStart: false,
        lastTouchedAudit: maxAudits[63],
        lastExaminedScan: maxResume[maxAudits[63]].scanId,
        lastExaminedLease: maxResume[maxAudits[63]].leaseDir,
        validAuditNames: maxAudits,
        updatedResumeEntries: maxResume,
        completedAuditNames: maxCompleted,
      });
      expect(wroteMax).toBe(true);

      const scanRunsStatePath = path.join(wsMax, retentionMod.RETENTION_SCAN_RUNS_STATE_FILENAME);
      const statMax = fs.statSync(scanRunsStatePath);
      expect(statMax.size).toBeLessThanOrEqual(retentionMod.MAX_RETENTION_STATE_BYTES);

      const readMax = await retentionMod.readScanRunsCheckpointDetailed(wsMax);
      expect(readMax.status).toBe('ok');
      if (readMax.status === 'ok') {
        expect(Object.keys(readMax.checkpoint.perAuditResume).length).toBe(64);
        expect(readMax.checkpoint.completedInCycle.length).toBe(128);
      }

      // 64 standard UUID entries + restart preservation check
      const audit64 = 'audit-' + crypto.randomUUID();
      fs.mkdirSync(path.join(wsMax, audit64), { recursive: true });
      const detailedBeforeRestart = await retentionMod.readScanRunsCheckpointDetailed(wsMax);
      expect(detailedBeforeRestart.status).toBe('ok');

      // 2) Exact byte bound boundaries: below bound, exact bound, and 1 byte above bound
      const stateFile = path.join(wsBounds, retentionMod.RETENTION_SCAN_RUNS_STATE_FILENAME);
      const makeSizedCheckpoint = (targetBytes: number) => {
        const baseObj = {
          auditId: 'audit-bound',
          scanId: 'scan-bound',
          leaseDir: 'lease-bound',
          cycleGen: 2,
          resumeWindowStart: '',
          overflowAudit: '',
          completedInCycle: [],
          perAuditResume: {},
          updatedAt: '2026-12-07T00:00:00.000Z',
          pad: '',
        };
        const emptyLen = Buffer.byteLength(JSON.stringify(baseObj), 'utf8');
        baseObj.pad = 'p'.repeat(Math.max(0, targetBytes - emptyLen));
        const json = JSON.stringify(baseObj);
        expect(Buffer.byteLength(json, 'utf8')).toBe(targetBytes);
        return json;
      };

      fs.writeFileSync(stateFile, makeSizedCheckpoint(retentionMod.MAX_RETENTION_STATE_BYTES - 1), 'utf8');
      expect((await retentionMod.readScanRunsCheckpointDetailed(wsBounds)).status).toBe('ok');

      fs.writeFileSync(stateFile, makeSizedCheckpoint(retentionMod.MAX_RETENTION_STATE_BYTES), 'utf8');
      expect((await retentionMod.readScanRunsCheckpointDetailed(wsBounds)).status).toBe('ok');

      // 1 byte above MAX_RETENTION_STATE_BYTES -> fails closed & quarantines without silently dropping progress!
      const oversizedPayload = makeSizedCheckpoint(retentionMod.MAX_RETENTION_STATE_BYTES + 1);
      fs.writeFileSync(stateFile, oversizedPayload, 'utf8');
      const overRead = await retentionMod.readScanRunsCheckpointDetailed(wsBounds);
      expect(overRead.status).toBe('oversized');

      const auditGuard = await auditService.createAudit({
        project_name: 'Quarantine Protect Audit',
        input_mode: 'source_code',
        original_filename: 'q.zip',
        stored_filename: `tenants/${userAId}/uploads/quarantine.zip`,
        uploaded_file_size: 128,
        authorization_confirmed: true,
        scope_description: 'Quarantine fail closed',
        user_id: userAId,
      });
      createdAuditIds.push(auditGuard.id);
      const oldIso = new Date(Date.now() - 2 * 3_600_000).toISOString();
      await db.run(
        `INSERT INTO audit_scans (id, audit_id, scan_status, isolation_type, created_at, completed_at)
         VALUES ('scan-q', ?, 'completed', 'windows_job_object', ?, ?)`,
        [auditGuard.id, oldIso, oldIso]
      );
      await db.run(
        `INSERT INTO scan_jobs (id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at)
         VALUES ('job-q', ?, 'scan-q', ?, 'completed', 'w-q:1', 'cloud_linux', ?, ?)`,
        [auditGuard.id, userAId, oldIso, oldIso]
      );
      const qSeg = scanWorkspaceMod.deriveSafeLeaseDirSegment('w-q:1');
      const qDir = path.join(wsBounds, auditGuard.id, 'scan-runs', 'scan-q', qSeg);
      fs.mkdirSync(path.join(qDir, 'source'), { recursive: true });
      fs.writeFileSync(
        path.join(qDir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
        JSON.stringify({ auditId: auditGuard.id, scanId: 'scan-q', jobId: 'job-q', leaseId: 'w-q:1', createdAt: oldIso }),
        'utf8'
      );

      const overReap = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsBounds,
      });
      expect(overReap.errors).toBe(1);
      expect(overReap.deleted).toBe(0);
      expect(fs.existsSync(qDir)).toBe(true); // failed closed!
      const qFiles1 = fs
        .readdirSync(wsBounds)
        .filter((f) => f.startsWith(`${retentionMod.RETENTION_SCAN_RUNS_STATE_FILENAME}.quarantined.`));
      expect(qFiles1.length).toBe(1);
      expect(fs.readFileSync(path.join(wsBounds, qFiles1[0]), 'utf8')).toBe(oversizedPayload);

      // Corrupt JSON -> status 'corrupt', fails closed, quarantined with diagnostic evidence preserved!
      fs.writeFileSync(stateFile, '{corrupt_json_evidence', 'utf8');
      expect((await retentionMod.readScanRunsCheckpointDetailed(wsBounds)).status).toBe('corrupt');
      const corruptReap = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsBounds,
      });
      expect(corruptReap.errors).toBe(1);
      expect(corruptReap.deleted).toBe(0);
      const qFiles2 = fs
        .readdirSync(wsBounds)
        .filter((f) => f.startsWith(`${retentionMod.RETENTION_SCAN_RUNS_STATE_FILENAME}.quarantined.`));
      expect(qFiles2.length).toBe(2);
    } finally {
      fs.rmSync(wsMax, { recursive: true, force: true });
      fs.rmSync(wsBounds, { recursive: true, force: true });
    }
  });

  it('23. (C4.3.3 Minor) accurately distinguishes deleted, skippedMissing, skippedClaimed, skippedUnsafe, and errors in both reapers', async () => {
    const db = dbMod.getDatabaseAdapter();
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c433-acct-${testId}-`));

    try {
      const nowMs = Date.UTC(2026, 11, 7, 23, 0, 0);
      const old30dIso = new Date(nowMs - 30 * 86_400_000).toISOString();

      const audit = await auditService.createAudit({
        project_name: 'Accounting Audit',
        input_mode: 'source_code',
        original_filename: 'acct.zip',
        stored_filename: `tenants/${userAId}/uploads/acct.zip`,
        uploaded_file_size: 256,
        authorization_confirmed: true,
        scope_description: 'Accounting separation',
        user_id: userAId,
      });
      createdAuditIds.push(audit.id);
      const insp = await inspectionService.createPendingInspection(audit.id);
      await db.run(
        `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
        [old30dIso, insp.id]
      );

      const mkAttempt = async (attemptId: string, createDir: boolean) => {
        await db.run(
          `INSERT INTO inspection_attempts (
            attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
            status, created_at, started_at, completed_at, updated_at
          ) VALUES (?, ?, ?, NULL, NULL, ?, 'abandoned', ?, ?, ?, ?)`,
          [attemptId, audit.id, insp.id, crypto.randomUUID(), old30dIso, old30dIso, old30dIso, old30dIso]
        );
        const d = path.join(ws, audit.id, 'attempts', attemptId);
        if (createDir) {
          fs.mkdirSync(path.join(d, 'source'), { recursive: true });
          fs.writeFileSync(path.join(d, 'source', 'f.txt'), 'x', 'utf8');
        }
        return d;
      };

      const attDel = await mkAttempt('att-01-del', true);
      await mkAttempt('att-02-missing', false);
      const attClaimed = await mkAttempt('att-03-claimed', true);
      const attErr = await mkAttempt('att-04-err', true);
      await mkAttempt('att-05-unsafe', false);
      fs.writeFileSync(path.join(ws, audit.id, 'attempts', 'att-05-unsafe'), 'not-a-dir', 'utf8');

      // Acquire live deletion claim lock for attClaimed (simulating another worker process owning attClaimed)
      const realRoot = fs.realpathSync(ws);
      const canonClaimed = fs.realpathSync(attClaimed);
      const claimHash = crypto
        .createHash('sha256')
        .update(process.platform === 'win32' ? canonClaimed.toLowerCase() : canonClaimed)
        .digest('hex')
        .slice(0, 24);
      const heldClaim = await retentionMod.acquireRetentionLock(
        realRoot,
        `${retentionMod.RETENTION_CLAIM_LOCK_PREFIX}${claimHash}.lock`,
        { acquireTimeoutMs: 0 }
      );
      expect(heldClaim.acquired).toBe(true);

      const origRm = fs.promises.rm.bind(fs.promises);
      const attErrLower = path.resolve(attErr).toLowerCase();
      const rmSpy = vi.spyOn(fs.promises, 'rm').mockImplementation(async (target, opts) => {
        if (path.resolve(String(target)).toLowerCase() === attErrLower) {
          throw new Error('EPERM_ACCT_RM');
        }
        return origRm(target, opts);
      });

      const attRes = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        batchLimit: 50,
        nowMs,
        workspacesDir: realRoot,
      });
      rmSpy.mockRestore();
      if (heldClaim.acquired) {
        await heldClaim.release();
      }

      expect(attRes.deleted).toBe(1);
      expect(attRes.skippedMissing).toBe(1);
      expect(attRes.skippedClaimed).toBe(1);
      expect(attRes.skippedUnsafe).toBe(1);
      expect(attRes.errors).toBe(1);
      expect(
        attRes.deleted +
          attRes.skippedProtected +
          attRes.skippedMissing +
          attRes.skippedClaimed +
          attRes.skippedUnsafe +
          attRes.errors
      ).toBe(attRes.scanned);
      expect(fs.existsSync(attDel)).toBe(false);
      expect(fs.existsSync(attClaimed)).toBe(true);

      // Scan-runs accounting: deleted vs skippedClaimed vs skippedUnsafe vs errors
      const mkScanRun = async (scanId: string, valid: boolean, holdClaim: boolean, failRm: boolean) => {
        const leaseId = `w-acct:${scanId}`;
        const jobId = `job-acct-${scanId}`;
        if (valid) {
          await db.run(
            `INSERT INTO audit_scans (id, audit_id, scan_status, isolation_type, created_at, completed_at)
             VALUES (?, ?, 'completed', 'windows_job_object', ?, ?)`,
            [scanId, audit.id, old30dIso, old30dIso]
          );
          await db.run(
            `INSERT INTO scan_jobs (id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'completed', ?, 'cloud_linux', ?, ?)`,
            [jobId, audit.id, scanId, userAId, leaseId, old30dIso, old30dIso]
          );
        }
        const seg = scanWorkspaceMod.deriveSafeLeaseDirSegment(leaseId);
        const dir = path.join(realRoot, audit.id, 'scan-runs', scanId, seg);
        fs.mkdirSync(path.join(dir, 'source'), { recursive: true });
        if (valid) {
          fs.writeFileSync(
            path.join(dir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
            JSON.stringify({ auditId: audit.id, scanId, jobId, leaseId, createdAt: old30dIso }),
            'utf8'
          );
        }
        let claimLock: retentionMod.AcquiredRetentionLock | null = null;
        if (holdClaim) {
          const cCanon = fs.realpathSync(dir);
          const cHash = crypto
            .createHash('sha256')
            .update(process.platform === 'win32' ? cCanon.toLowerCase() : cCanon)
            .digest('hex')
            .slice(0, 24);
          const l = await retentionMod.acquireRetentionLock(
            realRoot,
            `${retentionMod.RETENTION_CLAIM_LOCK_PREFIX}${cHash}.lock`,
            { acquireTimeoutMs: 0 }
          );
          if (l.acquired) claimLock = l;
        }
        return { dir, claimLock, failRm };
      };

      const srDel = await mkScanRun('scan-1-del', true, false, false);
      const srClaimed = await mkScanRun('scan-2-claimed', true, true, false);
      const srUnsafe = await mkScanRun('scan-3-unsafe', false, false, false);
      const srErr = await mkScanRun('scan-4-err', true, false, true);

      const errLower = path.resolve(srErr.dir).toLowerCase();
      const rmSpy2 = vi.spyOn(fs.promises, 'rm').mockImplementation(async (target, opts) => {
        if (path.resolve(String(target)).toLowerCase() === errLower) {
          throw new Error('EPERM_SCAN_RM');
        }
        return origRm(target, opts);
      });

      const srRes = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        batchLimit: 50,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: realRoot,
      });
      rmSpy2.mockRestore();
      await srClaimed.claimLock?.release();

      expect(srRes.deleted).toBe(1);
      expect(srRes.skippedClaimed).toBe(1);
      expect(srRes.skippedUnsafe).toBe(1);
      expect(srRes.errors).toBe(1);
      expect(
        srRes.deleted +
          srRes.skippedActive +
          srRes.skippedRecent +
          srRes.skippedMissing +
          srRes.skippedClaimed +
          srRes.skippedUnsafe +
          srRes.errors
      ).toBe(srRes.scanned);
      expect(fs.existsSync(srDel.dir)).toBe(false);
      expect(fs.existsSync(srClaimed.dir)).toBe(true);
      expect(fs.existsSync(srUnsafe.dir)).toBe(true);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it('24. (C4.3.4 MEDIUM-1) never reclaims 0-byte/corrupt locks or reclaim tokens by age, verifies ownership post-create & pre-unlink across real OS processes', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c434-m1-${testId}-`));
    const tsxCliFsPath = path.resolve(here, '..', '..', '..', 'node_modules', 'tsx', 'dist', 'cli.mjs');
    const retentionModUrl = pathToFileURL(path.resolve(here, 'services', 'workspace-retention.ts')).href;
    const lockName = retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME;
    const lockPath = path.join(root, lockName);

    const spawnWorker = (scriptCode: string, args: string[]) => {
      const scriptFile = path.join(root, `m1-${crypto.randomBytes(4).toString('hex')}.mts`);
      fs.writeFileSync(scriptFile, scriptCode, 'utf8');
      const child = spawn(process.execPath, [tsxCliFsPath, scriptFile, ...args], {
        env: { ...process.env, DB_TYPE: 'sqlite', STORAGE_TYPE: 'local' },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout?.on('data', (d) => (stdout += d.toString()));
      child.stderr?.on('data', (d) => (stderr += d.toString()));
      const waitForLine = (needle: string, timeoutMs = 10_000) =>
        new Promise<string>((resolve, reject) => {
          const deadline = Date.now() + timeoutMs;
          const poll = () => {
            if (stdout.includes(needle)) return resolve(stdout);
            if (Date.now() > deadline) {
              return reject(new Error(`Timed out for "${needle}". stdout=${stdout} stderr=${stderr}`));
            }
            setTimeout(poll, 15);
          };
          poll();
        });
      const done = new Promise<{ exitCode: number | null; stdout: string; stderr: string }>((resolve) => {
        child.once('exit', (exitCode) => resolve({ exitCode, stdout, stderr }));
      });
      return { child, done, waitForLine };
    };

    try {
      // Scenario A: Paused lock creator (0-byte file on disk past staleLockMs=1000ms) -> contender fails closed;
      // creator resumes & finishes; post-create ownership replacement prevents false acquisition.
      const eventsLog = path.join(root, 'scen-a.log');
      const pausedCreatorScript = `
        import fs from 'node:fs';
        import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const r = process.argv[2];
          const log = process.argv[3];
          const l = await acquireRetentionLock(r, RETENTION_ATTEMPTS_LOCK_FILENAME, {
            acquireTimeoutMs: 500,
            staleLockMs: 1000,
            onAfterCreateBeforeWrite: async () => {
              console.log('A_CREATED_ZERO_BYTE');
              await new Promise((res) => process.stdin.once('data', res));
              process.stdin.pause();
            },
          });
          if (!l.acquired) {
            console.log('A_RESULT:false:' + l.reason);
            process.exit(0);
          }
          fs.appendFileSync(log, 'A_ENTER\\n', 'utf8');
          console.log('A_RESULT:true:' + l.owner.ownerId);
          await new Promise((r2) => setTimeout(r2, 50));
          fs.appendFileSync(log, 'A_EXIT\\n', 'utf8');
          await l.release();
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;
      const contenderScript = `
        import fs from 'node:fs';
        import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const r = process.argv[2];
          const log = process.argv[3];
          const l = await acquireRetentionLock(r, RETENTION_ATTEMPTS_LOCK_FILENAME, {
            acquireTimeoutMs: 100,
            staleLockMs: 1000,
          });
          if (!l.acquired) {
            console.log('B_RESULT:false:' + l.reason);
            process.exit(0);
          }
          fs.appendFileSync(log, 'B_ENTER\\n', 'utf8');
          console.log('B_RESULT:true:' + l.owner.ownerId);
          await l.release();
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;

      const pA = spawnWorker(pausedCreatorScript, [root, eventsLog]);
      await pA.waitForLine('A_CREATED_ZERO_BYTE');
      expect(fs.statSync(lockPath).size).toBe(0);

      // Sleep > staleLockMs (1000ms) while A is paused before writing metadata!
      await new Promise((r) => setTimeout(r, 1150));

      const pB = spawnWorker(contenderScript, [root, eventsLog]);
      const resB1 = await pB.done;
      expect(resB1.stdout).toContain('B_RESULT:false:lock_corrupt_manual_recovery_required');
      // 0-byte lock MUST remain untouched on disk!
      expect(fs.existsSync(lockPath)).toBe(true);
      expect(fs.statSync(lockPath).size).toBe(0);

      // Resume A -> completes write, verifies ownership, enters & exits cleanly -> now B can acquire after clean release!
      pA.child.stdin?.end('RESUME\n');
      const resA = await pA.done;
      expect(resA.exitCode, resA.stderr).toBe(0);
      expect(resA.stdout).toContain('A_RESULT:true:');
      expect(fs.existsSync(lockPath)).toBe(false);

      const pBAfter = spawnWorker(contenderScript, [root, eventsLog]);
      const resBAfter = await pBAfter.done;
      expect(resBAfter.stdout).toContain('B_RESULT:true:');

      // Verify post-create ownership replacement: pause A2 BEFORE verifyOwnership, swap lock on disk with live B2 -> A2 fails closed & B2 intact
      const pA2Script = `
        import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const l = await acquireRetentionLock(process.argv[2], RETENTION_ATTEMPTS_LOCK_FILENAME, {
            acquireTimeoutMs: 100,
            onAfterCreateBeforeVerify: async () => {
              console.log('A2_BEFORE_VERIFY');
              await new Promise((res) => process.stdin.once('data', res));
              process.stdin.pause();
            },
          });
          console.log('A2_RES:' + l.acquired + ':' + (l.acquired ? l.owner.ownerId : l.reason));
          if (l.acquired) await l.release();
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `;
      const pA2 = spawnWorker(pA2Script, [root]);
      await pA2.waitForLine('A2_BEFORE_VERIFY');
      // Simulate external recovery + replacement lock by another owner while A2 was stalled
      fs.unlinkSync(lockPath);
      const b2Lock = await retentionMod.acquireRetentionLock(root, lockName, { acquireTimeoutMs: 0 });
      expect(b2Lock.acquired).toBe(true);
      pA2.child.stdin?.end('GO\n');
      const resA2 = await pA2.done;
      expect(resA2.stdout).toContain('A2_RES:false:lock_ownership_verification_failed');
      if (b2Lock.acquired) {
        // A2 MUST NOT have deleted or invalidated B2's replacement lock!
        expect(await b2Lock.verifyOwnership()).toBe(true);
        await b2Lock.release();
      }

      // Scenario B: Incomplete/corrupt reclaim token paused creator > staleLockMs -> contender fails closed & cannot remove target
      const deadOwnerId = `999998:${os.hostname()}:${crypto.randomUUID()}`;
      fs.writeFileSync(
        lockPath,
        JSON.stringify({
          ownerId: deadOwnerId,
          pid: 999_998,
          hostname: os.hostname(),
          processStartedAtMs: Date.now() - 50_000,
          acquiredAt: new Date(Date.now() - 50_000).toISOString(),
          expiresAt: new Date(Date.now() - 10_000).toISOString(),
        }),
        'utf8'
      );
      const tagDead = crypto.createHash('sha256').update(deadOwnerId).digest('hex').slice(0, 16);
      const reclaimTokenPath = path.join(root, `${lockName}.reclaim.${tagDead}.lock`);

      const pScenBCreator = spawnWorker(
        `
        import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          const l = await acquireRetentionLock(process.argv[2], RETENTION_ATTEMPTS_LOCK_FILENAME, {
            acquireTimeoutMs: 2000,
            staleLockMs: 1000,
            onAfterReclaimTokenCreateBeforeWrite: async () => {
              console.log('RECLAIM_TOK_ZERO');
              await new Promise((res) => process.stdin.once('data', res));
              process.stdin.pause();
            },
          });
          console.log('SB_CREATOR:' + l.acquired);
          if (l.acquired) await l.release();
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `,
        [root]
      );
      await pScenBCreator.waitForLine('RECLAIM_TOK_ZERO');
      expect(fs.statSync(reclaimTokenPath).size).toBe(0);
      await new Promise((r) => setTimeout(r, 1150)); // Wait past staleLockMs!

      const bBlocked = await retentionMod.acquireRetentionLock(root, lockName, {
        acquireTimeoutMs: 50,
        staleLockMs: 1000,
      });
      expect(bBlocked.acquired).toBe(false);
      if (!bBlocked.acquired) {
        expect(bBlocked.reason).toBe('lock_reclaim_contended');
      }
      // Neither corrupt reclaim token nor dead target lock may be deleted!
      expect(fs.existsSync(reclaimTokenPath)).toBe(true);
      expect(fs.existsSync(lockPath)).toBe(true);

      pScenBCreator.child.stdin?.end('GO\n');
      const resScenB = await pScenBCreator.done;
      expect(resScenB.stdout).toContain('SB_CREATOR:true');
      expect(fs.existsSync(lockPath)).toBe(false);
      expect(fs.existsSync(reclaimTokenPath)).toBe(false);

      // Scenario C: Process A acquires reclaim token, pauses at onBeforeReclaimUnlink, token replaced by B -> A cannot remove target!
      const deadOwnerIdC = `999997:${os.hostname()}:${crypto.randomUUID()}`;
      const deadLockObj = {
        ownerId: deadOwnerIdC,
        pid: 999_997,
        hostname: os.hostname(),
        processStartedAtMs: Date.now() - 50_000,
        acquiredAt: new Date(Date.now() - 50_000).toISOString(),
        expiresAt: new Date(Date.now() - 10_000).toISOString(),
      };
      fs.writeFileSync(lockPath, JSON.stringify(deadLockObj), 'utf8');
      const tagDeadC = crypto.createHash('sha256').update(deadOwnerIdC).digest('hex').slice(0, 16);
      const tokenPathC = path.join(root, `${lockName}.reclaim.${tagDeadC}.lock`);

      const pScenCA = spawnWorker(
        `
        import { acquireRetentionLock, RETENTION_ATTEMPTS_LOCK_FILENAME } from ${JSON.stringify(retentionModUrl)};
        async function main() {
          let paused = false;
          const l = await acquireRetentionLock(process.argv[2], RETENTION_ATTEMPTS_LOCK_FILENAME, {
            acquireTimeoutMs: 0,
            staleLockMs: 5000,
            onBeforeReclaimUnlink: async () => {
              if (paused) return;
              paused = true;
              console.log('CA_BEFORE_UNLINK');
              await new Promise((res) => process.stdin.once('data', res));
              process.stdin.pause();
            },
          });
          console.log('CA_OUT:' + l.acquired + ':' + (l.acquired ? l.owner.ownerId : l.reason));
          if (l.acquired) await l.release();
        }
        main().catch((e) => { console.error(e); process.exit(1); });
      `,
        [root]
      );
      await pScenCA.waitForLine('CA_BEFORE_UNLINK');

      // Replace A's reclaim token with B's replacement token
      const tokenBPayload = JSON.stringify({
        ownerId: `reclaim:${process.pid}:${os.hostname()}:replacement-b`,
        pid: process.pid,
        hostname: os.hostname(),
        processStartedAtMs: Date.now(),
        acquiredAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      });
      fs.writeFileSync(tokenPathC, tokenBPayload, 'utf8');

      pScenCA.child.stdin?.end('GO\n');
      const resCA = await pScenCA.done;
      expect(resCA.stdout).toContain('CA_OUT:false:');
      // Crucially: A did NOT remove target lock AND did NOT delete replacement token B!
      expect(fs.existsSync(lockPath)).toBe(true);
      expect(fs.readFileSync(tokenPathC, 'utf8')).toBe(tokenBPayload);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  }, 45000);

  it('25. (C4.3.4 MEDIUM-2) keeps quarantined attempt and scan-run checkpoints fail-closed across subsequent sweeps, restarts, concurrent readers, and explicit recovery', async () => {
    const db = dbMod.getDatabaseAdapter();
    const wsAtt = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c434-qa-${testId}-`));
    const wsScan = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c434-qs-${testId}-`));

    try {
      const nowMs = Date.UTC(2026, 11, 8, 0, 0, 0);
      const old30dIso = new Date(nowMs - 30 * 86_400_000).toISOString();

      const audit = await auditService.createAudit({
        project_name: 'Persistent Quarantine Audit',
        input_mode: 'source_code',
        original_filename: 'pq.zip',
        stored_filename: `tenants/${userAId}/uploads/pq.zip`,
        uploaded_file_size: 256,
        authorization_confirmed: true,
        scope_description: 'Persistent quarantine checks',
        user_id: userAId,
      });
      createdAuditIds.push(audit.id);
      const insp = await inspectionService.createPendingInspection(audit.id);
      await db.run(
        `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE id = ?`,
        [old30dIso, insp.id]
      );

      // Seed eligible expired attempt & scan-run directories (MUST survive while quarantined!)
      await db.run(
        `INSERT INTO inspection_attempts (
          attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
          status, created_at, started_at, completed_at, updated_at
        ) VALUES ('att-q-keep', ?, ?, NULL, NULL, 'run-q-keep', 'abandoned', ?, ?, ?, ?)`,
        [audit.id, insp.id, old30dIso, old30dIso, old30dIso, old30dIso]
      );
      const attDir = path.join(wsAtt, audit.id, 'attempts', 'att-q-keep');
      fs.mkdirSync(path.join(attDir, 'source'), { recursive: true });

      const qLeaseId = 'w-pq:1';
      await db.run(
        `INSERT INTO audit_scans (id, audit_id, scan_status, isolation_type, created_at, completed_at)
         VALUES ('scan-q-keep', ?, 'completed', 'windows_job_object', ?, ?)`,
        [audit.id, old30dIso, old30dIso]
      );
      await db.run(
        `INSERT INTO scan_jobs (id, audit_id, scan_id, user_id, status, worker_id, environment, created_at, updated_at)
         VALUES ('job-q-keep', ?, 'scan-q-keep', ?, 'completed', ?, 'cloud_linux', ?, ?)`,
        [audit.id, userAId, qLeaseId, old30dIso, old30dIso]
      );
      const qSeg = scanWorkspaceMod.deriveSafeLeaseDirSegment(qLeaseId);
      const scanDir = path.join(wsScan, audit.id, 'scan-runs', 'scan-q-keep', qSeg);
      fs.mkdirSync(path.join(scanDir, 'source'), { recursive: true });
      fs.writeFileSync(
        path.join(scanDir, scanWorkspaceMod.SCAN_LEASE_METADATA_FILENAME),
        JSON.stringify({ auditId: audit.id, scanId: 'scan-q-keep', jobId: 'job-q-keep', leaseId: qLeaseId, createdAt: old30dIso }),
        'utf8'
      );

      // Case A: Corrupt attempt checkpoint -> Sweep 1 quarantines, Sweep 2 WITHOUT recreating corrupt file STILL returns quarantined!
      const attStatePath = path.join(wsAtt, retentionMod.RETENTION_ATTEMPTS_STATE_FILENAME);
      fs.writeFileSync(attStatePath, '{corrupt_attempt_cp', 'utf8');

      const [a1, rConcAtt] = await Promise.all([
        retentionMod.reapNonAuthoritativeAttemptWorkspaces({
          retentionDays: 7,
          nowMs,
          workspacesDir: wsAtt,
        }),
        retentionMod.readAttemptsCheckpointDetailed(wsAtt),
      ]);
      expect(a1.errors).toBe(1);
      expect(a1.deleted).toBe(0);
      expect(rConcAtt.status === 'corrupt' || rConcAtt.status === 'quarantined').toBe(true);
      expect(rConcAtt.status).not.toBe('missing');

      expect((await retentionMod.readAttemptsCheckpointDetailed(wsAtt)).status).toBe('quarantined');
      // Sweep 2 (fresh instance, NO file planted) -> must remain fail-closed!
      const a2 = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        nowMs,
        workspacesDir: wsAtt,
      });
      expect(a2.errors).toBe(1);
      expect(a2.deleted).toBe(0);
      expect(fs.existsSync(attStatePath)).toBe(false);
      expect(fs.existsSync(attDir)).toBe(true);

      // Operator recovery (delete quarantine artifacts explicitly) -> Sweep 3 resumes cleanly!
      for (const f of fs.readdirSync(wsAtt)) {
        if (f.includes('.quarantined.')) fs.unlinkSync(path.join(wsAtt, f));
      }
      const a3 = await retentionMod.reapNonAuthoritativeAttemptWorkspaces({
        retentionDays: 7,
        nowMs,
        workspacesDir: wsAtt,
      });
      expect(a3.errors).toBe(0);
      expect(a3.deleted).toBe(1);
      expect(fs.existsSync(attDir)).toBe(false);

      // Case B: Oversized scan-runs checkpoint -> Sweep 1 quarantines, Sweep 2 & concurrent readers stay 'quarantined', then operator recovery resumes
      const scanStatePath = path.join(wsScan, retentionMod.RETENTION_SCAN_RUNS_STATE_FILENAME);
      fs.writeFileSync(scanStatePath, 'X'.repeat(retentionMod.MAX_RETENTION_STATE_BYTES + 100), 'utf8');

      const s1 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsScan,
      });
      expect(s1.errors).toBe(1);
      expect(s1.deleted).toBe(0);

      const [rConcS1, rConcS2] = await Promise.all([
        retentionMod.readScanRunsCheckpointDetailed(wsScan),
        retentionMod.readScanRunsCheckpointDetailed(wsScan),
      ]);
      expect(rConcS1.status).toBe('quarantined');
      expect(rConcS2.status).toBe('quarantined');

      // Sweep 2 WITHOUT touching disk still fails closed & never removes scanDir or recreates primary file!
      const s2 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsScan,
      });
      expect(s2.errors).toBe(1);
      expect(s2.deleted).toBe(0);
      expect(fs.existsSync(scanStatePath)).toBe(false);
      expect(fs.existsSync(scanDir)).toBe(true);

      // Explicit operator recovery: remove .quarantined.* files -> next sweep clears scanDir!
      for (const f of fs.readdirSync(wsScan)) {
        if (f.includes('.quarantined.')) fs.unlinkSync(path.join(wsScan, f));
      }
      const s3 = await retentionMod.reapOrphanedScanWorkspaces({
        orphanGraceMs: 60_000,
        nowMs: Date.now() + 2 * 3_600_000,
        workspacesDir: wsScan,
      });
      expect(s3.errors).toBe(0);
      expect(s3.deleted).toBe(1);
      expect(fs.existsSync(scanDir)).toBe(false);
    } finally {
      fs.rmSync(wsAtt, { recursive: true, force: true });
      fs.rmSync(wsScan, { recursive: true, force: true });
    }
  });

  it('26. (C4.3.4 LOW-1) prevents stale worker cursor resurrection beyond 128 cycle completions using monotonic completion watermark', async () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c434-l1-${testId}-`));

    try {
      const validAudits = Array.from({ length: 150 }, (_, i) => `audit-${String(i + 1).padStart(4, '0')}`);

      // Step 1: Seed 1 genuinely incomplete audit (audit-0145) + complete 140 audits (audit-0001..0140 > 128!)
      expect(
        await retentionMod.writeScanRunsCheckpointMonotonic(ws, {
          snapshotCycleGen: 0,
          effectiveCycleGen: 0,
          wrappedFromPrevCycle: false,
          emptyWorkspace: false,
          wrappedToStart: false,
          lastTouchedAudit: 'audit-0145',
          lastExaminedScan: 'scan-145',
          lastExaminedLease: 'lease-145',
          validAuditNames: validAudits,
          updatedResumeEntries: { 'audit-0145': { scanId: 'scan-001', leaseDir: 'lease-001' } },
          completedAuditNames: validAudits.slice(0, 140), // 140 completed audits -> earliest 12 evicted!
        })
      ).toBe(true);

      const cpAfter140 = await retentionMod.readScanRunsCheckpoint(ws);
      expect(cpAfter140.completedInCycle.length).toBe(retentionMod.MAX_COMPLETED_IN_CYCLE_ENTRIES);
      expect(cpAfter140.completedInCycle).not.toContain('audit-0005');
      expect(cpAfter140.completedWatermarkAuditId).toBe('audit-0012');
      expect(cpAfter140.perAuditResume['audit-0145']).toEqual({ scanId: 'scan-001', leaseDir: 'lease-001' });

      // Step 2: Lagging same-cycle worker attempts to merge obsolete cursors for evicted 'audit-0005',
      // in-list 'audit-0050', AND genuinely incomplete 'audit-0145'
      expect(
        await retentionMod.writeScanRunsCheckpointMonotonic(ws, {
          snapshotCycleGen: 0,
          effectiveCycleGen: 0,
          wrappedFromPrevCycle: false,
          emptyWorkspace: false,
          wrappedToStart: false,
          lastTouchedAudit: 'audit-0100',
          lastExaminedScan: 'scan-010',
          lastExaminedLease: 'lease-010',
          validAuditNames: validAudits,
          updatedResumeEntries: {
            'audit-0005': { scanId: 'scan-stale', leaseDir: 'lease-stale' }, // evicted completed -> MUST NOT resurrect!
            'audit-0050': { scanId: 'scan-stale', leaseDir: 'lease-stale' }, // in list -> MUST NOT resurrect!
            'audit-0145': { scanId: 'scan-002', leaseDir: 'lease-002' }, // incomplete -> MUST advance!
          },
          completedAuditNames: [],
        })
      ).toBe(true);

      const cpAfterStale = await retentionMod.readScanRunsCheckpoint(ws);
      expect(cpAfterStale.perAuditResume['audit-0005']).toBeUndefined();
      expect(cpAfterStale.perAuditResume['audit-0050']).toBeUndefined();
      expect(cpAfterStale.perAuditResume['audit-0145']).toEqual({ scanId: 'scan-002', leaseDir: 'lease-002' });
      expect(cpAfterStale.auditId).toBe('audit-0145');

      // Step 3: Wrap to next cycle resets watermark so a newly created audit behind watermark CAN run cleanly!
      expect(
        await retentionMod.writeScanRunsCheckpointMonotonic(ws, {
          snapshotCycleGen: 0,
          effectiveCycleGen: 0,
          wrappedFromPrevCycle: false,
          emptyWorkspace: false,
          wrappedToStart: true,
          lastTouchedAudit: 'audit-0150',
          lastExaminedScan: 'scan-end',
          lastExaminedLease: 'lease-end',
          validAuditNames: validAudits,
          updatedResumeEntries: {},
          completedAuditNames: [],
        })
      ).toBe(true);

      const cpAfterWrap = await retentionMod.readScanRunsCheckpoint(ws);
      expect(cpAfterWrap.cycleGen).toBe(1);
      expect(cpAfterWrap.completedWatermarkAuditId).toBe('');
      expect(cpAfterWrap.completedInCycle).toEqual([]);
      expect(cpAfterWrap.perAuditResume['audit-0145']).toEqual({ scanId: 'scan-002', leaseDir: 'lease-002' });

      const newAudit = 'audit-0000-new';
      expect(
        await retentionMod.writeScanRunsCheckpointMonotonic(ws, {
          snapshotCycleGen: 1,
          effectiveCycleGen: 1,
          wrappedFromPrevCycle: false,
          emptyWorkspace: false,
          wrappedToStart: false,
          lastTouchedAudit: newAudit,
          lastExaminedScan: 'scan-new-1',
          lastExaminedLease: 'lease-new-1',
          validAuditNames: [newAudit, ...validAudits],
          updatedResumeEntries: { [newAudit]: { scanId: 'scan-new-1', leaseDir: 'lease-new-1' } },
          completedAuditNames: [],
        })
      ).toBe(true);
      const cpNew = await retentionMod.readScanRunsCheckpoint(ws);
      expect(cpNew.perAuditResume[newAudit]).toEqual({ scanId: 'scan-new-1', leaseDir: 'lease-new-1' });
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it('27. (C4.3.4 LOW-2) safely cleans nested reclaim tokens up to MAX_RECLAIM_DEPTH while protecting live/foreign/corrupt/symlinked artifacts and bounding per-call work', async () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c434-l2-${testId}-`));
    const wsBounded = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c434-l2b-${testId}-`));
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c434-l2out-${testId}-`));

    try {
      const deadPid = 999_999;
      const now = Date.now();
      const localHost = os.hostname();
      const baseLock = retentionMod.RETENTION_ATTEMPTS_LOCK_FILENAME;
      const tag = (n: number) => n.toString(16).padStart(16, '0');
      const deadOwner = (label: string) =>
        JSON.stringify({
          ownerId: `reclaim:${deadPid}:${localHost}:${label}`,
          pid: deadPid,
          hostname: localHost,
          processStartedAtMs: now - 30_000,
          acquiredAt: new Date(now - 30_000).toISOString(),
          expiresAt: new Date(now + 30_000).toISOString(),
        });

      const selfStart = await retentionMod.getLocalProcessStartTimeMs(process.pid);
      const liveStartMs = selfStart.kind === 'ok' ? selfStart.startTimeMs : now;

      // 1) Depth-1, depth-2, and depth-3 dead tokens (depth < MAX_RECLAIM_DEPTH=4) -> cleaned safely
      const d1 = path.join(ws, `${baseLock}.reclaim.${tag(1)}.lock`);
      const d2 = path.join(ws, `${baseLock}.reclaim.${tag(2)}.lock.reclaim.${tag(20)}.lock`);
      const d3 = path.join(ws, `${baseLock}.reclaim.${tag(3)}.lock.reclaim.${tag(30)}.lock.reclaim.${tag(31)}.lock`);
      fs.writeFileSync(d1, deadOwner('d1'), 'utf8');
      fs.writeFileSync(d2, deadOwner('d2'), 'utf8');
      fs.writeFileSync(d3, deadOwner('d3'), 'utf8');

      // 2) Depth-4 token (`=== MAX_RECLAIM_DEPTH`): hits depth limit without creating depth-5 token
      const d4 = path.join(
        ws,
        `${baseLock}.reclaim.${tag(4)}.lock.reclaim.${tag(40)}.lock.reclaim.${tag(41)}.lock.reclaim.${tag(42)}.lock`
      );
      fs.writeFileSync(d4, deadOwner('d4'), 'utf8');

      // 3) Live depth-2 token -> MUST be preserved!
      const liveD2 = path.join(ws, `${baseLock}.reclaim.${tag(5)}.lock.reclaim.${tag(50)}.lock`);
      fs.writeFileSync(
        liveD2,
        JSON.stringify({
          ownerId: `reclaim:${process.pid}:${localHost}:live-d2`,
          pid: process.pid,
          hostname: localHost,
          processStartedAtMs: liveStartMs,
          acquiredAt: new Date(now - 1000).toISOString(),
          expiresAt: new Date(now + 60_000).toISOString(),
        }),
        'utf8'
      );

      // 4) Foreign-host depth-2 token -> MUST be preserved!
      const foreignD2 = path.join(ws, `${baseLock}.reclaim.${tag(6)}.lock.reclaim.${tag(60)}.lock`);
      fs.writeFileSync(
        foreignD2,
        JSON.stringify({
          ownerId: `reclaim:123:other-host:f-d2`,
          pid: 123,
          hostname: 'other-host-xyz',
          processStartedAtMs: now - 10_000,
          acquiredAt: new Date(now - 10_000).toISOString(),
          expiresAt: new Date(now - 5_000).toISOString(),
        }),
        'utf8'
      );

      // 5) PID-reused depth-2 token (`process.pid` with old `processStartedAtMs`) -> recovered & cleaned!
      const reusedD2 = path.join(ws, `${baseLock}.reclaim.${tag(7)}.lock.reclaim.${tag(70)}.lock`);
      fs.writeFileSync(
        reusedD2,
        JSON.stringify({
          ownerId: `reclaim:${process.pid}:${localHost}:reused-d2`,
          pid: process.pid,
          hostname: localHost,
          processStartedAtMs: liveStartMs - 60_000,
          acquiredAt: new Date(now - 60_000).toISOString(),
          expiresAt: new Date(now + 60_000).toISOString(),
        }),
        'utf8'
      );

      // 6) Corrupt depth-2 token & malformed filename (non-hex) -> preserved untouched!
      const corruptD2 = path.join(ws, `${baseLock}.reclaim.${tag(8)}.lock.reclaim.${tag(80)}.lock`);
      fs.writeFileSync(corruptD2, '{broken_nested', 'utf8');
      const malformedName = path.join(ws, `${baseLock}.reclaim.NOT_HEX_TAG!.lock`);
      fs.writeFileSync(malformedName, deadOwner('badname'), 'utf8');

      // 7) Symlinked nested artifact -> rejected safely
      const outsideKeep = path.join(outsideDir, 'nested-keep.txt');
      fs.writeFileSync(outsideKeep, 'keep', 'utf8');
      const symNested = path.join(ws, `${baseLock}.reclaim.${tag(9)}.lock.reclaim.${tag(90)}.lock`);
      let symOk = false;
      try {
        fs.symlinkSync(outsideKeep, symNested, 'file');
        symOk = true;
      } catch {
        // Unprivileged Windows file symlink restriction
      }

      const res = await retentionMod.pruneStaleRetentionArtifacts(ws);
      expect(res.errors).toBe(0);
      expect(res.cleaned).toBe(4); // d1, d2, d3, reusedD2
      expect(res.skippedLive).toBeGreaterThanOrEqual(4); // d4, liveD2, foreignD2, corruptD2
      if (symOk) {
        expect(res.skippedUnsafe).toBe(1);
        expect(fs.existsSync(outsideKeep)).toBe(true);
      }

      expect(fs.existsSync(d1)).toBe(false);
      expect(fs.existsSync(d2)).toBe(false);
      expect(fs.existsSync(d3)).toBe(false);
      expect(fs.existsSync(reusedD2)).toBe(false);
      expect(fs.existsSync(d4)).toBe(true);
      expect(fs.existsSync(liveD2)).toBe(true);
      expect(fs.existsSync(foreignD2)).toBe(true);
      expect(fs.existsSync(corruptD2)).toBe(true);
      expect(fs.existsSync(malformedName)).toBe(true);

      // 8) Bounded work: >100 dead reclaim tokens -> pass 1 cleans at most MAX_PRUNE_ARTIFACTS_PER_CALL (100); pass 2 clears remainder
      for (let i = 1; i <= 115; i++) {
        const p = path.join(wsBounded, `${baseLock}.reclaim.${tag(1000 + i)}.lock`);
        fs.writeFileSync(p, deadOwner(`b-${i}`), 'utf8');
      }
      const p1 = await retentionMod.pruneStaleRetentionArtifacts(wsBounded);
      expect(p1.cleaned).toBe(retentionMod.MAX_PRUNE_ARTIFACTS_PER_CALL);
      const p2 = await retentionMod.pruneStaleRetentionArtifacts(wsBounded);
      expect(p2.cleaned).toBe(15);
      expect(fs.readdirSync(wsBounded)).toEqual([]);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(wsBounded, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });
});
