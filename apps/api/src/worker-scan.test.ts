// ============================================================
// SentinelAudit — Batch C4.1: Durable Scan Queue Lifecycle,
// Lease Fencing, Timeout/Abort Propagation & Cloud Route Tests
// ============================================================

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Express } from 'express';
import request from 'supertest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  AuditScan,
  ProjectInspection,
  ScannerAdapter,
  ScannerExecutionContext,
} from '@sentinelaudit/contracts';
import { normalizeSql, type IDatabaseAdapter, type IDatabaseClient } from './db/adapter.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(here, '..', '..', '..', 'data');
const testId = crypto.randomBytes(6).toString('hex');
const dbFile = path.resolve(dataDir, `test-worker-scan-c41-${testId}.db`);
const storageRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c41-store-${testId}-`));
const workspacesRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c41-ws-${testId}-`));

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

let app: Express;
let config: typeof import('./config/index.js').config;
let dbMod: typeof import('./db/index.js');
let authService: typeof import('./auth/service.js').authService;
let auditService: typeof import('./services/audit.js');
let inspectionService: typeof import('./services/inspection.js');
let scanQueueMod: typeof import('./jobs/queue.js');
let orchestratorMod: typeof import('./modules/scanners/orchestrator.js');
let registryMod: typeof import('./modules/scanners/registry.js');
let workerMod: typeof import('./worker.js');

let userAId = '';
let userAToken = '';
let userBId = '';
let userBToken = '';
const createdAuditIds: string[] = [];

async function createCompletedInspectionWithWorkspace(auditId: string): Promise<{
  inspection: ProjectInspection;
  attemptId: string;
  sourceDir: string;
}> {
  const db = dbMod.getDatabaseAdapter();
  const insp = await inspectionService.createPendingInspection(auditId);
  const attemptId = `attempt-${crypto.randomBytes(4).toString('hex')}`;
  const attemptRoot = path.join(config.uploads.workspacesDir, auditId, 'attempts', attemptId);
  const sourceDir = path.join(attemptRoot, 'source');
  fs.mkdirSync(sourceDir, { recursive: true });
  fs.writeFileSync(path.join(sourceDir, 'index.js'), 'const safe = true;\n', 'utf8');

  const now = new Date().toISOString();
  await db.run(
    `INSERT INTO inspection_attempts (
      attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
      status, created_at, started_at, completed_at, updated_at
    ) VALUES (?, ?, ?, NULL, NULL, ?, 'completed', ?, ?, ?, ?)`,
    [attemptId, auditId, insp.id, crypto.randomUUID(), now, now, now, now]
  );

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
  return { inspection: completed!, attemptId, sourceDir };
}

function makeMockScannerAdapter(
  scanImpl: (ctx: ScannerExecutionContext) => Promise<ReturnType<ScannerAdapter['scan']> extends Promise<infer R> ? R : never>
): ScannerAdapter {
  return {
    id: 'mock-secrets',
    name: 'Mock Secrets Scanner',
    category: 'secrets',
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

describe('Batch C4.1 — Durable Scan Queue Lifecycle, Lease Fencing & Timeout/Abort', () => {
  beforeAll(async () => {
    process.env.DB_PATH = dbFile;
    delete process.env.DATABASE_URL;
    process.env.DB_TYPE = 'sqlite';
    process.env.STORAGE_TYPE = 'local';
    process.env.LOCAL_STORAGE_DIR = storageRoot;
    process.env.WORKSPACES_DIR = workspacesRoot;
    vi.resetModules();

    config = (await import('./config/index.js')).config;
    dbMod = await import('./db/index.js');
    app = (await import('./app.js')).default as unknown as Express;
    authService = (await import('./auth/service.js')).authService;
    auditService = await import('./services/audit.js');
    inspectionService = await import('./services/inspection.js');
    scanQueueMod = await import('./jobs/queue.js');
    orchestratorMod = await import('./modules/scanners/orchestrator.js');
    registryMod = await import('./modules/scanners/registry.js');
    workerMod = await import('./worker.js');

    (config.auth as { enabled: boolean }).enabled = true;
    await dbMod.ensureDatabaseReady();

    const suffix = crypto.randomBytes(4).toString('hex');
    const uA = await authService.createUser(`c41-a-${suffix}@test.local`, 'WorkerC41PassA123!', 'auditor');
    const uB = await authService.createUser(`c41-b-${suffix}@test.local`, 'WorkerC41PassB123!', 'auditor');
    userAId = uA.id;
    userBId = uB.id;
    userAToken = (await authService.authenticate(uA.email, 'WorkerC41PassA123!')).token;
    userBToken = (await authService.authenticate(uB.email, 'WorkerC41PassB123!')).token;
  });

  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    (config.storage as { type: string }).type = 'local';
    (config.db as { type: string }).type = 'sqlite';
    (config.jobs as { scanExecutionMode: string }).scanExecutionMode = 'local';
    delete process.env.VERCEL;
    delete process.env.DATABASE_URL;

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
    fs.rmSync(storageRoot, { recursive: true, force: true });
    fs.rmSync(workspacesRoot, { recursive: true, force: true });
  });

  it('1. single authoritative scan_id end-to-end: queueScan -> worker.runOnce -> executeQueuedScan updates one audit_scans row with findings', async () => {
    const db = dbMod.getDatabaseAdapter();
    const audit = await auditService.createAudit({
      project_name: 'C41 E2E Single Scan',
      input_mode: 'source_code',
      original_filename: 'app.zip',
      stored_filename: 'e2e-c41.zip',
      uploaded_file_size: 1024,
      authorization_confirmed: true,
      scope_description: 'C4.1 single scan lifecycle',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await createCompletedInspectionWithWorkspace(audit.id);

    let observedScanId = '';
    let observedSignal: AbortSignal | undefined;
    const mockAdapter = makeMockScannerAdapter(async (ctx) => {
      observedScanId = ctx.scanId;
      observedSignal = ctx.signal;
      return {
        scannerId: 'mock-secrets',
        status: 'completed',
        executionTimeMs: 15,
        rawFindingsCount: 1,
        networkUsed: false,
        findings: [
          {
            id: crypto.randomUUID(),
            audit_id: ctx.auditId,
            scan_id: ctx.scanId,
            scanner_id: 'mock-secrets',
            rule_id: 'generic-api-key',
            category: 'secrets',
            severity: 'high',
            title: 'Hardcoded API Key',
            description: 'API key found in source',
            file_path: 'index.js',
            line_number: 1,
            end_line_number: 1,
            cve_id: null,
            cwe_ids: ['CWE-798'],
            evidence: '[REDACTED_SECRET]',
            recommendation: 'Move key to environment variables',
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
    const queuedScan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(queuedScan?.scan_status).toBe('queued');
    expect(queuedScan?.isolation_type).toBe('pending_worker');

    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c41-e2e',
      heartbeatIntervalMs: 5000,
    });
    const res = await runtime.runOnce();
    expect(res).toEqual({ executed: 'scan', outcome: 'completed', jobId });

    // Must reuse the queued scan_id and provide AbortSignal
    expect(observedScanId).toBe(scanId);
    expect(observedSignal).toBeDefined();
    expect(observedSignal?.aborted).toBe(false);

    // Exactly ONE audit_scans row exists for this audit (zero duplicates)
    const allScans = await db.all<{ id: string; scan_status: string; total_findings: number; high_count: number }>(
      'SELECT id, scan_status, total_findings, high_count FROM audit_scans WHERE audit_id = ?',
      [audit.id]
    );
    expect(allScans).toHaveLength(1);
    expect(allScans[0]).toEqual({
      id: scanId,
      scan_status: 'completed',
      total_findings: 1,
      high_count: 1,
    });

    const job = await scanQueueMod.scanJobQueue.getJobById(jobId);
    expect(job?.status).toBe('completed');
    expect(job?.worker_id).toMatch(/^w-c41-e2e:[0-9a-f-]{36}$/i);

    const findings = await orchestratorMod.scanOrchestrator.getFindingsByScanId(scanId);
    expect(findings).toHaveLength(1);
    expect(findings[0].scan_id).toBe(scanId);

    const execs = await orchestratorMod.scanOrchestrator.getScanExecutions(scanId);
    expect(execs).toHaveLength(1);
    expect(execs[0].execution_status).toBe('completed');

    expect((await auditService.getAuditById(audit.id))?.status).toBe('scan_complete');
  });

  it('2. per-claim UUID lease fencing & concurrent claim race protection', async () => {
    const audit = await auditService.createAudit({
      project_name: 'C41 Lease Fence Audit',
      input_mode: 'source_code',
      original_filename: 'lease.zip',
      stored_filename: 'lease-c41.zip',
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Lease test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await createCompletedInspectionWithWorkspace(audit.id);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);

    // Competing claims on the same queued job: strictly one winner
    const [c1, c2, c3] = await Promise.all([
      scanQueueMod.scanJobQueue.claimNext(workerMod.createPerClaimLeaseId('w-race-1')),
      scanQueueMod.scanJobQueue.claimNext(workerMod.createPerClaimLeaseId('w-race-2')),
      scanQueueMod.scanJobQueue.claimNext(workerMod.createPerClaimLeaseId('w-race-3')),
    ]);
    const winners = [c1, c2, c3].filter((c): c is NonNullable<typeof c> => c !== null);
    expect(winners).toHaveLength(1);
    const lease1 = winners[0].worker_id!;
    expect(lease1).toMatch(/^w-race-\d:[0-9a-f-]{36}$/i);

    // Wrong lease rejected on startJob, heartbeat, markCompleted, and markFailed
    await expect(scanQueueMod.scanJobQueue.startJob(jobId, 'w-wrong-lease')).rejects.toThrow(/not claimed/i);
    expect(await scanQueueMod.scanJobQueue.heartbeat(jobId, 'w-wrong-lease')).toBe(false);
    await expect(scanQueueMod.scanJobQueue.markCompleted(jobId, 'w-wrong-lease')).rejects.toThrow(
      /not claimed\/running/i
    );
    await expect(
      scanQueueMod.scanJobQueue.markFailed(jobId, 'w-wrong-lease', 'err', true)
    ).rejects.toThrow(/not claimed\/running/i);

    // Active lease works cleanly
    await scanQueueMod.scanJobQueue.startJob(jobId, lease1);
    expect(await scanQueueMod.scanJobQueue.heartbeat(jobId, lease1)).toBe(true);

    // Fail once -> re-queued cleanly; reclaim issues a distinct per-claim UUID lease
    const retried = await scanQueueMod.scanJobQueue.markFailed(
      jobId,
      lease1,
      'postgresql://user:supersecret@db.internal/prod failed at D:\\private\\path\\x.ts vercel_blob_rw_secret123',
      true
    );
    expect(retried.status).toBe('queued');
    expect(retried.retry_count).toBe(1);
    expect(retried.worker_id).toBeNull();
    expect(retried.error_message).not.toContain('supersecret');
    expect(retried.error_message).not.toContain('D:\\private\\path');
    expect(retried.error_message).not.toContain('vercel_blob_rw_secret123');

    const lease2 = workerMod.createPerClaimLeaseId('w-race-1');
    const reclaimed = await scanQueueMod.scanJobQueue.claimNext(lease2);
    expect(reclaimed?.id).toBe(jobId);
    expect(reclaimed?.worker_id).toBe(lease2);
    expect(lease2).not.toBe(lease1);
    expect(reclaimed?.scan_id).toBe(scanId);

    // Old lease1 rejected after reclaim
    expect(await scanQueueMod.scanJobQueue.heartbeat(jobId, lease1)).toBe(false);
    await expect(scanQueueMod.scanJobQueue.markCompleted(jobId, lease1)).rejects.toThrow(/not claimed\/running/i);

    await scanQueueMod.scanJobQueue.markCompleted(jobId, lease2);
    expect((await scanQueueMod.scanJobQueue.getJobById(jobId))?.status).toBe('completed');
  });

  it('3. heartbeat loss aborts execution and fences stale worker writes when another worker reclaims the job', async () => {
    const db = dbMod.getDatabaseAdapter();
    const audit = await auditService.createAudit({
      project_name: 'C41 Stale Lease Abort',
      input_mode: 'source_code',
      original_filename: 'stale.zip',
      stored_filename: 'stale-c41.zip',
      uploaded_file_size: 1024,
      authorization_confirmed: true,
      scope_description: 'Heartbeat loss fencing test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await createCompletedInspectionWithWorkspace(audit.id);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
    const worker1Lease = workerMod.createPerClaimLeaseId('w-stale-1');
    const claimedByW1 = await scanQueueMod.scanJobQueue.claimNext(worker1Lease);
    expect(claimedByW1?.id).toBe(jobId);

    const scannerStarted = createDeferred<void>();
    const abortObserved = createDeferred<void>();
    let signalWasAborted = false;

    const slowAdapter = makeMockScannerAdapter(async (ctx) => {
      scannerStarted.resolve();
      await new Promise<void>((resolve) => {
        if (ctx.signal?.aborted) {
          signalWasAborted = true;
          abortObserved.resolve();
          resolve();
          return;
        }
        ctx.signal?.addEventListener(
          'abort',
          () => {
            signalWasAborted = true;
            abortObserved.resolve();
            resolve();
          },
          { once: true }
        );
      });
      return {
        scannerId: 'mock-secrets',
        status: 'completed',
        executionTimeMs: 5,
        rawFindingsCount: 1,
        networkUsed: false,
        findings: [
          {
            id: crypto.randomUUID(),
            audit_id: ctx.auditId,
            scan_id: ctx.scanId,
            scanner_id: 'mock-secrets',
            rule_id: 'stale-finding',
            category: 'secrets',
            severity: 'critical',
            title: 'Stale Finding That Must Not Persist',
            description: 'Must be fenced out',
            file_path: 'index.js',
            line_number: 1,
            end_line_number: 1,
            cve_id: null,
            cwe_ids: ['CWE-798'],
            evidence: '[REDACTED]',
            recommendation: 'Rotate',
            confidence: 'high',
            fingerprint: 'fp-stale-fenced',
            correlated_findings: [],
            created_at: new Date().toISOString(),
          },
        ],
      };
    });
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([slowAdapter]);

    const w1Promise = workerMod.processScanJob(claimedByW1!, {
      workerId: worker1Lease,
      heartbeatIntervalMs: 30,
      scanQueue: scanQueueMod.scanJobQueue,
      isShuttingDown: () => false,
    });

    await scannerStarted.promise;

    // Simulate job timing out & being reclaimed by Worker 2 with a fresh lease while Worker 1 is mid-scan
    await db.run(
      `UPDATE scan_jobs
       SET status = 'claimed',
           worker_id = ?,
           heartbeat_at = ?
       WHERE id = ?`,
      ['w-fresh-2:replacement', new Date().toISOString(), jobId]
    );

    await abortObserved.promise;
    const w1Outcome = await w1Promise;

    expect(signalWasAborted).toBe(true);
    expect(w1Outcome).toBe('lease_lost');

    // Stale Worker 1 must NOT overwrite Worker 2's job ownership, findings, or audit_scans
    const jobAfter = await scanQueueMod.scanJobQueue.getJobById(jobId);
    expect(jobAfter?.status).toBe('claimed');
    expect(jobAfter?.worker_id).toBe('w-fresh-2:replacement');
    expect(await orchestratorMod.scanOrchestrator.getFindingsByScanId(scanId)).toHaveLength(0);
    expect(await orchestratorMod.scanOrchestrator.getScanExecutions(scanId)).toHaveLength(0);

    // Direct stale executeQueuedScan call while scan is already 'scanning' rejects non-queued re-execution
    await expect(
      orchestratorMod.scanOrchestrator.executeQueuedScan(scanId, audit.id, {
        jobId,
        leaseId: worker1Lease,
      })
    ).rejects.toBeInstanceOf(scanQueueMod.InvalidScanStateError);

    // When scan is returned to 'queued' for Worker 2's lease, stale Worker 1 lease still fails with ScanLeaseLostError
    await db.run("UPDATE audit_scans SET scan_status = 'queued' WHERE id = ?", [scanId]);
    await expect(
      orchestratorMod.scanOrchestrator.executeQueuedScan(scanId, audit.id, {
        jobId,
        leaseId: worker1Lease,
      })
    ).rejects.toBeInstanceOf(scanQueueMod.ScanLeaseLostError);
  });

  it('4. reapStaleJobs re-queues with retry budget and marks exhausted jobs timed_out + syncs audit_scans without duplicates', async () => {
    const db = dbMod.getDatabaseAdapter();
    const audit = await auditService.createAudit({
      project_name: 'C41 Reap Lifecycle',
      input_mode: 'source_code',
      original_filename: 'reap.zip',
      stored_filename: 'reap-c41.zip',
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Reap test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await createCompletedInspectionWithWorkspace(audit.id);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
    // Reduce max_retries to 1 for deterministic exhaustion testing
    await db.run('UPDATE scan_jobs SET max_retries = 1 WHERE id = ?', [jobId]);

    const c1 = await scanQueueMod.scanJobQueue.claimNext('w-dead-1:aaa');
    expect(c1?.id).toBe(jobId);
    await scanQueueMod.scanJobQueue.startJob(jobId, 'w-dead-1:aaa');
    await db.run("UPDATE audit_scans SET scan_status = 'scanning' WHERE id = ?", [scanId]);

    // Push heartbeat into the past beyond staleSeconds
    const staleAt = new Date(Date.now() - 120_000).toISOString();
    await db.run('UPDATE scan_jobs SET heartbeat_at = ?, claimed_at = ? WHERE id = ?', [staleAt, staleAt, jobId]);

    const reaped1 = await scanQueueMod.scanJobQueue.reapStaleJobs(30);
    expect(reaped1).toBe(1);

    const afterReap1Job = await scanQueueMod.scanJobQueue.getJobById(jobId);
    const afterReap1Scan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(afterReap1Job?.status).toBe('queued');
    expect(afterReap1Job?.retry_count).toBe(1);
    expect(afterReap1Job?.worker_id).toBeNull();
    expect(afterReap1Scan?.scan_status).toBe('queued');

    // Second claim goes stale again (now retry_count === max_retries === 1) -> exhausted -> timed_out + audit_scans failed
    const c2 = await scanQueueMod.scanJobQueue.claimNext('w-dead-2:bbb');
    expect(c2?.id).toBe(jobId);
    await scanQueueMod.scanJobQueue.startJob(jobId, 'w-dead-2:bbb');
    await db.run("UPDATE audit_scans SET scan_status = 'scanning' WHERE id = ?", [scanId]);
    await db.run('UPDATE scan_jobs SET heartbeat_at = ?, claimed_at = ? WHERE id = ?', [staleAt, staleAt, jobId]);

    const reaped2 = await scanQueueMod.scanJobQueue.reapStaleJobs(30);
    expect(reaped2).toBe(1);

    const afterReap2Job = await scanQueueMod.scanJobQueue.getJobById(jobId);
    const afterReap2Scan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(afterReap2Job?.status).toBe('timed_out');
    expect(afterReap2Job?.completed_at).not.toBeNull();
    expect(afterReap2Scan?.scan_status).toBe('failed');
    expect(afterReap2Scan?.completed_at).not.toBeNull();
    expect((await auditService.getAuditById(audit.id))?.status).toBe('failed');

    // Still only 1 audit_scans row
    const rows = await db.all('SELECT id FROM audit_scans WHERE audit_id = ?', [audit.id]);
    expect(rows).toHaveLength(1);
  });

  it('5. retry attempt 2 succeeds cleanly without duplicating audit_scans or leaking prior partial rows', async () => {
    const db = dbMod.getDatabaseAdapter();
    const audit = await auditService.createAudit({
      project_name: 'C41 Retry Succeeds',
      input_mode: 'source_code',
      original_filename: 'retry.zip',
      stored_filename: 'retry-c41.zip',
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Retry recovery test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await createCompletedInspectionWithWorkspace(audit.id);

    let attemptNum = 0;
    const flakyAdapter = makeMockScannerAdapter(async (ctx) => {
      attemptNum++;
      if (attemptNum === 1) {
        throw new Error('Transient scanner IPC hiccup');
      }
      return {
        scannerId: 'mock-secrets',
        status: 'completed',
        executionTimeMs: 10,
        rawFindingsCount: 0,
        networkUsed: false,
        findings: [],
      };
    });
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([flakyAdapter]);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);

    // Note: executeQueuedScan catches non-abort scanner errors as 'failed' status OR throws on fatal/workspace errors.
    // Simulate a crash/exception during queued execution on attempt 1, then success on attempt 2:
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-retry',
      heartbeatIntervalMs: 5000,
    });

    // Force executeQueuedScan attempt 1 to fail mid-execution after startJob
    vi.spyOn(orchestratorMod.scanOrchestrator, 'executeQueuedScan')
      .mockRejectedValueOnce(new Error('Transient worker crash during scan'))
      .mockImplementationOnce((sId, aId, opts) =>
        orchestratorMod.ScanOrchestrator.prototype.executeQueuedScan.call(
          orchestratorMod.scanOrchestrator,
          sId,
          aId,
          opts
        )
      );

    // Make sure inspection queue doesn't have anything, run 1 -> fails & re-queues
    const r1 = await runtime.runOnce();
    expect(r1).toEqual({ executed: 'scan', outcome: 'failed', jobId });

    const jobMid = await scanQueueMod.scanJobQueue.getJobById(jobId);
    const scanMid = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(jobMid?.status).toBe('queued');
    expect(jobMid?.retry_count).toBe(1);
    expect(scanMid?.scan_status).toBe('queued');

    // Run 2 -> executes attempt 2 via real executeQueuedScan (reset attemptNum so mockAdapter returns completed)
    attemptNum = 1;
    const r2 = await runtime.runOnce();
    expect(r2).toEqual({ executed: 'scan', outcome: 'completed', jobId });

    const allScans = await db.all('SELECT id, scan_status FROM audit_scans WHERE audit_id = ?', [audit.id]);
    expect(allScans).toHaveLength(1);
    expect(allScans[0]).toEqual({ id: scanId, scan_status: 'completed' });
    expect((await scanQueueMod.scanJobQueue.getJobById(jobId))?.status).toBe('completed');
  });

  it('6. enforces hard execution timeout via AbortSignal and cleans up timers', async () => {
    vi.useFakeTimers();
    const db = dbMod.getDatabaseAdapter();

    const audit = await auditService.createAudit({
      project_name: 'C41 Timeout Test',
      input_mode: 'source_code',
      original_filename: 'timeout.zip',
      stored_filename: 'timeout-c41.zip',
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Hard timeout enforcement test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await createCompletedInspectionWithWorkspace(audit.id);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);
    await db.run('UPDATE scan_jobs SET timeout_seconds = 2, max_retries = 0 WHERE id = ?', [jobId]);

    const leaseId = workerMod.createPerClaimLeaseId('w-timeout');
    const claimed = await scanQueueMod.scanJobQueue.claimNext(leaseId);
    expect(claimed?.id).toBe(jobId);

    let receivedSignal: AbortSignal | undefined;
    const hangingAdapter = makeMockScannerAdapter(async (ctx) => {
      receivedSignal = ctx.signal;
      await new Promise<void>((resolve) => {
        ctx.signal?.addEventListener('abort', () => resolve(), { once: true });
      });
      return {
        scannerId: 'mock-secrets',
        status: 'failed',
        executionTimeMs: 0,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        errorMessage: 'Aborted',
      };
    });
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([hangingAdapter]);

    const p = workerMod.processScanJob(claimed!, {
      workerId: leaseId,
      heartbeatIntervalMs: 5000,
      scanQueue: scanQueueMod.scanJobQueue,
      isShuttingDown: () => false,
    });

    // Advance past 2000ms hard timeout
    await vi.advanceTimersByTimeAsync(2100);
    const outcome = await p;

    expect(outcome).toBe('failed');
    expect(receivedSignal?.aborted).toBe(true);
    expect(receivedSignal?.reason).toBeInstanceOf(orchestratorMod.ScanTimeoutError);
    expect(vi.getTimerCount()).toBe(0);

    const failedJob = await scanQueueMod.scanJobQueue.getJobById(jobId);
    const failedScan = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(failedJob?.status).toBe('failed');
    expect(failedJob?.error_message).toContain('JOB_EXECUTION_TIMEOUT');
    expect(failedScan?.scan_status).toBe('failed');
  });

  it('7. cloud-mode POST /api/audits/:id/scan validates inspection, returns 202 with scanId & jobId, and rejects duplicate active scans with 409', async () => {
    const db = dbMod.getDatabaseAdapter();
    const audit = await auditService.createAudit({
      project_name: 'C41 Cloud Route',
      input_mode: 'source_code',
      original_filename: 'route.zip',
      stored_filename: `tenants/${userAId}/uploads/route-c41.zip`,
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Cloud route test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);

    (config.storage as { type: string }).type = 'vercel_blob';

    // Incomplete inspection -> 400
    await inspectionService.createPendingInspection(audit.id);
    const beforeInspRes = await request(app)
      .post(`/api/audits/${audit.id}/scan`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(beforeInspRes.status).toBe(400);
    expect(beforeInspRes.body.error).toMatch(/inspection must be completed/i);

    // Cross-tenant attempt -> 404
    const crossTenantRes = await request(app)
      .post(`/api/audits/${audit.id}/scan`)
      .set('Authorization', `Bearer ${userBToken}`);
    expect(crossTenantRes.status).toBe(404);

    // Complete inspection
    await db.run(
      `UPDATE audit_inspections SET inspection_status = 'completed', completed_at = ? WHERE audit_id = ?`,
      [new Date().toISOString(), audit.id]
    );

    // First cloud trigger -> 202 Accepted
    const enqueueRes = await request(app)
      .post(`/api/audits/${audit.id}/scan`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(enqueueRes.status).toBe(202);
    expect(enqueueRes.body.data.status).toBe('queued');
    expect(typeof enqueueRes.body.data.scanId).toBe('string');
    expect(typeof enqueueRes.body.data.jobId).toBe('string');

    // Second concurrent/duplicate trigger -> 409 Conflict
    const dupRes = await request(app)
      .post(`/api/audits/${audit.id}/scan`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(dupRes.status).toBe(409);
    expect(dupRes.body.code).toBe('DUPLICATE_ACTIVE_SCAN');
    expect(dupRes.body.data.scanId).toBe(enqueueRes.body.data.scanId);
    expect(dupRes.body.data.jobId).toBe(enqueueRes.body.data.jobId);

    // Direct concurrent queueScan race on a second audit -> strictly one wins, one throws DuplicateActiveScanError
    const audit2 = await auditService.createAudit({
      project_name: 'C41 Concurrent Enqueue',
      input_mode: 'source_code',
      original_filename: 'race.zip',
      stored_filename: 'race-c41.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Concurrent queueScan test',
      user_id: userAId,
    });
    createdAuditIds.push(audit2.id);
    await createCompletedInspectionWithWorkspace(audit2.id);

    const results = await Promise.allSettled([
      orchestratorMod.scanOrchestrator.queueScan(audit2.id, userAId),
      orchestratorMod.scanOrchestrator.queueScan(audit2.id, userAId),
    ]);
    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(rejected[0].reason).toBeInstanceOf(scanQueueMod.DuplicateActiveScanError);
  });

  it('8. mocked PostgreSQL adapter emits FOR UPDATE in queueScan and FOR UPDATE SKIP LOCKED in claimNext and reapStaleJobs', async () => {
    const sqlLog: string[] = [];
    const targetAuditId = crypto.randomUUID();
    const staleDate = new Date(Date.now() - 120_000);

    const mockClient: IDatabaseClient = {
      async query<T = unknown>(sql: string) {
        const normalized = normalizeSql(sql, 'postgres');
        sqlLog.push(normalized);
        if (normalized.includes('FROM scan_jobs') && normalized.includes('FOR UPDATE SKIP LOCKED')) {
          return {
            rows: [
              {
                id: 'pg-job-1',
                audit_id: targetAuditId,
                scan_id: 'pg-scan-1',
                user_id: userAId,
                status: 'queued',
                worker_id: null,
                environment: 'cloud_linux',
                retry_count: 0,
                max_retries: 2,
                timeout_seconds: 90,
                claimed_at: staleDate,
                started_at: null,
                completed_at: null,
                heartbeat_at: staleDate,
                error_message: null,
                created_at: staleDate,
                updated_at: staleDate,
              } as T,
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      },
      async get<T = unknown>(sql: string, params: unknown[] = []): Promise<T | null> {
        const normalized = normalizeSql(sql, 'postgres');
        sqlLog.push(normalized);
        if (normalized.includes('FROM audits WHERE id = $1')) {
          return { id: targetAuditId, user_id: userAId, input_mode: 'source_code' } as T;
        }
        if (normalized.includes('FROM audit_inspections WHERE audit_id = $1')) {
          return { id: 'insp-1', inspection_status: 'completed' } as T;
        }
        if (normalized.includes('SELECT id, scan_id FROM scan_jobs') || normalized.includes('SELECT id FROM audit_scans')) {
          return null;
        }
        if (normalized.includes('FROM audit_scans WHERE id = $1')) {
          return { id: params[0], audit_id: targetAuditId, scan_status: 'queued' } as T;
        }
        if (normalized.includes('FROM scan_jobs WHERE id = $1')) {
          return {
            id: params[0],
            audit_id: targetAuditId,
            scan_id: 'pg-scan-1',
            user_id: userAId,
            status: 'queued',
            worker_id: 'w-pg:uuid',
            environment: 'cloud_linux',
            retry_count: 0,
            max_retries: 2,
            timeout_seconds: 90,
            claimed_at: staleDate,
            started_at: null,
            completed_at: null,
            heartbeat_at: staleDate,
            error_message: null,
            created_at: staleDate,
            updated_at: staleDate,
          } as T;
        }
        return null;
      },
      async all<T = unknown>(sql: string): Promise<T[]> {
        const normalized = normalizeSql(sql, 'postgres');
        sqlLog.push(normalized);
        if (normalized.includes('FROM scan_jobs') && normalized.includes('FOR UPDATE SKIP LOCKED')) {
          return [
            {
              id: 'pg-stale-1',
              audit_id: targetAuditId,
              scan_id: 'pg-scan-1',
              user_id: userAId,
              status: 'running',
              worker_id: 'w-pg-dead:uuid',
              environment: 'cloud_linux',
              retry_count: 0,
              max_retries: 2,
              timeout_seconds: 90,
              claimed_at: staleDate,
              started_at: staleDate,
              completed_at: null,
              heartbeat_at: staleDate,
              error_message: null,
              created_at: staleDate,
              updated_at: staleDate,
            } as T,
          ];
        }
        return [];
      },
      async run(sql: string) {
        sqlLog.push(normalizeSql(sql, 'postgres'));
        return { changes: 1 };
      },
      async exec() {},
    };

    const mockPgAdapter: IDatabaseAdapter = {
      type: 'postgres',
      ...mockClient,
      async transaction(fn) {
        return fn(mockClient);
      },
      async close() {},
    };

    vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPgAdapter);

    const queued = await orchestratorMod.scanOrchestrator.queueScan(targetAuditId, userAId);
    expect(queued.scanId).toBeTruthy();
    expect(queued.jobId).toBeTruthy();

    const claimed = await scanQueueMod.scanJobQueue.claimNext('w-pg:uuid');
    expect(claimed?.id).toBe('pg-job-1');
    // Verifies Date -> ISO string normalization on Postgres
    expect(typeof claimed?.created_at).toBe('string');

    const reaped = await scanQueueMod.scanJobQueue.reapStaleJobs(30);
    expect(reaped).toBe(1);

    expect(sqlLog.some((s) => /SELECT id, user_id, input_mode FROM audits WHERE id = \$1 FOR UPDATE/i.test(s))).toBe(true);
    expect(sqlLog.filter((s) => /FROM scan_jobs[\s\S]*FOR UPDATE SKIP LOCKED/i.test(s)).length).toBeGreaterThanOrEqual(2);
    // Ensure reapStaleJobs synchronized audit_scans on Postgres without raw ? placeholders
    expect(sqlLog.some((s) => /UPDATE audit_scans\s+SET scan_status = 'queued'/i.test(s))).toBe(true);
    for (const s of sqlLog) {
      expect(s).not.toContain('?');
    }
  });

  it('9. graceful requestShutdown() aborts in-flight scan execution and re-queues scan_jobs & audit_scans cleanly', async () => {
    const audit = await auditService.createAudit({
      project_name: 'C41 Shutdown Test',
      input_mode: 'source_code',
      original_filename: 'shutdown.zip',
      stored_filename: 'shutdown-c41.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Shutdown abort propagation test',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await createCompletedInspectionWithWorkspace(audit.id);

    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(audit.id, userAId);

    const started = createDeferred<void>();
    let abortReason: unknown = null;

    const abortableAdapter = makeMockScannerAdapter(async (ctx) => {
      started.resolve();
      await new Promise<void>((resolve) => {
        ctx.signal?.addEventListener(
          'abort',
          () => {
            abortReason = ctx.signal?.reason;
            resolve();
          },
          { once: true }
        );
      });
      return {
        scannerId: 'mock-secrets',
        status: 'failed',
        executionTimeMs: 0,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        errorMessage: 'Shutdown',
      };
    });
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([abortableAdapter]);

    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-shutdown',
      heartbeatIntervalMs: 5000,
    });

    const runPromise = runtime.runOnce();
    await started.promise;

    await runtime.requestShutdown();
    const res = await runPromise;

    expect(res).toEqual({ executed: 'scan', outcome: 'failed', jobId });
    expect(abortReason).toBeInstanceOf(workerMod.ScanShutdownError);

    const jobAfter = await scanQueueMod.scanJobQueue.getJobById(jobId);
    const scanAfter = await orchestratorMod.scanOrchestrator.getScanById(scanId);
    expect(jobAfter?.status).toBe('queued');
    expect(jobAfter?.retry_count).toBe(1);
    expect(jobAfter?.error_message).toContain('WORKER_SHUTDOWN');
    expect(scanAfter?.scan_status).toBe('queued');
  });

  it('10. local-mode POST /api/audits/:id/scan preserves synchronous execution without enqueueing durable jobs', async () => {
    const db = dbMod.getDatabaseAdapter();
    const audit = await auditService.createAudit({
      project_name: 'C41 Local Sync Preserve',
      input_mode: 'source_code',
      original_filename: 'local.zip',
      stored_filename: 'local-c41.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Local mode preservation check',
      user_id: userAId,
    });
    createdAuditIds.push(audit.id);
    await createCompletedInspectionWithWorkspace(audit.id);

    const syncCleanAdapter = makeMockScannerAdapter(async () => ({
      scannerId: 'mock-secrets',
      status: 'completed',
      executionTimeMs: 1,
      rawFindingsCount: 0,
      findings: [],
      networkUsed: false,
    }));
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([syncCleanAdapter]);

    (config.storage as { type: string }).type = 'local';
    delete process.env.VERCEL;
    delete process.env.DATABASE_URL;

    const res = await request(app)
      .post(`/api/audits/${audit.id}/scan`)
      .set('Authorization', `Bearer ${userAToken}`);

    expect(res.status).toBe(200);
    expect(res.body.data.scan_status).toBe('completed');
    expect(await db.all('SELECT id FROM scan_jobs WHERE audit_id = ?', [audit.id])).toHaveLength(0);
  });

  it('11. MEDIUM-1: rejects re-enqueue and re-execution of terminal or wrong-audit scans and protects existing findings/executions', async () => {
    const db = dbMod.getDatabaseAdapter();
    const auditA = await auditService.createAudit({
      project_name: 'C411 Terminal Scan Audit A',
      input_mode: 'source_code',
      original_filename: 'm1a.zip',
      stored_filename: 'm1a.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'M1 guard test',
      user_id: userAId,
    });
    const auditB = await auditService.createAudit({
      project_name: 'C411 Terminal Scan Audit B',
      input_mode: 'source_code',
      original_filename: 'm1b.zip',
      stored_filename: 'm1b.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'M1 cross-audit test',
      user_id: userBId,
    });
    createdAuditIds.push(auditA.id, auditB.id);
    await createCompletedInspectionWithWorkspace(auditA.id);
    await createCompletedInspectionWithWorkspace(auditB.id);

    const findingId = crypto.randomUUID();
    const execId = crypto.randomUUID();
    const mockAdapter = makeMockScannerAdapter(async (ctx) => ({
      scannerId: 'mock-secrets',
      status: 'completed',
      executionTimeMs: 12,
      rawFindingsCount: 1,
      networkUsed: false,
      findings: [
        {
          id: findingId,
          audit_id: ctx.auditId,
          scan_id: ctx.scanId,
          scanner_id: 'mock-secrets',
          rule_id: 'rule-1',
          category: 'secrets',
          severity: 'critical',
          title: 'Preserved Secret Finding',
          description: 'Original finding must remain intact',
          file_path: 'index.js',
          line_number: 1,
          end_line_number: 1,
          cve_id: null,
          cwe_ids: ['CWE-798'],
          evidence: '[REDACTED]',
          recommendation: 'Rotate',
          confidence: 'high',
          fingerprint: `fp-${ctx.scanId}`,
          correlated_findings: [],
          created_at: new Date().toISOString(),
        },
      ],
    }));
    const spyGetApplicable = vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([mockAdapter]);

    // 1. Run legitimate queued scan to completion
    const { scanId, jobId } = await orchestratorMod.scanOrchestrator.queueScan(auditA.id, userAId);
    const runtime = workerMod.createWorkerRuntime({ workerId: 'w-m1', heartbeatIntervalMs: 5000 });
    expect(await runtime.runOnce()).toEqual({ executed: 'scan', outcome: 'completed', jobId });

    const origFindings = await orchestratorMod.scanOrchestrator.getFindingsByScanId(scanId);
    const origExecs = await orchestratorMod.scanOrchestrator.getScanExecutions(scanId);
    expect(origFindings).toHaveLength(1);
    expect(origExecs).toHaveLength(1);

    // 2. Re-enqueueing completed scanId or wrong-audit scanId rejects
    await expect(scanQueueMod.scanJobQueue.enqueue(auditA.id, scanId, userAId)).rejects.toBeInstanceOf(
      scanQueueMod.InvalidScanStateError
    );
    await expect(scanQueueMod.scanJobQueue.enqueue(auditB.id, scanId, userBId)).rejects.toBeInstanceOf(
      scanQueueMod.InvalidScanStateError
    );

    // 3. Re-executing completed scan via executeQueuedScan rejects without invoking adapters
    spyGetApplicable.mockClear();
    await expect(
      orchestratorMod.scanOrchestrator.executeQueuedScan(scanId, auditA.id, {
        jobId: crypto.randomUUID(),
        leaseId: 'fake-lease',
      })
    ).rejects.toBeInstanceOf(scanQueueMod.InvalidScanStateError);
    expect(spyGetApplicable).not.toHaveBeenCalled();

    // 4. Simulated replayed job row pointing to completed scanId fails safely without touching scan, audit, findings, or executions
    const replayJobId = crypto.randomUUID();
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO scan_jobs (
        id, audit_id, scan_id, user_id, status, worker_id, environment,
        retry_count, max_retries, timeout_seconds, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'queued', null, 'local_windows', 0, 2, 120, ?, ?)`,
      [replayJobId, auditA.id, scanId, userAId, now, now]
    );
    const replayOutcome = await runtime.runOnce();
    expect(replayOutcome).toEqual({ executed: 'scan', outcome: 'failed', jobId: replayJobId });

    const replayedJob = await scanQueueMod.scanJobQueue.getJobById(replayJobId);
    expect(replayedJob?.status).toBe('failed');
    expect(replayedJob?.error_message).toContain('INVALID_SCAN_STATE');
    expect((await orchestratorMod.scanOrchestrator.getScanById(scanId))?.scan_status).toBe('completed');
    expect((await auditService.getAuditById(auditA.id))?.status).toBe('scan_complete');
    expect(await orchestratorMod.scanOrchestrator.getFindingsByScanId(scanId)).toHaveLength(1);
    expect(await orchestratorMod.scanOrchestrator.getScanExecutions(scanId)).toHaveLength(1);

    // 5. Terminal 'failed' scan cannot be re-enqueued or executed
    const failedScanId = crypto.randomUUID();
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, completed_at, created_at)
       VALUES (?, ?, 'failed', 0, 'windows_job_object', ?, ?)`,
      [failedScanId, auditB.id, now, now]
    );
    await expect(scanQueueMod.scanJobQueue.enqueue(auditB.id, failedScanId, userBId)).rejects.toBeInstanceOf(
      scanQueueMod.InvalidScanStateError
    );
    await expect(
      orchestratorMod.scanOrchestrator.executeQueuedScan(failedScanId, auditB.id, {
        jobId: crypto.randomUUID(),
        leaseId: 'fake-lease-b',
      })
    ).rejects.toBeInstanceOf(scanQueueMod.InvalidScanStateError);

    // 6. Concurrent terminal transition while scanner is running rolls back completion and preserves external findings
    const queued2 = await orchestratorMod.scanOrchestrator.queueScan(auditB.id, userBId);
    const leaseB = workerMod.createPerClaimLeaseId('w-concurrent-term');
    const claimedB = await scanQueueMod.scanJobQueue.claimNext(leaseB);
    expect(claimedB?.id).toBe(queued2.jobId);

    const externalFindingId = crypto.randomUUID();
    const raceAdapter = makeMockScannerAdapter(async (ctx) => {
      // Concurrent process completes the scan and persists its own finding before executeQueuedScan commits
      await db.run(
        `UPDATE audit_scans SET scan_status = 'completed', total_findings = 1, completed_at = ? WHERE id = ?`,
        [new Date().toISOString(), ctx.scanId]
      );
      await db.run(
        `INSERT INTO scan_executions (id, scan_id, scanner_id, category, execution_status, duration_ms, findings_count, network_used, created_at)
         VALUES (?, ?, 'external', 'secrets', 'completed', 1, 1, 0, ?)`,
        [execId, ctx.scanId, new Date().toISOString()]
      );
      await db.run(
        `INSERT INTO vulnerability_findings (id, audit_id, scan_id, scanner_id, rule_id, category, severity, title, description, recommendation, fingerprint, created_at)
         VALUES (?, ?, ?, 'external', 'ext-rule', 'secrets', 'high', 'External Finding', 'Keep me', 'Fix', 'ext-fp', ?)`,
        [externalFindingId, ctx.auditId, ctx.scanId, new Date().toISOString()]
      );
      return {
        scannerId: 'mock-secrets',
        status: 'completed',
        executionTimeMs: 5,
        rawFindingsCount: 0,
        networkUsed: false,
        findings: [],
      };
    });
    spyGetApplicable.mockReturnValue([raceAdapter]);

    await expect(
      orchestratorMod.scanOrchestrator.executeQueuedScan(queued2.scanId, auditB.id, {
        jobId: queued2.jobId,
        leaseId: leaseB,
      })
    ).rejects.toBeInstanceOf(scanQueueMod.InvalidScanStateError);

    // Rolled back scan_jobs.markCompleted AND preserved external findings/executions untouched!
    expect((await scanQueueMod.scanJobQueue.getJobById(queued2.jobId))?.status).toBe('running');
    expect((await orchestratorMod.scanOrchestrator.getScanById(queued2.scanId))?.scan_status).toBe('completed');
    expect((await orchestratorMod.scanOrchestrator.getFindingsByScanId(queued2.scanId)).map((f) => f.id)).toEqual([
      externalFindingId,
    ]);
    expect((await orchestratorMod.scanOrchestrator.getScanExecutions(queued2.scanId)).map((e) => e.id)).toEqual([
      execId,
    ]);

    // 7. Direct completion commit with wrong auditId affects zero rows, rolls back job completion, and preserves scan/findings
    const q3 = await orchestratorMod.scanOrchestrator.queueScan(auditA.id, userAId);
    const lease3 = workerMod.createPerClaimLeaseId('w-wrong-audit-commit');
    const c3 = await scanQueueMod.scanJobQueue.claimNext(lease3);
    await scanQueueMod.scanJobQueue.startJob(c3!.id, lease3);
    await db.run("UPDATE audit_scans SET scan_status = 'scanning' WHERE id = ?", [q3.scanId]);
    await expect(
      (
        orchestratorMod.scanOrchestrator as unknown as {
          commitScanCompletion: (p: Record<string, unknown>) => Promise<void>;
        }
      ).commitScanCompletion({
        auditId: auditB.id, // Wrong audit ID!
        scanId: q3.scanId,
        isolationType: 'windows_job_object',
        allFindings: [],
        scannersRun: ['mock-secrets'],
        scannersFailed: [],
        scannersSkipped: [],
        pendingExecutions: [],
        leaseFence: {
          jobId: q3.jobId,
          leaseId: lease3,
          queue: scanQueueMod.scanJobQueue,
        },
      })
    ).rejects.toBeInstanceOf(scanQueueMod.InvalidScanStateError);
    // Job completion & audit_scans transition must be rolled back cleanly
    expect((await scanQueueMod.scanJobQueue.getJobById(q3.jobId))?.status).toBe('running');
    expect((await orchestratorMod.scanOrchestrator.getScanById(q3.scanId))?.scan_status).toBe('scanning');
  });

  it('12. MEDIUM-2: direct ScanJobQueue.enqueue() locks parent audit on Postgres, serializes concurrent callers, and enforces symmetric ownership', async () => {
    const db = dbMod.getDatabaseAdapter();

    // A. Owned audit rejects missing/null/wrong userId, and unowned audit rejects spoofing a non-null userId
    const ownedAudit = await auditService.createAudit({
      project_name: 'C411 Owned Enqueue',
      input_mode: 'source_code',
      original_filename: 'own.zip',
      stored_filename: 'own.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Owner test',
      user_id: userAId,
    });
    const unownedAudit = await auditService.createAudit({
      project_name: 'C411 Unowned Enqueue',
      input_mode: 'source_code',
      original_filename: 'unowned.zip',
      stored_filename: 'unowned.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Unowned test',
      user_id: null,
    });
    createdAuditIds.push(ownedAudit.id, unownedAudit.id);

    const ownedScanId = crypto.randomUUID();
    const ownedScanId2 = crypto.randomUUID();
    const unownedScanId = crypto.randomUUID();
    const now = new Date().toISOString();
    for (const [sid, aid] of [
      [ownedScanId, ownedAudit.id],
      [ownedScanId2, ownedAudit.id],
      [unownedScanId, unownedAudit.id],
    ]) {
      await db.run(
        `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
         VALUES (?, ?, 'queued', 0, 'pending_worker', ?)`,
        [sid, aid, now]
      );
    }

    await expect(scanQueueMod.scanJobQueue.enqueue(ownedAudit.id, ownedScanId, null)).rejects.toThrow(/FORBIDDEN/);
    await expect(scanQueueMod.scanJobQueue.enqueue(ownedAudit.id, ownedScanId, undefined)).rejects.toThrow(/FORBIDDEN/);
    await expect(scanQueueMod.scanJobQueue.enqueue(ownedAudit.id, ownedScanId, userBId)).rejects.toThrow(/FORBIDDEN/);
    await expect(scanQueueMod.scanJobQueue.enqueue(unownedAudit.id, unownedScanId, userAId)).rejects.toThrow(/FORBIDDEN/);

    // Legitimate unowned call (null -> null) succeeds
    const unownedJob = await scanQueueMod.scanJobQueue.enqueue(unownedAudit.id, unownedScanId, null);
    expect(unownedJob.user_id).toBeNull();

    // Concurrent direct enqueue on SQLite serializes via BEGIN IMMEDIATE: 1 wins, 1 throws DuplicateActiveScanError
    const directRace = await Promise.allSettled([
      scanQueueMod.scanJobQueue.enqueue(ownedAudit.id, ownedScanId, userAId),
      scanQueueMod.scanJobQueue.enqueue(ownedAudit.id, ownedScanId2, userAId),
    ]);
    expect(directRace.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    const rej = directRace.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    expect(rej).toHaveLength(1);
    expect(rej[0].reason).toBeInstanceOf(scanQueueMod.DuplicateActiveScanError);
    expect(await scanQueueMod.scanJobQueue.getActiveJobsForAudit(ownedAudit.id)).toHaveLength(1);

    // Caller-provided tx rollback leaves zero orphan scan_jobs
    const rollbackAudit = await auditService.createAudit({
      project_name: 'C411 Caller Tx Rollback',
      input_mode: 'source_code',
      original_filename: 'rb.zip',
      stored_filename: 'rb.zip',
      uploaded_file_size: 128,
      authorization_confirmed: true,
      scope_description: 'Tx rollback',
      user_id: userAId,
    });
    createdAuditIds.push(rollbackAudit.id);
    const rbScanId = crypto.randomUUID();
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
       VALUES (?, ?, 'queued', 0, 'pending_worker', ?)`,
      [rbScanId, rollbackAudit.id, now]
    );
    await expect(
      db.transaction(async (tx) => {
        await scanQueueMod.scanJobQueue.enqueue(rollbackAudit.id, rbScanId, userAId, undefined, tx);
        throw new Error('force tx rollback');
      })
    ).rejects.toThrow('force tx rollback');
    expect(await scanQueueMod.scanJobQueue.getActiveJobsForAudit(rollbackAudit.id)).toHaveLength(0);

    // B. Mocked PostgreSQL verifies direct enqueue() AND caller-tx enqueue() acquire FOR UPDATE strictly on tx (never root)
    const rootCalls: string[] = [];
    const txCalls: string[] = [];
    const pgAuditId = crypto.randomUUID();
    const pgScanId = crypto.randomUUID();

    const pgTxClient: IDatabaseClient = {
      async query(sql) {
        txCalls.push(normalizeSql(sql, 'postgres'));
        return { rows: [], rowCount: 0 };
      },
      async get<T>(sql: string, params: unknown[] = []): Promise<T | null> {
        const norm = normalizeSql(sql, 'postgres');
        txCalls.push(norm);
        if (norm.includes('SELECT user_id FROM audits WHERE id = $1 FOR UPDATE')) {
          return { user_id: userAId } as T;
        }
        if (norm.includes('FROM audit_scans WHERE id = $1')) {
          return { id: pgScanId, audit_id: pgAuditId, scan_status: 'queued' } as T;
        }
        if (norm.includes('SELECT id, scan_id FROM scan_jobs')) {
          return null;
        }
        if (norm.includes('FROM scan_jobs WHERE id = $1')) {
          return {
            id: params[0],
            audit_id: pgAuditId,
            scan_id: pgScanId,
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
            created_at: new Date(),
            updated_at: new Date(),
          } as T;
        }
        return null;
      },
      async all(sql) {
        txCalls.push(normalizeSql(sql, 'postgres'));
        return [];
      },
      async run(sql) {
        txCalls.push(normalizeSql(sql, 'postgres'));
        return { changes: 1 };
      },
      async exec() {},
    };

    const pgRootAdapter: IDatabaseAdapter = {
      type: 'postgres',
      async query(sql) {
        rootCalls.push(normalizeSql(sql, 'postgres'));
        return { rows: [], rowCount: 0 };
      },
      async get(sql) {
        rootCalls.push(normalizeSql(sql, 'postgres'));
        return null;
      },
      async all(sql) {
        rootCalls.push(normalizeSql(sql, 'postgres'));
        return [];
      },
      async run(sql) {
        rootCalls.push(normalizeSql(sql, 'postgres'));
        return { changes: 0 };
      },
      async exec() {},
      async transaction(fn) {
        return fn(pgTxClient);
      },
      async close() {},
    };

    vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(pgRootAdapter);

    // Direct enqueue without caller tx
    await scanQueueMod.scanJobQueue.enqueue(pgAuditId, pgScanId, userAId);
    expect(rootCalls).toHaveLength(0);
    expect(txCalls[0]).toBe('SELECT user_id FROM audits WHERE id = $1 FOR UPDATE');

    // Enqueue with caller-provided tx still acquires FOR UPDATE on tx and never hits root
    txCalls.length = 0;
    await scanQueueMod.scanJobQueue.enqueue(pgAuditId, pgScanId, userAId, undefined, pgTxClient);
    expect(rootCalls).toHaveLength(0);
    expect(txCalls[0]).toBe('SELECT user_id FROM audits WHERE id = $1 FOR UPDATE');
  });

  it('13. LOW-1: cancelJobForTenant() synchronizes audit/scan/quota states across all edge cases', async () => {
    const db = dbMod.getDatabaseAdapter();
    const { QuotaService } = await import('./services/quota.js');
    const quotaSvc = new QuotaService();
    const scopeA = { userId: userAId, isAdmin: false };
    const scopeB = { userId: userBId, isAdmin: false };

    // 1. Cancel before first execution releases 'created' active quota -> 'failed'
    const a1 = await auditService.createAudit({
      project_name: 'C411 Cancel Before Run',
      input_mode: 'source_code',
      original_filename: 'c1.zip',
      stored_filename: 'c1.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Cancel test 1',
      user_id: userAId,
    });
    createdAuditIds.push(a1.id);
    await createCompletedInspectionWithWorkspace(a1.id);
    const q1 = await orchestratorMod.scanOrchestrator.queueScan(a1.id, userAId);

    // Unauthorized tenant cannot cancel
    expect(await scanQueueMod.scanJobQueue.cancelJobForTenant(q1.jobId, scopeB)).toBe(false);
    expect((await scanQueueMod.scanJobQueue.getJobById(q1.jobId))?.status).toBe('queued');

    // Authorized cancel before run
    expect((await quotaSvc.getTenantQuota(userAId)).activeScansCount).toBe(1);
    expect(await scanQueueMod.scanJobQueue.cancelJobForTenant(q1.jobId, scopeA)).toBe(true);
    expect((await scanQueueMod.scanJobQueue.getJobById(q1.jobId))?.status).toBe('cancelled');
    expect((await orchestratorMod.scanOrchestrator.getScanById(q1.scanId))?.scan_status).toBe('failed');
    expect((await auditService.getAuditById(a1.id))?.status).toBe('failed');
    expect((await quotaSvc.getTenantQuota(userAId)).activeScansCount).toBe(0);

    // 2. Cancel after previous retry transitioned audit to 'scanning' releases active quota -> 'failed'
    const a2 = await auditService.createAudit({
      project_name: 'C411 Cancel After Retry',
      input_mode: 'source_code',
      original_filename: 'c2.zip',
      stored_filename: 'c2.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Cancel test 2',
      user_id: userAId,
    });
    createdAuditIds.push(a2.id);
    await createCompletedInspectionWithWorkspace(a2.id);
    const q2 = await orchestratorMod.scanOrchestrator.queueScan(a2.id, userAId);
    await db.run("UPDATE audits SET status = 'scanning' WHERE id = ?", [a2.id]);
    const lease2 = workerMod.createPerClaimLeaseId('w-cancel-retry');
    await scanQueueMod.scanJobQueue.claimNext(lease2);
    await scanQueueMod.scanJobQueue.startJob(q2.jobId, lease2);
    await db.run("UPDATE audit_scans SET scan_status = 'scanning' WHERE id = ?", [q2.scanId]);
    await scanQueueMod.scanJobQueue.markFailed(q2.jobId, lease2, 'Transient retryable error', true);

    expect((await quotaSvc.getTenantQuota(userAId)).activeScansCount).toBe(1);
    expect(await scanQueueMod.scanJobQueue.cancelJobForTenant(q2.jobId, scopeA)).toBe(true);
    expect((await auditService.getAuditById(a2.id))?.status).toBe('failed');
    expect((await orchestratorMod.scanOrchestrator.getScanById(q2.scanId))?.scan_status).toBe('failed');
    expect((await quotaSvc.getTenantQuota(userAId)).activeScansCount).toBe(0);

    // 3. Cancelling an older job while a newer scan is actively 'scanning' does NOT downgrade audit or release quota
    const a3 = await auditService.createAudit({
      project_name: 'C411 Cancel With Newer Scan Active',
      input_mode: 'source_code',
      original_filename: 'c3.zip',
      stored_filename: 'c3.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Cancel test 3',
      user_id: userAId,
    });
    createdAuditIds.push(a3.id);
    const now = new Date().toISOString();
    const oldScanId = crypto.randomUUID();
    const newerScanId = crypto.randomUUID();
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
       VALUES (?, ?, 'queued', 0, 'pending_worker', ?)`,
      [oldScanId, a3.id, now]
    );
    const oldJob = await scanQueueMod.scanJobQueue.enqueue(a3.id, oldScanId, userAId);
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
       VALUES (?, ?, 'scanning', 0, 'windows_job_object', ?)`,
      [newerScanId, a3.id, now]
    );
    await db.run("UPDATE audits SET status = 'scanning' WHERE id = ?", [a3.id]);

    expect(await scanQueueMod.scanJobQueue.cancelJobForTenant(oldJob.id, scopeA)).toBe(true);
    expect((await auditService.getAuditById(a3.id))?.status).toBe('scanning');
    expect((await orchestratorMod.scanOrchestrator.getScanById(newerScanId))?.scan_status).toBe('scanning');
    expect((await quotaSvc.getTenantQuota(userAId)).activeScansCount).toBe(1);

    // 4. Cancelling after completion is a no-op and never modifies scan_complete audit
    await db.run("UPDATE audit_scans SET scan_status = 'completed' WHERE id = ?", [newerScanId]);
    await db.run("UPDATE audits SET status = 'scan_complete' WHERE id = ?", [a3.id]);
    expect(await scanQueueMod.scanJobQueue.cancelJobForTenant(oldJob.id, scopeA)).toBe(false);
    expect((await auditService.getAuditById(a3.id))?.status).toBe('scan_complete');

    // 5. DB transaction failure during cancellation preserves queued job/scan untouched
    const a4 = await auditService.createAudit({
      project_name: 'C411 Cancel Tx Failure',
      input_mode: 'source_code',
      original_filename: 'c4.zip',
      stored_filename: 'c4.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Cancel tx fail',
      user_id: userAId,
    });
    createdAuditIds.push(a4.id);
    await createCompletedInspectionWithWorkspace(a4.id);
    const q4 = await orchestratorMod.scanOrchestrator.queueScan(a4.id, userAId);
    const origTx = db.transaction.bind(db);
    vi.spyOn(db, 'transaction').mockImplementationOnce(async (fn) =>
      origTx(async (tx) => {
        const failTx: IDatabaseClient = {
          query: tx.query.bind(tx),
          get: tx.get.bind(tx),
          all: tx.all.bind(tx),
          exec: tx.exec.bind(tx),
          async run(sql, params) {
            if (sql.includes('UPDATE audit_scans')) {
              throw new Error('simulated cancel scan failure');
            }
            return tx.run(sql, params);
          },
        };
        return fn(failTx);
      })
    );
    await expect(scanQueueMod.scanJobQueue.cancelJobForTenant(q4.jobId, scopeA)).rejects.toThrow(
      'simulated cancel scan failure'
    );
    expect((await scanQueueMod.scanJobQueue.getJobById(q4.jobId))?.status).toBe('queued');
    expect((await orchestratorMod.scanOrchestrator.getScanById(q4.scanId))?.scan_status).toBe('queued');
  });

  it('14. LOW-2: centralizes cloud-mode detection and executes markCompleted() strictly once per completed scan', async () => {
    // A. Central resolveScanExecutionMode rules
    const { resolveScanExecutionMode } = await import('./config/index.js');
    expect(
      resolveScanExecutionMode({ rawMode: undefined, storageType: 'local', dbType: 'sqlite', isVercel: false })
    ).toBe('local');
    expect(
      resolveScanExecutionMode({ rawMode: 'durable', storageType: 'local', dbType: 'sqlite', isVercel: false })
    ).toBe('durable');
    expect(
      resolveScanExecutionMode({ rawMode: undefined, storageType: 'vercel_blob', dbType: 'sqlite', isVercel: false })
    ).toBe('durable');
    expect(
      resolveScanExecutionMode({ rawMode: undefined, storageType: 'local', dbType: 'postgres', isVercel: false })
    ).toBe('durable');
    expect(
      resolveScanExecutionMode({ rawMode: undefined, storageType: 'local', dbType: 'sqlite', isVercel: true })
    ).toBe('durable');
    expect(() =>
      resolveScanExecutionMode({ rawMode: 'local', storageType: 'vercel_blob', dbType: 'sqlite', isVercel: false })
    ).toThrow(/INVALID_CONFIGURATION/);
    expect(() =>
      resolveScanExecutionMode({ rawMode: 'local', storageType: 'local', dbType: 'sqlite', isVercel: true })
    ).toThrow(/INVALID_CONFIGURATION/);
    expect(() =>
      resolveScanExecutionMode({ rawMode: 'invalid-mode', storageType: 'local', dbType: 'sqlite', isVercel: false })
    ).toThrow(/INVALID_CONFIGURATION/);

    // Route stays synchronous when DB_TYPE=sqlite even if stale process.env.DATABASE_URL exists!
    const syncAudit = await auditService.createAudit({
      project_name: 'C411 Stale Env Stay Local',
      input_mode: 'source_code',
      original_filename: 'staleenv.zip',
      stored_filename: 'staleenv.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Stale DATABASE_URL check',
      user_id: userAId,
    });
    createdAuditIds.push(syncAudit.id);
    await createCompletedInspectionWithWorkspace(syncAudit.id);
    const syncCleanAdapter = makeMockScannerAdapter(async () => ({
      scannerId: 'mock-secrets',
      status: 'completed',
      executionTimeMs: 1,
      rawFindingsCount: 0,
      findings: [],
      networkUsed: false,
    }));
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([syncCleanAdapter]);

    (config.jobs as { scanExecutionMode: string }).scanExecutionMode = 'local';
    (config.storage as { type: string }).type = 'local';
    (config.db as { type: string }).type = 'sqlite';
    process.env.DATABASE_URL = 'postgres://stale:unused@localhost/stale';
    const localRes = await request(app)
      .post(`/api/audits/${syncAudit.id}/scan`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(localRes.status).toBe(200);
    expect(localRes.body.data.scan_status).toBe('completed');
    delete process.env.DATABASE_URL;

    // Route switches to 202 durable queue when central config.jobs.scanExecutionMode === 'durable'
    const durableAudit = await auditService.createAudit({
      project_name: 'C411 Durable Config Mode',
      input_mode: 'source_code',
      original_filename: 'dur.zip',
      stored_filename: 'dur.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Durable config route test',
      user_id: userAId,
    });
    createdAuditIds.push(durableAudit.id);
    await createCompletedInspectionWithWorkspace(durableAudit.id);

    (config.jobs as { scanExecutionMode: string }).scanExecutionMode = 'durable';
    const durableRes = await request(app)
      .post(`/api/audits/${durableAudit.id}/scan`)
      .set('Authorization', `Bearer ${userAToken}`);
    expect(durableRes.status).toBe(202);
    expect(durableRes.body.data.status).toBe('queued');
    (config.jobs as { scanExecutionMode: string }).scanExecutionMode = 'local';

    // B. Exactly-once markCompleted() on normal worker -> executeQueuedScan path
    const markCompletedSpy = vi.spyOn(scanQueueMod.scanJobQueue, 'markCompleted');
    const getByIdSpy = vi.spyOn(scanQueueMod.scanJobQueue, 'getJobById');

    const runtime = workerMod.createWorkerRuntime({ workerId: 'w-once', heartbeatIntervalMs: 5000 });
    const runRes = await runtime.runOnce();
    expect(runRes).toEqual({ executed: 'scan', outcome: 'completed', jobId: durableRes.body.data.jobId });
    expect(markCompletedSpy).toHaveBeenCalledTimes(1);
    expect(getByIdSpy).not.toHaveBeenCalled();

    // Legacy runScanFn mock path also calls markCompleted() exactly once via processScanJob
    markCompletedSpy.mockClear();
    const legacyAudit = await auditService.createAudit({
      project_name: 'C411 Legacy Mock Completion',
      input_mode: 'source_code',
      original_filename: 'leg.zip',
      stored_filename: 'leg.zip',
      uploaded_file_size: 128,
      authorization_confirmed: true,
      scope_description: 'Legacy completion check',
      user_id: userAId,
    });
    createdAuditIds.push(legacyAudit.id);
    await createCompletedInspectionWithWorkspace(legacyAudit.id);
    const qLegacy = await orchestratorMod.scanOrchestrator.queueScan(legacyAudit.id, userAId);

    const legacyRuntime = workerMod.createWorkerRuntime({
      workerId: 'w-legacy-once',
      heartbeatIntervalMs: 5000,
      runScanFn: async () => ({} as AuditScan),
    });
    const legRes = await legacyRuntime.runOnce();
    expect(legRes).toEqual({ executed: 'scan', outcome: 'completed', jobId: qLegacy.jobId });
    expect(markCompletedSpy).toHaveBeenCalledTimes(1);
  });

  it('15. (Batch 4.0A) preserves lease fencing and atomic rollback on failed/unsupported queued scans and partial-coverage queued scans', async () => {
    const db = dbMod.getDatabaseAdapter();

    // A. All-failed queued scan atomically marks audit_scans='failed', scan_jobs='failed', audits='failed', persists executions, and rejects stale lease
    const auditFail = await auditService.createAudit({
      project_name: 'C40A Queued Fail Audit',
      input_mode: 'source_code',
      original_filename: 'qfail.zip',
      stored_filename: 'qfail.zip',
      uploaded_file_size: 128,
      authorization_confirmed: true,
      scope_description: 'Queued all-failed coverage test',
      user_id: userAId,
    });
    createdAuditIds.push(auditFail.id);
    await createCompletedInspectionWithWorkspace(auditFail.id);

    const dbUnavailableAdapter = makeMockScannerAdapter(async () => ({
      scannerId: 'mock-secrets',
      scannerVersion: '2.0.0',
      status: 'skipped',
      executionTimeMs: 3,
      rawFindingsCount: 0,
      findings: [],
      networkUsed: false,
      coverageReason: 'db_unavailable',
      errorMessage: 'Advisory DB offline',
    }));
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([dbUnavailableAdapter]);

    const q1 = await orchestratorMod.scanOrchestrator.queueScan(auditFail.id, userAId);
    const claimed1 = await scanQueueMod.scanJobQueue.claimNext('w-40a-fail');
    expect(claimed1?.id).toBe(q1.jobId);

    const res1 = await orchestratorMod.scanOrchestrator.executeQueuedScan(q1.scanId, auditFail.id, {
      jobId: q1.jobId,
      leaseId: 'w-40a-fail',
    });
    expect(res1.queueJobCompleted).toBe(true);
    expect(res1.scan.scan_status).toBe('failed');
    expect(res1.scan.finding_outcome).toBe('unknown');
    expect(res1.scan.coverage_status).toBe('db_unavailable');
    expect(res1.scan.coverage_summary?.limitations).toContain('db_unavailable');
    expect(res1.scan.error_message).not.toContain('SA_META_V1:');

    const jobAfter = await scanQueueMod.scanJobQueue.getJobById(q1.jobId);
    expect(jobAfter?.status).toBe('failed');
    const auditAfter = await auditService.getAuditById(auditFail.id);
    expect(auditAfter?.status).toBe('failed');
    const execsAfter = await orchestratorMod.scanOrchestrator.getScanExecutions(q1.scanId);
    expect(execsAfter).toHaveLength(1);
    expect(execsAfter[0].outcome?.coverageStatus).toBe('db_unavailable');

    // B. Stale lease cannot commit an all-failed queued scan either (ScanLeaseLostError rolls back audit_scans)
    const auditStale = await auditService.createAudit({
      project_name: 'C40A Stale Lease Fail Audit',
      input_mode: 'source_code',
      original_filename: 'qstale.zip',
      stored_filename: 'qstale.zip',
      uploaded_file_size: 128,
      authorization_confirmed: true,
      scope_description: 'Queued stale lease failure guard',
      user_id: userAId,
    });
    createdAuditIds.push(auditStale.id);
    await createCompletedInspectionWithWorkspace(auditStale.id);

    const q2 = await orchestratorMod.scanOrchestrator.queueScan(auditStale.id, userAId);
    await scanQueueMod.scanJobQueue.claimNext('w-40a-winner');
    // Hijack worker_id to simulate lease stolen mid-scan right before commit
    const stealOnceAdapter = makeMockScannerAdapter(async () => {
      await db.run(`UPDATE scan_jobs SET worker_id = 'w-other-lease' WHERE id = ?`, [q2.jobId]);
      return {
        scannerId: 'mock-secrets',
        status: 'failed',
        executionTimeMs: 2,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        errorMessage: 'Transient error',
      };
    });
    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([stealOnceAdapter]);

    await expect(
      orchestratorMod.scanOrchestrator.executeQueuedScan(q2.scanId, auditStale.id, {
        jobId: q2.jobId,
        leaseId: 'w-40a-winner',
      })
    ).rejects.toBeInstanceOf(scanQueueMod.ScanLeaseLostError);

    // Rollback left audit_scans in 'scanning' (not prematurely committed 'failed')
    const scanMid = await orchestratorMod.scanOrchestrator.getScanById(q2.scanId);
    expect(scanMid?.scan_status).toBe('scanning');
  });

  it('16. (Batch 4.0A.1) returns and logs accurate failed/completed worker outcomes and applies transient retry vs permanent failure semantics', async () => {
    const db = dbMod.getDatabaseAdapter();

    // A. Permanent all-failed queued scan (db_unavailable) -> runOnce() returns 'failed', logs failure warning (NOT completed), commits failed DB state without retrying
    const auditPerm = await auditService.createAudit({
      project_name: 'C40A1 Worker Permanent Fail',
      input_mode: 'source_code',
      original_filename: 'wperm.zip',
      stored_filename: 'wperm.zip',
      uploaded_file_size: 128,
      authorization_confirmed: true,
      scope_description: 'Worker permanent failure test',
      user_id: userAId,
    });
    createdAuditIds.push(auditPerm.id);
    await createCompletedInspectionWithWorkspace(auditPerm.id);

    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([
      makeMockScannerAdapter(async () => ({
        scannerId: 'mock-secrets',
        status: 'skipped',
        executionTimeMs: 2,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        coverageReason: 'db_unavailable',
        errorMessage: 'Advisory DB offline',
      })),
    ]);

    const qPerm = await orchestratorMod.scanOrchestrator.queueScan(auditPerm.id, userAId);
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const markCompletedSpy = vi.spyOn(scanQueueMod.scanJobQueue, 'markCompleted');

    const runtimePerm = workerMod.createWorkerRuntime({ workerId: 'w-40a1-perm', heartbeatIntervalMs: 5000 });
    const permRes = await runtimePerm.runOnce();

    expect(permRes).toEqual({ executed: 'scan', outcome: 'failed', jobId: qPerm.jobId });
    expect(markCompletedSpy).not.toHaveBeenCalled();
    expect(logSpy.mock.calls.flat().join('\n')).not.toContain(`Scan job ${qPerm.jobId} completed successfully`);
    expect(warnSpy.mock.calls.flat().join('\n')).toContain(`Scan job ${qPerm.jobId} finished with failed scan outcome`);

    const permJob = await scanQueueMod.scanJobQueue.getJobById(qPerm.jobId);
    expect(permJob?.status).toBe('failed');
    expect(permJob?.retry_count).toBe(0);
    const permScan = await orchestratorMod.scanOrchestrator.getScanById(qPerm.scanId);
    expect(permScan?.scan_status).toBe('failed');
    expect(permScan?.coverage_status).toBe('db_unavailable');
    expect((await auditService.getAuditById(auditPerm.id))?.status).toBe('failed');

    logSpy.mockRestore();
    warnSpy.mockRestore();
    markCompletedSpy.mockRestore();

    // B. Transient scanner_execution_failure with max_retries = 1 -> Attempt 1 re-queues cleanly, Attempt 2 exhausts to failed
    const auditRetry = await auditService.createAudit({
      project_name: 'C40A1 Worker Transient Retry',
      input_mode: 'source_code',
      original_filename: 'wretry.zip',
      stored_filename: 'wretry.zip',
      uploaded_file_size: 128,
      authorization_confirmed: true,
      scope_description: 'Worker retryable failure test',
      user_id: userAId,
    });
    createdAuditIds.push(auditRetry.id);
    await createCompletedInspectionWithWorkspace(auditRetry.id);

    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([
      makeMockScannerAdapter(async () => ({
        scannerId: 'mock-secrets',
        status: 'failed',
        executionTimeMs: 3,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        errorMessage: 'Subprocess exited unexpectedly',
      })),
    ]);

    const qRetry = await orchestratorMod.scanOrchestrator.queueScan(auditRetry.id, userAId);
    await db.run('UPDATE scan_jobs SET max_retries = 1 WHERE id = ?', [qRetry.jobId]);

    const runtimeRetry = workerMod.createWorkerRuntime({ workerId: 'w-40a1-retry', heartbeatIntervalMs: 5000 });
    const attempt1 = await runtimeRetry.runOnce();
    expect(attempt1).toEqual({ executed: 'scan', outcome: 'failed', jobId: qRetry.jobId });

    const midJob = await scanQueueMod.scanJobQueue.getJobById(qRetry.jobId);
    expect(midJob?.status).toBe('queued');
    expect(midJob?.retry_count).toBe(1);
    expect((await orchestratorMod.scanOrchestrator.getScanById(qRetry.scanId))?.scan_status).toBe('queued');

    const attempt2 = await runtimeRetry.runOnce();
    expect(attempt2).toEqual({ executed: 'scan', outcome: 'failed', jobId: qRetry.jobId });

    const finalJob = await scanQueueMod.scanJobQueue.getJobById(qRetry.jobId);
    expect(finalJob?.status).toBe('failed');
    expect(finalJob?.retry_count).toBe(1);
    const finalScan = await orchestratorMod.scanOrchestrator.getScanById(qRetry.scanId);
    expect(finalScan?.scan_status).toBe('failed');
    expect((await auditService.getAuditById(auditRetry.id))?.status).toBe('failed');
    expect(await orchestratorMod.scanOrchestrator.getScanExecutions(qRetry.scanId)).toHaveLength(1);

    // C. Genuinely successful scan logs 'completed successfully' and returns outcome='completed'
    const auditOk = await auditService.createAudit({
      project_name: 'C40A1 Worker Genuine Success',
      input_mode: 'source_code',
      original_filename: 'wok.zip',
      stored_filename: 'wok.zip',
      uploaded_file_size: 128,
      authorization_confirmed: true,
      scope_description: 'Worker success regression test',
      user_id: userAId,
    });
    createdAuditIds.push(auditOk.id);
    await createCompletedInspectionWithWorkspace(auditOk.id);

    vi.spyOn(registryMod.scannerRegistry, 'getApplicable').mockReturnValue([
      makeMockScannerAdapter(async () => ({
        scannerId: 'mock-secrets',
        status: 'completed',
        executionTimeMs: 2,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
      })),
    ]);

    const qOk = await orchestratorMod.scanOrchestrator.queueScan(auditOk.id, userAId);
    const okLogSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const okRes = await runtimeRetry.runOnce();
    expect(okRes).toEqual({ executed: 'scan', outcome: 'completed', jobId: qOk.jobId });
    expect(okLogSpy.mock.calls.flat().join('\n')).toContain(`Scan job ${qOk.jobId} completed successfully.`);
    const okScan = await orchestratorMod.scanOrchestrator.getScanById(qOk.scanId);
    expect(okScan?.scan_status).toBe('completed');
    expect(okScan?.finding_outcome).toBe('no_vulnerabilities_found');
    expect(okScan?.coverage_status).toBe('complete');
    okLogSpy.mockRestore();
  });
});
