// ============================================================
// SentinelAudit — Batch C2 + C2.1: Durable Inspection Worker, Private Blob Retrieval,
// Per-Attempt Workspace Isolation, Per-Claim Lease Fencing & Timeout Tests
// ============================================================

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { buildZipBuffer } from './test-helpers/zip-builder.js';
import type { IStorageAdapter, StoredObjectStream } from './storage/adapter.js';
import type { AuditScan } from '@sentinelaudit/contracts';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(here, '..', '..', '..', 'data');
const testId = crypto.randomBytes(6).toString('hex');
const dbFile = path.resolve(dataDir, `test-worker-c21-${testId}.db`);
const testTmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c21-tmp-${testId}-`));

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
let extractorMod: typeof import('./modules/archive-inspection/extractor.js');
let inspectionQueueMod: typeof import('./jobs/inspection-queue.js');
let scanQueueMod: typeof import('./jobs/queue.js');
let workerMod: typeof import('./worker.js');

let userAId = '';
let userBId = '';
const createdAuditIds: string[] = [];
const createdLocalUploadFiles: string[] = [];

function createMockBlobStorage(
  objects: Map<string, { data?: Buffer; streamFactory?: () => StoredObjectStream }>,
  onGetStream?: (key: string) => void
): IStorageAdapter {
  return {
    type: 'vercel_blob',
    async put() {
      throw new Error('put() not expected in C2/C2.1 worker');
    },
    async get() {
      throw new Error('Full-buffer get() prohibited for archive retrieval');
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
      throw new Error('not used in C2/C2.1');
    },
    async clearObjectTtl() {},
  };
}

async function createOwnedAudit(opts: {
  ownerId: string | null;
  storedFilename: string;
  inputMode?: 'source_code' | 'source_and_url' | 'url_only';
  fileSize?: number;
}) {
  const audit = await auditService.createAudit({
    project_name: `C2.1 Test ${crypto.randomBytes(4).toString('hex')}`,
    input_mode: opts.inputMode ?? 'source_code',
    target_url: opts.inputMode === 'source_and_url' ? 'https://example.com' : null,
    original_filename: 'project.zip',
    stored_filename: opts.storedFilename,
    uploaded_file_size: opts.fileSize ?? 1024,
    authorization_confirmed: true,
    scope_description: 'C2.1 test scope',
    user_id: opts.ownerId,
  });
  createdAuditIds.push(audit.id);
  return audit;
}

describe('Batch C2 & C2.1 — Durable Inspection Worker, Workspace Isolation, Lease Fencing & Timeout', () => {
  it('drains pending maintenance and reports a rejected task during shutdown', async () => {
    const barrier = createDeferred<void>();
    const inspections = Object.create(inspectionQueueMod.inspectionJobQueue) as typeof inspectionQueueMod.inspectionJobQueue;
    const scans = Object.create(scanQueueMod.scanJobQueue) as typeof scanQueueMod.scanJobQueue;
    inspections.reapStaleJobs = async () => {
      await barrier.promise;
      throw new Error('synthetic maintenance failure');
    };
    scans.reapStaleJobs = async () => 0;
    const runtime = workerMod.createWorkerRuntime({ inspectionQueue: inspections, scanQueue: scans });
    const recovery = expect(runtime.reapAllStaleJobs({ throwOnError: true })).rejects.toThrow(/STARTUP_MAINTENANCE_FAILED/);
    const shutdown = expect(runtime.requestShutdown()).rejects.toThrow(/could not verify every pending task/);
    barrier.resolve();
    await Promise.all([recovery, shutdown]);
  });

  beforeAll(async () => {
    process.env.DB_PATH = dbFile;
    delete process.env.DATABASE_URL;
    process.env.DB_TYPE = 'sqlite';
    process.env.STORAGE_TYPE = 'local';
    vi.resetModules();

    config = (await import('./config/index.js')).config;
    dbMod = await import('./db/index.js');
    authService = (await import('./auth/service.js')).authService;
    auditService = await import('./services/audit.js');
    inspectionService = await import('./services/inspection.js');
    extractorMod = await import('./modules/archive-inspection/extractor.js');
    inspectionQueueMod = await import('./jobs/inspection-queue.js');
    scanQueueMod = await import('./jobs/queue.js');
    workerMod = await import('./worker.js');

    (config.auth as { enabled: boolean }).enabled = true;
    await dbMod.ensureDatabaseReady();

    const suffix = crypto.randomBytes(4).toString('hex');
    const uA = await authService.createUser(`c21-a-${suffix}@test.local`, 'WorkerC21PassA123!', 'auditor');
    const uB = await authService.createUser(`c21-b-${suffix}@test.local`, 'WorkerC21PassB123!', 'auditor');
    userAId = uA.id;
    userBId = uB.id;
  });

  afterEach(async () => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    const db = dbMod.getDatabaseAdapter();
    await db.run('DELETE FROM scan_jobs');
    await db.run('DELETE FROM audit_scans');
    await db.run('DELETE FROM inspection_attempts');
    await db.run('DELETE FROM inspection_jobs');
    await db.run('DELETE FROM audit_inspections');
    await db.run('DELETE FROM audits');

    while (createdLocalUploadFiles.length > 0) {
      const f = createdLocalUploadFiles.pop()!;
      await fs.promises.rm(f, { force: true }).catch(() => {});
    }
    while (createdAuditIds.length > 0) {
      const id = createdAuditIds.pop()!;
      await fs.promises.rm(path.resolve(config.uploads.workspacesDir, id), { recursive: true, force: true }).catch(() => {});
    }

    const remainingTmp = fs.readdirSync(testTmpRoot);
    expect(remainingTmp).toEqual([]);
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
    fs.rmSync(testTmpRoot, { recursive: true, force: true });
  });

  // =========================================================================
  // 1–6: Per-Attempt Workspace Isolation & Authoritative Promotion
  // =========================================================================
  it('C2.1 Workspace Isolation (1–6): isolates concurrent attempts, blocks stale delete/promote, cleans only own staging dir, and preserves local flow', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);

    const key = `tenants/${userAId}/uploads/${crypto.randomBytes(6).toString('hex')}.zip`;
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: key });
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    const db = dbMod.getDatabaseAdapter();

    // Two concurrent attempts for the same audit receive distinct attempt directories
    const lease1 = workerMod.createPerClaimLeaseId('w-iso');
    const claimed1 = await inspectionQueueMod.inspectionJobQueue.claimNext(lease1);
    expect(claimed1?.id).toBe(job.id);
    await inspectionQueueMod.inspectionJobQueue.startJob(job.id, lease1);

    const staleZip = buildZipBuffer([{ name: 'stale-evil.txt', content: 'from-stale-worker' }]);
    const winnerZip = buildZipBuffer([
      { name: 'winner.txt', content: 'authoritative-content' },
      { name: 'package.json', content: JSON.stringify({ name: 'win', dependencies: { express: '^4.18.0' } }) },
    ]);

    const stalePausedInExtract = createDeferred();
    const releaseStaleExtract = createDeferred();
    const observedWorkspaceDirs: string[] = [];

    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementation(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      const wsDir = (this as unknown as { workspaceDir: string }).workspaceDir;
      observedWorkspaceDirs.push(wsDir);
      if (observedWorkspaceDirs.length === 1) {
        // Run real extraction into attempt 1 dir first, then pause before promotion/completion
        const res = await origExtract.call(this);
        stalePausedInExtract.resolve();
        await releaseStaleExtract.promise;
        return res;
      }
      return origExtract.call(this);
    });

    const storage1 = createMockBlobStorage(new Map([[key, { data: staleZip }]]));
    const attempt1Promise = inspectionService.runInspectionForWorker(audit.id, {
      lease: { jobId: job.id, workerId: lease1 },
      storage: storage1,
    });

    await stalePausedInExtract.promise;
    // Attempt 1 extracted into isolated attempts/<uuid>/source, NOT canonical workspaces/<auditId>/source
    const canonicalSource = path.resolve(config.uploads.workspacesDir, audit.id, 'source');
    expect(observedWorkspaceDirs[0]).toContain(`${path.sep}attempts${path.sep}`);
    expect(observedWorkspaceDirs[0]).not.toBe(canonicalSource);
    expect(fs.existsSync(canonicalSource)).toBe(false);

    // Stale job reaped -> abandons Attempt 1 -> Attempt 2 claims with a distinct leaseId
    const staleOld = new Date(Date.now() - 3600_000).toISOString();
    await db.run(`UPDATE inspection_jobs SET heartbeat_at = ?, claimed_at = ? WHERE id = ?`, [
      staleOld,
      staleOld,
      job.id,
    ]);
    await inspectionQueueMod.inspectionJobQueue.reapStaleJobs(300);

    const lease2 = workerMod.createPerClaimLeaseId('w-iso');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease2);
    await inspectionQueueMod.inspectionJobQueue.startJob(job.id, lease2);

    const storage2 = createMockBlobStorage(new Map([[key, { data: winnerZip }]]));
    const winnerRes = await inspectionService.runInspectionForWorker(audit.id, {
      lease: { jobId: job.id, workerId: lease2 },
      storage: storage2,
    });
    expect(winnerRes.inspection_status).toBe('completed');
    expect(winnerRes.total_files).toBe(2);

    // Authoritative pointer resolves to Attempt 2's immutable directory, never legacy canonical source
    expect(observedWorkspaceDirs).toHaveLength(2);
    expect(observedWorkspaceDirs[0]).not.toBe(observedWorkspaceDirs[1]);
    expect(fs.existsSync(canonicalSource)).toBe(false);
    expect(winnerRes.authoritative_attempt_id).toBeTruthy();
    const resolvedWinnerPath = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, winnerRes);
    expect(resolvedWinnerPath).toBe(observedWorkspaceDirs[1]);
    expect(fs.existsSync(path.join(resolvedWinnerPath, 'winner.txt'))).toBe(true);
    expect(fs.existsSync(path.join(resolvedWinnerPath, 'stale-evil.txt'))).toBe(false);

    // Now release stale Attempt 1 -> it MUST fail with InspectionLeaseLostError, MUST preserve Attempt 2's authoritative workspace, and MUST clean only Attempt 1's directory!
    releaseStaleExtract.resolve();
    await expect(attempt1Promise).rejects.toBeInstanceOf(inspectionService.InspectionLeaseLostError);

    expect(fs.existsSync(path.join(resolvedWinnerPath, 'winner.txt'))).toBe(true);
    const attemptsRoot = path.resolve(config.uploads.workspacesDir, audit.id, 'attempts');
    const attempt1DirName = path.basename(path.dirname(observedWorkspaceDirs[0]));
    const attempt2DirName = path.basename(path.dirname(observedWorkspaceDirs[1]));
    expect(fs.existsSync(path.join(attemptsRoot, attempt1DirName))).toBe(false);
    expect(fs.existsSync(path.join(attemptsRoot, attempt2DirName))).toBe(true);

    // Subcase: failed extraction on subsequent durable attempt cleans ONLY its own staging dir and preserves Attempt 2 as authoritative
    vi.restoreAllMocks();
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    await db.run(`DELETE FROM inspection_jobs WHERE id = ?`, [job.id]);

    const badZipKey = `tenants/${userAId}/uploads/${crypto.randomBytes(6).toString('hex')}.zip`;
    const slipZip = buildZipBuffer([{ name: '../escape.txt', content: 'bad' }]);
    await db.run(`UPDATE audits SET stored_filename = ? WHERE id = ?`, [badZipKey, audit.id]);
    const retryJob = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    const slipRuntime = workerMod.createWorkerRuntime({
      workerId: 'w-fail-clean',
      storage: createMockBlobStorage(new Map([[badZipKey, { data: slipZip }]])),
    });
    const failRes = await slipRuntime.runOnce();
    expect(failRes.outcome).toBe('failed');
    expect(failRes.jobId).toBe(retryJob.id);
    const inspAfterFail = await inspectionService.getInspectionByAuditId(audit.id);
    expect(inspAfterFail?.authoritative_attempt_id).toBe(winnerRes.authoritative_attempt_id);
    expect(fs.existsSync(path.join(resolvedWinnerPath, 'winner.txt'))).toBe(true);
    // Only authoritative attempt dir remains under attempts/
    expect(fs.readdirSync(attemptsRoot)).toEqual([attempt2DirName]);
  });

  // =========================================================================
  // 7–12: Per-Claim Unique Lease Identity & Fencing Against Same Worker
  // =========================================================================
  it('C2.1 Per-Claim Lease Fencing (7–12): same worker reclaims with a new UUID lease token; stale heartbeat, complete, fail & DB writes all reject', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);

    const key = `tenants/${userAId}/uploads/reclaim.zip`;
    const zip = buildZipBuffer([{ name: 'index.html', content: '<h1>ok</h1>' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: key });
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    const db = dbMod.getDatabaseAdapter();

    let firstLeaseSeen = '';
    let secondLeaseSeen = '';
    const attempt1Paused = createDeferred();
    const attempt1Release = createDeferred();
    let callCount = 0;

    // Single worker runtime with a fixed workerId
    const sharedRuntime = workerMod.createWorkerRuntime({
      workerId: 'fixed-worker-proc',
      storage: createMockBlobStorage(new Map([[key, { data: zip }]])),
      runInspectionFn: async (auditId, opts) => {
        callCount += 1;
        if (callCount === 1) {
          firstLeaseSeen = opts.lease.workerId;
          attempt1Paused.resolve();
          await attempt1Release.promise;
        } else {
          secondLeaseSeen = opts.lease.workerId;
        }
        return inspectionService.runInspectionForWorker(auditId, opts);
      },
    });

    const run1 = sharedRuntime.runOnce();
    await attempt1Paused.promise;
    expect(firstLeaseSeen).toMatch(/^fixed-worker-proc:[0-9a-f-]{36}$/i);

    // Backdate heartbeat & reap while Attempt 1 is still paused -> job becomes queued
    const oldTime = new Date(Date.now() - 3600_000).toISOString();
    await db.run(`UPDATE inspection_jobs SET heartbeat_at = ?, claimed_at = ? WHERE id = ?`, [oldTime, oldTime, job.id]);
    const reaped = await inspectionQueueMod.inspectionJobQueue.reapStaleJobs(300);
    expect(reaped.requeuedCount).toBe(1);

    // Same worker process reclaims and completes Attempt 2 with a distinct leaseId
    const secondWorkerRun = workerMod.createWorkerRuntime({
      workerId: 'fixed-worker-proc',
      storage: createMockBlobStorage(new Map([[key, { data: zip }]])),
      runInspectionFn: async (auditId, opts) => {
        secondLeaseSeen = opts.lease.workerId;
        return inspectionService.runInspectionForWorker(auditId, opts);
      },
    });
    const run2 = await secondWorkerRun.runOnce();
    expect(run2).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job.id });
    expect(secondLeaseSeen).toMatch(/^fixed-worker-proc:[0-9a-f-]{36}$/i);
    expect(secondLeaseSeen).not.toBe(firstLeaseSeen);

    // Attempt 1's old lease identity is rejected on heartbeat, markCompleted, markFailed, AND runInspectionForWorker DB mutations
    await expect(inspectionQueueMod.inspectionJobQueue.heartbeat(job.id, firstLeaseSeen)).resolves.toBe(false);
    await expect(inspectionQueueMod.inspectionJobQueue.markCompleted(job.id, firstLeaseSeen)).rejects.toThrow();
    await expect(
      inspectionQueueMod.inspectionJobQueue.markFailed(job.id, firstLeaseSeen, 'stale err', true)
    ).rejects.toThrow();

    attempt1Release.resolve();
    const res1 = await run1;
    expect(res1).toEqual({ executed: 'inspection', outcome: 'lease_lost', jobId: job.id });

    // Authoritative status remains Attempt 2's completed state
    expect((await inspectionQueueMod.inspectionJobQueue.getJobById(job.id))?.status).toBe('completed');
    expect((await inspectionService.getInspectionByAuditId(audit.id))?.inspection_status).toBe('completed');
  });

  // =========================================================================
  // 13–20: Hard Execution Timeout (`timeout_seconds`) & Cancellation
  // =========================================================================
  it('C2.1 Execution Timeout & Cancellation (13–20): heartbeats cannot extend timeout_seconds; aborts Blob & extractor pipelines, retries, clears timers', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });

    // Part A: Timeout aborts an in-progress Blob stream even while heartbeats keep succeeding!
    const hangKey = `tenants/${userAId}/uploads/hang-stream.zip`;
    const auditA = await createOwnedAudit({ ownerId: userAId, storedFilename: hangKey });
    const jobA = await inspectionQueueMod.inspectionJobQueue.enqueue(auditA.id, userAId, {
      timeoutSeconds: 1,
      maxRetries: 1,
    });

    let hbCount = 0;
    let streamDestroyed = false;
    const realQueue = inspectionQueueMod.inspectionJobQueue;
    const trackedQueue = Object.create(realQueue) as typeof realQueue;
    trackedQueue.heartbeat = vi.fn(async (id: string, wid: string) => {
      hbCount += 1;
      return realQueue.heartbeat(id, wid);
    });

    const streamStarted = createDeferred();
    const hangingStreamStorage = createMockBlobStorage(
      new Map([
        [
          hangKey,
          {
            streamFactory: () => {
              streamStarted.resolve();
              const stream = new Readable({
                read() {
                  if (hbCount === 0) {
                    this.push(Buffer.from([0x50, 0x4b, 0x03, 0x04]));
                  }
                  // Stalls afterward while event loop stays responsive to heartbeats
                },
                destroy(err, cb) {
                  streamDestroyed = true;
                  cb(err);
                },
              });
              return { stream, contentType: 'application/zip', size: 10_000 };
            },
          },
        ],
      ])
    );

    const runtimeA = workerMod.createWorkerRuntime({
      workerId: 'w-timeout-stream',
      heartbeatIntervalMs: 300,
      inspectionQueue: trackedQueue,
      storage: hangingStreamStorage,
    });

    const pA = runtimeA.runOnce();
    await streamStarted.promise;

    // 3 heartbeats run cleanly without extending the 1000ms total deadline
    await vi.advanceTimersByTimeAsync(900);
    expect(hbCount).toBe(3);

    // Crossing 1000ms fires JOB_EXECUTION_TIMEOUT, aborts Blob stream, persists audit_inspections failure & requeues job (retry 1/1)
    await vi.advanceTimersByTimeAsync(200);
    const resA = await pA;
    expect(resA).toEqual({ executed: 'inspection', outcome: 'failed', jobId: jobA.id });
    expect(streamDestroyed).toBe(true);
    expect(vi.getTimerCount()).toBe(0);

    const afterTimeout1 = await realQueue.getJobById(jobA.id);
    expect(afterTimeout1?.status).toBe('queued');
    expect(afterTimeout1?.retry_count).toBe(1);
    expect(afterTimeout1?.error_message).toContain('JOB_EXECUTION_TIMEOUT');
    const inspA = await inspectionService.getInspectionByAuditId(auditA.id);
    expect(inspA?.inspection_status).toBe('failed');
    expect(inspA?.error_code).toBe('JOB_EXECUTION_TIMEOUT');

    // Second timeout exhausts retries -> terminal failed
    streamDestroyed = false;
    const pA2 = runtimeA.runOnce();
    await vi.advanceTimersByTimeAsync(1100);
    await pA2;
    const afterTimeout2 = await realQueue.getJobById(jobA.id);
    expect(afterTimeout2?.status).toBe('failed');
    expect(vi.getTimerCount()).toBe(0);

    // Part B: Timeout aborts an active SecureArchiveExtractor pipeline mid-extraction!
    const validZipKey = `tenants/${userAId}/uploads/hang-extract.zip`;
    const slowExtractZip = buildZipBuffer([{ name: 'large.txt', content: 'data-inside-zip' }]);
    const auditB = await createOwnedAudit({ ownerId: userAId, storedFilename: validZipKey });
    const jobB = await inspectionQueueMod.inspectionJobQueue.enqueue(auditB.id, userAId, {
      timeoutSeconds: 1,
      maxRetries: 0,
    });

    const origCreateWriteStream = fs.createWriteStream;
    const extractWriteStarted = createDeferred();
    vi.spyOn(fs, 'createWriteStream').mockImplementation(((filePath: fs.PathLike, options?: unknown) => {
      const targetStr = String(filePath);
      if (targetStr.includes(`${path.sep}attempts${path.sep}`)) {
        extractWriteStarted.resolve();
        // Writable whose write() stalls mid-extraction until AbortSignal cancels pipeline
        return new Writable({
          write(_chunk, _enc, _cb) {
            // intentionally never invokes callback until stream is destroyed by AbortSignal
          },
        });
      }
      return origCreateWriteStream(filePath, options as Parameters<typeof fs.createWriteStream>[1]);
    }) as typeof fs.createWriteStream);

    const runtimeB = workerMod.createWorkerRuntime({
      workerId: 'w-timeout-extract',
      heartbeatIntervalMs: 400,
      storage: createMockBlobStorage(new Map([[validZipKey, { data: slowExtractZip }]])),
    });

    const pB = runtimeB.runOnce();
    await extractWriteStarted.promise;
    await vi.advanceTimersByTimeAsync(1100);
    const resB = await pB;

    expect(resB).toEqual({ executed: 'inspection', outcome: 'failed', jobId: jobB.id });
    expect((await realQueue.getJobById(jobB.id))?.status).toBe('failed');
    expect((await realQueue.getJobById(jobB.id))?.error_message).toContain('JOB_EXECUTION_TIMEOUT');
    expect(vi.getTimerCount()).toBe(0);
    const attemptsB = path.resolve(config.uploads.workspacesDir, auditB.id, 'attempts');
    if (fs.existsSync(attemptsB)) {
      expect(fs.readdirSync(attemptsB)).toEqual([]);
    }
  });

  // =========================================================================
  // 21–25: Queue-Error Fallback Fairness & Bounded Claim Error Semantics
  // =========================================================================
  it('C2.1 Queue Fallback Fairness (21–25): handles empty queues, preferred error fallback, both failing, persistent errors, and claimed execution failures', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});

    const db = dbMod.getDatabaseAdapter();
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: `tenants/${userAId}/uploads/fair-err.zip` });
    const scanId = crypto.randomUUID();
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, critical_count, high_count, medium_count, low_count, info_count, scanners_run, scanners_failed, scanners_skipped, isolation_type, created_at)
       VALUES (?, ?, 'queued', 0, 0, 0, 0, 0, 0, '[]', '[]', '[]', 'windows_job_object', ?)`,
      [scanId, audit.id, new Date().toISOString()]
    );
    const scanJob = await scanQueueMod.scanJobQueue.enqueue(audit.id, scanId, userAId);

    // 22 & 24: Inspection queue repeatedly throws claim error -> scan queue still polled & processed without starvation!
    const failingInspQueue = Object.create(inspectionQueueMod.inspectionJobQueue) as typeof inspectionQueueMod.inspectionJobQueue;
    failingInspQueue.reapStaleJobs = vi.fn(async () => ({ reapedCount: 0, requeuedCount: 0, timedOutCount: 0 }));
    failingInspQueue.claimNext = vi.fn(async () => {
      throw new Error('simulated transient inspection queue outage');
    });

    const scanSpy = vi.fn(async () => ({} as AuditScan));
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-fallback',
      inspectionQueue: failingInspQueue,
      runScanFn: scanSpy,
    });

    const res1 = await runtime.runOnce();
    expect(res1).toEqual({ executed: 'scan', outcome: 'completed', jobId: scanJob.id });
    expect(scanSpy).toHaveBeenCalledTimes(1);
    expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('Claim failed on inspection queue'));

    // Next iteration: scan queue is now empty and preferred queue was flipped; still propagates failing inspection queue error instead of returning empty!
    await expect(runtime.runOnce()).rejects.toThrow('simulated transient inspection queue outage');

    // 23: Both queues fail during claim -> throws AggregateError reporting both failures
    const failingScanQueue = Object.create(scanQueueMod.scanJobQueue) as typeof scanQueueMod.scanJobQueue;
    failingScanQueue.reapStaleJobs = vi.fn(async () => 0);
    failingScanQueue.claimNext = vi.fn(async () => {
      throw new Error('simulated scan queue outage');
    });
    const bothFailRuntime = workerMod.createWorkerRuntime({
      workerId: 'w-both-fail',
      inspectionQueue: failingInspQueue,
      scanQueue: failingScanQueue,
    });
    await expect(bothFailRuntime.runOnce()).rejects.toBeInstanceOf(AggregateError);

    // 25: Claimed inspection job that fails during execution triggers markFailed and does NOT cause fallback scan claiming in the same iteration
    const execFailAudit = await createOwnedAudit({ ownerId: userAId, storedFilename: `tenants/${userAId}/uploads/exec-fail.zip` });
    const execFailJob = await inspectionQueueMod.inspectionJobQueue.enqueue(execFailAudit.id, userAId, { maxRetries: 0 });
    const scanId2 = crypto.randomUUID();
    await db.run(
      `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, critical_count, high_count, medium_count, low_count, info_count, scanners_run, scanners_failed, scanners_skipped, isolation_type, created_at)
       VALUES (?, ?, 'queued', 0, 0, 0, 0, 0, 0, '[]', '[]', '[]', 'windows_job_object', ?)`,
      [scanId2, audit.id, new Date().toISOString()]
    );
    await scanQueueMod.scanJobQueue.enqueue(audit.id, scanId2, userAId);

    const execErrRuntime = workerMod.createWorkerRuntime({
      workerId: 'w-exec-err',
      runInspectionFn: async () => {
        throw new Error('execution error must not be masked by fallback');
      },
      runScanFn: scanSpy,
    });
    const execErrRes = await execErrRuntime.runOnce();
    expect(execErrRes).toEqual({ executed: 'inspection', outcome: 'failed', jobId: execFailJob.id });
    expect(scanSpy).toHaveBeenCalledTimes(1); // Scan was NOT doubly claimed in the same iteration
    expect((await inspectionQueueMod.inspectionJobQueue.getJobById(execFailJob.id))?.status).toBe('failed');
  });

  // =========================================================================
  // 26–32: Cleanup Failure Diagnostics & Core Worker/Blob/Local Regressions
  // =========================================================================
  it('C2.1 Cleanup Diagnostics & Regressions (26–32): logs sanitized cleanup warnings without masking errors and preserves local + Blob + queue behavior', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);

    const key = `tenants/${userAId}/uploads/${crypto.randomBytes(6).toString('hex')}.zip`;
    const zip = buildZipBuffer([
      { name: 'package.json', content: JSON.stringify({ name: 'cleanup-diag', dependencies: { express: '^4.18.0' } }) },
      { name: 'app.js', content: 'console.log(1);' },
    ]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: key });
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);

    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const origRm = fs.promises.rm;
    const leakedPaths: string[] = [];
    let forceRmFailure = true;

    vi.spyOn(fs.promises, 'rm').mockImplementation(async (target: fs.PathLike, options?: fs.RmOptions) => {
      const targetStr = String(target);
      if (forceRmFailure && targetStr.includes('sentinelaudit-blob-')) {
        forceRmFailure = false;
        leakedPaths.push(targetStr);
        const err = new Error(`sensitive C:\\secret\\path\\${targetStr} token=blob_secret`) as NodeJS.ErrnoException;
        err.code = 'EACCES';
        throw err;
      }
      return origRm(target, options);
    });

    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-cleanup-warn',
      storage: createMockBlobStorage(new Map([[key, { data: zip }]])),
    });

    const res = await runtime.runOnce();
    expect(res).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job.id });

    // Cleanup warning logged safely without raw paths/secrets
    expect(warnSpy).toHaveBeenCalledWith(
      expect.stringContaining('errorCode=EACCES')
    );
    for (const call of warnSpy.mock.calls) {
      const msg = String(call[0]);
      expect(msg).not.toContain('token=blob_secret');
      expect(msg).not.toContain('sentinelaudit-blob-');
    }

    // Remove test-simulated leaked dir so afterEach temp root check stays clean
    for (const p of leakedPaths) {
      await origRm(p, { recursive: true, force: true });
    }

    // Verify local upload inspection & traversal guards remain intact
    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const localFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const localFullPath = path.join(config.uploads.dir, localFile);
    const localZip = buildZipBuffer([{ name: 'index.html', content: '<h1>local</h1>' }]);
    fs.writeFileSync(localFullPath, localZip);
    createdLocalUploadFiles.push(localFullPath);

    const localAudit = await createOwnedAudit({ ownerId: userAId, storedFilename: localFile, fileSize: localZip.byteLength });
    const localInsp = await inspectionService.runInspection(localAudit.id);
    expect(localInsp.inspection_status).toBe('completed');
    expect(() => inspectionService.resolveSafeLocalArchivePath('../evil.zip')).toThrow();
  });

  it('C2 Core Scenarios Restored: tenant mismatch/null fail-closed, non-overlapping heartbeats, alternation, shutdown timer cleanup & Blob byte validation', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const realQueue = inspectionQueueMod.inspectionJobQueue;

    // A. Tenant mismatch + null owner rejected fail closed before execution
    const spyRun = vi.fn();
    const auditB = await createOwnedAudit({ ownerId: userBId, storedFilename: `tenants/${userBId}/uploads/b.zip` });
    const now = new Date().toISOString();
    const mismatchJobId = crypto.randomUUID();
    await db.run(
      `INSERT INTO inspection_jobs (id, audit_id, user_id, status, retry_count, max_retries, timeout_seconds, created_at, updated_at)
       VALUES (?, ?, ?, 'queued', 0, 2, 300, ?, ?)`,
      [mismatchJobId, auditB.id, userAId, now, now]
    );
    const mismatchRuntime = workerMod.createWorkerRuntime({ workerId: 'w-mismatch', runInspectionFn: spyRun });
    expect(await mismatchRuntime.runOnce()).toEqual({ executed: 'inspection', outcome: 'failed', jobId: mismatchJobId });
    expect((await realQueue.getJobById(mismatchJobId))?.error_message).toContain('TENANT_OWNERSHIP_MISMATCH');

    const auditNull = await createOwnedAudit({ ownerId: null, storedFilename: `tenants/${userAId}/uploads/n.zip` });
    const nullJob = await realQueue.enqueue(auditNull.id, null);
    expect(await mismatchRuntime.runOnce()).toEqual({ executed: 'inspection', outcome: 'failed', jobId: nullJob.id });
    expect(spyRun).not.toHaveBeenCalled();

    // B. Non-overlapping heartbeats + shutdown clears timers & requeues cleanly
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
    const hbAudit = await createOwnedAudit({ ownerId: userAId, storedFilename: `tenants/${userAId}/uploads/hb.zip` });
    const hbJob = await realQueue.enqueue(hbAudit.id, userAId, { timeoutSeconds: 60 });
    const entered = createDeferred();
    const release = createDeferred();
    const hbGate = createDeferred<boolean>();
    let hbCalls = 0;

    const customQ = Object.create(realQueue) as typeof realQueue;
    customQ.heartbeat = vi.fn(async (id: string, wid: string) => {
      hbCalls += 1;
      if (hbCalls === 1) await hbGate.promise;
      return realQueue.heartbeat(id, wid);
    });

    const shutRuntime = workerMod.createWorkerRuntime({
      workerId: 'w-hb-shut',
      heartbeatIntervalMs: 300,
      inspectionQueue: customQ,
      runInspectionFn: async (_aid, opts) => {
        entered.resolve();
        await new Promise<void>((res, rej) => {
          opts.lease.signal?.addEventListener('abort', () => rej(opts.lease.signal?.reason));
          void release.promise.then(res);
        });
        return {} as never;
      },
    });

    const shutP = shutRuntime.runOnce();
    await entered.promise;
    await vi.advanceTimersByTimeAsync(300);
    expect(hbCalls).toBe(1);
    await vi.advanceTimersByTimeAsync(900);
    expect(hbCalls).toBe(1); // Strictly non-overlapping
    hbGate.resolve(true);
    await shutRuntime.requestShutdown();
    const shutRes = await shutP;
    expect(shutRes).toEqual({ executed: 'inspection', outcome: 'failed', jobId: hbJob.id });
    expect((await realQueue.getJobById(hbJob.id))?.status).toBe('queued');
    expect(vi.getTimerCount()).toBe(0);
    await db.run('DELETE FROM inspection_jobs WHERE id = ?', [hbJob.id]);
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);

    // C. Alternating continuous fair scheduling (inspection / scan / inspection / scan)
    const fairOrder: string[] = [];
    for (let i = 0; i < 2; i++) {
      const fa = await createOwnedAudit({ ownerId: userAId, storedFilename: `tenants/${userAId}/uploads/f-${i}.zip` });
      await realQueue.enqueue(fa.id, userAId);
      const scanId = crypto.randomUUID();
      await db.run(
        `INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, critical_count, high_count, medium_count, low_count, info_count, scanners_run, scanners_failed, scanners_skipped, isolation_type, created_at)
         VALUES (?, ?, 'queued', 0, 0, 0, 0, 0, 0, '[]', '[]', '[]', 'windows_job_object', ?)`,
        [scanId, fa.id, new Date().toISOString()]
      );
      await scanQueueMod.scanJobQueue.enqueue(fa.id, scanId, userAId);
    }
    const altRuntime = workerMod.createWorkerRuntime({
      workerId: 'w-alt',
      runInspectionFn: async (aid) => {
        fairOrder.push('inspection');
        return inspectionService.createPendingInspection(aid);
      },
      runScanFn: async () => {
        fairOrder.push('scan');
        return {} as AuditScan;
      },
    });
    for (let i = 0; i < 4; i++) await altRuntime.runOnce();
    expect(fairOrder).toEqual(['inspection', 'scan', 'inspection', 'scan']);

    // D. Private Blob split-chunk magic bytes, invalid magic, truncation & streaming size cap
    const splitKey = `tenants/${userAId}/uploads/split.zip`;
    const validZip = buildZipBuffer([{ name: 'a.txt', content: 'hi' }]);
    const streamStorage = createMockBlobStorage(
      new Map([
        [
          splitKey,
          {
            streamFactory: () => ({
              stream: Readable.from([validZip.subarray(0, 2), validZip.subarray(2)]),
              contentType: 'application/zip',
              size: validZip.byteLength,
            }),
          },
        ],
        [`tenants/${userAId}/uploads/bad.zip`, { data: Buffer.from('NOZIP!') }],
        [`tenants/${userAId}/uploads/trunc.zip`, { data: Buffer.from([0x50, 0x4b]) }],
      ])
    );

    const okPrep = await inspectionService.retrievePrivateBlobArchiveToTempFile(splitKey, userAId, {
      storage: streamStorage,
    });
    expect(okPrep.byteLength).toBe(validZip.byteLength);
    await okPrep.cleanup();

    await expect(
      inspectionService.retrievePrivateBlobArchiveToTempFile(`tenants/${userAId}/uploads/bad.zip`, userAId, {
        storage: streamStorage,
      })
    ).rejects.toMatchObject({ errorCode: 'INVALID_ZIP_MAGIC' });

    await expect(
      inspectionService.retrievePrivateBlobArchiveToTempFile(`tenants/${userAId}/uploads/trunc.zip`, userAId, {
        storage: streamStorage,
      })
    ).rejects.toMatchObject({ errorCode: 'INVALID_ARCHIVE_TRUNCATED' });

    // Oversized stream aborted before consuming all chunks & preserves primary error even if cleanup fails
    const oversizedStorage = createMockBlobStorage(
      new Map([
        [
          `tenants/${userAId}/uploads/big.zip`,
          {
            streamFactory: () => {
              let count = 0;
              const s = new Readable({
                highWaterMark: 512,
                read() {
                  count += 1;
                  if (count === 1) this.push(Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(600, 1)]));
                  else if (count < 50) this.push(Buffer.alloc(600, 2));
                  else this.push(null);
                },
              });
              return { stream: s, contentType: 'application/zip' };
            },
          },
        ],
      ])
    );
    await expect(
      inspectionService.retrievePrivateBlobArchiveToTempFile(`tenants/${userAId}/uploads/big.zip`, userAId, {
        storage: oversizedStorage,
        maxArchiveBytes: 800,
      })
    ).rejects.toMatchObject({ errorCode: 'ARCHIVE_TOO_LARGE' });
  });

  // =========================================================================
  // C2.2: Database-Authoritative Inspection Attempts, COMMIT Ambiguity & Workspace Resolution
  // =========================================================================
  it('C2.2 Active Attempt Uniqueness & Reaper Abandonment (11–13): blocks concurrent active attempts and reapStaleJobs abandons stale attempt for retry', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const key = `tenants/${userAId}/uploads/reap-attempt.zip`;
    const zip = buildZipBuffer([{ name: 'app.js', content: 'console.log("ok");' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: key });
    const insp = await inspectionService.createPendingInspection(audit.id);
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 1 });

    const lease1 = workerMod.createPerClaimLeaseId('w-reap');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease1);
    await inspectionQueueMod.inspectionJobQueue.startJob(job.id, lease1);

    const now = new Date().toISOString();
    const attempt1 = crypto.randomUUID();
    await db.run(
      `INSERT INTO inspection_attempts (attempt_id, audit_id, inspection_id, job_id, worker_lease_id, status, created_at, started_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?)`,
      [attempt1, audit.id, insp.id, job.id, lease1, now, now, now]
    );

    // Partial unique index enforces at most one running attempt per audit
    await expect(
      db.run(
        `INSERT INTO inspection_attempts (attempt_id, audit_id, inspection_id, job_id, worker_lease_id, status, created_at, started_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'running', ?, ?, ?)`,
        [crypto.randomUUID(), audit.id, insp.id, job.id, 'other-lease', now, now, now]
      )
    ).rejects.toThrow(/UNIQUE constraint failed/i);

    // Reaping stale job abandons attempt1 with its exact lease and allows retry to claim & complete attempt2
    const oldTime = new Date(Date.now() - 3600_000).toISOString();
    await db.run(`UPDATE inspection_jobs SET heartbeat_at = ?, claimed_at = ? WHERE id = ?`, [oldTime, oldTime, job.id]);
    const reaped = await inspectionQueueMod.inspectionJobQueue.reapStaleJobs(300);
    expect(reaped.requeuedCount).toBe(1);

    const attempt1Row = await db.get<{ status: string; error_code: string | null }>(
      'SELECT status, error_code FROM inspection_attempts WHERE attempt_id = ?',
      [attempt1]
    );
    expect(attempt1Row?.status).toBe('abandoned');
    expect(attempt1Row?.error_code).toBe('STALE_LEASE_ABANDONED');

    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-reap',
      storage: createMockBlobStorage(new Map([[key, { data: zip }]])),
    });
    const res = await runtime.runOnce();
    expect(res).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job.id });

    const finalInsp = await inspectionService.getInspectionByAuditId(audit.id);
    expect(finalInsp?.authoritative_attempt_id).toBeTruthy();
    expect(finalInsp?.authoritative_attempt_id).not.toBe(attempt1);
  });

  it('C2.2 Atomic Completion & COMMIT Ambiguity (14–22, 28–29): preserves previous authority on SQL/COMMIT/DB failures and reconciles ambiguous COMMITs safely', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const key1 = `tenants/${userAId}/uploads/v1.zip`;
    const zip1 = buildZipBuffer([{ name: 'v1.txt', content: 'version-one' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: key1 });

    // Complete initial authoritative attempt v1
    const job1 = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    const runtime1 = workerMod.createWorkerRuntime({
      workerId: 'w-init',
      storage: createMockBlobStorage(new Map([[key1, { data: zip1 }]])),
    });
    expect(await runtime1.runOnce()).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job1.id });
    const insp1 = (await inspectionService.getInspectionByAuditId(audit.id))!;
    const v1AttemptId = insp1.authoritative_attempt_id!;
    const v1Path = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, insp1);
    expect(fs.existsSync(path.join(v1Path, 'v1.txt'))).toBe(true);

    // Case A (17): Inner SQL failure during completion transaction preserves v1 authoritative pointer & files
    const key2 = `tenants/${userAId}/uploads/v2.zip`;
    const zip2 = buildZipBuffer([{ name: 'v2.txt', content: 'version-two' }]);
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [key2, audit.id]);
    const job2 = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 0 });
    const lease2 = workerMod.createPerClaimLeaseId('w-inner-fail');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease2);
    await inspectionQueueMod.inspectionJobQueue.startJob(job2.id, lease2);

    const origTx = db.transaction.bind(db);
    let txCount = 0;
    const txSpy = vi.spyOn(db, 'transaction').mockImplementation(async (fn) => {
      txCount += 1;
      if (txCount === 3) {
        // Wrap client so final inspection_attempts completion update throws inside callback
        return origTx(async (txClient) => {
          const proxyClient = {
            ...txClient,
            query: txClient.query.bind(txClient),
            get: txClient.get.bind(txClient),
            all: txClient.all.bind(txClient),
            exec: txClient.exec.bind(txClient),
            run: async (sql: string, params?: unknown[]) => {
              if (sql.includes('UPDATE inspection_attempts') && sql.includes("status = 'completed'")) {
                throw new Error('simulated inner completion SQL failure');
              }
              return txClient.run(sql, params);
            },
          };
          return fn(proxyClient);
        });
      }
      return origTx(fn);
    });

    await expect(
      inspectionService.runInspectionForWorker(audit.id, {
        lease: { jobId: job2.id, workerId: lease2 },
        storage: createMockBlobStorage(new Map([[key2, { data: zip2 }]])),
      })
    ).rejects.toThrow('simulated inner completion SQL failure');
    txSpy.mockRestore();

    const afterInnerFail = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(afterInnerFail.authoritative_attempt_id).toBe(v1AttemptId);
    expect(afterInnerFail.inspection_status).toBe('failed');
    expect(fs.existsSync(path.join(v1Path, 'v1.txt'))).toBe(true);

    // Case B (19): Ambiguous COMMIT where transaction actually committed on server reconciles as committed!
    await db.run('DELETE FROM inspection_jobs WHERE id = ?', [job2.id]);
    const job3 = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 0 });
    const lease3 = workerMod.createPerClaimLeaseId('w-ambig-commit');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease3);
    await inspectionQueueMod.inspectionJobQueue.startJob(job3.id, lease3);

    txCount = 0;
    const commitErrSpy = vi.spyOn(db, 'transaction').mockImplementation(async (fn) => {
      txCount += 1;
      const res = await origTx(fn);
      if (txCount === 3) {
        // Simulate network drop AFTER server committed COMMIT!
        throw new Error('ECONNRESET: lost connection waiting for COMMIT ack');
      }
      return res;
    });

    const ambigCommittedRes = await inspectionService.runInspectionForWorker(audit.id, {
      lease: { jobId: job3.id, workerId: lease3 },
      storage: createMockBlobStorage(new Map([[key2, { data: zip2 }]])),
    });
    commitErrSpy.mockRestore();

    expect(ambigCommittedRes.inspection_status).toBe('completed');
    expect(ambigCommittedRes.authoritative_attempt_id).toBeTruthy();
    expect(ambigCommittedRes.authoritative_attempt_id).not.toBe(v1AttemptId);
    const v2Path = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, ambigCommittedRes);
    expect(fs.existsSync(path.join(v2Path, 'v2.txt'))).toBe(true);
    // Previous authoritative workspace v1 was NOT deleted during completion
    expect(fs.existsSync(path.join(v1Path, 'v1.txt'))).toBe(true);

    // Case C (20 & 21): Ambiguous COMMIT where DB rolled back AND DB becomes unavailable during reconciliation -> preserves BOTH workspaces!
    await db.run('DELETE FROM inspection_jobs WHERE id = ?', [job3.id]);
    const key3 = `tenants/${userAId}/uploads/v3.zip`;
    const zip3 = buildZipBuffer([{ name: 'v3.txt', content: 'version-three' }]);
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [key3, audit.id]);
    const job4 = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 0 });
    const lease4 = workerMod.createPerClaimLeaseId('w-ambig-down');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease4);
    await inspectionQueueMod.inspectionJobQueue.startJob(job4.id, lease4);

    txCount = 0;
    const dbDownSpy = vi.spyOn(db, 'transaction').mockImplementation(async (fn) => {
      txCount += 1;
      if (txCount === 3) {
        throw new Error('ETIMEDOUT: outer COMMIT failed');
      }
      if (txCount === 4) {
        // Reconciliation DB query also unavailable -> outcome ambiguous!
        throw new Error('ECONNREFUSED: DB temporarily unreachable');
      }
      return origTx(fn);
    });

    await expect(
      inspectionService.runInspectionForWorker(audit.id, {
        lease: { jobId: job4.id, workerId: lease4 },
        storage: createMockBlobStorage(new Map([[key3, { data: zip3 }]])),
      })
    ).rejects.toThrow('ETIMEDOUT: outer COMMIT failed');
    dbDownSpy.mockRestore();

    // Both v2 (authoritative) and v3 (ambiguous staging) must remain preserved on disk!
    const inspStillV2 = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(inspStillV2.authoritative_attempt_id).toBe(ambigCommittedRes.authoritative_attempt_id);
    expect(fs.existsSync(path.join(v2Path, 'v2.txt'))).toBe(true);
    const attemptsRoot = path.resolve(config.uploads.workspacesDir, audit.id, 'attempts');
    const attemptDirs = fs.readdirSync(attemptsRoot);
    expect(attemptDirs.length).toBeGreaterThanOrEqual(3); // v1, v2, and preserved ambiguous v3

    // Case D (28 & 29): Post-SQL cancellation inside completion transaction rolls back & preserves authoritative pointer
    await db.run(`UPDATE inspection_attempts SET status = 'abandoned' WHERE audit_id = ? AND status = 'running'`, [
      audit.id,
    ]);
    await db.run('DELETE FROM inspection_jobs WHERE id = ?', [job4.id]);
    const job5 = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 0 });
    const lease5 = workerMod.createPerClaimLeaseId('w-cancel-mid-sql');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease5);
    await inspectionQueueMod.inspectionJobQueue.startJob(job5.id, lease5);

    const cancelCtrl = new AbortController();
    txCount = 0;
    const midSqlAbortSpy = vi.spyOn(db, 'transaction').mockImplementation(async (fn) => {
      txCount += 1;
      if (txCount === 3) {
        return origTx(async (txClient) => {
          const proxyClient = {
            ...txClient,
            query: txClient.query.bind(txClient),
            get: txClient.get.bind(txClient),
            all: txClient.all.bind(txClient),
            exec: txClient.exec.bind(txClient),
            run: async (sql: string, params?: unknown[]) => {
              const res = await txClient.run(sql, params);
              if (sql.includes('UPDATE inspection_attempts') && sql.includes("status = 'completed'")) {
                cancelCtrl.abort(new inspectionService.InspectionJobTimeoutError('timed out mid-SQL'));
              }
              return res;
            },
          };
          return fn(proxyClient);
        });
      }
      return origTx(fn);
    });

    await expect(
      inspectionService.runInspectionForWorker(audit.id, {
        lease: { jobId: job5.id, workerId: lease5, signal: cancelCtrl.signal },
        storage: createMockBlobStorage(new Map([[key3, { data: zip3 }]])),
      })
    ).rejects.toBeInstanceOf(inspectionService.InspectionJobTimeoutError);
    midSqlAbortSpy.mockRestore();

    const inspAfterCancel = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(inspAfterCancel.authoritative_attempt_id).toBe(ambigCommittedRes.authoritative_attempt_id);
  });

  it('C2.2 Scanner Workspace Resolution (23–27): resolves authoritative attempt, rejects missing/mismatched/non-completed/traversal, preserves legacy NULL pointer', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const { ScanOrchestrator } = await import('./modules/scanners/orchestrator.js');
    const { scannerRegistry } = await import('./modules/scanners/registry.js');

    const key = `tenants/${userAId}/uploads/resolve-scan.zip`;
    const zip = buildZipBuffer([{ name: 'src/index.ts', content: 'export const x = 1;' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: key });
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);

    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-resolve',
      storage: createMockBlobStorage(new Map([[key, { data: zip }]])),
    });
    await runtime.runOnce();

    const insp = (await inspectionService.getInspectionByAuditId(audit.id))!;
    const resolved = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, insp);
    expect(resolved).toBe(
      path.resolve(config.uploads.workspacesDir, audit.id, 'attempts', insp.authoritative_attempt_id!, 'source')
    );

    // Verify ScanOrchestrator passes authoritative attempt workspace path to adapters
    let scannedWorkspacePath = '';
    const registrySpy = vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValue([
      {
        id: 'mock-scanner',
        name: 'Mock Scanner',
        category: 'secrets',
        version: '1.0.0',
        isAvailable: async () => true,
        scan: async (ctx) => {
          scannedWorkspacePath = ctx.workspacePath;
          return {
            scannerId: 'mock-scanner',
            status: 'completed',
            executionTimeMs: 1,
            rawFindingsCount: 0,
            findings: [],
            networkUsed: false,
          };
        },
      } as never,
    ]);

    const orchestrator = new ScanOrchestrator();
    const scanRes = await orchestrator.runScan(audit.id);
    expect(scanRes.scan_status).toBe('completed');
    expect(scannedWorkspacePath).toBe(resolved);
    registrySpy.mockRestore();

    // Non-completed authoritative attempt fails closed
    await db.run(`UPDATE inspection_attempts SET status = 'failed' WHERE attempt_id = ?`, [
      insp.authoritative_attempt_id,
    ]);
    await expect(inspectionService.resolveAuthoritativeWorkspacePath(audit.id)).rejects.toThrow(
      /AUTHORITATIVE_ATTEMPT_NOT_COMPLETED/i
    );

    // Mismatched audit fails closed
    const otherAudit = await createOwnedAudit({ ownerId: userAId, storedFilename: key });
    await db.run(
      `UPDATE inspection_attempts SET status = 'completed', audit_id = ? WHERE attempt_id = ?`,
      [otherAudit.id, insp.authoritative_attempt_id]
    );
    await expect(inspectionService.resolveAuthoritativeWorkspacePath(audit.id)).rejects.toThrow(
      /AUTHORITATIVE_ATTEMPT_MISMATCH/i
    );

    // Traversal authoritative_attempt_id rejected fail closed
    await expect(
      inspectionService.resolveAuthoritativeWorkspacePath(audit.id, {
        ...insp,
        authoritative_attempt_id: '../../outside',
      })
    ).rejects.toThrow(/Unsafe authoritative_attempt_id/i);

    // Missing attempt row rejected fail closed
    await expect(
      inspectionService.resolveAuthoritativeWorkspacePath(audit.id, {
        ...insp,
        authoritative_attempt_id: crypto.randomUUID(),
      })
    ).rejects.toThrow(/AUTHORITATIVE_ATTEMPT_MISSING/i);

    // Verify legacy missing directory still rejects for authoritative_attempt_id when missing on disk
    const missingAttemptDir = path.resolve(
      config.uploads.workspacesDir,
      audit.id,
      'attempts',
      insp.authoritative_attempt_id!,
      'source'
    );
    fs.rmSync(missingAttemptDir, { recursive: true, force: true });
    await db.run(`UPDATE inspection_attempts SET status = 'completed', audit_id = ? WHERE attempt_id = ?`, [
      audit.id,
      insp.authoritative_attempt_id,
    ]);
    await expect(inspectionService.resolveAuthoritativeWorkspacePath(audit.id)).rejects.toThrow(
      /AUTHORITATIVE_WORKSPACE_NOT_FOUND/i
    );

    // Legacy NULL pointer resolves workspaces/<auditId>/source
    const legacyDir = path.resolve(config.uploads.workspacesDir, otherAudit.id, 'source');
    fs.mkdirSync(legacyDir, { recursive: true });
    const legacyInsp = await inspectionService.createPendingInspection(otherAudit.id);
    expect(legacyInsp.authoritative_attempt_id).toBeNull();
    await expect(inspectionService.resolveAuthoritativeWorkspacePath(otherAudit.id, legacyInsp)).resolves.toBe(
      legacyDir
    );
  });

  it('C2.2 Postgres Row-Locked Reconciliation & Outer COMMIT Rollback (18, 22): issues FOR UPDATE locks during reconciliation and preserves prior authority on outer COMMIT rollback', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const key = `tenants/${userAId}/uploads/pg-reconcile.zip`;
    const zip = buildZipBuffer([{ name: 'main.ts', content: 'export const ok = true;' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: key });
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 0 });
    const lease = workerMod.createPerClaimLeaseId('w-pg-rec');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease);
    await inspectionQueueMod.inspectionJobQueue.startJob(job.id, lease);

    const origTx = db.transaction.bind(db);
    const lockQueries: string[] = [];
    let txSeq = 0;

    // Simulate outer COMMIT rollback (tx #3 never commits) + Postgres FOR UPDATE locking during tx #4 reconciliation
    const typeSpy = vi.spyOn(db, 'type', 'get').mockReturnValue('postgres');
    const txSpy = vi.spyOn(db, 'transaction').mockImplementation(async (fn) => {
      txSeq += 1;
      if (txSeq === 3) {
        // Outer COMMIT rolled back cleanly before persisting
        throw new Error('40001: could not serialize access due to concurrent update during COMMIT');
      }
      if (txSeq === 4) {
        return origTx(async (txClient) => {
          const wrapped = {
            ...txClient,
            query: txClient.query.bind(txClient),
            all: txClient.all.bind(txClient),
            exec: txClient.exec.bind(txClient),
            run: txClient.run.bind(txClient),
            get: async <T = any>(sql: string, params?: unknown[]) => {
              if (sql.includes('FOR UPDATE')) {
                lockQueries.push(sql);
                return txClient.get<T>(sql.replace(/\s+FOR UPDATE\b/gi, ''), params);
              }
              return txClient.get<T>(sql, params);
            },
          };
          return fn(wrapped);
        });
      }
      return origTx(async (txClient) => {
        const wrapped = {
          ...txClient,
          query: txClient.query.bind(txClient),
          all: txClient.all.bind(txClient),
          exec: txClient.exec.bind(txClient),
          run: txClient.run.bind(txClient),
          get: async <T = any>(sql: string, params?: unknown[]) => {
            return txClient.get<T>(sql.replace(/\s+FOR UPDATE\b/gi, ''), params);
          },
        };
        return fn(wrapped);
      });
    });

    await expect(
      inspectionService.runInspectionForWorker(audit.id, {
        lease: { jobId: job.id, workerId: lease },
        storage: createMockBlobStorage(new Map([[key, { data: zip }]])),
      })
    ).rejects.toThrow('40001: could not serialize access');

    txSpy.mockRestore();
    typeSpy.mockRestore();

    // Verify reconciliation locked inspection_jobs, inspection_attempts, and audit_inspections with FOR UPDATE
    expect(lockQueries.some((q) => q.includes('FROM inspection_jobs') && q.includes('FOR UPDATE'))).toBe(true);
    expect(lockQueries.some((q) => q.includes('FROM inspection_attempts') && q.includes('FOR UPDATE'))).toBe(true);
    expect(lockQueries.some((q) => q.includes('FROM audit_inspections') && q.includes('FOR UPDATE'))).toBe(true);

    const finalInsp = await inspectionService.getInspectionByAuditId(audit.id);
    expect(finalInsp?.authoritative_attempt_id).toBeNull();
    expect(finalInsp?.inspection_status).toBe('failed');
  });

  // =========================================================================
  // C2.2.1: Legacy Local Reinspection Authoritative Pointer Regression Tests
  // =========================================================================
  it('C2.2.1 Tests A, B, C & D: clears authoritative_attempt_id atomically on successful local reinspection, preserves it on failed local reinspection, and supports queueInspection', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const { ScanOrchestrator } = await import('./modules/scanners/orchestrator.js');
    const { scannerRegistry } = await import('./modules/scanners/registry.js');

    // Test C: Complete a durable inspection -> non-null authoritative_attempt_id & resolver selects attempt dir
    const blobKey = `tenants/${userAId}/uploads/durable-first.zip`;
    const durableZip = buildZipBuffer([{ name: 'durable.txt', content: 'from-durable-attempt' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: blobKey });
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c221',
      storage: createMockBlobStorage(new Map([[blobKey, { data: durableZip }]])),
    });
    expect(await runtime.runOnce()).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job.id });

    const afterDurable = (await inspectionService.getInspectionByAuditId(audit.id))!;
    const durableAttemptId = afterDurable.authoritative_attempt_id!;
    expect(durableAttemptId).toBeTruthy();
    const durableAttemptPath = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, afterDurable);
    expect(durableAttemptPath).toBe(
      path.resolve(config.uploads.workspacesDir, audit.id, 'attempts', durableAttemptId, 'source')
    );
    expect(fs.existsSync(path.join(durableAttemptPath, 'durable.txt'))).toBe(true);

    // Test B: Failed local reinspection preserves authoritative_attempt_id & old attempt dir and blocks scanning
    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const badLocalFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const badLocalFullPath = path.join(config.uploads.dir, badLocalFile);
    fs.writeFileSync(badLocalFullPath, buildZipBuffer([{ name: '../escape.txt', content: 'bad' }]));
    createdLocalUploadFiles.push(badLocalFullPath);
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [badLocalFile, audit.id]);

    const failedLocalInsp = await inspectionService.runInspection(audit.id);
    expect(failedLocalInsp.inspection_status).toBe('failed');
    expect(failedLocalInsp.authoritative_attempt_id).toBe(durableAttemptId);
    expect(fs.existsSync(path.join(durableAttemptPath, 'durable.txt'))).toBe(true);
    const orchestrator = new ScanOrchestrator();
    await expect(orchestrator.runScan(audit.id)).rejects.toThrow(/Project structure inspection must be completed/i);

    // Test A: Successful local reinspection sets authoritative_attempt_id to its own immutable attempt ID & scanner uses its attempt workspace
    const goodLocalFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const goodLocalFullPath = path.join(config.uploads.dir, goodLocalFile);
    fs.writeFileSync(goodLocalFullPath, buildZipBuffer([{ name: 'local-new.txt', content: 'from-local-reinspection' }]));
    createdLocalUploadFiles.push(goodLocalFullPath);
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [goodLocalFile, audit.id]);

    const completedLocalInsp = await inspectionService.runInspection(audit.id);
    expect(completedLocalInsp.inspection_status).toBe('completed');
    const localAttemptId = completedLocalInsp.authoritative_attempt_id!;
    expect(localAttemptId).toBeTruthy();
    expect(localAttemptId).not.toBe(durableAttemptId);

    const localAttemptPath = path.resolve(config.uploads.workspacesDir, audit.id, 'attempts', localAttemptId, 'source');
    const resolvedAfterLocal = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, completedLocalInsp);
    expect(resolvedAfterLocal).toBe(localAttemptPath);
    expect(fs.existsSync(path.join(localAttemptPath, 'local-new.txt'))).toBe(true);
    // Old durable attempt directory was NOT deleted
    expect(fs.existsSync(path.join(durableAttemptPath, 'durable.txt'))).toBe(true);

    let scannedPath = '';
    const registrySpy = vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValue([
      {
        id: 'mock-c221-scanner',
        name: 'Mock C221 Scanner',
        category: 'secrets',
        version: '1.0.0',
        isAvailable: async () => true,
        scan: async (ctx) => {
          scannedPath = ctx.workspacePath;
          return {
            scannerId: 'mock-c221-scanner',
            status: 'completed',
            executionTimeMs: 1,
            rawFindingsCount: 0,
            findings: [],
            networkUsed: false,
          };
        },
      } as never,
    ]);
    await orchestrator.runScan(audit.id);
    expect(scannedPath).toBe(localAttemptPath);
    registrySpy.mockRestore();

    // Test D: queueInspection delegates to runInspection and updates authoritative_attempt_id to its own attempt ID after a durable inspection
    await db.run('DELETE FROM inspection_jobs WHERE id = ?', [job.id]);
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [blobKey, audit.id]);
    const job2 = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    expect(await runtime.runOnce()).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job2.id });
    const durable2AttemptId = (await inspectionService.getInspectionByAuditId(audit.id))?.authoritative_attempt_id;
    expect(durable2AttemptId).toBeTruthy();

    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [goodLocalFile, audit.id]);
    inspectionService.queueInspection(audit.id);
    await vi.waitFor(async () => {
      const qInsp = await inspectionService.getInspectionByAuditId(audit.id);
      expect(qInsp?.inspection_status).toBe('completed');
      expect(qInsp?.authoritative_attempt_id).toBeTruthy();
      expect(qInsp?.authoritative_attempt_id).not.toBe(durable2AttemptId);
    });
  });

  // =========================================================================
  // C2.2.2: Concurrent Local/Durable Inspection Run Fencing (Independent Tests A–E)
  // =========================================================================
  it('C2.2.2 Test A — Older local, newer durable: superseded local inspection cannot overwrite newer durable result or pointer', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const { ProjectInventoryBuilder } = await import('./modules/project-inventory/inventory-builder.js');
    const { ScanOrchestrator } = await import('./modules/scanners/orchestrator.js');
    const { scannerRegistry } = await import('./modules/scanners/registry.js');

    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const localFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const localFullPath = path.join(config.uploads.dir, localFile);
    fs.writeFileSync(localFullPath, buildZipBuffer([{ name: 'old-local.txt', content: 'old-local' }]));
    createdLocalUploadFiles.push(localFullPath);

    const blobKey = `tenants/${userAId}/uploads/newer-durable.zip`;
    const durableZip = buildZipBuffer([
      { name: 'durable-new.txt', content: 'new-durable' },
      { name: 'package.json', content: JSON.stringify({ name: 'dur-app', dependencies: { express: '^4.18.0' } }) },
    ]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: localFile });

    const localPaused = createDeferred();
    const releaseLocal = createDeferred();
    const origBuild = ProjectInventoryBuilder.prototype.build;
    let buildCalls = 0;
    vi.spyOn(ProjectInventoryBuilder.prototype, 'build').mockImplementation(function (
      this: InstanceType<typeof ProjectInventoryBuilder>,
      params
    ) {
      buildCalls += 1;
      const res = origBuild.call(this, params);
      return res;
    });

    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    let extractCalls = 0;
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementation(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      extractCalls += 1;
      const res = await origExtract.call(this);
      if (extractCalls === 1) {
        localPaused.resolve();
        await releaseLocal.promise;
      }
      return res;
    });

    const localPromise = inspectionService.runInspection(audit.id);
    await localPaused.promise;

    // Newer durable inspection runs & completes Archive B
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [blobKey, audit.id]);
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c222-a',
      storage: createMockBlobStorage(new Map([[blobKey, { data: durableZip }]])),
    });
    expect(await runtime.runOnce()).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job.id });

    const afterDurable = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(afterDurable.authoritative_attempt_id).toBeTruthy();
    const durablePath = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, afterDurable);

    // Resume older local inspection -> rejected with InspectionSupersededError, leaves durable result & pointer intact
    releaseLocal.resolve();
    await expect(localPromise).rejects.toBeInstanceOf(inspectionService.InspectionSupersededError);

    const finalInsp = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(finalInsp.inspection_status).toBe('completed');
    expect(finalInsp.authoritative_attempt_id).toBe(afterDurable.authoritative_attempt_id);
    expect(finalInsp.total_files).toBe(2);

    let scannedPath = '';
    vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValue([
      {
        id: 'mock-c222-a',
        name: 'Mock C222 A',
        category: 'secrets',
        version: '1.0.0',
        isAvailable: async () => true,
        scan: async (ctx) => {
          scannedPath = ctx.workspacePath;
          return { scannerId: 'mock-c222-a', status: 'completed', executionTimeMs: 1, rawFindingsCount: 0, findings: [], networkUsed: false };
        },
      } as never,
    ]);
    await new ScanOrchestrator().runScan(audit.id);
    expect(scannedPath).toBe(durablePath);
  });

  it('C2.2.2 Test B — Older durable, newer local: superseded durable execution terminates safely without overwriting local workspace or pointer', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const { ScanOrchestrator } = await import('./modules/scanners/orchestrator.js');
    const { scannerRegistry } = await import('./modules/scanners/registry.js');

    const blobKey = `tenants/${userAId}/uploads/older-durable.zip`;
    const durableZip = buildZipBuffer([{ name: 'durable-old.txt', content: 'old-durable' }]);
    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const localFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const localFullPath = path.join(config.uploads.dir, localFile);
    fs.writeFileSync(localFullPath, buildZipBuffer([{ name: 'local-new.txt', content: 'new-local' }]));
    createdLocalUploadFiles.push(localFullPath);

    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: blobKey });
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);

    const durablePaused = createDeferred();
    const releaseDurable = createDeferred();
    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    let extractCalls = 0;
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementation(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      extractCalls += 1;
      const res = await origExtract.call(this);
      if (extractCalls === 1) {
        durablePaused.resolve();
        await releaseDurable.promise;
      }
      return res;
    });

    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c222-b',
      storage: createMockBlobStorage(new Map([[blobKey, { data: durableZip }]])),
    });
    const durableRunPromise = runtime.runOnce();
    await durablePaused.promise;

    // Newer local inspection runs & completes with its own immutable attempt ID
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [localFile, audit.id]);
    const localRes = await inspectionService.runInspection(audit.id);
    expect(localRes.inspection_status).toBe('completed');
    const localAttemptId = localRes.authoritative_attempt_id!;
    expect(localAttemptId).toBeTruthy();

    // Resume superseded durable execution -> fails safely, marks job terminal failed, abandons own attempt, cleans own staging
    releaseDurable.resolve();
    const workerOutcome = await durableRunPromise;
    expect(workerOutcome).toEqual({ executed: 'inspection', outcome: 'failed', jobId: job.id });

    const jobAfter = (await inspectionQueueMod.inspectionJobQueue.getJobById(job.id))!;
    expect(jobAfter.status).toBe('failed');
    expect(jobAfter.error_message).toContain('SUPERSEDED_BY_NEWER_RUN');

    const attempts = await db.all<{ attempt_id: string; status: string; error_code: string | null }>(
      'SELECT attempt_id, status, error_code FROM inspection_attempts WHERE audit_id = ?',
      [audit.id]
    );
    expect(attempts).toHaveLength(2);
    const durableAttempt = attempts.find((a) => a.attempt_id !== localAttemptId)!;
    const localAttempt = attempts.find((a) => a.attempt_id === localAttemptId)!;
    expect(durableAttempt.status).toBe('abandoned');
    expect(durableAttempt.error_code).toBe('SUPERSEDED_BY_NEWER_RUN');
    expect(localAttempt.status).toBe('completed');

    const attemptsDir = path.resolve(config.uploads.workspacesDir, audit.id, 'attempts');
    expect(fs.readdirSync(attemptsDir)).toEqual([localAttemptId]);

    const finalInsp = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(finalInsp.inspection_status).toBe('completed');
    expect(finalInsp.authoritative_attempt_id).toBe(localAttemptId);

    let scannedPath = '';
    vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValue([
      {
        id: 'mock-c222-b',
        name: 'Mock C222 B',
        category: 'secrets',
        version: '1.0.0',
        isAvailable: async () => true,
        scan: async (ctx) => {
          scannedPath = ctx.workspacePath;
          return { scannerId: 'mock-c222-b', status: 'completed', executionTimeMs: 1, rawFindingsCount: 0, findings: [], networkUsed: false };
        },
      } as never,
    ]);
    await new ScanOrchestrator().runScan(audit.id);
    expect(scannedPath).toBe(path.resolve(config.uploads.workspacesDir, audit.id, 'attempts', localAttemptId, 'source'));
  });

  it('C2.2.2 Test C — Newer execution fails: older execution cannot overwrite newer failed state or become authoritative', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const { ScanOrchestrator } = await import('./modules/scanners/orchestrator.js');

    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const oldLocalFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const oldLocalPath = path.join(config.uploads.dir, oldLocalFile);
    fs.writeFileSync(oldLocalPath, buildZipBuffer([{ name: 'old-ok.txt', content: 'old' }]));
    createdLocalUploadFiles.push(oldLocalPath);

    const badBlobKey = `tenants/${userAId}/uploads/newer-bad.zip`;
    const badZip = buildZipBuffer([{ name: '../escape.txt', content: 'bad' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: oldLocalFile });

    const oldPaused = createDeferred();
    const releaseOld = createDeferred();
    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    let extractCalls = 0;
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementation(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      extractCalls += 1;
      const res = await origExtract.call(this);
      if (extractCalls === 1) {
        oldPaused.resolve();
        await releaseOld.promise;
      }
      return res;
    });

    const oldPromise = inspectionService.runInspection(audit.id);
    await oldPaused.promise;

    // Newer durable execution registers runId and fails extraction
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [badBlobKey, audit.id]);
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 0 });
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c222-c',
      storage: createMockBlobStorage(new Map([[badBlobKey, { data: badZip }]])),
    });
    expect(await runtime.runOnce()).toEqual({ executed: 'inspection', outcome: 'failed', jobId: job.id });
    expect((await inspectionService.getInspectionByAuditId(audit.id))?.inspection_status).toBe('failed');

    // Resume older execution -> rejected; newer 'failed' state preserved and scanning stays blocked
    releaseOld.resolve();
    await expect(oldPromise).rejects.toBeInstanceOf(inspectionService.InspectionSupersededError);

    const finalInsp = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(finalInsp.inspection_status).toBe('failed');
    expect(finalInsp.authoritative_attempt_id).toBeNull();
    await expect(new ScanOrchestrator().runScan(audit.id)).rejects.toThrow(
      /Project structure inspection must be completed/i
    );
  });

  it('C2.2.2 Test D — Durable completion requires both valid worker lease AND active_run_id ownership', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const key = `tenants/${userAId}/uploads/both-fences.zip`;
    const zip = buildZipBuffer([{ name: 'app.txt', content: 'ok' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: key });

    // Subcase 1: Worker lease STILL matches, but active_run_id was changed in DB -> rejects InspectionSupersededError
    const job1 = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 0 });
    const lease1 = workerMod.createPerClaimLeaseId('w-c222-d1');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease1);
    await inspectionQueueMod.inspectionJobQueue.startJob(job1.id, lease1);

    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementationOnce(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      const res = await origExtract.call(this);
      await db.run('UPDATE audit_inspections SET active_run_id = ? WHERE audit_id = ?', ['newer-external-run', audit.id]);
      return res;
    });

    await expect(
      inspectionService.runInspectionForWorker(audit.id, {
        lease: { jobId: job1.id, workerId: lease1 },
        storage: createMockBlobStorage(new Map([[key, { data: zip }]])),
      })
    ).rejects.toBeInstanceOf(inspectionService.InspectionSupersededError);

    // Subcase 2: active_run_id STILL matches, but worker lease was reassigned -> rejects InspectionLeaseLostError
    await db.run('DELETE FROM inspection_attempts WHERE audit_id = ?', [audit.id]);
    await db.run('DELETE FROM inspection_jobs WHERE id = ?', [job1.id]);
    const job2 = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId, { maxRetries: 0 });
    const lease2 = workerMod.createPerClaimLeaseId('w-c222-d2');
    await inspectionQueueMod.inspectionJobQueue.claimNext(lease2);
    await inspectionQueueMod.inspectionJobQueue.startJob(job2.id, lease2);

    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementationOnce(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      const res = await origExtract.call(this);
      await db.run('UPDATE inspection_jobs SET worker_id = ? WHERE id = ?', ['different-worker:uuid', job2.id]);
      return res;
    });

    await expect(
      inspectionService.runInspectionForWorker(audit.id, {
        lease: { jobId: job2.id, workerId: lease2 },
        storage: createMockBlobStorage(new Map([[key, { data: zip }]])),
      })
    ).rejects.toBeInstanceOf(inspectionService.InspectionLeaseLostError);
  });

  it('C2.2.2 Test E — Cross-runtime DB fencing prevents superseding across independent SQLite adapter connections', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const { SqliteDatabaseAdapter } = await import('./db/sqlite-adapter.js');

    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const localFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const localFullPath = path.join(config.uploads.dir, localFile);
    fs.writeFileSync(localFullPath, buildZipBuffer([{ name: 'cross-proc.txt', content: 'v1' }]));
    createdLocalUploadFiles.push(localFullPath);

    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: localFile });
    const paused = createDeferred();
    const release = createDeferred();
    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementationOnce(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      const res = await origExtract.call(this);
      paused.resolve();
      await release.promise;
      return res;
    });

    const runPromise = inspectionService.runInspection(audit.id);
    await paused.promise;

    // Separate database adapter instance simulates another worker/API process superseding active_run_id in SQLite WAL
    const externalAdapter = new SqliteDatabaseAdapter(dbFile);
    const externalRunId = crypto.randomUUID();
    try {
      await externalAdapter.transaction(async (tx) => {
        await tx.run(
          `UPDATE audit_inspections SET active_run_id = ?, inspection_status = 'completed' WHERE audit_id = ?`,
          [externalRunId, audit.id]
        );
      });
    } finally {
      await externalAdapter.close();
    }

    release.resolve();
    await expect(runPromise).rejects.toBeInstanceOf(inspectionService.InspectionSupersededError);
    const insp = await inspectionService.getInspectionByAuditId(audit.id);
    expect(insp?.inspection_status).toBe('completed');
  });

  // =========================================================================
  // C2.2.3: Immutable Workspace Isolation for All Inspection Runs (Tests A–G)
  // =========================================================================
  it('C2.2.3 Test A — Concurrent local/local inspections: separate runtime instances use distinct workspaces and B remains authoritative', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();

    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const fileA = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const fullA = path.join(config.uploads.dir, fileA);
    fs.writeFileSync(fullA, buildZipBuffer([{ name: 'from-a.txt', content: 'version-a' }]));
    createdLocalUploadFiles.push(fullA);

    const fileB = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const fullB = path.join(config.uploads.dir, fileB);
    fs.writeFileSync(fullB, buildZipBuffer([{ name: 'from-b.txt', content: 'version-b' }]));
    createdLocalUploadFiles.push(fullB);

    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: fileA });

    const aPaused = createDeferred();
    const releaseA = createDeferred();
    const extractedDirs: string[] = [];
    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    let callCount = 0;
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementation(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      callCount += 1;
      const myCall = callCount;
      extractedDirs.push((this as unknown as { workspaceDir: string }).workspaceDir);
      const res = await origExtract.call(this);
      if (myCall === 1) {
        aPaused.resolve();
        await releaseA.promise;
      }
      return res;
    });

    // Start local inspection A and pause during extraction
    const promiseA = inspectionService.runInspection(audit.id);
    await aPaused.promise;

    // Start local inspection B using a separate service/runtime instance (distinct activePromises map)
    const inspectionServiceB = await import('./services/inspection.js?c223-runtime-b');
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [fileB, audit.id]);
    const resB = await inspectionServiceB.runInspection(audit.id);
    expect(resB.inspection_status).toBe('completed');
    const attemptB = resB.authoritative_attempt_id!;
    expect(attemptB).toBeTruthy();

    // Confirm A and B used different workspace directories and never touched legacy workspaces/<auditId>/source
    expect(extractedDirs).toHaveLength(2);
    expect(extractedDirs[0]).not.toBe(extractedDirs[1]);
    const legacyDir = path.resolve(config.uploads.workspacesDir, audit.id, 'source');
    expect(extractedDirs[0]).not.toBe(legacyDir);
    expect(extractedDirs[1]).not.toBe(legacyDir);
    expect(fs.existsSync(legacyDir)).toBe(false);

    // Resume A -> A cannot complete or modify B's workspace
    releaseA.resolve();
    await expect(promiseA).rejects.toBeInstanceOf(inspectionService.InspectionSupersededError);

    const finalInsp = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(finalInsp.inspection_status).toBe('completed');
    expect(finalInsp.authoritative_attempt_id).toBe(attemptB);

    const bWorkspace = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, finalInsp);
    expect(bWorkspace).toBe(path.resolve(config.uploads.workspacesDir, audit.id, 'attempts', attemptB, 'source'));
    expect(fs.readFileSync(path.join(bWorkspace, 'from-b.txt'), 'utf8')).toBe('version-b');
    expect(fs.existsSync(path.join(bWorkspace, 'from-a.txt'))).toBe(false);
  });

  it('C2.2.3 Test B — Superseded local cleanup: A fails after B completes and deletes only A directory', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();

    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const fileA = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const fullA = path.join(config.uploads.dir, fileA);
    fs.writeFileSync(fullA, buildZipBuffer([{ name: 'a-only.txt', content: 'a' }]));
    createdLocalUploadFiles.push(fullA);

    const fileB = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const fullB = path.join(config.uploads.dir, fileB);
    fs.writeFileSync(fullB, buildZipBuffer([{ name: 'b-only.txt', content: 'b-intact' }]));
    createdLocalUploadFiles.push(fullB);

    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: fileA });

    const aPaused = createDeferred();
    const releaseA = createDeferred();
    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    let callCount = 0;
    let dirA = '';
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementation(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      callCount += 1;
      const myCall = callCount;
      if (myCall === 1) {
        dirA = (this as unknown as { workspaceDir: string }).workspaceDir;
        const res = await origExtract.call(this);
        aPaused.resolve();
        await releaseA.promise;
        throw new Error('Simulated post-extraction failure in superseded local run A');
      }
      return origExtract.call(this);
    });

    const promiseA = inspectionService.runInspection(audit.id);
    await aPaused.promise;

    const inspectionServiceB = await import('./services/inspection.js?c223-cleanup-b');
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [fileB, audit.id]);
    const resB = await inspectionServiceB.runInspection(audit.id);
    expect(resB.inspection_status).toBe('completed');
    const attemptB = resB.authoritative_attempt_id!;

    releaseA.resolve();
    await expect(promiseA).rejects.toBeInstanceOf(inspectionService.InspectionSupersededError);

    // A's attempt root was cleaned up; B's workspace and contents remain intact
    const attemptRootA = path.dirname(dirA);
    expect(fs.existsSync(attemptRootA)).toBe(false);
    const bWorkspace = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id);
    expect(fs.readFileSync(path.join(bWorkspace, 'b-only.txt'), 'utf8')).toBe('b-intact');
    expect(fs.readdirSync(path.resolve(config.uploads.workspacesDir, audit.id, 'attempts'))).toEqual([attemptB]);
  });

  it('C2.2.3 Test C — Local then durable: durable attempt remains authoritative and its workspace is intact', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();

    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const localFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const localFull = path.join(config.uploads.dir, localFile);
    fs.writeFileSync(localFull, buildZipBuffer([{ name: 'local.txt', content: 'old-local' }]));
    createdLocalUploadFiles.push(localFull);

    const blobKey = `tenants/${userAId}/uploads/durable-c223-c.zip`;
    const durableZip = buildZipBuffer([{ name: 'durable.txt', content: 'new-durable' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: localFile });

    const localPaused = createDeferred();
    const releaseLocal = createDeferred();
    const origExtract = extractorMod.SecureArchiveExtractor.prototype.extract;
    let calls = 0;
    vi.spyOn(extractorMod.SecureArchiveExtractor.prototype, 'extract').mockImplementation(async function (
      this: InstanceType<typeof extractorMod.SecureArchiveExtractor>
    ) {
      calls += 1;
      const myCall = calls;
      const res = await origExtract.call(this);
      if (myCall === 1) {
        localPaused.resolve();
        await releaseLocal.promise;
      }
      return res;
    });

    const localPromise = inspectionService.runInspection(audit.id);
    await localPaused.promise;

    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [blobKey, audit.id]);
    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c223-c',
      storage: createMockBlobStorage(new Map([[blobKey, { data: durableZip }]])),
    });
    expect(await runtime.runOnce()).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job.id });

    const durableInsp = (await inspectionService.getInspectionByAuditId(audit.id))!;
    const durableAttemptId = durableInsp.authoritative_attempt_id!;
    expect(durableAttemptId).toBeTruthy();

    releaseLocal.resolve();
    await expect(localPromise).rejects.toBeInstanceOf(inspectionService.InspectionSupersededError);

    const finalInsp = (await inspectionService.getInspectionByAuditId(audit.id))!;
    expect(finalInsp.authoritative_attempt_id).toBe(durableAttemptId);
    const resolved = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, finalInsp);
    expect(fs.readFileSync(path.join(resolved, 'durable.txt'), 'utf8')).toBe('new-durable');
  });

  it('C2.2.3 Test D — Durable then local: local attempt becomes authoritative with own attempt ID and old durable attempt stays intact', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();

    const blobKey = `tenants/${userAId}/uploads/durable-c223-d.zip`;
    const durableZip = buildZipBuffer([{ name: 'durable-d.txt', content: 'durable-v1' }]);
    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: blobKey });

    const job = await inspectionQueueMod.inspectionJobQueue.enqueue(audit.id, userAId);
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c223-d',
      storage: createMockBlobStorage(new Map([[blobKey, { data: durableZip }]])),
    });
    expect(await runtime.runOnce()).toEqual({ executed: 'inspection', outcome: 'completed', jobId: job.id });

    const afterDurable = (await inspectionService.getInspectionByAuditId(audit.id))!;
    const durableAttemptId = afterDurable.authoritative_attempt_id!;
    const durableWorkspace = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, afterDurable);

    // Newer local inspection completes
    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const localFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const localFull = path.join(config.uploads.dir, localFile);
    fs.writeFileSync(localFull, buildZipBuffer([{ name: 'local-d.txt', content: 'local-v2' }]));
    createdLocalUploadFiles.push(localFull);
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [localFile, audit.id]);

    const afterLocal = await inspectionService.runInspection(audit.id);
    expect(afterLocal.inspection_status).toBe('completed');
    const localAttemptId = afterLocal.authoritative_attempt_id!;
    expect(localAttemptId).toBeTruthy();
    expect(localAttemptId).not.toBe(durableAttemptId);

    const localAttemptRow = await db.get<{
      job_id: string | null;
      worker_lease_id: string | null;
      run_id: string | null;
      status: string;
    }>('SELECT job_id, worker_lease_id, run_id, status FROM inspection_attempts WHERE attempt_id = ?', [localAttemptId]);
    expect(localAttemptRow).toBeTruthy();
    expect(localAttemptRow!.job_id).toBeNull();
    expect(localAttemptRow!.worker_lease_id).toBeNull();
    expect(localAttemptRow!.run_id).toBeTruthy();
    expect(localAttemptRow!.status).toBe('completed');

    const localWorkspace = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, afterLocal);
    expect(localWorkspace).toBe(path.resolve(config.uploads.workspacesDir, audit.id, 'attempts', localAttemptId, 'source'));
    expect(fs.readFileSync(path.join(localWorkspace, 'local-d.txt'), 'utf8')).toBe('local-v2');
    // Old durable attempt & workspace remain intact
    expect(fs.readFileSync(path.join(durableWorkspace, 'durable-d.txt'), 'utf8')).toBe('durable-v1');
  });

  it('C2.2.3 Test E — Failure preserves previous authority and blocks scanning while failed', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    const { ScanOrchestrator } = await import('./modules/scanners/orchestrator.js');

    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const goodFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const goodFull = path.join(config.uploads.dir, goodFile);
    fs.writeFileSync(goodFull, buildZipBuffer([{ name: 'good.txt', content: 'preserved' }]));
    createdLocalUploadFiles.push(goodFull);

    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: goodFile });
    const okInsp = await inspectionService.runInspection(audit.id);
    const prevAttemptId = okInsp.authoritative_attempt_id!;
    const prevWorkspace = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id, okInsp);

    const badFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const badFull = path.join(config.uploads.dir, badFile);
    fs.writeFileSync(badFull, buildZipBuffer([{ name: '../escape.txt', content: 'bad' }]));
    createdLocalUploadFiles.push(badFull);
    await db.run('UPDATE audits SET stored_filename = ? WHERE id = ?', [badFile, audit.id]);

    const failedInsp = await inspectionService.runInspection(audit.id);
    expect(failedInsp.inspection_status).toBe('failed');
    expect(failedInsp.authoritative_attempt_id).toBe(prevAttemptId);
    expect(fs.readFileSync(path.join(prevWorkspace, 'good.txt'), 'utf8')).toBe('preserved');

    await expect(new ScanOrchestrator().runScan(audit.id)).rejects.toThrow(
      /Project structure inspection must be completed/i
    );
  });

  it('C2.2.3 Test F — queueInspection uses unique attempt workspace and persists authoritative attempt', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();

    fs.mkdirSync(config.uploads.dir, { recursive: true });
    const qFile = `${crypto.randomBytes(8).toString('hex')}.zip`;
    const qFull = path.join(config.uploads.dir, qFile);
    fs.writeFileSync(qFull, buildZipBuffer([{ name: 'queued.txt', content: 'via-queue' }]));
    createdLocalUploadFiles.push(qFull);

    const audit = await createOwnedAudit({ ownerId: userAId, storedFilename: qFile });
    inspectionService.queueInspection(audit.id);

    let completedAttemptId = '';
    await vi.waitFor(async () => {
      const insp = await inspectionService.getInspectionByAuditId(audit.id);
      expect(insp?.inspection_status).toBe('completed');
      expect(insp?.authoritative_attempt_id).toBeTruthy();
      completedAttemptId = insp!.authoritative_attempt_id!;
    });

    const resolved = await inspectionService.resolveAuthoritativeWorkspacePath(audit.id);
    expect(resolved).toBe(path.resolve(config.uploads.workspacesDir, audit.id, 'attempts', completedAttemptId, 'source'));
    expect(fs.readFileSync(path.join(resolved, 'queued.txt'), 'utf8')).toBe('via-queue');
    expect(fs.existsSync(path.resolve(config.uploads.workspacesDir, audit.id, 'source'))).toBe(false);

    const attemptRow = await db.get<{ job_id: string | null; worker_lease_id: string | null; run_id: string | null; status: string }>(
      'SELECT job_id, worker_lease_id, run_id, status FROM inspection_attempts WHERE attempt_id = ?',
      [completedAttemptId]
    );
    expect(attemptRow?.job_id).toBeNull();
    expect(attemptRow?.worker_lease_id).toBeNull();
    expect(attemptRow?.run_id).toBeTruthy();
    expect(attemptRow?.status).toBe('completed');
  });

  it('C2.2.3 Test G — Legacy compatibility and SQLite restart recovery for local attempts', async () => {
    const db = dbMod.getDatabaseAdapter();
    const { runMigrations } = await import('./db/migrations.js');

    // 1. Legacy record with authoritative_attempt_id = NULL resolves workspaces/<auditId>/source
    const legacyAudit = await createOwnedAudit({ ownerId: userAId, storedFilename: 'legacy.zip' });
    const legacyDir = path.resolve(config.uploads.workspacesDir, legacyAudit.id, 'source');
    fs.mkdirSync(legacyDir, { recursive: true });
    fs.writeFileSync(path.join(legacyDir, 'legacy.txt'), 'legacy-content');
    const legacyInsp = await inspectionService.createPendingInspection(legacyAudit.id);
    await db.run(
      `UPDATE audit_inspections SET inspection_status = 'completed', authoritative_attempt_id = null WHERE id = ?`,
      [legacyInsp.id]
    );
    const resolvedLegacy = await inspectionService.resolveAuthoritativeWorkspacePath(legacyAudit.id);
    expect(resolvedLegacy).toBe(legacyDir);

    // 2. Crash recovery marks stale running local attempts (job_id IS NULL) as abandoned so subsequent runs are unblocked
    const now = new Date().toISOString();
    const staleAttemptId = crypto.randomUUID();
    await db.run(
      `INSERT INTO inspection_attempts (
        attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
        status, created_at, started_at, updated_at
      ) VALUES (?, ?, ?, null, null, ?, 'running', ?, ?, ?)`,
      [staleAttemptId, legacyAudit.id, legacyInsp.id, crypto.randomUUID(), now, now, now]
    );

    const { DatabaseSync } = await import('node:sqlite');
    const raw = new DatabaseSync(dbFile);
    try {
      runMigrations(raw, { runRecovery: true });
    } finally {
      raw.close();
    }

    const recovered = await db.get<{ status: string; error_code: string | null }>(
      'SELECT status, error_code FROM inspection_attempts WHERE attempt_id = ?',
      [staleAttemptId]
    );
    expect(recovered?.status).toBe('abandoned');
    expect(recovered?.error_code).toBe('INTERRUPTED_BY_RESTART');
  });
});
