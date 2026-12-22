// ============================================================
// SentinelAudit — Batch C1: Migration v6 & Durable InspectionJobQueue Tests
// Tests SQLite & controlled mocked PostgreSQL behavior with zero live DBs
// and zero direct getDb() application calls in InspectionJobQueue.
// ============================================================

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeSql, type IDatabaseAdapter, type IDatabaseClient, type QueryResult, type RunResult } from './db/adapter.js';
import { SQLITE_MIGRATIONS, runMigrations } from './db/migrations.js';
import { POSTGRES_MIGRATIONS, runPostgresMigrations } from './db/postgres-migrations.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dbFile = path.resolve(
  here,
  '..',
  '..',
  '..',
  'data',
  `test-inspection-queue-${crypto.randomBytes(6).toString('hex')}.db`
);

let config: typeof import('./config/index.js').config;
let dbMod: typeof import('./db/index.js');
let authService: typeof import('./auth/service.js').authService;
let auditService: typeof import('./services/audit.js');
let queueMod: typeof import('./jobs/inspection-queue.js');

let userAId = '';
let userBId = '';

beforeAll(async () => {
  process.env.DB_PATH = dbFile;
  delete process.env.DATABASE_URL;
  process.env.DB_TYPE = 'sqlite';
  vi.resetModules();

  config = (await import('./config/index.js')).config;
  dbMod = await import('./db/index.js');
  authService = (await import('./auth/service.js')).authService;
  auditService = await import('./services/audit.js');
  queueMod = await import('./jobs/inspection-queue.js');

  (config.auth as { enabled: boolean }).enabled = true;
  await dbMod.ensureDatabaseReady();

  const suffix = crypto.randomBytes(4).toString('hex');
  const uA = await authService.createUser(`iq-a-${suffix}@test.local`, 'InspQueueA123!', 'auditor');
  const uB = await authService.createUser(`iq-b-${suffix}@test.local`, 'InspQueueB123!', 'auditor');
  userAId = uA.id;
  userBId = uB.id;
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

describe('Batch C1 — Migration v6 Schema & InspectionJobQueue', () => {
  it('1, 2 & 3. Migration v6 applies once on SQLite, emits Postgres v6 DDL + bookkeeping, and preserves v1-v5', async () => {
    const tmpPath = path.resolve(
      here,
      '..',
      '..',
      '..',
      'data',
      `test-v6-only-${crypto.randomBytes(4).toString('hex')}.db`
    );
    const raw = new DatabaseSync(tmpPath);
    try {
      runMigrations(raw, { runRecovery: false });
      const versionsFirst = raw
        .prepare('SELECT version, name FROM schema_migrations ORDER BY version ASC')
        .all() as Array<{ version: number; name: string }>;
      expect(versionsFirst.map((v) => v.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      expect(versionsFirst[5].name).toBe('006_upload_intents_and_inspection_jobs');
      expect(versionsFirst[6].name).toBe('007_inspection_attempts');
      expect(versionsFirst[7].name).toBe('008_inspection_run_fencing');
      expect(versionsFirst[8].name).toBe('009_local_inspection_attempts');

      // Re-running migrations is strictly idempotent
      runMigrations(raw, { runRecovery: false });
      const versionsSecond = raw
        .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
        .all() as Array<{ version: number }>;
      expect(versionsSecond.map((v) => v.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);

      // Existing v1-v5 definitions remain untouched
      expect(SQLITE_MIGRATIONS.slice(0, 5).map((m) => m.version)).toEqual([1, 2, 3, 4, 5]);
      expect(POSTGRES_MIGRATIONS.slice(0, 5).map((m) => m.version)).toEqual([1, 2, 3, 4, 5]);
    } finally {
      raw.close();
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore
      }
    }

    // Controlled mock Postgres checks v6 DDL generation & schema_migrations version 6 insert
    const execSqls: string[] = [];
    const applied = new Map<number, string>();
    const pgMock: IDatabaseAdapter = {
      type: 'postgres',
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async get() {
        return null;
      },
      async all() {
        return [];
      },
      async run() {
        return { changes: 0 };
      },
      async exec() {},
      async close() {},
      async transaction<T>(fn: (tx: IDatabaseClient) => Promise<T>): Promise<T> {
        const tx: IDatabaseClient = {
          async query() {
            return { rows: [], rowCount: 0 };
          },
          async get<R = any>(): Promise<R | null> {
            return { pg_advisory_xact_lock: '' } as R;
          },
          async all<R = any>(sql: string): Promise<R[]> {
            if (sql.includes('FROM schema_migrations')) {
              return Array.from(applied.entries()).map(([version, name]) => ({ version, name })) as R[];
            }
            return [];
          },
          async run(sql: string, params: unknown[] = []): Promise<RunResult> {
            if (sql.startsWith('INSERT INTO schema_migrations')) {
              applied.set(Number(params[0]), String(params[1]));
              return { changes: 1 };
            }
            return { changes: 0 };
          },
          async exec(sql: string) {
            execSqls.push(sql);
          },
        };
        return fn(tx);
      },
    };

    const pgRes = await runPostgresMigrations(pgMock);
    expect(pgRes.applied).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    expect(applied.get(6)).toBe('006_upload_intents_and_inspection_jobs');
    expect(applied.get(7)).toBe('007_inspection_attempts');
    expect(applied.get(8)).toBe('008_inspection_run_fencing');
    expect(applied.get(9)).toBe('009_local_inspection_attempts');
    expect(execSqls.some((s) => s.includes('CREATE TABLE IF NOT EXISTS upload_intents'))).toBe(true);
    expect(execSqls.some((s) => s.includes('CREATE TABLE IF NOT EXISTS inspection_jobs'))).toBe(true);
    expect(execSqls.some((s) => s.includes('idx_inspection_jobs_one_active_per_audit'))).toBe(true);
    expect(execSqls.some((s) => s.includes('CREATE TABLE IF NOT EXISTS inspection_attempts'))).toBe(true);
    expect(execSqls.some((s) => s.includes('idx_inspection_attempts_one_active_per_audit'))).toBe(true);
  });

  it('4 & 5. upload_intents enforces expected_key uniqueness, cleanup_status states, and tenant-scoped lookup', async () => {
    const adapter = dbMod.getDatabaseAdapter();
    const now = new Date().toISOString();
    const exp = new Date(Date.now() + 300_000).toISOString();
    const intentAId = crypto.randomUUID();
    const intentBId = crypto.randomUUID();
    const keyA = `tenants/${userAId}/uploads/${intentAId}.zip`;

    await adapter.run(
      `INSERT INTO upload_intents (
        id, user_id, expected_key, project_name, input_mode, target_url,
        original_filename, declared_size_bytes, authorization_confirmed, scope_description,
        status, cleanup_status, cleanup_attempts, cleanup_error, cleanup_updated_at,
        audit_id, expires_at, completed_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'Intent A', 'source_code', null, 'a.zip', 1024, 1, 'Scope A',
                'pending', 'none', 0, null, null, null, ?, null, ?, ?)`,
      [intentAId, userAId, keyA, exp, now, now]
    );

    // Duplicate expected_key rejected cleanly
    await expect(
      adapter.run(
        `INSERT INTO upload_intents (
          id, user_id, expected_key, project_name, input_mode, target_url,
          original_filename, declared_size_bytes, authorization_confirmed, scope_description,
          status, cleanup_status, cleanup_attempts, expires_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'Dup Intent', 'source_code', null, 'b.zip', 512, 1, 'Scope',
                  'pending', 'none', 0, ?, ?, ?)`,
        [intentBId, userBId, keyA, exp, now, now]
      )
    ).rejects.toThrow(/UNIQUE constraint/i);

    // Invalid cleanup_status rejected by CHECK constraint
    await expect(
      adapter.run(
        `UPDATE upload_intents SET cleanup_status = 'invalid_state' WHERE id = ?`,
        [intentAId]
      )
    ).rejects.toThrow(/CHECK constraint/i);

    // Valid cleanup_status transition succeeds
    await adapter.run(
      `UPDATE upload_intents
       SET status = 'expired', cleanup_status = 'pending', cleanup_attempts = 1, cleanup_updated_at = ?
       WHERE id = ? AND user_id = ?`,
      [now, intentAId, userAId]
    );

    // Tenant-scoped query returns row for owner and null for other tenant
    const ownerRow = await adapter.get<{ id: string; cleanup_status: string }>(
      'SELECT id, cleanup_status FROM upload_intents WHERE id = ? AND user_id = ?',
      [intentAId, userAId]
    );
    const crossRow = await adapter.get<{ id: string }>(
      'SELECT id FROM upload_intents WHERE id = ? AND user_id = ?',
      [intentAId, userBId]
    );
    expect(ownerRow).toEqual({ id: intentAId, cleanup_status: 'pending' });
    expect(crossRow).toBeNull();
  });

  it('6, 7, 8 & 9. enqueue enforces ownership, blocks duplicate active jobs, permits post-terminal reinspection, and rolls back on failure', async () => {
    const adapter = dbMod.getDatabaseAdapter();
    const getDbSpy = vi.spyOn(dbMod, 'getDb');
    const queue = new queueMod.InspectionJobQueue();

    const auditA = await auditService.createAudit({
      project_name: 'Queue Audit A',
      input_mode: 'source_code',
      original_filename: 'a.zip',
      stored_filename: 'a-key.zip',
      uploaded_file_size: 2048,
      authorization_confirmed: true,
      scope_description: 'Audit A scope',
      user_id: userAId,
    });

    // Missing audit rejected
    await expect(queue.enqueue(crypto.randomUUID(), userAId)).rejects.toThrow(/Audit not found/i);

    // Mismatched tenant ownership rejected (and never creates a job)
    await expect(queue.enqueue(auditA.id, userBId)).rejects.toThrow(/FORBIDDEN/);
    await expect(queue.enqueue(auditA.id, null)).rejects.toThrow(/FORBIDDEN/);

    // Successful enqueue stores verified owner and expected defaults
    const job1 = await queue.enqueue(auditA.id, userAId, { maxRetries: 2, timeoutSeconds: 180 });
    expect(job1.audit_id).toBe(auditA.id);
    expect(job1.user_id).toBe(userAId);
    expect(job1.status).toBe('queued');
    expect(job1.retry_count).toBe(0);
    expect(job1.max_retries).toBe(2);
    expect(job1.timeout_seconds).toBe(180);

    // Duplicate enqueue while queued -> rejected
    await expect(queue.enqueue(auditA.id, userAId)).rejects.toBeInstanceOf(
      queueMod.DuplicateActiveInspectionJobError
    );

    // Claim & mark completed -> duplicate while claimed/running also blocked
    const claimed = await queue.claimNext('worker-dup-check');
    expect(claimed?.id).toBe(job1.id);
    await expect(queue.enqueue(auditA.id, userAId)).rejects.toBeInstanceOf(
      queueMod.DuplicateActiveInspectionJobError
    );
    await queue.startJob(job1.id, 'worker-dup-check');
    await expect(queue.enqueue(auditA.id, userAId)).rejects.toBeInstanceOf(
      queueMod.DuplicateActiveInspectionJobError
    );
    await queue.markCompleted(job1.id, 'worker-dup-check');

    // Manual reinspection after completion IS permitted
    const job2 = await queue.enqueue(auditA.id, userAId);
    expect(job2.id).not.toBe(job1.id);
    expect(job2.status).toBe('queued');

    // Tenant-scoped lookups enforce ownership and fail closed on empty scope
    expect((await queue.getJobForTenant(job2.id, { userId: userAId, isAdmin: false }))?.id).toBe(job2.id);
    expect(await queue.getJobForTenant(job2.id, { userId: userBId, isAdmin: false })).toBeNull();
    expect(await queue.getJobForTenant(job2.id, { userId: null, isAdmin: false })).toBeNull();
    expect((await queue.getJobForTenant(job2.id, { userId: userBId, isAdmin: true }))?.id).toBe(job2.id);
    expect(await queue.getJobsForAuditForTenant(auditA.id, { userId: userBId, isAdmin: false })).toEqual([]);
    expect((await queue.getJobsForAuditForTenant(auditA.id, { userId: userAId, isAdmin: false })).length).toBe(2);

    // Partial unique index directly rejects race insert at SQL level too
    const now = new Date().toISOString();
    await expect(
      adapter.run(
        `INSERT INTO inspection_jobs (
          id, audit_id, user_id, status, retry_count, max_retries, timeout_seconds, created_at, updated_at
        ) VALUES (?, ?, ?, 'queued', 0, 2, 300, ?, ?)`,
        [crypto.randomUUID(), auditA.id, userAId, now, now]
      )
    ).rejects.toThrow(/UNIQUE constraint/i);

    // Transactional enqueue rolls back cleanly when caller tx throws
    const auditRollback = await auditService.createAudit({
      project_name: 'Rollback Queue Audit',
      input_mode: 'source_code',
      original_filename: 'rb.zip',
      stored_filename: 'rb-key.zip',
      uploaded_file_size: 512,
      authorization_confirmed: true,
      scope_description: 'Rollback test',
      user_id: userAId,
    });

    await expect(
      adapter.transaction(async (tx) => {
        await queue.enqueue(auditRollback.id, userAId, undefined, tx);
        throw new Error('Caller aborted outer transaction');
      })
    ).rejects.toThrow(/Caller aborted outer transaction/);

    expect(await queue.getActiveJobForAudit(auditRollback.id)).toBeNull();
    expect(getDbSpy).not.toHaveBeenCalled();

    // Clean up active job2 so later concurrency test starts with empty queue
    const c2 = await queue.claimNext('cleanup-w');
    if (c2) {
      await queue.markCompleted(c2.id, 'cleanup-w');
    }
  });

  it('10 & 11. prevents double-claiming under concurrent workers and uses FOR UPDATE SKIP LOCKED on PostgreSQL', async () => {
    const adapter = dbMod.getDatabaseAdapter();
    const queue = new queueMod.InspectionJobQueue();

    const a1 = await auditService.createAudit({
      project_name: 'Conc Audit 1',
      input_mode: 'source_code',
      original_filename: 'c1.zip',
      stored_filename: 'c1-key.zip',
      uploaded_file_size: 100,
      authorization_confirmed: true,
      scope_description: 'Concurrency 1',
      user_id: userAId,
    });
    const j1 = await queue.enqueue(a1.id, userAId);

    // Two workers race concurrently on a single queued job via SqliteDatabaseAdapter.transaction serialization
    const [w1, w2] = await Promise.all([queue.claimNext('worker-1'), queue.claimNext('worker-2')]);
    const winners = [w1, w2].filter((j): j is NonNullable<typeof j> => j !== null);
    expect(winners).toHaveLength(1);
    expect(winners[0].id).toBe(j1.id);
    await queue.markCompleted(j1.id, winners[0].worker_id!);

    // With 2 distinct queued jobs (distinct created_at timestamps), concurrent workers claim distinct jobs in FIFO order
    const a2 = await auditService.createAudit({
      project_name: 'Conc Audit 2',
      input_mode: 'source_code',
      original_filename: 'c2.zip',
      stored_filename: 'c2-key.zip',
      uploaded_file_size: 100,
      authorization_confirmed: true,
      scope_description: 'Concurrency 2',
      user_id: userAId,
    });
    const jOlder = await queue.enqueue(a1.id, userAId);
    await adapter.run('UPDATE inspection_jobs SET created_at = ? WHERE id = ?', [
      '2026-01-01T00:00:00.000Z',
      jOlder.id,
    ]);
    const jNewer = await queue.enqueue(a2.id, userAId);
    await adapter.run('UPDATE inspection_jobs SET created_at = ? WHERE id = ?', [
      '2026-01-01T00:01:00.000Z',
      jNewer.id,
    ]);

    const [p1, p2] = await Promise.all([queue.claimNext('worker-fifo-1'), queue.claimNext('worker-fifo-2')]);
    expect(p1?.id).toBe(jOlder.id);
    expect(p2?.id).toBe(jNewer.id);
    await queue.markCompleted(jOlder.id, 'worker-fifo-1');
    await queue.markCompleted(jNewer.id, 'worker-fifo-2');

    // Mocked PostgreSQL verification: FOR UPDATE SKIP LOCKED & normalized $1..$n SQL + zero getDb() calls
    const getDbSpy = vi.spyOn(dbMod, 'getDb');
    const capturedQueries: string[] = [];
    const pgRow = {
      id: 'pg-job-1',
      audit_id: a1.id,
      user_id: userAId,
      status: 'queued',
      worker_id: null,
      retry_count: 0,
      max_retries: 2,
      timeout_seconds: 300,
      claimed_at: null,
      started_at: null,
      completed_at: null,
      heartbeat_at: null,
      error_message: null,
      created_at: new Date('2026-12-06T00:00:00.000Z'),
      updated_at: new Date('2026-12-06T00:00:00.000Z'),
    };
    let pgClaimed = false;

    const mockPg: IDatabaseAdapter = {
      type: 'postgres',
      async query() {
        return { rows: [], rowCount: 0 };
      },
      async get() {
        return null;
      },
      async all() {
        return [];
      },
      async run() {
        return { changes: 0 };
      },
      async exec() {},
      async close() {},
      async transaction<T>(fn: (tx: IDatabaseClient) => Promise<T>): Promise<T> {
        const tx: IDatabaseClient = {
          async query<R = any>(sql: string): Promise<QueryResult<R>> {
            const norm = normalizeSql(sql, 'postgres');
            capturedQueries.push(norm);
            if (norm.includes('FOR UPDATE SKIP LOCKED') && !pgClaimed) {
              return { rows: [{ ...pgRow }] as R[], rowCount: 1 };
            }
            return { rows: [], rowCount: 0 };
          },
          async get<R = any>(sql: string): Promise<R | null> {
            const norm = normalizeSql(sql, 'postgres');
            capturedQueries.push(norm);
            if (norm.startsWith('SELECT * FROM inspection_jobs WHERE id = $1')) {
              return {
                ...pgRow,
                status: 'claimed',
                worker_id: 'pg-worker-1',
                claimed_at: new Date(),
                heartbeat_at: new Date(),
                updated_at: new Date(),
              } as R;
            }
            return null;
          },
          async all() {
            return [];
          },
          async run(sql: string) {
            const norm = normalizeSql(sql, 'postgres');
            capturedQueries.push(norm);
            if (norm.includes("SET status = 'claimed'") && !pgClaimed) {
              pgClaimed = true;
              return { changes: 1 };
            }
            return { changes: 0 };
          },
          async exec() {},
        };
        return fn(tx);
      },
    };

    vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPg);
    const pgClaim1 = await queue.claimNext('pg-worker-1');
    const pgClaim2 = await queue.claimNext('pg-worker-2');

    expect(pgClaim1?.id).toBe('pg-job-1');
    expect(pgClaim1?.status).toBe('claimed');
    expect(typeof pgClaim1?.created_at).toBe('string');
    expect(pgClaim2).toBeNull();
    expect(capturedQueries.some((q) => q.includes('FOR UPDATE SKIP LOCKED'))).toBe(true);
    for (const q of capturedQueries) {
      expect(q).not.toContain('?');
    }
    expect(getDbSpy).not.toHaveBeenCalled();
  });

  it('12 & 13. validates lifecycle transitions, retry limits, credential sanitization, and stale-job reaping', async () => {
    const adapter = dbMod.getDatabaseAdapter();
    const queue = new queueMod.InspectionJobQueue();

    const audit = await auditService.createAudit({
      project_name: 'Lifecycle & Reap Audit',
      input_mode: 'source_code',
      original_filename: 'lc.zip',
      stored_filename: 'lc-key.zip',
      uploaded_file_size: 256,
      authorization_confirmed: true,
      scope_description: 'Lifecycle',
      user_id: userAId,
    });

    const { createPendingInspection } = await import('./services/inspection.js');
    const pending = await createPendingInspection(audit.id, adapter);
    const inspectionState = () => adapter.get(
      'SELECT inspection_status, active_run_id, error_code FROM audit_inspections WHERE id = ?', [pending.id]);
    const job = await queue.enqueue(audit.id, userAId, { maxRetries: 1, timeoutSeconds: 60 });
    const c1 = await queue.claimNext('w-alpha');
    expect(c1?.id).toBe(job.id);

    // Wrong worker rejected on start/heartbeat/complete/fail
    await expect(queue.startJob(job.id, 'w-wrong')).rejects.toThrow(/not in 'claimed' state/i);
    expect(await queue.heartbeat(job.id, 'w-wrong')).toBe(false);
    await expect(queue.markCompleted(job.id, 'w-wrong')).rejects.toThrow(/not claimed\/running/i);
    await expect(queue.markFailed(job.id, 'w-wrong', 'err')).rejects.toThrow(/not claimed\/running/i);

    // Correct worker starts & heartbeats cleanly
    await queue.startJob(job.id, 'w-alpha');
    expect(await queue.heartbeat(job.id, 'w-alpha')).toBe(true);

    // Cannot call startJob twice once running
    await expect(queue.startJob(job.id, 'w-alpha')).rejects.toThrow(/not in 'claimed' state/i);

    // First failure re-queues (retry_count 0 -> 1 <= max_retries 1) and sanitizes DB credentials
    const retried = await queue.markFailed(
      job.id,
      'w-alpha',
      'failed postgresql://admin:SuperSecret123@pg.host/db token=abc999',
      true
    );
    expect(retried.status).toBe('queued');
    expect(retried.retry_count).toBe(1);
    expect(retried.worker_id).toBeNull();
    expect(retried.error_message).not.toContain('SuperSecret123');
    expect(retried.error_message).not.toContain('abc999');
    expect(retried.error_message).toContain('[REDACTED]');

    // Claim again, age heartbeat beyond stale threshold, and reap -> retries exhausted (1 == max_retries 1) => timed_out
    const c2 = await queue.claimNext('w-beta');
    expect(c2?.id).toBe(job.id);
    const oldTs = new Date(Date.now() - 120_000).toISOString();
    await adapter.run('UPDATE inspection_jobs SET heartbeat_at = ?, claimed_at = ? WHERE id = ?', [
      oldTs,
      oldTs,
      job.id,
    ]);

    await adapter.run("UPDATE audit_inspections SET inspection_status = 'inspecting', active_run_id = ? WHERE id = ?", ['stale', pending.id]);
    await adapter.run(
      "INSERT INTO inspection_attempts (attempt_id,audit_id,inspection_id,job_id,worker_lease_id,run_id,status,created_at,started_at,updated_at) VALUES (?,?,?,?,?,?,'running',?,?,?)",
      [crypto.randomUUID(), audit.id, pending.id, job.id, 'w-beta', 'stale', oldTs, oldTs, oldTs]);
    const priorAttempt = crypto.randomUUID();
    await adapter.run(
      "INSERT INTO inspection_attempts (attempt_id,audit_id,inspection_id,job_id,worker_lease_id,run_id,status,created_at,started_at,completed_at,updated_at) VALUES (?,?,?,NULL,NULL,?,'completed',?,?,?,?)",
      [priorAttempt, audit.id, pending.id, 'prior', oldTs, oldTs, oldTs, oldTs]);
    await adapter.run('UPDATE audit_inspections SET authoritative_attempt_id = ? WHERE id = ?', [priorAttempt, pending.id]);
    const reapRes = await queue.reapStaleJobs(30);
    expect(await adapter.get('SELECT authoritative_attempt_id FROM audit_inspections WHERE id = ?', [pending.id]))
      .toEqual({ authoritative_attempt_id: priorAttempt });
    expect(await inspectionState()).toEqual({
      inspection_status: 'failed', active_run_id: null, error_code: 'INSPECTION_JOB_FAILED',
    });
    expect(reapRes).toEqual({ reapedCount: 1, requeuedCount: 0, timedOutCount: 1 });
    expect((await queue.getJobById(job.id))?.status).toBe('timed_out');

    // Stale job with retry budget remaining is re-queued by reapStaleJobs (and fresh job is untouched)
    const jobRetryable = await queue.enqueue(audit.id, userAId, { maxRetries: 2, timeoutSeconds: 60 });
    const c3 = await queue.claimNext('w-gamma');
    expect(c3?.id).toBe(jobRetryable.id);
    await adapter.run('UPDATE inspection_jobs SET heartbeat_at = ? WHERE id = ?', [oldTs, jobRetryable.id]);

    await adapter.run("UPDATE audit_inspections SET inspection_status = 'failed', active_run_id = ? WHERE id = ?", ['retry-me', pending.id]);
    await adapter.run(
      "INSERT INTO inspection_attempts (attempt_id,audit_id,inspection_id,job_id,worker_lease_id,run_id,status,created_at,started_at,updated_at) VALUES (?,?,?,?,?,?,'failed',?,?,?)",
      [crypto.randomUUID(), audit.id, pending.id, jobRetryable.id, 'w-gamma', 'retry-me', oldTs, oldTs, oldTs]);
    const reapRetry = await queue.reapStaleJobs(30);
    expect(await inspectionState()).toEqual({ inspection_status: 'pending', active_run_id: null, error_code: null });
    await adapter.run("UPDATE audit_inspections SET inspection_status = 'inspecting', active_run_id = ? WHERE id = ?", ['newer', pending.id]);
    expect(reapRetry).toEqual({ reapedCount: 1, requeuedCount: 1, timedOutCount: 0 });
    const afterRetry = await queue.getJobById(jobRetryable.id);
    expect(afterRetry?.status).toBe('queued');
    expect(afterRetry?.retry_count).toBe(1);

    // Exhaust retry count and mark failed permanently
    const c4 = await queue.claimNext('w-delta');
    await queue.markFailed(c4!.id, 'w-delta', 'fatal failure', false);
    expect((await queue.getJobById(c4!.id))?.status).toBe('failed');
    expect(await inspectionState()).toEqual({ inspection_status: 'inspecting', active_run_id: 'newer', error_code: null });
  });

  it('14 & 15. propagates database adapter errors fail-closed without calling getDb()', async () => {
    const queue = new queueMod.InspectionJobQueue();
    const getDbSpy = vi.spyOn(dbMod, 'getDb');
    const dbErr = new Error('connection reset by peer');

    vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue({
      type: 'postgres',
      async query() {
        throw dbErr;
      },
      async get() {
        throw dbErr;
      },
      async all() {
        throw dbErr;
      },
      async run() {
        throw dbErr;
      },
      async exec() {},
      async close() {},
      async transaction() {
        throw dbErr;
      },
    });

    await expect(queue.enqueue(crypto.randomUUID(), userAId)).rejects.toThrow(/connection reset by peer/);
    await expect(queue.claimNext('w-fail')).rejects.toThrow(/connection reset by peer/);
    await expect(queue.reapStaleJobs(30)).rejects.toThrow(/connection reset by peer/);
    expect(getDbSpy).not.toHaveBeenCalled();
  });
});
