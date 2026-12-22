// ============================================================
// SentinelAudit — Durable Background Inspection Job Queue
// Provides atomic, tenant-verified inspection job dispatch,
// duplicate active job prevention, heartbeats, and stale-job reaping.
// Supports SQLite (local dev) and PostgreSQL (cloud deployment) via
// IDatabaseAdapter without direct synchronous SQLite access.
// ============================================================

import crypto from 'node:crypto';
import { getDatabaseAdapter, type IDatabaseClient } from '../db/index.js';
import { config } from '../config/index.js';
import type { TenantScope } from '../auth/middleware.js';

export type InspectionJobStatus = 'queued' | 'claimed' | 'running' | 'completed' | 'failed' | 'timed_out';

export interface InspectionJob {
  id: string;
  audit_id: string;
  user_id: string | null;
  status: InspectionJobStatus;
  worker_id: string | null;
  retry_count: number;
  max_retries: number;
  timeout_seconds: number;
  claimed_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  heartbeat_at: string | null;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface EnqueueInspectionJobOptions {
  maxRetries?: number;
  timeoutSeconds?: number;
}

export interface ReapInspectionJobsResult {
  reapedCount: number;
  requeuedCount: number;
  timedOutCount: number;
}

export class DuplicateActiveInspectionJobError extends Error {
  public readonly auditId: string;

  constructor(auditId: string) {
    super(`DUPLICATE_ACTIVE_INSPECTION_JOB: An active inspection job already exists for audit ${auditId}.`);
    this.name = 'DuplicateActiveInspectionJobError';
    this.auditId = auditId;
  }
}

const MAX_ERROR_MESSAGE_LENGTH = 500;

/**
 * Strips database URLs, embedded credentials, and common secret assignments before storing job errors.
 */
export function sanitizeJobErrorMessage(raw: unknown): string {
  const msg = raw instanceof Error ? raw.message : String(raw || 'Inspection job failed');
  const scrubbed = msg
    .replace(/(postgres(?:ql)?:\/\/)([^\s:@/]+):([^\s@/]+)@/gi, '$1[REDACTED]@')
    .replace(/(postgres(?:ql)?:\/\/)([^\s@/]+)@/gi, '$1[REDACTED]@')
    .replace(/(\b(?:password|pwd|secret|token)\s*=\s*)([^\s;'"]+)/gi, '$1[REDACTED]');
  return scrubbed.length > MAX_ERROR_MESSAGE_LENGTH
    ? `${scrubbed.slice(0, MAX_ERROR_MESSAGE_LENGTH - 3)}...`
    : scrubbed;
}

function isUniqueActiveJobViolation(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err || '');
  return /idx_inspection_jobs_one_active_per_audit|UNIQUE constraint failed|duplicate key/i.test(msg);
}

function toIsoString(val: unknown): string {
  if (val instanceof Date) return val.toISOString();
  return String(val);
}

function toNullableIsoString(val: unknown): string | null {
  if (val === null || val === undefined || val === '') return null;
  if (val instanceof Date) return val.toISOString();
  return String(val);
}

export class InspectionJobQueue {
  // Call only after a successful lease-guarded job transition, in that same transaction.
  private async settleInspection(tx: IDatabaseClient, job: InspectionJob, retry: boolean, now: string) {
    const state = retry ? 'pending' : 'failed';
    await tx.run(
      `UPDATE audit_inspections
       SET inspection_status = ?, active_run_id = NULL, completed_at = ?,
           error_code = ?, error_message = ?
       WHERE audit_id = ?
         AND ((inspection_status = 'pending' AND active_run_id IS NULL
               AND NOT EXISTS (SELECT 1 FROM inspection_attempts prior
                 WHERE prior.inspection_id = audit_inspections.id AND prior.status = 'running')
               AND EXISTS (SELECT 1 FROM inspection_jobs current_job WHERE current_job.id = ? AND current_job.audit_id = audit_inspections.audit_id))
           OR ((inspection_status = 'inspecting' OR (inspection_status = 'failed' AND ? = 1
                 AND (error_code IS NULL OR error_code <> 'JOB_EXECUTION_TIMEOUT'))) AND EXISTS (
               SELECT 1 FROM inspection_attempts owned
               WHERE owned.audit_id = audit_inspections.audit_id AND owned.inspection_id = audit_inspections.id
                 AND owned.job_id = ? AND owned.worker_lease_id = ?
                 AND owned.run_id = audit_inspections.active_run_id
                 AND (audit_inspections.authoritative_attempt_id IS NULL OR owned.attempt_id <> audit_inspections.authoritative_attempt_id)
                 AND owned.status IN ('failed', 'abandoned', 'running'))))
         AND EXISTS (SELECT 1 FROM audits a WHERE a.id = audit_inspections.audit_id
          AND (a.user_id = ? OR (a.user_id IS NULL AND CAST(? AS TEXT) IS NULL)))`,
      [state, retry ? null : now, retry ? null : 'INSPECTION_JOB_FAILED',
       retry ? null : 'Inspection stopped before completion.', job.audit_id, job.id, retry ? 1 : 0, job.id, job.worker_id, job.user_id, job.user_id]
    );
  }

  /**
   * Enqueues a new durable inspection job after verifying audit existence, owner matching,
   * and preventing duplicate active jobs for the same audit.
   *
   * Accepts an optional transaction-bound IDatabaseClient (`client`) so callers can
   * enqueue atomically alongside upload-intent finalization and audit creation without
   * opening a second connection or nesting transactions.
   */
  public async enqueue(
    auditId: string,
    userId?: string | null,
    options?: EnqueueInspectionJobOptions,
    client?: IDatabaseClient
  ): Promise<InspectionJob> {
    if (!auditId || typeof auditId !== 'string') {
      throw new Error('InspectionJobQueue.enqueue: auditId is required.');
    }

    const maxRetries = options?.maxRetries ?? config.jobs.maxRetries;
    if (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 10) {
      throw new Error('InspectionJobQueue.enqueue: maxRetries must be an integer between 0 and 10.');
    }

    const timeoutSeconds = options?.timeoutSeconds ?? config.jobs.claimTimeoutSeconds;
    if (!Number.isInteger(timeoutSeconds) || timeoutSeconds <= 0 || timeoutSeconds > 3600) {
      throw new Error('InspectionJobQueue.enqueue: timeoutSeconds must be an integer between 1 and 3600.');
    }

    const runInClient = async (tx: IDatabaseClient): Promise<InspectionJob> => {
      const audit = await tx.get<{ id: string; user_id: string | null }>(
        'SELECT id, user_id FROM audits WHERE id = ?',
        [auditId]
      );
      if (!audit) {
        throw new Error(`Audit not found: ${auditId}`);
      }

      // Strict fail-closed tenant ownership enforcement: never allow owner spoofing or cross-tenant queuing
      const normalizedCallerUserId = userId ?? null;
      if (audit.user_id !== null) {
        if (!normalizedCallerUserId || normalizedCallerUserId !== audit.user_id) {
          throw new Error('FORBIDDEN: Inspection job user_id does not match audit owner.');
        }
      } else if (normalizedCallerUserId !== null) {
        throw new Error('FORBIDDEN: Inspection job user_id does not match audit owner.');
      }

      const existingActive = await tx.get<{ id: string }>(
        `SELECT id FROM inspection_jobs
         WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running')
         LIMIT 1`,
        [auditId]
      );
      if (existingActive) {
        throw new DuplicateActiveInspectionJobError(auditId);
      }

      const jobId = crypto.randomUUID();
      const now = new Date().toISOString();

      try {
        await tx.run(
          `INSERT INTO inspection_jobs (
            id, audit_id, user_id, status,
            worker_id, retry_count, max_retries, timeout_seconds,
            claimed_at, started_at, completed_at, heartbeat_at,
            error_message, created_at, updated_at
          ) VALUES (
            ?, ?, ?, 'queued',
            null, 0, ?, ?,
            null, null, null, null,
            null, ?, ?
          )`,
          [jobId, auditId, audit.user_id, maxRetries, timeoutSeconds, now, now]
        );
      } catch (err) {
        if (isUniqueActiveJobViolation(err)) {
          throw new DuplicateActiveInspectionJobError(auditId);
        }
        throw err;
      }

      const inserted = await tx.get<Record<string, unknown>>(
        'SELECT * FROM inspection_jobs WHERE id = ?',
        [jobId]
      );
      if (!inserted) {
        throw new Error(`Failed to enqueue inspection job for audit ${auditId}.`);
      }

      return this.mapRowToJob(inserted);
    };

    if (client) {
      return runInClient(client);
    }

    const db = getDatabaseAdapter();
    return db.transaction(runInClient);
  }

  /**
   * Atomically claims the oldest queued inspection job.
   * Uses `FOR UPDATE SKIP LOCKED` on PostgreSQL and BEGIN IMMEDIATE transactions on SQLite.
   */
  public async claimNext(workerId: string): Promise<InspectionJob | null> {
    if (!workerId || typeof workerId !== 'string' || !workerId.trim()) {
      throw new Error('InspectionJobQueue.claimNext: workerId is required.');
    }

    const db = getDatabaseAdapter();
    return db.transaction(async (tx) => {
      const now = new Date().toISOString();
      let candidateRow: Record<string, unknown> | null = null;

      if (db.type === 'postgres') {
        const res = await tx.query<Record<string, unknown>>(
          `SELECT * FROM inspection_jobs
           WHERE status = 'queued'
           ORDER BY created_at ASC
           LIMIT 1
           FOR UPDATE SKIP LOCKED`
        );
        candidateRow = res.rows[0] ?? null;
      } else {
        candidateRow = await tx.get<Record<string, unknown>>(
          `SELECT * FROM inspection_jobs
           WHERE status = 'queued'
           ORDER BY created_at ASC
           LIMIT 1`
        );
      }

      if (!candidateRow) {
        return null;
      }

      const jobId = candidateRow.id as string;
      const updateRes = await tx.run(
        `UPDATE inspection_jobs
         SET status = 'claimed',
             worker_id = ?,
             claimed_at = ?,
             heartbeat_at = ?,
             updated_at = ?
         WHERE id = ? AND status = 'queued'`,
        [workerId, now, now, now, jobId]
      );

      if (updateRes.changes === 0) {
        return null;
      }

      const claimedRow = await tx.get<Record<string, unknown>>(
        'SELECT * FROM inspection_jobs WHERE id = ?',
        [jobId]
      );
      return claimedRow ? this.mapRowToJob(claimedRow) : null;
    });
  }

  /**
   * Transitions a claimed inspection job to `running` only if still held by the claiming worker.
   */
  public async startJob(jobId: string, workerId: string): Promise<void> {
    if (!jobId || !workerId) {
      throw new Error('InspectionJobQueue.startJob: jobId and workerId are required.');
    }

    const db = getDatabaseAdapter();
    const now = new Date().toISOString();

    const res = await db.run(
      `UPDATE inspection_jobs
       SET status = 'running',
           started_at = COALESCE(started_at, ?),
           heartbeat_at = ?,
           updated_at = ?
       WHERE id = ? AND worker_id = ? AND status = 'claimed'`,
      [now, now, now, jobId, workerId]
    );

    if (res.changes === 0) {
      throw new Error(
        `Cannot start inspection job ${jobId}: job is not in 'claimed' state for worker ${workerId}.`
      );
    }
  }

  /**
   * Updates worker heartbeat timestamp only while the job is actively claimed/running by that worker.
   */
  public async heartbeat(jobId: string, workerId: string): Promise<boolean> {
    if (!jobId || !workerId) {
      throw new Error('InspectionJobQueue.heartbeat: jobId and workerId are required.');
    }

    const db = getDatabaseAdapter();
    const now = new Date().toISOString();

    const res = await db.run(
      `UPDATE inspection_jobs
       SET heartbeat_at = ?,
           updated_at = ?
       WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
      [now, now, jobId, workerId]
    );

    return res.changes > 0;
  }

  /**
   * Marks an active inspection job completed conditionally on worker ownership and valid state.
   * Accepts an optional transaction-bound client so callers can commit job completion atomically
   * alongside inspection and attempt records.
   */
  public async markCompleted(jobId: string, workerId: string, client?: IDatabaseClient): Promise<void> {
    if (!jobId || !workerId) {
      throw new Error('InspectionJobQueue.markCompleted: jobId and workerId are required.');
    }

    const db = client ?? getDatabaseAdapter();
    const now = new Date().toISOString();

    const res = await db.run(
      `UPDATE inspection_jobs
       SET status = 'completed',
           completed_at = ?,
           updated_at = ?
       WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
      [now, now, jobId, workerId]
    );

    if (res.changes === 0) {
      throw new Error(
        `Cannot complete inspection job ${jobId}: job is not claimed/running for worker ${workerId}.`
      );
    }
  }

  /**
   * Marks a worker-held inspection job failed atomically, re-queuing if retry attempts remain.
   */
  public async markFailed(
    jobId: string,
    workerId: string,
    errorMessage: string,
    allowRetry = true
  ): Promise<InspectionJob> {
    if (!jobId || !workerId) {
      throw new Error('InspectionJobQueue.markFailed: jobId and workerId are required.');
    }

    const db = getDatabaseAdapter();
    const sanitizedError = sanitizeJobErrorMessage(errorMessage);

    return db.transaction(async (tx) => {
      const current = await tx.get<Record<string, unknown>>(
        `SELECT * FROM inspection_jobs
         WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
        [jobId, workerId]
      );
      if (!current) {
        throw new Error(
          `Cannot mark inspection job ${jobId} failed: job is not claimed/running for worker ${workerId}.`
        );
      }

      const job = this.mapRowToJob(current);
      const now = new Date().toISOString();

      if (allowRetry && job.retry_count < job.max_retries) {
        const nextRetry = job.retry_count + 1;
        const retryMessage = sanitizeJobErrorMessage(
          `[Retry ${nextRetry}/${job.max_retries}] ${sanitizedError}`
        );
        const res = await tx.run(
          `UPDATE inspection_jobs
           SET status = 'queued',
               retry_count = retry_count + 1,
               worker_id = null,
               claimed_at = null,
               heartbeat_at = null,
               error_message = ?,
               updated_at = ?
           WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
          [retryMessage, now, jobId, workerId]
        );
        if (res.changes === 0) {
          throw new Error(`Inspection job ${jobId} state changed concurrently during retry update.`);
        }
        await this.settleInspection(tx, job, true, now);
      } else {
        const res = await tx.run(
          `UPDATE inspection_jobs
           SET status = 'failed',
               error_message = ?,
               completed_at = ?,
               updated_at = ?
           WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
          [sanitizedError, now, now, jobId, workerId]
        );
        if (res.changes === 0) {
          throw new Error(`Inspection job ${jobId} state changed concurrently during failure update.`);
        }
        await this.settleInspection(tx, job, false, now);
      }

      const updated = await tx.get<Record<string, unknown>>(
        'SELECT * FROM inspection_jobs WHERE id = ?',
        [jobId]
      );
      if (!updated) {
        throw new Error(`Inspection job ${jobId} missing after update.`);
      }
      return this.mapRowToJob(updated);
    });
  }

  /**
   * Atomically reaps stale claimed/running inspection jobs whose heartbeat exceeded threshold.
   * Re-queues jobs with remaining retry budget, and marks exhausted jobs `timed_out`.
   */
  public async reapStaleJobs(staleSeconds?: number): Promise<ReapInspectionJobsResult> {
    const thresholdSec = staleSeconds ?? config.jobs.claimTimeoutSeconds;
    if (!Number.isFinite(thresholdSec) || thresholdSec <= 0) {
      throw new Error('InspectionJobQueue.reapStaleJobs: staleSeconds must be a positive number.');
    }

    const db = getDatabaseAdapter();
    const thresholdDate = new Date(Date.now() - thresholdSec * 1000).toISOString();

    return db.transaction(async (tx) => {
      const staleSql =
        db.type === 'postgres'
          ? `SELECT * FROM inspection_jobs
             WHERE status IN ('claimed', 'running')
               AND (
                 (heartbeat_at IS NOT NULL AND heartbeat_at < ?)
                 OR
                 (heartbeat_at IS NULL AND claimed_at < ?)
               )
             FOR UPDATE SKIP LOCKED`
          : `SELECT * FROM inspection_jobs
             WHERE status IN ('claimed', 'running')
               AND (
                 (heartbeat_at IS NOT NULL AND heartbeat_at < ?)
                 OR
                 (heartbeat_at IS NULL AND claimed_at < ?)
               )`;
      const staleRows = await tx.all<Record<string, unknown>>(staleSql, [thresholdDate, thresholdDate]);

      let reapedCount = 0;
      let requeuedCount = 0;
      let timedOutCount = 0;
      const now = new Date().toISOString();

      const abandonStaleAttempt = async (job: InspectionJob) => {
        if (job.worker_id) {
          await tx.run(
            `UPDATE inspection_attempts
             SET status = 'abandoned',
                 error_code = 'STALE_LEASE_ABANDONED',
                 error_message = 'Inspection attempt abandoned after worker heartbeat became stale.',
                 completed_at = COALESCE(completed_at, ?),
                 updated_at = ?
             WHERE job_id = ? AND status = 'running' AND worker_lease_id = ?`,
            [now, now, job.id, job.worker_id]
          );
        } else {
          await tx.run(
            `UPDATE inspection_attempts
             SET status = 'abandoned',
                 error_code = 'STALE_LEASE_ABANDONED',
                 error_message = 'Inspection attempt abandoned after worker heartbeat became stale.',
                 completed_at = COALESCE(completed_at, ?),
                 updated_at = ?
             WHERE job_id = ? AND status = 'running'`,
            [now, now, job.id]
          );
        }
      };

      for (const row of staleRows) {
        const job = this.mapRowToJob(row);

        if (job.retry_count < job.max_retries) {
          const nextRetry = job.retry_count + 1;
          const retryErr = `[Retry ${nextRetry}/${job.max_retries}] JOB_TIMED_OUT: Worker stopped reporting heartbeat.`;
          const res = job.worker_id
            ? await tx.run(
                `UPDATE inspection_jobs
                 SET status = 'queued',
                     retry_count = retry_count + 1,
                     worker_id = null,
                     claimed_at = null,
                     heartbeat_at = null,
                     error_message = ?,
                     updated_at = ?
                 WHERE id = ? AND status IN ('claimed', 'running') AND worker_id = ?`,
                [retryErr, now, job.id, job.worker_id]
              )
            : await tx.run(
                `UPDATE inspection_jobs
                 SET status = 'queued',
                     retry_count = retry_count + 1,
                     worker_id = null,
                     claimed_at = null,
                     heartbeat_at = null,
                     error_message = ?,
                     updated_at = ?
                 WHERE id = ? AND status IN ('claimed', 'running') AND worker_id IS NULL`,
                [retryErr, now, job.id]
              );
          if (res.changes > 0) {
            await abandonStaleAttempt(job);
            await this.settleInspection(tx, job, true, now);
            reapedCount++;
            requeuedCount++;
          }
        } else {
          const res = job.worker_id
            ? await tx.run(
                `UPDATE inspection_jobs
                 SET status = 'timed_out',
                     error_message = 'JOB_TIMED_OUT: Maximum retry attempts exhausted after stale heartbeat.',
                     completed_at = ?,
                     updated_at = ?
                 WHERE id = ? AND status IN ('claimed', 'running') AND worker_id = ?`,
                [now, now, job.id, job.worker_id]
              )
            : await tx.run(
                `UPDATE inspection_jobs
                 SET status = 'timed_out',
                     error_message = 'JOB_TIMED_OUT: Maximum retry attempts exhausted after stale heartbeat.',
                     completed_at = ?,
                     updated_at = ?
                 WHERE id = ? AND status IN ('claimed', 'running') AND worker_id IS NULL`,
                [now, now, job.id]
              );
          if (res.changes > 0) {
            await abandonStaleAttempt(job);
            await this.settleInspection(tx, job, false, now);
            reapedCount++;
            timedOutCount++;
          }
        }
      }

      return { reapedCount, requeuedCount, timedOutCount };
    });
  }

  public async getJobById(jobId: string, client?: IDatabaseClient): Promise<InspectionJob | null> {
    const db = client ?? getDatabaseAdapter();
    const row = await db.get<Record<string, unknown>>('SELECT * FROM inspection_jobs WHERE id = ?', [jobId]);
    return row ? this.mapRowToJob(row) : null;
  }

  public async getActiveJobForAudit(auditId: string, client?: IDatabaseClient): Promise<InspectionJob | null> {
    const db = client ?? getDatabaseAdapter();
    const row = await db.get<Record<string, unknown>>(
      `SELECT * FROM inspection_jobs
       WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running')
       LIMIT 1`,
      [auditId]
    );
    return row ? this.mapRowToJob(row) : null;
  }

  /**
   * Fetches an inspection job only if the caller owns both the job and its parent audit (or is admin).
   */
  public async getJobForTenant(jobId: string, scope: TenantScope): Promise<InspectionJob | null> {
    if (!scope.isAdmin && !scope.userId) {
      return null;
    }

    const db = getDatabaseAdapter();
    const row = scope.isAdmin
      ? await db.get<Record<string, unknown>>(
          `SELECT j.* FROM inspection_jobs j
           JOIN audits a ON j.audit_id = a.id
           WHERE j.id = ?`,
          [jobId]
        )
      : await db.get<Record<string, unknown>>(
          `SELECT j.* FROM inspection_jobs j
           JOIN audits a ON j.audit_id = a.id
           WHERE j.id = ? AND a.user_id = ? AND j.user_id = ?`,
          [jobId, scope.userId, scope.userId]
        );

    return row ? this.mapRowToJob(row) : null;
  }

  /**
   * Lists inspection jobs for an audit only if the caller owns both the audit and jobs (or is admin).
   */
  public async getJobsForAuditForTenant(auditId: string, scope: TenantScope): Promise<InspectionJob[]> {
    if (!scope.isAdmin && !scope.userId) {
      return [];
    }

    const db = getDatabaseAdapter();
    const rows = scope.isAdmin
      ? await db.all<Record<string, unknown>>(
          `SELECT j.* FROM inspection_jobs j
           JOIN audits a ON j.audit_id = a.id
           WHERE j.audit_id = ?
           ORDER BY j.created_at DESC`,
          [auditId]
        )
      : await db.all<Record<string, unknown>>(
          `SELECT j.* FROM inspection_jobs j
           JOIN audits a ON j.audit_id = a.id
           WHERE j.audit_id = ? AND a.user_id = ? AND j.user_id = ?
           ORDER BY j.created_at DESC`,
          [auditId, scope.userId, scope.userId]
        );

    return rows.map((r) => this.mapRowToJob(r));
  }

  private mapRowToJob(row: Record<string, unknown>): InspectionJob {
    return {
      id: row.id as string,
      audit_id: row.audit_id as string,
      user_id: (row.user_id as string) || null,
      status: row.status as InspectionJobStatus,
      worker_id: (row.worker_id as string) || null,
      retry_count: Number(row.retry_count || 0),
      max_retries: Number(row.max_retries ?? 2),
      timeout_seconds: Number(row.timeout_seconds ?? 300),
      claimed_at: toNullableIsoString(row.claimed_at),
      started_at: toNullableIsoString(row.started_at),
      completed_at: toNullableIsoString(row.completed_at),
      heartbeat_at: toNullableIsoString(row.heartbeat_at),
      error_message: (row.error_message as string) || null,
      created_at: toIsoString(row.created_at),
      updated_at: toIsoString(row.updated_at),
    };
  }
}

export const inspectionJobQueue = new InspectionJobQueue();
