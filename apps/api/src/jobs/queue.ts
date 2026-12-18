// ============================================================
// SentinelAudit — Database-Backed Scan Job Queue
// Provides reliable, atomic, zero-cost job dispatch and lifecycle tracking
// ============================================================

import crypto from 'node:crypto';
import type { ScanJob, ScanJobStatus, ExecutionEnvironment } from '@sentinelaudit/contracts';
import { getDatabaseAdapter, type IDatabaseClient } from '../db/index.js';
import { config } from '../config/index.js';
import type { TenantScope } from '../auth/middleware.js';
import { sanitizeJobErrorMessage } from './inspection-queue.js';
import { FindingNormalizer } from '../modules/scanners/normalizer.js';

export class DuplicateActiveScanError extends Error {
  public readonly code = 'DUPLICATE_ACTIVE_SCAN';
  public readonly auditId: string;
  public readonly existingJobId?: string;
  public readonly existingScanId?: string;

  constructor(auditId: string, existingJobId?: string, existingScanId?: string) {
    super(`DUPLICATE_ACTIVE_SCAN: An active security scan already exists for audit ${auditId}.`);
    this.name = 'DuplicateActiveScanError';
    this.auditId = auditId;
    this.existingJobId = existingJobId;
    this.existingScanId = existingScanId;
  }
}

export class ScanLeaseLostError extends Error {
  public readonly code = 'SCAN_LEASE_LOST';
  public readonly jobId: string;
  public readonly workerId: string;

  constructor(message: string, jobId = '', workerId = '') {
    super(message);
    this.name = 'ScanLeaseLostError';
    this.jobId = jobId;
    this.workerId = workerId;
  }
}

export class InvalidScanStateError extends Error {
  public readonly code = 'INVALID_SCAN_STATE';
  public readonly scanId: string;
  public readonly auditId: string;

  constructor(message: string, scanId = '', auditId = '') {
    super(message);
    this.name = 'InvalidScanStateError';
    this.scanId = scanId;
    this.auditId = auditId;
  }
}

const MAX_SCAN_ERROR_LENGTH = 1000;

/**
 * Sanitizes scan job failure messages before persistence: strips DB URLs/credentials,
 * Blob tokens, Bearer tokens, raw secrets, and host filesystem paths.
 */
export function sanitizeScanJobErrorMessage(raw: unknown): string {
  const rawStr = raw instanceof Error ? raw.message : String(raw || 'Scan job failed');
  let scrubbed = sanitizeJobErrorMessage(rawStr)
    .replace(/\bvercel_blob_rw_[A-Za-z0-9_-]+\b/gi, '[REDACTED_BLOB_TOKEN]')
    .replace(/\bblob_vercel_rw_[A-Za-z0-9_-]+\b/gi, '[REDACTED_BLOB_TOKEN]')
    .replace(/[A-Za-z]:\\[^\s"'`<>|;]+/g, '[REDACTED_PATH]')
    .replace(/\/(?:var|tmp|home|Users|root|srv|opt|etc)\/[^\s"'`<>|;]+/g, '[REDACTED_PATH]');

  scrubbed = FindingNormalizer.sanitizeErrorMessage(scrubbed, MAX_SCAN_ERROR_LENGTH) || 'Scan job failed';
  return scrubbed.length > MAX_SCAN_ERROR_LENGTH
    ? `${scrubbed.slice(0, MAX_SCAN_ERROR_LENGTH - 3)}...`
    : scrubbed;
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

export class ScanJobQueue {
  /**
   * Enqueues a new scan job in the database after locking the parent audit row,
   * verifying symmetric tenant ownership, validating that `scanId` belongs to `auditId`
   * and is in `queued` state, and rejecting duplicate active jobs.
   */
  public async enqueue(
    auditId: string,
    scanId: string,
    userId?: string | null,
    environment?: ExecutionEnvironment,
    client?: IDatabaseClient
  ): Promise<ScanJob> {
    if (!auditId || typeof auditId !== 'string') {
      throw new Error('ScanJobQueue.enqueue: auditId is required.');
    }
    if (!scanId || typeof scanId !== 'string') {
      throw new Error('ScanJobQueue.enqueue: scanId is required.');
    }

    const db = getDatabaseAdapter();
    const dbType = db.type;

    const runInClient = async (tx: IDatabaseClient): Promise<ScanJob> => {
      const lockAuditSql =
        dbType === 'postgres'
          ? 'SELECT user_id FROM audits WHERE id = ? FOR UPDATE'
          : 'SELECT user_id FROM audits WHERE id = ?';
      const audit = await tx.get<{ user_id: string | null }>(lockAuditSql, [auditId]);
      if (!audit) {
        throw new Error(`Audit not found: ${auditId}`);
      }

      // Symmetric fail-closed tenant ownership enforcement (matches InspectionJobQueue)
      const normalizedCallerUserId = userId ?? null;
      const normalizedAuditOwner = audit.user_id ?? null;
      if (normalizedCallerUserId !== normalizedAuditOwner) {
        throw new Error('FORBIDDEN: Job user_id does not match audit owner.');
      }

      const scanRow = await tx.get<{ id: string; audit_id: string; scan_status: string }>(
        'SELECT id, audit_id, scan_status FROM audit_scans WHERE id = ?',
        [scanId]
      );
      if (!scanRow) {
        throw new InvalidScanStateError(
          `INVALID_SCAN_STATE: Scan record ${scanId} not found for audit ${auditId}.`,
          scanId,
          auditId
        );
      }
      if (scanRow.audit_id !== auditId) {
        throw new InvalidScanStateError(
          `INVALID_SCAN_STATE: Scan record ${scanId} does not belong to audit ${auditId}.`,
          scanId,
          auditId
        );
      }
      if (scanRow.scan_status !== 'queued') {
        throw new InvalidScanStateError(
          `INVALID_SCAN_STATE: Cannot enqueue scan ${scanId} with status '${scanRow.scan_status}'; expected 'queued'.`,
          scanId,
          auditId
        );
      }

      const activeJob = await tx.get<{ id: string; scan_id: string }>(
        `SELECT id, scan_id FROM scan_jobs
         WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running')
         LIMIT 1`,
        [auditId]
      );
      if (activeJob) {
        throw new DuplicateActiveScanError(auditId, activeJob.id, activeJob.scan_id);
      }

      const effectiveUserId = normalizedAuditOwner;
      const jobId = crypto.randomUUID();
      const now = new Date().toISOString();
      const targetEnv = environment || (process.platform === 'win32' ? 'local_windows' : 'cloud_linux');
      const timeoutSec = Math.max(1, Math.ceil(config.scanners.defaultTimeoutMs / 1000) + 60); // 60s grace margin

      await tx.run(
        `INSERT INTO scan_jobs (
          id, audit_id, scan_id, user_id, status,
          worker_id, environment, retry_count, max_retries,
          timeout_seconds, claimed_at, started_at, completed_at,
          heartbeat_at, error_message, created_at, updated_at
        ) VALUES (
          ?, ?, ?, ?, 'queued',
          null, ?, 0, ?,
          ?, null, null, null,
          null, null, ?, ?
        )`,
        [jobId, auditId, scanId, effectiveUserId, targetEnv, config.jobs.maxRetries, timeoutSec, now, now]
      );

      const row = await tx.get<Record<string, unknown>>('SELECT * FROM scan_jobs WHERE id = ?', [jobId]);
      if (!row) {
        throw new Error(`Failed to enqueue scan job for scan ${scanId}`);
      }
      return this.mapRowToJob(row);
    };

    if (client) {
      return runInClient(client);
    }

    return db.transaction(runInClient);
  }

  /**
   * Atomically claims the next available queued job under the provided per-claim lease ID.
   * Uses FOR UPDATE SKIP LOCKED in PostgreSQL, or BEGIN IMMEDIATE transaction in SQLite.
   */
  public async claimNext(workerId: string, environment?: string): Promise<ScanJob | null> {
    if (!workerId || typeof workerId !== 'string' || !workerId.trim()) {
      throw new Error('ScanJobQueue.claimNext: workerId is required.');
    }

    const db = getDatabaseAdapter();

    return db.transaction(async (tx) => {
      const now = new Date().toISOString();

      let jobRow: Record<string, unknown> | null = null;

      if (db.type === 'postgres') {
        const query = environment
          ? `SELECT * FROM scan_jobs WHERE status = 'queued' AND (environment = $1 OR environment = 'cloud_linux') ORDER BY created_at ASC LIMIT 1 FOR UPDATE SKIP LOCKED`
          : `SELECT * FROM scan_jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1 FOR UPDATE SKIP LOCKED`;
        const params = environment ? [environment] : [];
        const res = await tx.query<Record<string, unknown>>(query, params);
        jobRow = res.rows[0] ?? null;
      } else {
        const query = environment
          ? `SELECT * FROM scan_jobs WHERE status = 'queued' AND (environment = ? OR environment = 'local_windows') ORDER BY created_at ASC LIMIT 1`
          : `SELECT * FROM scan_jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT 1`;
        const params = environment ? [environment] : [];
        jobRow = await tx.get<Record<string, unknown>>(query, params);
      }

      if (!jobRow) {
        return null;
      }

      const jobId = jobRow.id as string;

      const updateRes = await tx.run(
        `UPDATE scan_jobs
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

      const updatedRow = await tx.get<Record<string, unknown>>(
        'SELECT * FROM scan_jobs WHERE id = ?',
        [jobId]
      );

      return updatedRow ? this.mapRowToJob(updatedRow) : null;
    });
  }

  /**
   * Transitions a claimed job to `running` only while still owned by `workerId`.
   */
  public async startJob(jobId: string, workerId: string, client?: IDatabaseClient): Promise<void> {
    if (!jobId || !workerId) {
      throw new Error('ScanJobQueue.startJob: jobId and workerId are required.');
    }

    const db = client ?? getDatabaseAdapter();
    const now = new Date().toISOString();

    const res = await db.run(
      `UPDATE scan_jobs
       SET status = 'running',
           started_at = COALESCE(started_at, ?),
           heartbeat_at = ?,
           updated_at = ?
       WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
      [now, now, now, jobId, workerId]
    );

    if (res.changes === 0) {
      throw new ScanLeaseLostError(
        `Cannot start scan job ${jobId}: job is not claimed by worker ${workerId}.`,
        jobId,
        workerId
      );
    }
  }

  /**
   * Updates worker heartbeat timestamp only while the lease is still held by `workerId`.
   * Returns false if the lease was lost, timed out, or already completed.
   */
  public async heartbeat(jobId: string, workerId: string): Promise<boolean> {
    if (!jobId || !workerId) {
      throw new Error('ScanJobQueue.heartbeat: jobId and workerId are required.');
    }

    const db = getDatabaseAdapter();
    const now = new Date().toISOString();

    const res = await db.run(
      `UPDATE scan_jobs
       SET heartbeat_at = ?,
           updated_at = ?
       WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
      [now, now, jobId, workerId]
    );

    return res.changes > 0;
  }

  /**
   * Marks an active job completed conditionally on worker lease ownership.
   * Accepts an optional transaction-bound client so callers can fence final scan persistence.
   */
  public async markCompleted(jobId: string, workerId: string, client?: IDatabaseClient): Promise<void> {
    if (!jobId || !workerId) {
      throw new Error('ScanJobQueue.markCompleted: jobId and workerId are required.');
    }

    const db = client ?? getDatabaseAdapter();
    const now = new Date().toISOString();

    const res = await db.run(
      `UPDATE scan_jobs
       SET status = 'completed',
           completed_at = ?,
           updated_at = ?
       WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
      [now, now, jobId, workerId]
    );

    if (res.changes === 0) {
      throw new ScanLeaseLostError(
        `Cannot complete scan job ${jobId}: job is not claimed/running for worker ${workerId}.`,
        jobId,
        workerId
      );
    }
  }

  /**
   * Marks a worker-held job failed atomically and syncs the associated `audit_scans` row,
   * re-queuing if retry attempts remain or failing permanently when exhausted.
   */
  public async markFailed(
    jobId: string,
    workerId: string,
    errorMessage: string,
    allowRetry = true,
    client?: IDatabaseClient
  ): Promise<ScanJob> {
    if (!jobId || !workerId) {
      throw new Error('ScanJobQueue.markFailed: jobId and workerId are required.');
    }

    const sanitizedError = sanitizeScanJobErrorMessage(errorMessage);

    const runInTx = async (tx: IDatabaseClient): Promise<ScanJob> => {
      const current = await tx.get<Record<string, unknown>>(
        `SELECT * FROM scan_jobs
         WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
        [jobId, workerId]
      );
      if (!current) {
        throw new ScanLeaseLostError(
          `Cannot mark scan job ${jobId} failed: job is not claimed/running for worker ${workerId}.`,
          jobId,
          workerId
        );
      }

      const job = this.mapRowToJob(current);
      const now = new Date().toISOString();

      if (allowRetry && job.retry_count < job.max_retries) {
        const nextRetry = job.retry_count + 1;
        const retryMessage = sanitizeScanJobErrorMessage(
          `[Retry ${nextRetry}/${job.max_retries}] ${sanitizedError}`
        );
        const res = await tx.run(
          `UPDATE scan_jobs
           SET status = 'queued',
               retry_count = retry_count + 1,
               worker_id = null,
               claimed_at = null,
               started_at = null,
               heartbeat_at = null,
               error_message = ?,
               updated_at = ?
           WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
          [retryMessage, now, jobId, workerId]
        );
        if (res.changes === 0) {
          throw new ScanLeaseLostError(
            `Scan job ${jobId} state changed concurrently during retry update.`,
            jobId,
            workerId
          );
        }

        if (job.scan_id) {
          await tx.run(
            `UPDATE audit_scans
             SET scan_status = 'queued',
                 error_message = ?
             WHERE id = ? AND scan_status IN ('queued', 'scanning')`,
            [retryMessage, job.scan_id]
          );
        }
      } else {
        const res = await tx.run(
          `UPDATE scan_jobs
           SET status = 'failed',
               error_message = ?,
               completed_at = ?,
               updated_at = ?
           WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`,
          [sanitizedError, now, now, jobId, workerId]
        );
        if (res.changes === 0) {
          throw new ScanLeaseLostError(
            `Scan job ${jobId} state changed concurrently during failure update.`,
            jobId,
            workerId
          );
        }

        if (job.scan_id) {
          await tx.run(
            `UPDATE audit_scans
             SET scan_status = 'failed',
                 error_message = ?,
                 completed_at = COALESCE(completed_at, ?)
             WHERE id = ? AND audit_id = ? AND scan_status IN ('queued', 'scanning')`,
            [sanitizedError, now, job.scan_id, job.audit_id]
          );
        }

        const otherActive = await tx.get<{ id: string }>(
          `SELECT id FROM scan_jobs WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running') LIMIT 1`,
          [job.audit_id]
        );
        const otherActiveScan = await tx.get<{ id: string }>(
          `SELECT id FROM audit_scans WHERE audit_id = ? AND scan_status IN ('queued', 'scanning') LIMIT 1`,
          [job.audit_id]
        );
        if (!otherActive && !otherActiveScan) {
          await tx.run(
            `UPDATE audits SET status = 'failed', updated_at = ? WHERE id = ? AND status IN ('created', 'scanning')`,
            [now, job.audit_id]
          );
        }
      }

      const updated = await tx.get<Record<string, unknown>>('SELECT * FROM scan_jobs WHERE id = ?', [jobId]);
      if (!updated) {
        throw new Error(`Scan job ${jobId} missing after update.`);
      }
      return this.mapRowToJob(updated);
    };

    if (client) {
      return runInTx(client);
    }

    const db = getDatabaseAdapter();
    return db.transaction(runInTx);
  }

  /**
   * Atomically reaps stale, disconnected, or timed-out worker jobs and keeps
   * `audit_scans` synchronized without duplicating rows.
   */
  public async reapStaleJobs(staleSeconds?: number): Promise<number> {
    const thresholdSec = staleSeconds ?? config.jobs.claimTimeoutSeconds;
    if (!Number.isFinite(thresholdSec) || thresholdSec <= 0) {
      throw new Error('ScanJobQueue.reapStaleJobs: staleSeconds must be a positive number.');
    }

    const db = getDatabaseAdapter();
    const thresholdDate = new Date(Date.now() - thresholdSec * 1000).toISOString();

    return db.transaction(async (tx) => {
      const staleSql =
        db.type === 'postgres'
          ? `SELECT * FROM scan_jobs
             WHERE status IN ('claimed', 'running')
               AND (
                 (heartbeat_at IS NOT NULL AND heartbeat_at < ?)
                 OR
                 (heartbeat_at IS NULL AND claimed_at < ?)
               )
             FOR UPDATE SKIP LOCKED`
          : `SELECT * FROM scan_jobs
             WHERE status IN ('claimed', 'running')
               AND (
                 (heartbeat_at IS NOT NULL AND heartbeat_at < ?)
                 OR
                 (heartbeat_at IS NULL AND claimed_at < ?)
               )`;

      const staleRows = await tx.all<Record<string, unknown>>(staleSql, [thresholdDate, thresholdDate]);
      let reapedCount = 0;
      const now = new Date().toISOString();

      for (const row of staleRows) {
        const job = this.mapRowToJob(row);

        if (job.retry_count < job.max_retries) {
          const nextRetry = job.retry_count + 1;
          const retryErr = `[Retry ${nextRetry}/${job.max_retries}] JOB_TIMED_OUT: Worker stopped reporting heartbeat.`;
          const res = job.worker_id
            ? await tx.run(
                `UPDATE scan_jobs
                 SET status = 'queued',
                     retry_count = retry_count + 1,
                     worker_id = null,
                     claimed_at = null,
                     started_at = null,
                     heartbeat_at = null,
                     error_message = ?,
                     updated_at = ?
                 WHERE id = ? AND status IN ('claimed', 'running') AND worker_id = ?`,
                [retryErr, now, job.id, job.worker_id]
              )
            : await tx.run(
                `UPDATE scan_jobs
                 SET status = 'queued',
                     retry_count = retry_count + 1,
                     worker_id = null,
                     claimed_at = null,
                     started_at = null,
                     heartbeat_at = null,
                     error_message = ?,
                     updated_at = ?
                 WHERE id = ? AND status IN ('claimed', 'running') AND worker_id IS NULL`,
                [retryErr, now, job.id]
              );

          if (res.changes > 0) {
            if (job.scan_id) {
              await tx.run(
                `UPDATE audit_scans
                 SET scan_status = 'queued',
                     error_message = ?
                 WHERE id = ? AND scan_status IN ('queued', 'scanning')`,
                [retryErr, job.scan_id]
              );
            }
            reapedCount++;
          }
        } else {
          const timeoutErr = 'JOB_TIMED_OUT: Maximum retry attempts exhausted after stale heartbeat.';
          const res = job.worker_id
            ? await tx.run(
                `UPDATE scan_jobs
                 SET status = 'timed_out',
                     error_message = ?,
                     completed_at = ?,
                     updated_at = ?
                 WHERE id = ? AND status IN ('claimed', 'running') AND worker_id = ?`,
                [timeoutErr, now, now, job.id, job.worker_id]
              )
            : await tx.run(
                `UPDATE scan_jobs
                 SET status = 'timed_out',
                     error_message = ?,
                     completed_at = ?,
                     updated_at = ?
                 WHERE id = ? AND status IN ('claimed', 'running') AND worker_id IS NULL`,
                [timeoutErr, now, now, job.id]
              );

          if (res.changes > 0) {
            if (job.scan_id) {
              await tx.run(
                `UPDATE audit_scans
                 SET scan_status = 'failed',
                     error_message = ?,
                     completed_at = COALESCE(completed_at, ?)
                 WHERE id = ? AND audit_id = ? AND scan_status IN ('queued', 'scanning')`,
                [timeoutErr, now, job.scan_id, job.audit_id]
              );
            }
            const otherActive = await tx.get<{ id: string }>(
              `SELECT id FROM scan_jobs WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running') LIMIT 1`,
              [job.audit_id]
            );
            const otherActiveScan = await tx.get<{ id: string }>(
              `SELECT id FROM audit_scans WHERE audit_id = ? AND scan_status IN ('queued', 'scanning') LIMIT 1`,
              [job.audit_id]
            );
            if (!otherActive && !otherActiveScan) {
              await tx.run(
                `UPDATE audits SET status = 'failed', updated_at = ? WHERE id = ? AND status IN ('created', 'scanning')`,
                [now, job.audit_id]
              );
            }
            reapedCount++;
          }
        }
      }

      return reapedCount;
    });
  }

  public async getJobById(jobId: string, client?: IDatabaseClient): Promise<ScanJob | null> {
    const db = client ?? getDatabaseAdapter();
    const row = await db.get<Record<string, unknown>>('SELECT * FROM scan_jobs WHERE id = ?', [jobId]);
    return row ? this.mapRowToJob(row) : null;
  }

  public async getJobByScanId(scanId: string, client?: IDatabaseClient): Promise<ScanJob | null> {
    const db = client ?? getDatabaseAdapter();
    const row = await db.get<Record<string, unknown>>('SELECT * FROM scan_jobs WHERE scan_id = ?', [scanId]);
    return row ? this.mapRowToJob(row) : null;
  }

  public async getActiveJobForAudit(auditId: string, client?: IDatabaseClient): Promise<ScanJob | null> {
    const db = client ?? getDatabaseAdapter();
    const row = await db.get<Record<string, unknown>>(
      `SELECT * FROM scan_jobs
       WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running')
       LIMIT 1`,
      [auditId]
    );
    return row ? this.mapRowToJob(row) : null;
  }

  public async getActiveJobsForAudit(auditId: string): Promise<ScanJob[]> {
    const db = getDatabaseAdapter();
    const rows = await db.all<Record<string, unknown>>(
      `SELECT * FROM scan_jobs WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running')`,
      [auditId]
    );
    return rows.map((r) => this.mapRowToJob(r));
  }

  /**
   * Fetches a scan job only if the caller owns both the job and its parent audit (or is admin).
   */
  public async getJobForTenant(jobId: string, scope: TenantScope): Promise<ScanJob | null> {
    if (!scope.isAdmin && !scope.userId) {
      return null;
    }

    const db = getDatabaseAdapter();
    const row = scope.isAdmin
      ? await db.get<Record<string, unknown>>(
          `SELECT j.* FROM scan_jobs j
           JOIN audits a ON j.audit_id = a.id
           WHERE j.id = ?`,
          [jobId]
        )
      : await db.get<Record<string, unknown>>(
          `SELECT j.* FROM scan_jobs j
           JOIN audits a ON j.audit_id = a.id
           WHERE j.id = ? AND a.user_id = ? AND j.user_id = ?`,
          [jobId, scope.userId, scope.userId]
        );

    return row ? this.mapRowToJob(row) : null;
  }

  /**
   * Lists jobs for an audit only if the caller owns the audit and jobs (or is admin).
   */
  public async getJobsForAuditForTenant(auditId: string, scope: TenantScope): Promise<ScanJob[]> {
    if (!scope.isAdmin && !scope.userId) {
      return [];
    }

    const db = getDatabaseAdapter();
    const rows = scope.isAdmin
      ? await db.all<Record<string, unknown>>(
          `SELECT j.* FROM scan_jobs j
           JOIN audits a ON j.audit_id = a.id
           WHERE j.audit_id = ?
           ORDER BY j.created_at DESC`,
          [auditId]
        )
      : await db.all<Record<string, unknown>>(
          `SELECT j.* FROM scan_jobs j
           JOIN audits a ON j.audit_id = a.id
           WHERE j.audit_id = ? AND a.user_id = ? AND j.user_id = ?
           ORDER BY j.created_at DESC`,
          [auditId, scope.userId, scope.userId]
        );

    return rows.map((r) => this.mapRowToJob(r));
  }

  /**
   * Cancels a queued or claimed job only after verifying tenant ownership.
   * Synchronizes the associated `audit_scans` row and releases `audits.status = 'scanning'`
   * to `'failed'` only when no other active job or scan owns the audit (preserving completed audits).
   */
  public async cancelJobForTenant(jobId: string, scope: TenantScope): Promise<boolean> {
    if (!scope.isAdmin && !scope.userId) {
      return false;
    }

    const db = getDatabaseAdapter();
    const now = new Date().toISOString();

    return db.transaction(async (tx) => {
      const jobRow = scope.isAdmin
        ? await tx.get<Record<string, unknown>>(
            `SELECT j.* FROM scan_jobs j
             JOIN audits a ON j.audit_id = a.id
             WHERE j.id = ?`,
            [jobId]
          )
        : await tx.get<Record<string, unknown>>(
            `SELECT j.* FROM scan_jobs j
             JOIN audits a ON j.audit_id = a.id
             WHERE j.id = ? AND a.user_id = ? AND j.user_id = ?`,
            [jobId, scope.userId, scope.userId]
          );

      if (!jobRow) {
        return false;
      }

      const job = this.mapRowToJob(jobRow);

      // Lock parent audit row on Postgres to serialize against new enqueues/completions
      const lockAuditSql =
        db.type === 'postgres'
          ? 'SELECT id, status FROM audits WHERE id = ? FOR UPDATE'
          : 'SELECT id, status FROM audits WHERE id = ?';
      const auditRow = await tx.get<{ id: string; status: string }>(lockAuditSql, [job.audit_id]);
      if (!auditRow) {
        return false;
      }

      const res = await tx.run(
        `UPDATE scan_jobs
         SET status = 'cancelled',
             completed_at = ?,
             updated_at = ?
         WHERE id = ? AND status IN ('queued', 'claimed')`,
        [now, now, jobId]
      );
      if (res.changes === 0) {
        return false;
      }

      if (job.scan_id) {
        await tx.run(
          `UPDATE audit_scans
           SET scan_status = 'failed',
               error_message = 'Scan job cancelled by user.',
               completed_at = COALESCE(completed_at, ?)
           WHERE id = ? AND audit_id = ? AND scan_status IN ('queued', 'scanning')`,
          [now, job.scan_id, job.audit_id]
        );
      }

      const remainingActiveJob = await tx.get<{ id: string }>(
        `SELECT id FROM scan_jobs
         WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running')
         LIMIT 1`,
        [job.audit_id]
      );
      const remainingActiveScan = await tx.get<{ id: string }>(
        `SELECT id FROM audit_scans
         WHERE audit_id = ? AND scan_status IN ('queued', 'scanning')
         LIMIT 1`,
        [job.audit_id]
      );

      if (!remainingActiveJob && !remainingActiveScan && (auditRow.status === 'scanning' || auditRow.status === 'created')) {
        await tx.run(
          `UPDATE audits
           SET status = 'failed',
               updated_at = ?
           WHERE id = ? AND status IN ('created', 'scanning')`,
          [now, job.audit_id]
        );
      }

      return true;
    });
  }

  private mapRowToJob(row: Record<string, unknown>): ScanJob {
    return {
      id: row.id as string,
      audit_id: row.audit_id as string,
      scan_id: row.scan_id as string,
      user_id: (row.user_id as string) || null,
      status: row.status as ScanJobStatus,
      worker_id: (row.worker_id as string) || null,
      environment: (row.environment as ExecutionEnvironment) || 'cloud_linux',
      retry_count: Number(row.retry_count ?? 0),
      max_retries: row.max_retries != null ? Number(row.max_retries) : 2,
      timeout_seconds: row.timeout_seconds != null ? Number(row.timeout_seconds) : 300,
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

export const scanJobQueue = new ScanJobQueue();
