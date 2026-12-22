// ============================================================
// SentinelAudit — Standalone Worker Daemon
// Polls durable inspection_jobs and scan_jobs queues with fair
// alternating scheduling, heartbeats, ownership verification,
// and lease fencing.
// ============================================================

import crypto from 'node:crypto';
import process from 'node:process';
import { ensureDatabaseReady, closeDb, getDatabaseAdapter } from './db/index.js';
import { sanitizeMigrationErrorMessage } from './db/postgres-migrations.js';
import { InvalidScanStateError, scanJobQueue, ScanLeaseLostError } from './jobs/queue.js';
import {
  inspectionJobQueue,
  sanitizeJobErrorMessage,
  type InspectionJob,
} from './jobs/inspection-queue.js';

type ScanJob = NonNullable<Awaited<ReturnType<typeof scanJobQueue.claimNext>>>;
import {
  scanOrchestrator,
  ScanTimeoutError,
  type QueuedScanExecutionOptions,
  type QueuedScanExecutionResult,
} from './modules/scanners/orchestrator.js';
import {
  ArchiveRetrievalError,
  InspectionJobTimeoutError,
  InspectionLeaseLostError,
  InspectionShutdownError,
  InspectionSupersededError,
  runInspectionForWorker,
  type WorkerInspectionOptions,
} from './services/inspection.js';
import { ScanWorkspaceError } from './services/scan-workspace.js';
import {
  runWorkspaceRetentionCleanup,
  type WorkspaceRetentionCleanupOptions,
  type WorkspaceRetentionCleanupResult,
} from './services/workspace-retention.js';
import { getStorage, type IStorageAdapter } from './storage/index.js';
import { reapExpiredUploadIntents } from './services/upload-intent.js';
import {
  config,
  MIN_STALE_JOB_REAP_INTERVAL_MS,
  MIN_WORKSPACE_RETENTION_INTERVAL_MS,
} from './config/index.js';
import type { AuditScan, ProjectInspection } from '@sentinelaudit/contracts';

const MAX_NODE_TIMEOUT_MS = 2_147_483_647;
/** Default decoupled upload-intent cleanup reconciliation cadence (60s, independent of 3s job polling). */
export const DEFAULT_UPLOAD_CLEANUP_INTERVAL_MS = 60_000;
/** Default decoupled stale-job reaper cadence across inspection_jobs and scan_jobs (60s). */
export const DEFAULT_STALE_JOB_REAP_INTERVAL_MS = 60_000;
/** Default decoupled workspace retention & orphaned scan-run cleanup cadence (1h). */
export const DEFAULT_WORKSPACE_RETENTION_INTERVAL_MS = 3_600_000;

/**
 * Generates an unpredictable per-claim lease identifier (within VARCHAR(128))
 * so a worker process reclaiming a reaped job cannot collide with its own stale attempt.
 */
export function createPerClaimLeaseId(baseWorkerId: string): string {
  const safeBase = baseWorkerId.replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 72) || 'worker';
  return `${safeBase}:${crypto.randomUUID()}`;
}

export class ScanShutdownError extends Error {
  public readonly code = 'WORKER_SHUTDOWN';

  constructor(message = 'WORKER_SHUTDOWN: Worker process terminated by host.') {
    super(message);
    this.name = 'ScanShutdownError';
  }
}

export type WorkerQueuePreference = 'inspection' | 'scan';

export interface WorkerRuntimeOptions {
  workerId?: string;
  pollIntervalMs?: number;
  heartbeatIntervalMs?: number;
  uploadCleanupIntervalMs?: number;
  staleJobReapIntervalMs?: number;
  workspaceRetentionIntervalMs?: number;
  maxArchiveBytes?: number;
  storage?: IStorageAdapter;
  inspectionQueue?: typeof inspectionJobQueue;
  scanQueue?: typeof scanJobQueue;
  nowFn?: () => number;
  runWorkspaceRetentionFn?: (
    options?: WorkspaceRetentionCleanupOptions
  ) => Promise<WorkspaceRetentionCleanupResult>;
  runInspectionFn?: (auditId: string, options: WorkerInspectionOptions) => Promise<ProjectInspection>;
  executeQueuedScanFn?: (
    scanId: string,
    auditId: string,
    options: QueuedScanExecutionOptions
  ) => Promise<QueuedScanExecutionResult | AuditScan>;
  runScanFn?: (auditId: string) => Promise<AuditScan>;
}

export interface WorkerIterationResult {
  executed: 'inspection' | 'scan' | null;
  outcome?: 'completed' | 'failed' | 'lease_lost';
  jobId?: string;
}

export interface WorkerRuntime {
  readonly workerId: string;
  runOnce: () => Promise<WorkerIterationResult>;
  reapAllStaleJobs: (options?: { throwOnError?: boolean }) => Promise<void>;
  requestShutdown: () => Promise<void>;
  isShuttingDown: () => boolean;
}

/**
 * Computes a heartbeat interval safely shorter than the stale-job claim timeout.
 */
export function resolveWorkerHeartbeatIntervalMs(
  claimTimeoutSeconds: number = config.jobs.claimTimeoutSeconds
): number {
  const safeTimeoutMs = Math.max(1000, (claimTimeoutSeconds || 300) * 1000);
  return Math.max(250, Math.min(5000, Math.floor(safeTimeoutMs / 3)));
}

function sleepWithAbort(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      resolve();
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Processes a claimed inspection job: verifies ownership, starts job, maintains
 * non-overlapping heartbeats, runs leased inspection execution, and marks outcome.
 */
export async function processInspectionJob(
  job: InspectionJob,
  deps: {
    workerId: string;
    heartbeatIntervalMs: number;
    maxArchiveBytes?: number;
    storage?: IStorageAdapter;
    inspectionQueue: typeof inspectionJobQueue;
    runInspectionFn: (auditId: string, options: WorkerInspectionOptions) => Promise<ProjectInspection>;
    isShuttingDown: () => boolean;
    onActiveAbortController?: (controller: AbortController | null) => void;
  }
): Promise<'completed' | 'failed' | 'lease_lost'> {
  const { workerId: leaseId, inspectionQueue, runInspectionFn } = deps;

  // 1. Validate job maximum execution timeout upfront (fail closed if corrupt)
  const timeoutSeconds = Number(job.timeout_seconds);
  const timeoutMs = Number.isFinite(timeoutSeconds) ? Math.floor(timeoutSeconds * 1000) : NaN;
  if (!Number.isFinite(timeoutSeconds) || timeoutSeconds <= 0 || timeoutMs < 1 || timeoutMs > MAX_NODE_TIMEOUT_MS) {
    try {
      await inspectionQueue.markFailed(
        job.id,
        leaseId,
        'INVALID_JOB_TIMEOUT: Inspection job timeout_seconds must be a finite positive duration.',
        false
      );
    } catch (markErr) {
      const msg = sanitizeJobErrorMessage(markErr);
      console.error(`[SentinelAudit Worker] Failed to reject invalid-timeout job ${job.id}:`, msg);
    }
    return 'failed';
  }

  // 2. Verify parent audit exists and job user ownership matches audit owner
  const db = getDatabaseAdapter();
  const auditRow = await db.get<{ id: string; user_id: string | null }>(
    'SELECT id, user_id FROM audits WHERE id = ?',
    [job.audit_id]
  );

  if (
    !auditRow ||
    typeof auditRow.user_id !== 'string' ||
    auditRow.user_id.length === 0 ||
    typeof job.user_id !== 'string' ||
    job.user_id.length === 0 ||
    auditRow.user_id !== job.user_id
  ) {
    try {
      await inspectionQueue.markFailed(
        job.id,
        leaseId,
        'TENANT_OWNERSHIP_MISMATCH: Job ownership is missing or does not match audit owner.',
        false
      );
    } catch (markErr) {
      const msg = sanitizeJobErrorMessage(markErr);
      console.error(`[SentinelAudit Worker] Failed to reject mismatched inspection job ${job.id}:`, msg);
    }
    return 'failed';
  }

  // 3. Transition job from 'claimed' to 'running' only if still owned by this exact per-claim lease
  try {
    await inspectionQueue.startJob(job.id, leaseId);
  } catch (startErr) {
    const msg = sanitizeJobErrorMessage(startErr);
    console.warn(`[SentinelAudit Worker] Could not start inspection job ${job.id}: ${msg}`);
    return 'lease_lost';
  }

  const abortController = new AbortController();
  deps.onActiveAbortController?.(abortController);

  let leaseLost = false;
  let timedOut = false;
  let heartbeatStopped = false;
  let heartbeatTimer: NodeJS.Timeout | null = null;
  let executionTimeoutTimer: NodeJS.Timeout | null = null;
  let inFlightHeartbeat: Promise<void> | null = null;

  const stopTimersSync = () => {
    heartbeatStopped = true;
    if (heartbeatTimer) {
      clearTimeout(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (executionTimeoutTimer) {
      clearTimeout(executionTimeoutTimer);
      executionTimeoutTimer = null;
    }
  };

  const markLeaseLost = (reason: string) => {
    if (!leaseLost && !timedOut) {
      leaseLost = true;
      stopTimersSync();
      if (!abortController.signal.aborted) {
        abortController.abort(new InspectionLeaseLostError(reason));
      }
    }
  };

  // Enforce hard maximum execution duration independent of heartbeat activity
  executionTimeoutTimer = setTimeout(() => {
    executionTimeoutTimer = null;
    if (leaseLost || deps.isShuttingDown()) {
      return;
    }
    timedOut = true;
    heartbeatStopped = true;
    if (heartbeatTimer) {
      clearTimeout(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (!abortController.signal.aborted) {
      abortController.abort(
        new InspectionJobTimeoutError(
          `JOB_EXECUTION_TIMEOUT: Inspection job ${job.id} exceeded maximum execution timeout of ${timeoutSeconds}s.`
        )
      );
    }
  }, timeoutMs);

  const scheduleNextHeartbeat = () => {
    if (heartbeatStopped || leaseLost || timedOut) return;
    heartbeatTimer = setTimeout(() => {
      heartbeatTimer = null;
      if (heartbeatStopped || leaseLost || timedOut) return;

      inFlightHeartbeat = (async () => {
        try {
          const alive = await inspectionQueue.heartbeat(job.id, leaseId);
          if (!alive) {
            markLeaseLost(`Inspection job ${job.id} heartbeat rejected: lease ${leaseId} no longer active.`);
          }
        } catch (hbErr) {
          const msg = sanitizeJobErrorMessage(hbErr);
          markLeaseLost(`Inspection job ${job.id} heartbeat error: ${msg}`);
        } finally {
          inFlightHeartbeat = null;
          if (!heartbeatStopped && !leaseLost && !timedOut) {
            scheduleNextHeartbeat();
          }
        }
      })();
    }, deps.heartbeatIntervalMs);
  };

  scheduleNextHeartbeat();

  const stopHeartbeatLoop = async () => {
    stopTimersSync();
    const pendingHb = inFlightHeartbeat as Promise<void> | null;
    if (pendingHb) {
      await pendingHb.catch(() => {});
    }
  };

  try {
    await runInspectionFn(job.audit_id, {
      lease: {
        jobId: job.id,
        workerId: leaseId,
        signal: abortController.signal,
      },
      storage: deps.storage,
      maxArchiveBytes: deps.maxArchiveBytes,
    });

    if (timedOut || abortController.signal.reason instanceof InspectionJobTimeoutError) {
      throw abortController.signal.reason instanceof InspectionJobTimeoutError
        ? abortController.signal.reason
        : new InspectionJobTimeoutError(
            `JOB_EXECUTION_TIMEOUT: Inspection job ${job.id} exceeded maximum execution timeout.`
          );
    }

    if (deps.isShuttingDown() || abortController.signal.reason instanceof InspectionShutdownError) {
      throw new InspectionShutdownError();
    }

    if (leaseLost || abortController.signal.aborted) {
      return 'lease_lost';
    }

    try {
      await inspectionQueue.markCompleted(job.id, leaseId);
    } catch (completeErr) {
      // runInspectionForWorker() commits inspection_jobs.status = 'completed' atomically inside its final transaction.
      const persisted = await inspectionQueue.getJobById(job.id).catch(() => null);
      if (persisted && persisted.status === 'completed' && persisted.worker_id === leaseId) {
        console.log(`[SentinelAudit Worker] Inspection job ${job.id} completed successfully.`);
        return 'completed';
      }
      const msg = sanitizeJobErrorMessage(completeErr);
      console.warn(`[SentinelAudit Worker] Failed to complete inspection job ${job.id} (lease lost): ${msg}`);
      return 'lease_lost';
    }

    console.log(`[SentinelAudit Worker] Inspection job ${job.id} completed successfully.`);
    return 'completed';
  } catch (err: unknown) {
    const signalReason = abortController.signal.reason;

    if (
      timedOut ||
      err instanceof InspectionJobTimeoutError ||
      signalReason instanceof InspectionJobTimeoutError
    ) {
      const timeoutErr =
        err instanceof InspectionJobTimeoutError
          ? err
          : signalReason instanceof InspectionJobTimeoutError
            ? signalReason
            : new InspectionJobTimeoutError(
                `JOB_EXECUTION_TIMEOUT: Inspection job ${job.id} exceeded maximum execution timeout.`
              );
      console.error(`[SentinelAudit Worker] Inspection job ${job.id} timed out:`, timeoutErr.message);

      try {
        await inspectionQueue.markFailed(job.id, leaseId, timeoutErr.message, true);
      } catch (markErr) {
        const markMsg = sanitizeJobErrorMessage(markErr);
        console.warn(
          `[SentinelAudit Worker] Could not mark timed-out inspection job ${job.id} failed (lease lost or DB unavailable):`,
          markMsg
        );
      }
      return 'failed';
    }

    if (
      deps.isShuttingDown() &&
      !leaseLost &&
      !(err instanceof InspectionLeaseLostError)
    ) {
      try {
        await inspectionQueue.markFailed(
          job.id,
          leaseId,
          'WORKER_SHUTDOWN: Worker process terminated by host.',
          true
        );
      } catch (markErr) {
        const markMsg = sanitizeJobErrorMessage(markErr);
        console.warn(
          `[SentinelAudit Worker] Could not release inspection job ${job.id} on shutdown (recoverable via reaper):`,
          markMsg
        );
      }
      return 'failed';
    }

    if (err instanceof InspectionSupersededError) {
      console.warn(
        `[SentinelAudit Worker] Inspection job ${job.id} superseded by newer run; marking non-retryably failed.`
      );
      try {
        await inspectionQueue.markFailed(
          job.id,
          leaseId,
          'SUPERSEDED_BY_NEWER_RUN: Inspection run superseded by a newer execution.',
          false
        );
      } catch (markErr) {
        const markMsg = sanitizeJobErrorMessage(markErr);
        console.warn(
          `[SentinelAudit Worker] Could not mark superseded inspection job ${job.id} failed (lease lost):`,
          markMsg
        );
      }
      return 'failed';
    }

    if (leaseLost || err instanceof InspectionLeaseLostError || signalReason instanceof InspectionLeaseLostError) {
      console.warn(`[SentinelAudit Worker] Lost ownership of inspection job ${job.id}; skipping status update.`);
      return 'lease_lost';
    }

    const errorMsg = err instanceof Error ? err.message : String(err);
    console.error(`[SentinelAudit Worker] Inspection job ${job.id} failed:`, sanitizeJobErrorMessage(errorMsg));

    try {
      await inspectionQueue.markFailed(job.id, leaseId, errorMsg, true);
    } catch (markErr) {
      // Do not report false success; stale-job reaper will recover if DB write failed
      const markMsg = sanitizeJobErrorMessage(markErr);
      console.error(
        `[SentinelAudit Worker] Could not mark inspection job ${job.id} failed (recoverable via reaper):`,
        markMsg
      );
    }
    return 'failed';
  } finally {
    await stopHeartbeatLoop();
    deps.onActiveAbortController?.(null);
  }
}

/**
 * Processes a claimed scan job using its per-claim lease, heartbeats, hard execution timeout,
 * and authoritative `scan_id` lifecycle.
 */
export async function processScanJob(
  job: ScanJob,
  deps: {
    workerId: string;
    heartbeatIntervalMs: number;
    maxArchiveBytes?: number;
    storage?: IStorageAdapter;
    scanQueue: typeof scanJobQueue;
    executeQueuedScanFn?: (
      scanId: string,
      auditId: string,
      options: QueuedScanExecutionOptions
    ) => Promise<QueuedScanExecutionResult | AuditScan>;
    runScanFn?: (auditId: string) => Promise<AuditScan>;
    isShuttingDown: () => boolean;
    shutdownSignal?: AbortSignal;
    onActiveAbortController?: (controller: AbortController | null) => void;
  }
): Promise<'completed' | 'failed' | 'lease_lost'> {
  const { workerId: leaseId, scanQueue } = deps;
  if (!leaseId || typeof leaseId !== 'string' || !leaseId.trim()) {
    throw new Error('processScanJob: lease workerId is required.');
  }

  // 1. Ensure job holds an authoritative scan_id
  if (!job.scan_id || typeof job.scan_id !== 'string' || !job.scan_id.trim()) {
    try {
      await scanQueue.markFailed(
        job.id,
        leaseId,
        'INVALID_SCAN_JOB: Authoritative scan_id is missing.',
        false
      );
    } catch (markErr) {
      if (markErr instanceof ScanLeaseLostError) {
        return 'lease_lost';
      }
      const msg = sanitizeJobErrorMessage(markErr);
      console.error(`[SentinelAudit Worker] Failed to reject invalid scan job ${job.id}:`, msg);
    }
    return 'failed';
  }

  // 2. Fail closed if worker is already shutting down before claim execution
  if (deps.isShuttingDown() || deps.shutdownSignal?.aborted) {
    try {
      await scanQueue.markFailed(
        job.id,
        leaseId,
        'WORKER_SHUTDOWN: Worker process terminated by host.',
        true
      );
    } catch (markErr) {
      if (markErr instanceof ScanLeaseLostError) {
        return 'lease_lost';
      }
      const msg = sanitizeJobErrorMessage(markErr);
      console.warn(`[SentinelAudit Worker] Could not release scan job ${job.id} before start:`, msg);
    }
    return 'failed';
  }

  // 3. Verify parent audit exists and tenant ownership matches
  const db = getDatabaseAdapter();
  const auditRow = await db.get<{ id: string; user_id: string | null }>(
    'SELECT id, user_id FROM audits WHERE id = ?',
    [job.audit_id]
  );

  if (!auditRow || (auditRow.user_id ?? null) !== (job.user_id ?? null)) {
    try {
      await scanQueue.markFailed(
        job.id,
        leaseId,
        'TENANT_OWNERSHIP_MISMATCH: Job ownership does not match audit owner.',
        false
      );
    } catch (markErr) {
      if (markErr instanceof ScanLeaseLostError) {
        return 'lease_lost';
      }
      const msg = sanitizeJobErrorMessage(markErr);
      console.error(`[SentinelAudit Worker] Failed to reject mismatched scan job ${job.id}:`, msg);
    }
    return 'failed';
  }

  // 4. Transition claimed -> running under exact lease ownership
  try {
    await scanQueue.startJob(job.id, leaseId);
  } catch (startErr) {
    const msg = sanitizeJobErrorMessage(startErr);
    console.warn(`[SentinelAudit Worker] Could not start scan job ${job.id}: ${msg}`);
    return 'lease_lost';
  }

  const abortController = new AbortController();
  deps.onActiveAbortController?.(abortController);

  const onExternalShutdown = () => {
    if (!abortController.signal.aborted) {
      abortController.abort(new ScanShutdownError());
    }
  };
  if (deps.shutdownSignal) {
    if (deps.shutdownSignal.aborted) {
      onExternalShutdown();
    } else {
      deps.shutdownSignal.addEventListener('abort', onExternalShutdown, { once: true });
    }
  }

  let leaseLost = false;
  let timedOut = false;
  let heartbeatStopped = false;
  let heartbeatTimer: NodeJS.Timeout | null = null;
  let executionTimeoutTimer: NodeJS.Timeout | null = null;
  let inFlightHeartbeat: Promise<void> | null = null;

  const stopTimersSync = () => {
    heartbeatStopped = true;
    if (heartbeatTimer) {
      clearTimeout(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (executionTimeoutTimer) {
      clearTimeout(executionTimeoutTimer);
      executionTimeoutTimer = null;
    }
  };

  const markLeaseLost = (reason: string) => {
    if (!leaseLost && !timedOut) {
      leaseLost = true;
      stopTimersSync();
      if (!abortController.signal.aborted) {
        abortController.abort(new ScanLeaseLostError(reason, job.id, leaseId));
      }
    }
  };

  const timeoutSeconds = Math.max(1, job.timeout_seconds || config.jobs.claimTimeoutSeconds || 300);
  const timeoutMs = Math.min(timeoutSeconds * 1000, MAX_NODE_TIMEOUT_MS);

  executionTimeoutTimer = setTimeout(() => {
    executionTimeoutTimer = null;
    if (leaseLost || deps.isShuttingDown()) {
      return;
    }
    timedOut = true;
    stopTimersSync();
    if (!abortController.signal.aborted) {
      abortController.abort(
        new ScanTimeoutError(
          `JOB_EXECUTION_TIMEOUT: Scan job ${job.id} exceeded maximum execution timeout of ${timeoutSeconds}s.`
        )
      );
    }
  }, timeoutMs);

  const scheduleNextHeartbeat = () => {
    if (heartbeatStopped || leaseLost || timedOut) return;
    heartbeatTimer = setTimeout(() => {
      heartbeatTimer = null;
      if (heartbeatStopped || leaseLost || timedOut) return;

      inFlightHeartbeat = (async () => {
        try {
          const alive = await scanQueue.heartbeat(job.id, leaseId);
          if (!alive) {
            markLeaseLost(`Scan job ${job.id} heartbeat rejected: lease ${leaseId} no longer active.`);
          }
        } catch (hbErr) {
          const msg = sanitizeJobErrorMessage(hbErr);
          markLeaseLost(`Scan job ${job.id} heartbeat error: ${msg}`);
        } finally {
          inFlightHeartbeat = null;
          if (!heartbeatStopped && !leaseLost && !timedOut) {
            scheduleNextHeartbeat();
          }
        }
      })();
    }, deps.heartbeatIntervalMs);
  };

  scheduleNextHeartbeat();

  const stopHeartbeatLoop = async () => {
    stopTimersSync();
    const pendingHb = inFlightHeartbeat as Promise<void> | null;
    if (pendingHb) {
      await pendingHb.catch(() => {});
    }
  };

  try {
    console.log(
      `[SentinelAudit Worker] Executing static scan ${job.scan_id} for audit ${job.audit_id} (lease ${leaseId})...`
    );

    let queueJobCompleted = false;
    let queueJobOutcome: 'completed' | 'failed' = 'completed';
    if (deps.runScanFn) {
      await deps.runScanFn(job.audit_id);
    } else {
      const execFn =
        deps.executeQueuedScanFn ??
        ((scanId: string, auditId: string, opts: QueuedScanExecutionOptions) =>
          scanOrchestrator.executeQueuedScan(scanId, auditId, opts));
      const execResult = await execFn(job.scan_id, job.audit_id, {
        jobId: job.id,
        leaseId,
        signal: abortController.signal,
        timeoutMs,
        scanQueue,
        storage: deps.storage,
        maxArchiveBytes: deps.maxArchiveBytes,
      });
      if (
        execResult &&
        typeof execResult === 'object' &&
        'queueJobCompleted' in execResult &&
        execResult.queueJobCompleted === true
      ) {
        queueJobCompleted = true;
        if ('queueJobOutcome' in execResult && execResult.queueJobOutcome === 'failed') {
          queueJobOutcome = 'failed';
        }
      }
    }

    if (timedOut || abortController.signal.reason instanceof ScanTimeoutError) {
      throw abortController.signal.reason instanceof ScanTimeoutError
        ? abortController.signal.reason
        : new ScanTimeoutError(`JOB_EXECUTION_TIMEOUT: Scan job ${job.id} exceeded maximum execution timeout.`);
    }

    if (deps.isShuttingDown() || abortController.signal.reason instanceof ScanShutdownError) {
      throw new ScanShutdownError();
    }

    if (leaseLost || abortController.signal.aborted) {
      return 'lease_lost';
    }

    if (queueJobCompleted) {
      if (queueJobOutcome === 'failed') {
        console.warn(`[SentinelAudit Worker] Scan job ${job.id} finished with failed scan outcome.`);
        return 'failed';
      }
      console.log(`[SentinelAudit Worker] Scan job ${job.id} completed successfully.`);
      return 'completed';
    }

    try {
      await scanQueue.markCompleted(job.id, leaseId);
    } catch (completeErr) {
      if (completeErr instanceof ScanLeaseLostError) {
        console.warn(`[SentinelAudit Worker] Failed to complete scan job ${job.id} (lease lost): ${sanitizeJobErrorMessage(completeErr)}`);
        return 'lease_lost';
      }
      throw completeErr;
    }

    console.log(`[SentinelAudit Worker] Scan job ${job.id} completed successfully.`);
    return 'completed';
  } catch (err: unknown) {
    const signalReason = abortController.signal.reason;

    if (timedOut || err instanceof ScanTimeoutError || signalReason instanceof ScanTimeoutError) {
      const timeoutErr =
        err instanceof ScanTimeoutError
          ? err
          : signalReason instanceof ScanTimeoutError
            ? signalReason
            : new ScanTimeoutError(
                `JOB_EXECUTION_TIMEOUT: Scan job ${job.id} exceeded maximum execution timeout.`
              );
      console.error(`[SentinelAudit Worker] Scan job ${job.id} timed out:`, timeoutErr.message);

      try {
        await scanQueue.markFailed(job.id, leaseId, timeoutErr.message, true);
      } catch (markErr) {
        if (markErr instanceof ScanLeaseLostError) {
          return 'lease_lost';
        }
        const markMsg = sanitizeJobErrorMessage(markErr);
        console.warn(
          `[SentinelAudit Worker] Could not mark timed-out scan job ${job.id} failed (lease lost or DB unavailable):`,
          markMsg
        );
      }
      return 'failed';
    }

    if (deps.isShuttingDown() && !leaseLost && !(err instanceof ScanLeaseLostError)) {
      try {
        await scanQueue.markFailed(
          job.id,
          leaseId,
          'WORKER_SHUTDOWN: Worker process terminated by host.',
          true
        );
      } catch (markErr) {
        if (markErr instanceof ScanLeaseLostError) {
          return 'lease_lost';
        }
        const markMsg = sanitizeJobErrorMessage(markErr);
        console.warn(
          `[SentinelAudit Worker] Could not release scan job ${job.id} on shutdown (recoverable via reaper):`,
          markMsg
        );
      }
      return 'failed';
    }

    if (err instanceof InvalidScanStateError) {
      console.warn(`[SentinelAudit Worker] Scan job ${job.id} rejected non-executable scan state: ${err.message}`);
      try {
        await scanQueue.markFailed(job.id, leaseId, err.message, false);
      } catch (markErr) {
        if (markErr instanceof ScanLeaseLostError) {
          return 'lease_lost';
        }
        const markMsg = sanitizeJobErrorMessage(markErr);
        console.error(`[SentinelAudit Worker] Failed to record invalid scan state for job ${job.id}:`, markMsg);
      }
      return 'failed';
    }

    if (leaseLost || err instanceof ScanLeaseLostError || signalReason instanceof ScanLeaseLostError) {
      console.warn(`[SentinelAudit Worker] Lost ownership of scan job ${job.id}; skipping status update.`);
      return 'lease_lost';
    }

    const nonRetryableArchiveCodes = new Set([
      'TENANT_OWNERSHIP_REQUIRED',
      'TENANT_KEY_MISMATCH',
      'INVALID_STORAGE_KEY',
      'NO_SOURCE_ARCHIVE',
      'ARCHIVE_TOO_LARGE',
      'INVALID_ZIP_MAGIC',
      'STORAGE_MODE_MISMATCH',
      'STORAGE_UNSUPPORTED',
    ]);
    const msgUpper = err instanceof Error ? err.message : String(err);
    const hasNonRetryableStoragePrefix =
      /^STORAGE_(?:POLICY_VIOLATION|PATHNAME_MISMATCH|STORE_ID_MISMATCH):/.test(msgUpper);
    const allowRetry = !(
      (err instanceof ScanWorkspaceError && !err.retryable) ||
      (err instanceof ArchiveRetrievalError && nonRetryableArchiveCodes.has(err.errorCode)) ||
      hasNonRetryableStoragePrefix
    );

    const errorMsg = err instanceof Error ? err.message : String(err);
    console.error(`[SentinelAudit Worker] Scan job ${job.id} failed:`, sanitizeJobErrorMessage(errorMsg));
    try {
      await scanQueue.markFailed(job.id, leaseId, errorMsg, allowRetry);
    } catch (markErr) {
      if (markErr instanceof ScanLeaseLostError) {
        return 'lease_lost';
      }
      const markMsg = sanitizeJobErrorMessage(markErr);
      console.error(`[SentinelAudit Worker] Failed to record scan job ${job.id} error:`, markMsg);
    }
    return 'failed';
  } finally {
    await stopHeartbeatLoop();
    if (deps.shutdownSignal) {
      deps.shutdownSignal.removeEventListener('abort', onExternalShutdown);
    }
    deps.onActiveAbortController?.(null);
  }
}

/**
 * Creates a bounded worker runtime coordinating both `inspection_jobs` and `scan_jobs`
 * with alternating fair queue scheduling and graceful shutdown.
 */
export function createWorkerRuntime(options?: WorkerRuntimeOptions): WorkerRuntime {
  const workerId = options?.workerId || `worker-${process.pid}-${crypto.randomUUID().slice(0, 8)}`;
  const heartbeatIntervalMs = options?.heartbeatIntervalMs ?? resolveWorkerHeartbeatIntervalMs();
  const inspectionQueue = options?.inspectionQueue ?? inspectionJobQueue;
  const scanQueue = options?.scanQueue ?? scanJobQueue;
  const runInspectionFn = options?.runInspectionFn ?? runInspectionForWorker;
  const executeQueuedScanFn = options?.executeQueuedScanFn;
  const runScanFn = options?.runScanFn;

  let shuttingDown = false;
  let nextPreferredQueue: WorkerQueuePreference = 'inspection';
  let inFlightIteration: Promise<WorkerIterationResult> | null = null;
  let activeAbortController: AbortController | null = null;
  let activeAbortKind: WorkerQueuePreference | null = null;
  let storageCache: IStorageAdapter | undefined = options?.storage;
  const nowFn = options?.nowFn ?? (() => Date.now());
  const uploadCleanupIntervalMs = Math.max(
    10_000,
    options?.uploadCleanupIntervalMs ?? DEFAULT_UPLOAD_CLEANUP_INTERVAL_MS
  );
  const staleJobReapIntervalMs = Math.max(
    MIN_STALE_JOB_REAP_INTERVAL_MS,
    options?.staleJobReapIntervalMs ?? config.jobs.staleJobReapIntervalMs ?? DEFAULT_STALE_JOB_REAP_INTERVAL_MS
  );
  const workspaceRetentionIntervalMs = Math.max(
    MIN_WORKSPACE_RETENTION_INTERVAL_MS,
    options?.workspaceRetentionIntervalMs ??
      config.jobs.workspaceRetentionIntervalMs ??
      DEFAULT_WORKSPACE_RETENTION_INTERVAL_MS
  );
  const runWorkspaceRetentionFn =
    options?.runWorkspaceRetentionFn ??
    ((opts?: WorkspaceRetentionCleanupOptions) => runWorkspaceRetentionCleanup(opts));

  // Ensure the first pass after startup/restart runs immediately, then throttle per decoupled interval.
  let lastStaleJobReapAtMs = Number.NEGATIVE_INFINITY;
  let lastUploadCleanupAtMs = Number.NEGATIVE_INFINITY;
  let lastWorkspaceRetentionAtMs = Number.NEGATIVE_INFINITY;

  // Promise-based deduplication + activeMaintenance tracking ensure zero duplicate concurrent
  // task runs, guaranteed release in finally, and full graceful-shutdown coordination.
  let staleJobReapPromise: Promise<void> | null = null;
  let uploadCleanupPromise: Promise<void> | null = null;
  let workspaceRetentionPromise: Promise<void> | null = null;
  const activeMaintenance = new Set<Promise<unknown>>();

  const trackMaintenance = <T>(promise: Promise<T>): Promise<T> => {
    activeMaintenance.add(promise);
    promise.then(
      () => {
        activeMaintenance.delete(promise);
      },
      () => {
        activeMaintenance.delete(promise);
      }
    );
    return promise;
  };

  const resolveStorage = () => {
    if (!storageCache) {
      storageCache = getStorage();
    }
    return storageCache;
  };

  const startStaleJobReapPass = (throwOnError: boolean): Promise<void> => {
    if (staleJobReapPromise) {
      return staleJobReapPromise;
    }

    let p!: Promise<void>;
    p = (async () => {
      try {
        let failureCount = 0;
        let lastError: unknown = null;
        await Promise.all([
          (async () => {
            try {
              await inspectionQueue.reapStaleJobs();
            } catch (err) {
              failureCount += 1;
              lastError = err;
              const msg = err instanceof Error ? err.message : String(err);
              console.warn(`[SentinelAudit Worker] Inspection stale-job reap warning: ${sanitizeJobErrorMessage(msg)}`);
            }
          })(),
          (async () => {
            try {
              await scanQueue.reapStaleJobs();
            } catch (err) {
              failureCount += 1;
              lastError = err;
              const msg = err instanceof Error ? err.message : String(err);
              console.warn(`[SentinelAudit Worker] Scan stale-job reap warning: ${sanitizeJobErrorMessage(msg)}`);
            }
          })(),
        ]);

        if (throwOnError && failureCount > 0) {
          const msg = lastError instanceof Error ? lastError.message : String(lastError);
          throw new Error(`STARTUP_MAINTENANCE_FAILED: ${sanitizeJobErrorMessage(msg)}`);
        }
      } finally {
        if (staleJobReapPromise === p) {
          staleJobReapPromise = null;
        }
      }
    })();

    staleJobReapPromise = p;
    return trackMaintenance(p);
  };

  const startUploadCleanupPass = (nowMs: number, throwOnError: boolean): Promise<void> => {
    if (uploadCleanupPromise) {
      return uploadCleanupPromise;
    }

    let p!: Promise<void>;
    p = (async () => {
      try {
        await reapExpiredUploadIntents(50, options?.storage, { nowMs });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(
          `[SentinelAudit Worker] Expired upload-intent reap warning: ${sanitizeJobErrorMessage(msg)}`
        );
        if (throwOnError) {
          throw new Error(`STARTUP_MAINTENANCE_FAILED: ${sanitizeJobErrorMessage(msg)}`);
        }
      } finally {
        if (uploadCleanupPromise === p) {
          uploadCleanupPromise = null;
        }
      }
    })();

    uploadCleanupPromise = p;
    return trackMaintenance(p);
  };

  const startWorkspaceRetentionPass = (nowMs: number): Promise<void> => {
    if (workspaceRetentionPromise) {
      return workspaceRetentionPromise;
    }

    let p!: Promise<void>;
    p = (async () => {
      try {
        await runWorkspaceRetentionFn({ nowMs });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.warn(
          `[SentinelAudit Worker] Workspace retention cleanup warning: ${sanitizeJobErrorMessage(msg)}`
        );
      } finally {
        if (workspaceRetentionPromise === p) {
          workspaceRetentionPromise = null;
        }
      }
    })();

    workspaceRetentionPromise = p;
    return trackMaintenance(p);
  };

  const isBlobCleanupActive = () =>
    config.storage.type === 'vercel_blob' || options?.storage?.type === 'vercel_blob';

  const reapAllStaleJobs = async (reapOptions?: { throwOnError?: boolean }): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    const throwOnError = reapOptions?.throwOnError ?? true;
    const nowMs = nowFn();
    const tasks: Promise<unknown>[] = [];

    if (!staleJobReapPromise) {
      lastStaleJobReapAtMs = nowMs;
    }
    tasks.push(startStaleJobReapPass(throwOnError));

    if (isBlobCleanupActive()) {
      if (!uploadCleanupPromise && nowMs - lastUploadCleanupAtMs >= uploadCleanupIntervalMs) {
        lastUploadCleanupAtMs = nowMs;
        tasks.push(startUploadCleanupPass(nowMs, throwOnError));
      } else if (uploadCleanupPromise) {
        tasks.push(uploadCleanupPromise);
      }
    }

    const outcomes = await Promise.allSettled(tasks);
    for (const outcome of outcomes) {
      if (outcome.status === 'rejected') throw outcome.reason;
    }
  };

  const runScheduledMaintenance = async (): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    const nowMs = nowFn();
    const tasks: Promise<unknown>[] = [];

    // Deduplicate: never launch or await an already in-flight task from an earlier poll tick,
    // ensuring slow retention or cleanup never blocks the 3s queue polling loop indefinitely.
    if (!staleJobReapPromise && nowMs - lastStaleJobReapAtMs >= staleJobReapIntervalMs) {
      lastStaleJobReapAtMs = nowMs;
      tasks.push(startStaleJobReapPass(false));
    }

    if (
      isBlobCleanupActive() &&
      !uploadCleanupPromise &&
      nowMs - lastUploadCleanupAtMs >= uploadCleanupIntervalMs
    ) {
      lastUploadCleanupAtMs = nowMs;
      tasks.push(startUploadCleanupPass(nowMs, false));
    }

    if (!workspaceRetentionPromise && nowMs - lastWorkspaceRetentionAtMs >= workspaceRetentionIntervalMs) {
      lastWorkspaceRetentionAtMs = nowMs;
      // Detach scheduled workspace retention from the queue-claim critical path while still
      // deduplicating via workspaceRetentionPromise, tracking via activeMaintenance for graceful
      // shutdown, and handling rejections internally with zero unhandled promise rejections.
      void startWorkspaceRetentionPass(nowMs);
    }

    if (tasks.length > 0) {
      await Promise.all(tasks);
    }
  };

  type ClaimedWork =
    | { kind: 'inspection'; job: InspectionJob; leaseId: string }
    | { kind: 'scan'; job: ScanJob; leaseId: string };

  const tryClaimQueue = async (kind: WorkerQueuePreference): Promise<ClaimedWork | null> => {
    if (kind === 'inspection') {
      const leaseId = createPerClaimLeaseId(workerId);
      const job = await inspectionQueue.claimNext(leaseId);
      return job ? { kind: 'inspection', job, leaseId } : null;
    }

    const leaseId = createPerClaimLeaseId(workerId);
    const job = await scanQueue.claimNext(leaseId);
    return job ? { kind: 'scan', job, leaseId } : null;
  };

  const executeClaimedWork = async (work: ClaimedWork): Promise<WorkerIterationResult> => {
    if (work.kind === 'inspection') {
      console.log(
        `[SentinelAudit Worker] Claimed inspection job ${work.job.id} (lease ${work.leaseId}) for audit ${work.job.audit_id}`
      );
      const outcome = await processInspectionJob(work.job, {
        workerId: work.leaseId,
        heartbeatIntervalMs,
        maxArchiveBytes: options?.maxArchiveBytes,
        storage: resolveStorage(),
        inspectionQueue,
        runInspectionFn,
        isShuttingDown: () => shuttingDown,
        onActiveAbortController: (controller) => {
          activeAbortController = controller;
          activeAbortKind = controller ? 'inspection' : null;
        },
      });
      return { executed: 'inspection', outcome, jobId: work.job.id };
    }

    console.log(
      `[SentinelAudit Worker] Claimed scan job ${work.job.id} (lease ${work.leaseId}) for audit ${work.job.audit_id}`
    );
    const outcome = await processScanJob(work.job, {
      workerId: work.leaseId,
      heartbeatIntervalMs,
      maxArchiveBytes: options?.maxArchiveBytes,
      storage: resolveStorage(),
      scanQueue,
      executeQueuedScanFn,
      runScanFn,
      isShuttingDown: () => shuttingDown,
      onActiveAbortController: (controller) => {
        activeAbortController = controller;
        activeAbortKind = controller ? 'scan' : null;
      },
    });
    return { executed: 'scan', outcome, jobId: work.job.id };
  };

  const runOnce = async (): Promise<WorkerIterationResult> => {
    if (shuttingDown) {
      return { executed: null };
    }

    const execute = async (): Promise<WorkerIterationResult> => {
      await runScheduledMaintenance();

      if (shuttingDown) {
        return { executed: null };
      }

      const first = nextPreferredQueue;
      const second: WorkerQueuePreference = first === 'inspection' ? 'scan' : 'inspection';

      let claimed: ClaimedWork | null = null;
      let firstClaimError: unknown = null;

      try {
        claimed = await tryClaimQueue(first);
      } catch (err) {
        firstClaimError = err;
        const safeErr = sanitizeJobErrorMessage(err instanceof Error ? err.message : String(err));
        console.warn(`[SentinelAudit Worker] Claim failed on ${first} queue; falling back to ${second}: ${safeErr}`);
        // Advance preferred queue so repeated errors on one queue never starve the other
        nextPreferredQueue = second;
      }

      if (!claimed && !shuttingDown) {
        try {
          claimed = await tryClaimQueue(second);
        } catch (secondClaimError) {
          const safeErr2 = sanitizeJobErrorMessage(
            secondClaimError instanceof Error ? secondClaimError.message : String(secondClaimError)
          );
          console.warn(`[SentinelAudit Worker] Claim failed on fallback ${second} queue: ${safeErr2}`);
          if (firstClaimError) {
            throw new AggregateError(
              [firstClaimError, secondClaimError],
              `Both queues failed during job claim (${first}: ${sanitizeJobErrorMessage(
                firstClaimError instanceof Error ? firstClaimError.message : String(firstClaimError)
              )}; ${second}: ${safeErr2}).`
            );
          }
          throw secondClaimError;
        }
      }

      if (claimed) {
        nextPreferredQueue = claimed.kind === 'inspection' ? 'scan' : 'inspection';
        return executeClaimedWork(claimed);
      }

      if (firstClaimError) {
        throw firstClaimError;
      }

      return { executed: null };
    };

    const promise = execute();
    inFlightIteration = promise;
    try {
      return await promise;
    } finally {
      if (inFlightIteration === promise) {
        inFlightIteration = null;
      }
    }
  };

  const requestShutdown = async (): Promise<void> => {
    shuttingDown = true;
    if (activeAbortController && !activeAbortController.signal.aborted) {
      activeAbortController.abort(
        activeAbortKind === 'scan' ? new ScanShutdownError() : new InspectionShutdownError()
      );
    }
    const pending: Promise<unknown>[] = [];
    if (inFlightIteration) {
      pending.push(inFlightIteration);
    }
    for (const maint of activeMaintenance) {
      pending.push(maint);
    }
    if (pending.length > 0) {
      const settled = await Promise.allSettled(pending);
      if (settled.some(item => item.status === 'rejected')) {
        throw new Error('Worker shutdown could not verify every pending task.');
      }
    }
  };

  return {
    workerId,
    runOnce,
    reapAllStaleJobs,
    requestShutdown,
    isShuttingDown: () => shuttingDown,
  };
}

let shutdownRequested = false;
let startupPending: Promise<unknown> | null = null;
let activeRuntime: WorkerRuntime | null = null;
let pollAbortController: AbortController | null = null;

async function startWorker() {
  const runtime = createWorkerRuntime();
  activeRuntime = runtime;
  pollAbortController = new AbortController();

  console.log(`[SentinelAudit Worker] Starting worker ${runtime.workerId} on ${process.platform}...`);
  try {
    startupPending = ensureDatabaseReady();
    await startupPending;
    if (shutdownRequested) return;
  } catch (err) {
    console.error(`[SentinelAudit Worker] Database initialization failed: ${sanitizeMigrationErrorMessage(err)}`);
    if (shutdownRequested) { process.exitCode = 1; return; }
    closeDb();
    process.exit(1);
  }

  // Initial startup stale-job recovery for both queues (fail closed if required startup cleanup fails)
  try {
    startupPending = runtime.reapAllStaleJobs({ throwOnError: true });
    await startupPending;
    startupPending = null;
  } catch (startupErr) {
    console.error(
      `[SentinelAudit Worker] Startup maintenance failed: ${sanitizeJobErrorMessage(
        startupErr instanceof Error ? startupErr.message : String(startupErr)
      )}`
    );
    if (shutdownRequested) { process.exitCode = 1; return; }
    closeDb();
    process.exit(1);
  }

  const pollIntervalMs = config.jobs.pollIntervalMs || 3000;

  while (!runtime.isShuttingDown()) {
    try {
      const result = await runtime.runOnce();
      if (!result.executed && !runtime.isShuttingDown()) {
        await sleepWithAbort(pollIntervalMs, pollAbortController.signal);
      }
    } catch (err: unknown) {
      console.error('[SentinelAudit Worker] Unexpected queue loop error:', sanitizeJobErrorMessage(err));
      if (!runtime.isShuttingDown()) {
        await sleepWithAbort(pollIntervalMs, pollAbortController.signal);
      }
    }
  }

  if (shutdownRequested) return; // The signal handler owns final cleanup and exit status.
  console.log('[SentinelAudit Worker] Worker daemon stopped gracefully.');
  closeDb();
}

// Graceful shutdown handling — waits for any in-flight job/transaction cleanup before exiting
function handleShutdown(signal: string) {
  if (shutdownRequested) return;
  shutdownRequested = true;
  console.log(`[SentinelAudit Worker] Received ${signal}. Initiating graceful shutdown...`);
  pollAbortController?.abort();

  if (activeRuntime) {
    void Promise.allSettled([activeRuntime.requestShutdown(), startupPending])
      .then(results => {
        if (results.some(item => item.status === 'rejected')) throw new Error('Shutdown or startup failed.');
      })
      .catch((err) => {
        process.exitCode = 1;
        console.error('[SentinelAudit Worker] Error during shutdown cleanup:', sanitizeJobErrorMessage(err));
      })
      .finally(() => {
        closeDb();
        process.exit(process.exitCode ?? 0);
      });
  } else {
    closeDb();
    process.exit(0);
  }
}

process.on('SIGINT', () => handleShutdown('SIGINT'));
process.on('SIGTERM', () => handleShutdown('SIGTERM'));

// Launch worker if executed directly as script
if ((process.argv[1] && process.argv[1].endsWith('worker.ts')) || process.argv[1]?.endsWith('worker.js')) {
  startWorker().catch((err) => {
    console.error('[SentinelAudit Worker] Fatal startup error:', sanitizeJobErrorMessage(err));
    process.exit(1);
  });
}
