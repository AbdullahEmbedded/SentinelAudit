// ============================================================
// SentinelAudit — Non-Authoritative Attempt Retention &
// Orphaned Cloud Scan Workspace Reaper
// ============================================================

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { config } from '../config/index.js';
import { getDatabaseAdapter } from '../db/index.js';
import {
  deriveSafeLeaseDirSegment,
  isContainedRealDirectorySync,
  pruneEmptyParentDirBestEffort,
  safeRemoveContainedDir,
  sanitizeWorkspaceErrorCode,
  SCAN_LEASE_METADATA_FILENAME,
  SCAN_RUNS_DIRNAME,
  ScanWorkspaceError,
  verifyCanonicalPathChainSync,
  type ScanLeaseMetadataFile,
} from './scan-workspace.js';

const execFileAsync = promisify(execFile);

/** Separate durable checkpoint & lock files per maintenance responsibility. */
export const RETENTION_ATTEMPTS_STATE_FILENAME = '.retention-attempts.json';
export const RETENTION_SCAN_RUNS_STATE_FILENAME = '.retention-scan-runs.json';
export const RETENTION_ATTEMPTS_LOCK_FILENAME = '.retention-attempts.lock';
export const RETENTION_SCAN_RUNS_LOCK_FILENAME = '.retention-scan-runs.lock';
/** Backward-compatible alias for the attempt retention durable checkpoint filename. */
export const RETENTION_STATE_FILENAME = RETENTION_ATTEMPTS_STATE_FILENAME;
export const RETENTION_CLAIM_LOCK_PREFIX = '.retention-claim-';

const MS_PER_DAY = 86_400_000;
const DEFAULT_BATCH_LIMIT = 50;
const MAX_BATCH_LIMIT = 500;
const MAX_DB_PAGES_PER_SWEEP = 8;
const MAX_AUDIT_DIRS_SCAN_RUNS_PER_SWEEP = 100;
const MAX_LEASE_META_BYTES = 8192;
export const MAX_SAFE_DIR_NAME_LEN = 128;
export const MAX_PER_AUDIT_RESUME_ENTRIES = 64;
export const MAX_COMPLETED_IN_CYCLE_ENTRIES = 128;
/**
 * Worst-case valid ScanRunsRetentionCheckpoint size:
 * - 64 perAuditResume entries * 415 bytes (128-char auditId/scanId/leaseDir) = 26,560 bytes
 * - 128 completedInCycle entries * 131 bytes (128-char auditId) = 16,768 bytes
 * - Scalar cursors (auditId, scanId, leaseDir, cycleGen, resumeWindowStart, overflowAudit,
 *   completedWatermarkAuditId, updatedAt) + keys = ~1,150 bytes
 * Total worst-case bounded payload = ~44,478 bytes; 65,536 bytes provides ~21 KiB headroom.
 */
export const MAX_RETENTION_STATE_BYTES = 65_536;
const MAX_LOCK_FILE_BYTES = 4096;
const MAX_WARNINGS_PER_SWEEP = 10;
const DEFAULT_LOCK_ACQUIRE_TIMEOUT_MS = 400;
const DEFAULT_STALE_LOCK_MS = 60_000;
const DEFAULT_LOCK_RETRY_DELAY_MS = 15;
const PROCESS_START_TOLERANCE_MS = 2_000;
export const MAX_RECLAIM_DEPTH = 4;
const MAX_DEAD_LOCK_RECLAIMS_PER_ACQUIRE = 4;
export const MAX_PRUNE_ARTIFACTS_PER_CALL = 100;
const PROCESS_LOOKUP_TIMEOUT_MS = 4000;

const TERMINAL_ATTEMPT_STATUSES = new Set(['completed', 'failed', 'abandoned']);
const TERMINAL_INSPECTION_STATUSES = new Set(['completed', 'failed', 'cancelled']);
const ACTIVE_JOB_STATUSES = new Set(['queued', 'claimed', 'running']);

export interface AttemptRetentionOptions {
  retentionDays?: number;
  batchLimit?: number;
  nowMs?: number;
  workspacesDir?: string;
}

export interface AttemptRetentionResult {
  scanned: number;
  deleted: number;
  skippedProtected: number;
  skippedMissing: number;
  skippedClaimed: number;
  skippedUnsafe: number;
  errors: number;
}

export interface ScanWorkspaceOrphanOptions {
  orphanGraceMs?: number;
  batchLimit?: number;
  nowMs?: number;
  workspacesDir?: string;
}

export interface ScanWorkspaceOrphanResult {
  scanned: number;
  deleted: number;
  skippedActive: number;
  skippedRecent: number;
  skippedMissing: number;
  skippedClaimed: number;
  skippedUnsafe: number;
  errors: number;
}

export interface WorkspaceRetentionCleanupOptions {
  attemptRetentionDays?: number;
  scanOrphanGraceMs?: number;
  batchLimit?: number;
  nowMs?: number;
  workspacesDir?: string;
}

export interface WorkspaceRetentionCleanupResult {
  attempts: AttemptRetentionResult;
  scanRuns: ScanWorkspaceOrphanResult;
}

export interface AttemptsRetentionCheckpoint {
  attemptAuditCursor: string;
  attemptIdCursor: string;
  cycleGen: number;
  updatedAt: string;
}

export interface ScanRunResumePosition {
  scanId: string;
  leaseDir: string;
}

export interface ScanRunsRetentionCheckpoint {
  auditId: string;
  scanId: string;
  leaseDir: string;
  cycleGen: number;
  resumeWindowStart: string;
  overflowAudit: string;
  completedWatermarkAuditId: string;
  completedInCycle: string[];
  perAuditResume: Record<string, ScanRunResumePosition>;
  updatedAt: string;
}

export interface RetentionLockOwner {
  ownerId: string;
  pid: number;
  hostname: string;
  processStartedAtMs: number | null;
  acquiredAt: string;
  expiresAt: string;
}

export type ProcessStartTimeLookupResult =
  | { kind: 'ok'; startTimeMs: number }
  | { kind: 'dead' }
  | { kind: 'unverifiable'; reason: string };

export type ProcessIdentityStatus = 'alive' | 'dead' | 'reused' | 'unverifiable';

export interface RetentionLockOptions {
  acquireTimeoutMs?: number;
  staleLockMs?: number;
  retryDelayMs?: number;
  /** Internal testing/verification hook to query actual OS process start time in epoch ms. */
  getProcessStartTimeMs?: (pid: number) => Promise<ProcessStartTimeLookupResult>;
  /** Internal deterministic testing barrier invoked immediately prior to stale-lock reclamation. */
  onBeforeReclaim?: () => Promise<void>;
  /** Internal barrier right after exclusive `wx` lockfile creation before writing metadata. */
  onAfterCreateBeforeWrite?: () => Promise<void>;
  /** Internal barrier right after writing metadata before post-create ownership verification. */
  onAfterCreateBeforeVerify?: () => Promise<void>;
  /** Internal barrier right after exclusive `wx` reclaim token creation before writing metadata. */
  onAfterReclaimTokenCreateBeforeWrite?: () => Promise<void>;
  /** Internal barrier immediately prior to reclaim ownership recheck and target unlink. */
  onBeforeReclaimUnlink?: () => Promise<void>;
}

export interface AcquiredRetentionLock {
  readonly acquired: true;
  readonly owner: RetentionLockOwner;
  readonly lockPath: string;
  verifyOwnership: () => Promise<boolean>;
  release: () => Promise<void>;
}

export type RetentionLockResult =
  | AcquiredRetentionLock
  | { readonly acquired: false; readonly reason: string; readonly lockPath: string };

export type CheckpointReadResult<T> =
  | { status: 'ok'; checkpoint: T }
  | { status: 'missing'; checkpoint: T }
  | { status: 'quarantined'; reason: string; quarantinedFiles: string[] }
  | { status: 'corrupt'; reason: string }
  | { status: 'oversized'; reason: string; size: number }
  | { status: 'unsafe'; reason: string };

export interface PruneRetentionArtifactsResult {
  cleaned: number;
  skippedLive: number;
  skippedUnsafe: number;
  errors: number;
}

// Fast in-process deduplication layered on top of cross-process filesystem locks.
const inProcessMutexes = new Map<string, Promise<void>>();
const activeDeletionClaims = new Map<string, Promise<'deleted' | 'missing' | 'already_claimed'>>();
let cachedSelfProcessStartPromise: Promise<number> | null = null;

function canonicalKey(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function clampBatchLimit(limit?: number): number {
  if (limit === undefined || !Number.isFinite(limit)) {
    return DEFAULT_BATCH_LIMIT;
  }
  return Math.max(1, Math.min(MAX_BATCH_LIMIT, Math.floor(limit)));
}

function parseTimestampMs(raw: unknown): number | null {
  if (raw instanceof Date) {
    const ms = raw.getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  if (typeof raw === 'string' && raw.trim()) {
    const ms = Date.parse(raw);
    return Number.isFinite(ms) ? ms : null;
  }
  return null;
}

function isSafeDirectoryName(name: string): boolean {
  return Boolean(
    name &&
      name.length <= MAX_SAFE_DIR_NAME_LEN &&
      !name.startsWith('.') &&
      /^[a-zA-Z0-9._-]+$/.test(name) &&
      name !== '.' &&
      name !== '..'
  );
}

function isSafeControlFilename(name: string): boolean {
  return Boolean(
    name && name.length <= 200 && /^[a-zA-Z0-9._-]+$/.test(name) && name !== '.' && name !== '..'
  );
}

function isSafeIdentifierString(value: unknown, maxLen = MAX_SAFE_DIR_NAME_LEN): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= maxLen &&
    value === value.trim() &&
    /^[a-zA-Z0-9._-]+$/.test(value) &&
    value !== '.' &&
    value !== '..'
  );
}

function createBoundedWarnLogger() {
  let count = 0;
  return (message: string) => {
    if (count < MAX_WARNINGS_PER_SWEEP) {
      count += 1;
      console.warn(message);
    }
  };
}

async function withInProcessMutex<T>(keyPath: string, fn: () => Promise<T>): Promise<T> {
  const key = canonicalKey(keyPath);
  const previous = inProcessMutexes.get(key) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((res) => {
    release = res;
  });
  const chained = previous.then(() => gate);
  inProcessMutexes.set(key, chained);

  await previous.catch(() => {});
  try {
    return await fn();
  } finally {
    release();
    if (inProcessMutexes.get(key) === chained) {
      inProcessMutexes.delete(key);
    }
  }
}

function checkLocalPidSignal(pid: number): 'alive' | 'dead' | 'eperm' | 'other' {
  if (!Number.isSafeInteger(pid) || pid <= 0 || pid > 2_147_483_647) {
    return 'dead';
  }
  try {
    process.kill(pid, 0);
    return 'alive';
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ESRCH') {
      return 'dead';
    }
    if (code === 'EPERM') {
      return 'eperm';
    }
    return 'other';
  }
}

function isLocalPidAlive(pid: number): boolean {
  return checkLocalPidSignal(pid) !== 'dead';
}

/**
 * Queries the host OS for the start timestamp (epoch ms) of a live local PID:
 * - Linux: `/proc/<pid>/stat` field 22 + `/proc/stat` `btime` (CLK_TCK = 100)
 * - Windows: `powershell.exe` `Get-Process -Id <pid>` UTC `StartTime`
 * - Other POSIX (e.g. macOS): `ps -o lstart= -p <pid>`
 * Fails closed (`'unverifiable'`) on permission errors, timeouts, or parse failures.
 */
export async function getLocalProcessStartTimeMs(pid: number): Promise<ProcessStartTimeLookupResult> {
  if (!Number.isSafeInteger(pid) || pid <= 0 || pid > 2_147_483_647) {
    return { kind: 'dead' };
  }

  if (process.platform === 'linux') {
    try {
      const [pidStatRaw, procStatRaw] = await Promise.all([
        fs.promises.readFile(`/proc/${pid}/stat`, 'utf8'),
        fs.promises.readFile('/proc/stat', 'utf8'),
      ]);
      const closeIdx = pidStatRaw.lastIndexOf(')');
      if (closeIdx === -1) {
        return { kind: 'unverifiable', reason: 'proc_stat_malformed' };
      }
      const fieldsAfterComm = pidStatRaw.slice(closeIdx + 1).trim().split(/\s+/);
      // Field 3 (state) is index 0; field 22 (starttime in jiffies) is index 19.
      const startTicks = Number(fieldsAfterComm[19]);
      const btimeMatch = /^btime\s+(\d+)/m.exec(procStatRaw);
      if (!Number.isSafeInteger(startTicks) || startTicks < 0 || !btimeMatch) {
        return { kind: 'unverifiable', reason: 'proc_btime_unavailable' };
      }
      const btimeSec = Number(btimeMatch[1]);
      if (!Number.isSafeInteger(btimeSec) || btimeSec <= 0) {
        return { kind: 'unverifiable', reason: 'proc_btime_invalid' };
      }
      return { kind: 'ok', startTimeMs: btimeSec * 1000 + Math.round((startTicks / 100) * 1000) };
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === 'ENOENT' || code === 'ESRCH') {
        return { kind: 'dead' };
      }
      return { kind: 'unverifiable', reason: `proc_${sanitizeWorkspaceErrorCode(err)}` };
    }
  }

  if (process.platform === 'win32') {
    try {
      const { stdout } = await execFileAsync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          `([DateTimeOffset]((Get-Process -Id ${pid} -ErrorAction Stop).StartTime.ToUniversalTime())).ToUnixTimeMilliseconds()`,
        ],
        {
          timeout: PROCESS_LOOKUP_TIMEOUT_MS,
          windowsHide: true,
          encoding: 'utf8',
        }
      );
      const parsed = Number(stdout.trim());
      if (Number.isSafeInteger(parsed) && parsed > 0) {
        return { kind: 'ok', startTimeMs: parsed };
      }
      return { kind: 'unverifiable', reason: 'win32_start_parse_failed' };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/Cannot find a process with the process identifier/i.test(msg)) {
        return { kind: 'dead' };
      }
      return { kind: 'unverifiable', reason: 'win32_start_lookup_failed' };
    }
  }

  // Fallback POSIX (e.g. macOS / BSD) via `ps -o lstart= -p <pid>`
  try {
    const { stdout } = await execFileAsync('ps', ['-o', 'lstart=', '-p', String(pid)], {
      timeout: PROCESS_LOOKUP_TIMEOUT_MS,
      encoding: 'utf8',
    });
    const trimmed = stdout.trim();
    if (!trimmed) {
      return checkLocalPidSignal(pid) === 'dead'
        ? { kind: 'dead' }
        : { kind: 'unverifiable', reason: 'ps_empty_output' };
    }
    const parsedMs = Date.parse(trimmed);
    if (Number.isFinite(parsedMs) && parsedMs > 0) {
      return { kind: 'ok', startTimeMs: parsedMs };
    }
    return { kind: 'unverifiable', reason: 'ps_parse_failed' };
  } catch (err: unknown) {
    if (checkLocalPidSignal(pid) === 'dead') {
      return { kind: 'dead' };
    }
    return { kind: 'unverifiable', reason: `ps_${sanitizeWorkspaceErrorCode(err)}` };
  }
}

async function getCurrentProcessStartTimeMs(): Promise<number> {
  if (!cachedSelfProcessStartPromise) {
    cachedSelfProcessStartPromise = getLocalProcessStartTimeMs(process.pid)
      .then((res) => {
        if (res.kind === 'ok' && Number.isSafeInteger(res.startTimeMs) && res.startTimeMs > 0) {
          return res.startTimeMs;
        }
        return Math.max(1, Date.now() - Math.floor(process.uptime() * 1000));
      })
      .catch(() => Math.max(1, Date.now() - Math.floor(process.uptime() * 1000)));
  }
  return cachedSelfProcessStartPromise;
}

/**
 * Verifies both PID existence and OS process start time to distinguish the original lock owner
 * from a reused PID or inaccessible cross-user process (`EPERM`). Fails closed (`'unverifiable'`)
 * whenever identity cannot be established safely.
 */
export async function inspectLocalProcessIdentity(
  pid: number,
  expectedStartMs: number | null,
  options?: Pick<RetentionLockOptions, 'getProcessStartTimeMs'>
): Promise<ProcessIdentityStatus> {
  const signalState = checkLocalPidSignal(pid);
  if (signalState === 'dead') {
    return 'dead';
  }
  if (signalState !== 'alive') {
    // EPERM or unexpected errno: cannot inspect or verify safely -> fail closed
    return 'unverifiable';
  }

  if (
    expectedStartMs === null ||
    !Number.isSafeInteger(expectedStartMs) ||
    expectedStartMs <= 0
  ) {
    return 'unverifiable';
  }

  const lookup = options?.getProcessStartTimeMs
    ? await options.getProcessStartTimeMs(pid)
    : pid === process.pid
      ? { kind: 'ok' as const, startTimeMs: await getCurrentProcessStartTimeMs() }
      : await getLocalProcessStartTimeMs(pid);

  if (lookup.kind === 'dead') {
    return 'dead';
  }
  if (lookup.kind !== 'ok') {
    return 'unverifiable';
  }

  return Math.abs(lookup.startTimeMs - expectedStartMs) <= PROCESS_START_TOLERANCE_MS
    ? 'alive'
    : 'reused';
}

function parseRetentionLockOwner(raw: string): RetentionLockOwner | null {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    const obj = parsed as Record<string, unknown>;
    if (
      typeof obj.ownerId !== 'string' ||
      !obj.ownerId.trim() ||
      obj.ownerId.length > 256 ||
      typeof obj.pid !== 'number' ||
      !Number.isSafeInteger(obj.pid) ||
      obj.pid <= 0 ||
      obj.pid > 2_147_483_647 ||
      typeof obj.hostname !== 'string' ||
      !obj.hostname.trim() ||
      obj.hostname.length > 255 ||
      typeof obj.acquiredAt !== 'string' ||
      !Number.isFinite(Date.parse(obj.acquiredAt)) ||
      typeof obj.expiresAt !== 'string' ||
      !Number.isFinite(Date.parse(obj.expiresAt))
    ) {
      return null;
    }
    const processStartedAtMs =
      typeof obj.processStartedAtMs === 'number' &&
      Number.isSafeInteger(obj.processStartedAtMs) &&
      obj.processStartedAtMs > 0
        ? obj.processStartedAtMs
        : null;
    return {
      ownerId: obj.ownerId,
      pid: obj.pid,
      hostname: obj.hostname,
      processStartedAtMs,
      acquiredAt: obj.acquiredAt,
      expiresAt: obj.expiresAt,
    };
  } catch {
    return null;
  }
}

async function sleepJittered(baseMs: number): Promise<void> {
  const jitter = Math.floor(Math.random() * 10);
  await new Promise((r) => setTimeout(r, Math.max(5, baseMs + jitter)));
}

function buildReclaimTokenFilename(targetLockFilename: string, expectedDeadOwnerId: string): string {
  const tag = crypto.createHash('sha256').update(expectedDeadOwnerId).digest('hex').slice(0, 16);
  return `${targetLockFilename}.reclaim.${tag}.lock`;
}

/**
 * Strictly verifies on-disk lock/reclaim-token ownership:
 * 1) Target path is a regular non-symlink file inside `realRoot` (`realpath` matches expected path).
 * 2) File contains valid complete owner JSON with positive integer `processStartedAtMs`.
 * 3) On-disk `ownerId` matches `expectedOwnerId` byte-for-byte.
 */
async function verifyLockFileOwnership(
  realRoot: string,
  lockPath: string,
  expectedOwnerId: string
): Promise<boolean> {
  try {
    const resolvedExpected = path.resolve(realRoot, path.basename(lockPath));
    if (canonicalKey(path.resolve(lockPath)) !== canonicalKey(resolvedExpected)) {
      return false;
    }
    const curStat = await fs.promises.lstat(lockPath);
    if (
      curStat.isSymbolicLink() ||
      !curStat.isFile() ||
      curStat.size === 0 ||
      curStat.size > MAX_LOCK_FILE_BYTES
    ) {
      return false;
    }
    const realTarget = await fs.promises.realpath(lockPath);
    if (canonicalKey(realTarget) !== canonicalKey(resolvedExpected)) {
      return false;
    }
    const raw = await fs.promises.readFile(lockPath, 'utf8');
    const parsed = parseRetentionLockOwner(raw);
    return Boolean(
      parsed &&
        parsed.processStartedAtMs !== null &&
        parsed.ownerId === expectedOwnerId
    );
  } catch {
    return false;
  }
}

/**
 * Opens `filePath` exclusively (`O_CREAT | O_EXCL | O_WRONLY`), optionally pauses at a test
 * barrier before writing owner JSON, writes complete owner JSON via the open descriptor, and closes.
 */
async function writeExclusiveLockFile(
  filePath: string,
  owner: RetentionLockOwner,
  onAfterCreateBeforeWrite?: () => Promise<void>
): Promise<void> {
  const flags =
    fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY;
  const fh = await fs.promises.open(filePath, flags, 0o600);
  try {
    if (onAfterCreateBeforeWrite) {
      await onAfterCreateBeforeWrite();
    }
    const buf = Buffer.from(JSON.stringify(owner), 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      const { bytesWritten } = await fh.write(buf, offset, buf.length - offset, offset);
      if (bytesWritten <= 0) {
        throw new Error('LOCK_SHORT_WRITE');
      }
      offset += bytesWritten;
    }
  } finally {
    await fh.close();
  }
}

/**
 * Race-free stale-lock reclamation using a per-dead-owner exclusive (`O_CREAT | O_EXCL`)
 * reclaim token `<lockFilename>.reclaim.<sha256(deadOwnerId)>.lock`.
 *
 * Security invariants:
 * - Only verified dead/reused `ownerId`s are ever reclaimed; malformed/unparseable lockfiles or
 *   reclaim tokens fail closed regardless of age (`C433-MEDIUM-1`).
 * - Verifies reclaim-token ownership immediately after creation AND immediately before `unlink`,
 *   and re-confirms `targetLockPath` still holds `expectedDeadOwnerId` before unlinking.
 * - Releases the reclaim token in `finally` ONLY if still owned by this process.
 */
async function reclaimDeadLockFile(
  realRoot: string,
  targetLockPath: string,
  targetLockFilename: string,
  expectedDeadOwnerId: string,
  staleLockMs: number,
  localHost: string,
  selfStartMs: number,
  depth: number,
  options?: RetentionLockOptions
): Promise<'reclaimed' | 'changed' | 'contended' | 'unsafe'> {
  if (depth >= MAX_RECLAIM_DEPTH) {
    return 'contended';
  }

  const reclaimTokenFilename = buildReclaimTokenFilename(targetLockFilename, expectedDeadOwnerId);
  if (!isSafeControlFilename(reclaimTokenFilename)) {
    return 'unsafe';
  }
  const reclaimTokenPath = path.resolve(realRoot, reclaimTokenFilename);

  try {
    const preStat = await fs.promises.lstat(reclaimTokenPath);
    if (preStat.isSymbolicLink() || !preStat.isFile()) {
      return 'unsafe';
    }
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
      return 'contended';
    }
  }

  const now = Date.now();
  const reclaimOwner: RetentionLockOwner = {
    ownerId: `reclaim:${process.pid}:${localHost}:${crypto.randomUUID()}`,
    pid: process.pid,
    hostname: localHost,
    processStartedAtMs: selfStartMs,
    acquiredAt: new Date(now).toISOString(),
    expiresAt: new Date(now + staleLockMs).toISOString(),
  };

  try {
    await writeExclusiveLockFile(
      reclaimTokenPath,
      reclaimOwner,
      options?.onAfterReclaimTokenCreateBeforeWrite
    );
  } catch (writeErr: unknown) {
    if ((writeErr as NodeJS.ErrnoException | undefined)?.code !== 'EEXIST') {
      return 'contended';
    }

    // Another reclaimer created this reclaim token; check whether it is verified dead/reused.
    // Unparseable/corrupt reclaim tokens fail closed regardless of age.
    let tokenStat: fs.Stats;
    let tokenRaw = '';
    try {
      tokenStat = await fs.promises.lstat(reclaimTokenPath);
      if (tokenStat.isSymbolicLink() || !tokenStat.isFile()) {
        return 'unsafe';
      }
      if (tokenStat.size <= MAX_LOCK_FILE_BYTES) {
        tokenRaw = await fs.promises.readFile(reclaimTokenPath, 'utf8');
      }
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        return 'changed';
      }
      return 'contended';
    }

    const tokenOwner = tokenRaw ? parseRetentionLockOwner(tokenRaw) : null;
    if (!tokenOwner) {
      // Malformed/incomplete reclaim token -> fail closed, NEVER delete by elapsed age
      return 'contended';
    }
    if (tokenOwner.hostname !== localHost || tokenOwner.processStartedAtMs === null) {
      return 'contended';
    }

    const status = await inspectLocalProcessIdentity(
      tokenOwner.pid,
      tokenOwner.processStartedAtMs,
      options
    );
    if (status !== 'dead' && status !== 'reused') {
      return 'contended';
    }

    await reclaimDeadLockFile(
      realRoot,
      reclaimTokenPath,
      reclaimTokenFilename,
      tokenOwner.ownerId,
      staleLockMs,
      localHost,
      selfStartMs,
      depth + 1,
      { getProcessStartTimeMs: options?.getProcessStartTimeMs }
    );
    return 'changed';
  }

  // Sole creator of `reclaimTokenPath` — verify on-disk ownership before touching anything
  try {
    if (!(await verifyLockFileOwnership(realRoot, reclaimTokenPath, reclaimOwner.ownerId))) {
      return 'contended';
    }

    if (options?.onBeforeReclaimUnlink) {
      await options.onBeforeReclaimUnlink();
    }

    // Revalidate reclaim-token ownership immediately BEFORE destructive target inspection & unlink
    if (!(await verifyLockFileOwnership(realRoot, reclaimTokenPath, reclaimOwner.ownerId))) {
      return 'contended';
    }

    const expectedTargetResolved = path.resolve(realRoot, path.basename(targetLockPath));
    let curStat: fs.Stats;
    let curRaw = '';
    try {
      curStat = await fs.promises.lstat(targetLockPath);
      if (curStat.isSymbolicLink() || !curStat.isFile()) {
        return 'unsafe';
      }
      const realTarget = await fs.promises.realpath(targetLockPath);
      if (canonicalKey(realTarget) !== canonicalKey(expectedTargetResolved)) {
        return 'unsafe';
      }
      if (curStat.size <= MAX_LOCK_FILE_BYTES) {
        curRaw = await fs.promises.readFile(targetLockPath, 'utf8');
      }
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        return 'changed';
      }
      return 'contended';
    }

    const currentOwner = curRaw ? parseRetentionLockOwner(curRaw) : null;
    if (!currentOwner || currentOwner.ownerId !== expectedDeadOwnerId) {
      // Target lock changed hands or is corrupt -> never remove!
      return 'changed';
    }

    // Final ownership check immediately prior to unlink
    if (!(await verifyLockFileOwnership(realRoot, reclaimTokenPath, reclaimOwner.ownerId))) {
      return 'contended';
    }

    await fs.promises.unlink(targetLockPath).catch((err: unknown) => {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
        throw err;
      }
    });
    return 'reclaimed';
  } catch {
    return 'contended';
  } finally {
    if (await verifyLockFileOwnership(realRoot, reclaimTokenPath, reclaimOwner.ownerId)) {
      await fs.promises.unlink(reclaimTokenPath).catch(() => {});
    }
  }
}

/**
 * Acquires an atomic cross-process filesystem lock (`O_CREAT | O_EXCL`) inside
 * `workspacesRoot` with full symlink/junction rejection, OS process-identity verification
 * (PID + `processStartedAtMs`), race-free per-dead-owner reclaim tokens, post-create ownership
 * verification, and fail-closed handling of unparseable/corrupt lockfiles.
 *
 * Supported filesystem assumptions & manual-recovery policy:
 * - Single-host local NTFS (Windows) and POSIX local filesystems supporting atomic `O_CREAT | O_EXCL`,
 *   atomic same-directory `rename`, `lstat`/`realpath`, and local OS PID start-time verification.
 * - Multi-host shared network filesystems (e.g., NFS/SMB without distributed lock manager) fail closed.
 * - Unparseable/zero-byte/corrupt lockfiles and `EPERM`/missing-start-time same-host locks NEVER
 *   reclaim automatically by age; manual operator inspection/removal is required once confirmed idle.
 */
export async function acquireRetentionLock(
  workspacesRoot: string,
  lockFilename: string,
  options?: RetentionLockOptions
): Promise<RetentionLockResult> {
  if (!isSafeControlFilename(lockFilename)) {
    return { acquired: false, reason: 'invalid_lock_filename', lockPath: workspacesRoot };
  }

  let rootStat: fs.Stats;
  try {
    rootStat = await fs.promises.lstat(workspacesRoot);
  } catch {
    return { acquired: false, reason: 'missing_workspaces_root', lockPath: workspacesRoot };
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    return { acquired: false, reason: 'unsafe_workspaces_root', lockPath: workspacesRoot };
  }

  const realRoot = await fs.promises.realpath(workspacesRoot).catch(() => null);
  if (!realRoot) {
    return { acquired: false, reason: 'unresolvable_workspaces_root', lockPath: workspacesRoot };
  }

  const lockPath = path.resolve(realRoot, lockFilename);
  const acquireTimeoutMs = Math.max(0, options?.acquireTimeoutMs ?? DEFAULT_LOCK_ACQUIRE_TIMEOUT_MS);
  const staleLockMs = Math.max(1000, options?.staleLockMs ?? DEFAULT_STALE_LOCK_MS);
  const retryDelayMs = Math.max(5, options?.retryDelayMs ?? DEFAULT_LOCK_RETRY_DELAY_MS);
  const localHost = os.hostname();
  const selfStartMs = await getCurrentProcessStartTimeMs();
  const deadlineMs = Date.now() + acquireTimeoutMs;

  const verifiedAliveOwnerIds = new Set<string>();
  let beforeReclaimHookFired = false;
  let reclaimsAttempted = 0;
  let retryCount = 0;

  while (true) {
    // Reject symlinks/junctions/directories at lockPath before touching it
    try {
      const preStat = await fs.promises.lstat(lockPath);
      if (preStat.isSymbolicLink() || !preStat.isFile()) {
        return { acquired: false, reason: 'unsafe_lock_target', lockPath };
      }
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
        return { acquired: false, reason: 'lock_stat_failed', lockPath };
      }
    }

    const now = Date.now();
    const owner: RetentionLockOwner = {
      ownerId: `${process.pid}:${localHost}:${crypto.randomUUID()}`,
      pid: process.pid,
      hostname: localHost,
      processStartedAtMs: selfStartMs,
      acquiredAt: new Date(now).toISOString(),
      expiresAt: new Date(now + staleLockMs).toISOString(),
    };

    let createdExclusive = false;
    try {
      await writeExclusiveLockFile(lockPath, owner, options?.onAfterCreateBeforeWrite);
      createdExclusive = true;
    } catch (writeErr: unknown) {
      if ((writeErr as NodeJS.ErrnoException | undefined)?.code !== 'EEXIST') {
        return { acquired: false, reason: `lock_create_${sanitizeWorkspaceErrorCode(writeErr)}`, lockPath };
      }
    }

    if (createdExclusive) {
      if (options?.onAfterCreateBeforeVerify) {
        await options.onAfterCreateBeforeVerify();
      }

      const verifyOwnership = async (): Promise<boolean> =>
        verifyLockFileOwnership(realRoot, lockPath, owner.ownerId);

      // Fail closed if on-disk lock cannot be confirmed as ours (never delete replacement lock)
      if (!(await verifyOwnership())) {
        return { acquired: false, reason: 'lock_ownership_verification_failed', lockPath };
      }

      const release = async (): Promise<void> => {
        try {
          if (await verifyOwnership()) {
            await fs.promises.unlink(lockPath).catch((err: unknown) => {
              if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
                throw err;
              }
            });
          }
        } catch {
          // Never throw out of finally lock release or unlink another owner's lock
        }
      };

      return { acquired: true, owner, lockPath, verifyOwnership, release };
    }

    // Lock already exists — inspect existing owner carefully
    let existingStat: fs.Stats | null = null;
    let existingRaw = '';
    try {
      existingStat = await fs.promises.lstat(lockPath);
      if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
        return { acquired: false, reason: 'unsafe_lock_target', lockPath };
      }
      if (existingStat.size <= MAX_LOCK_FILE_BYTES) {
        existingRaw = await fs.promises.readFile(lockPath, 'utf8');
      }
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        continue; // Released right as we tried to inspect it
      }
      return { acquired: false, reason: 'lock_inspect_failed', lockPath };
    }

    const existingOwner = existingRaw ? parseRetentionLockOwner(existingRaw) : null;
    let holdReason = 'lock_held_by_live_owner';
    let reclaimTargetOwnerId: string | undefined = undefined;

    if (existingOwner) {
      if (existingOwner.hostname !== localHost) {
        return { acquired: false, reason: 'lock_held_by_remote_host', lockPath };
      }

      const quickSig = checkLocalPidSignal(existingOwner.pid);
      if (quickSig === 'dead') {
        reclaimTargetOwnerId = existingOwner.ownerId;
      } else if (quickSig !== 'alive') {
        holdReason = 'lock_owner_identity_unverifiable';
      } else if (existingOwner.processStartedAtMs === null) {
        holdReason = 'lock_owner_identity_unverifiable';
      } else if (verifiedAliveOwnerIds.has(existingOwner.ownerId)) {
        holdReason = 'lock_held_by_live_owner';
      } else if (
        acquireTimeoutMs > 0 &&
        retryCount === 0 &&
        Date.now() < Date.parse(existingOwner.expiresAt) &&
        Date.now() + retryDelayMs < deadlineMs &&
        !options?.getProcessStartTimeMs &&
        !options?.onBeforeReclaim
      ) {
        retryCount += 1;
        await sleepJittered(retryDelayMs);
        continue;
      } else {
        const identityStatus = await inspectLocalProcessIdentity(
          existingOwner.pid,
          existingOwner.processStartedAtMs,
          options
        );
        if (identityStatus === 'dead' || identityStatus === 'reused') {
          reclaimTargetOwnerId = existingOwner.ownerId;
        } else if (identityStatus === 'unverifiable') {
          holdReason = 'lock_owner_identity_unverifiable';
        } else {
          verifiedAliveOwnerIds.add(existingOwner.ownerId);
          holdReason = 'lock_held_by_live_owner';
        }
      }
    } else {
      // Unparseable / 0-byte / corrupt lockfile: NEVER assume abandoned by age alone!
      // Wait briefly in case a live creator was mid-flush, then fail closed requiring manual recovery.
      holdReason = 'lock_corrupt_manual_recovery_required';
    }

    if (reclaimTargetOwnerId !== undefined && reclaimsAttempted < MAX_DEAD_LOCK_RECLAIMS_PER_ACQUIRE) {
      reclaimsAttempted += 1;
      if (options?.onBeforeReclaim && !beforeReclaimHookFired) {
        beforeReclaimHookFired = true;
        await options.onBeforeReclaim();
      }

      const reclaimRes = await reclaimDeadLockFile(
        realRoot,
        lockPath,
        lockFilename,
        reclaimTargetOwnerId,
        staleLockMs,
        localHost,
        selfStartMs,
        0,
        options
      );
      if (reclaimRes === 'unsafe') {
        return { acquired: false, reason: 'unsafe_lock_target', lockPath };
      }
      if (reclaimRes === 'reclaimed' || reclaimRes === 'changed') {
        continue;
      }
      holdReason = 'lock_reclaim_contended';
    }

    if (Date.now() >= deadlineMs) {
      return { acquired: false, reason: holdReason, lockPath };
    }
    retryCount += 1;
    await sleepJittered(retryDelayMs);
  }
}

const CHECKPOINT_TMP_REGEX = /^\.retention-(?:attempts|scan-runs)\.json\.(\d+)\.[0-9a-f]+\.tmp$/i;
const RECLAIM_TOKEN_SUFFIX_REGEX = /\.reclaim\.[0-9a-f]{16}\.lock/g;
const RECLAIM_TOKEN_REGEX =
  /^\.retention-(?:attempts|scan-runs|claim-[0-9a-f]{24})\.lock(?:\.reclaim\.[0-9a-f]{16}\.lock){1,4}$/;
const LEGACY_RECLAIMING_REGEX =
  /^\.retention-(?:attempts|scan-runs|claim-[0-9a-f]{24})\.lock\.reclaiming\.(\d+)\.[0-9a-f]+$/i;

/**
 * Safely cleans abandoned retention temporary files, C4.3.3/C4.3.4 reclaim tokens (depth 1..3
 * via nested depth <= `MAX_RECLAIM_DEPTH`), and legacy `.lock.reclaiming.*` crash artifacts
 * inside `workspacesRoot`.
 *
 * Security & liveness invariants:
 * - Rejects symlinks, junctions, and non-files via `lstat`.
 * - NEVER deletes checkpoint `.tmp` or legacy `.reclaiming.<pid>.<hex>` files when the embedded
 *   PID is alive (`process.kill` non-`ESRCH`) regardless of age.
 * - Verifies `inspectLocalProcessIdentity()` on `.reclaim.*` tokens and NEVER auto-deletes corrupt
 *   or unparseable reclaim tokens by elapsed age (`C433-MEDIUM-1`).
 * - Respects `MAX_RECLAIM_DEPTH = 4` (`depth < MAX_RECLAIM_DEPTH` recoverable via `reclaimDeadLockFile()`).
 * - Never touches live `.retention-*.lock`, `.retention-claim-*.lock`, `.retention-*.json`, or
 *   `.quarantined.*` files.
 */
export async function pruneStaleRetentionArtifacts(
  workspacesRoot: string,
  options?: {
    staleLockMs?: number;
    getProcessStartTimeMs?: (pid: number) => Promise<ProcessStartTimeLookupResult>;
    warn?: (msg: string) => void;
  }
): Promise<PruneRetentionArtifactsResult> {
  const res: PruneRetentionArtifactsResult = {
    cleaned: 0,
    skippedLive: 0,
    skippedUnsafe: 0,
    errors: 0,
  };
  const warn = options?.warn ?? createBoundedWarnLogger();
  const staleLockMs = Math.max(1000, options?.staleLockMs ?? DEFAULT_STALE_LOCK_MS);
  const localHost = os.hostname();
  const selfStartMs = await getCurrentProcessStartTimeMs();

  let rootStat: fs.Stats;
  try {
    rootStat = await fs.promises.lstat(workspacesRoot);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return res;
    }
    res.errors += 1;
    warn(
      `[SentinelAudit Retention] Artifact prune root stat failed (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
    );
    return res;
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    res.skippedUnsafe += 1;
    return res;
  }

  const realRoot = await fs.promises.realpath(workspacesRoot).catch(() => null);
  if (!realRoot) {
    res.errors += 1;
    return res;
  }

  let entries: fs.Dirent[];
  try {
    entries = (await fs.promises.readdir(realRoot, { withFileTypes: true })).sort((a, b) =>
      compareCodeUnits(a.name, b.name)
    );
  } catch (err: unknown) {
    res.errors += 1;
    warn(
      `[SentinelAudit Retention] Failed reading workspace root for artifact cleanup (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
    );
    return res;
  }

  let processed = 0;
  for (const entry of entries) {
    if (processed >= MAX_PRUNE_ARTIFACTS_PER_CALL) {
      break;
    }

    const name = entry.name;
    const tmpMatch = CHECKPOINT_TMP_REGEX.exec(name);
    const reclaimTokenMatch = RECLAIM_TOKEN_REGEX.test(name);
    const legacyMatch = LEGACY_RECLAIMING_REGEX.exec(name);

    if (!tmpMatch && !reclaimTokenMatch && !legacyMatch) {
      continue;
    }
    processed += 1;

    const fullPath = path.resolve(realRoot, name);
    let st: fs.Stats;
    try {
      st = await fs.promises.lstat(fullPath);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
        res.errors += 1;
      }
      continue;
    }

    if (st.isSymbolicLink() || !st.isFile()) {
      res.skippedUnsafe += 1;
      continue;
    }

    if (tmpMatch) {
      const pid = Number(tmpMatch[1]);
      if (isLocalPidAlive(pid)) {
        res.skippedLive += 1;
        continue;
      }
      try {
        const reStat = await fs.promises.lstat(fullPath);
        if (reStat.isSymbolicLink() || !reStat.isFile()) {
          res.skippedUnsafe += 1;
          continue;
        }
        await fs.promises.unlink(fullPath);
        res.cleaned += 1;
      } catch (err: unknown) {
        if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
          res.errors += 1;
          warn(
            `[SentinelAudit Retention] Failed cleaning stale checkpoint tmp (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
          );
        }
      }
      continue;
    }

    if (legacyMatch) {
      const legacyPid = Number(legacyMatch[1]);
      if (isLocalPidAlive(legacyPid)) {
        res.skippedLive += 1;
        continue;
      }
      let raw = '';
      if (st.size > 0 && st.size <= MAX_LOCK_FILE_BYTES) {
        raw = await fs.promises.readFile(fullPath, 'utf8').catch(() => '');
      }
      const parsed = raw ? parseRetentionLockOwner(raw) : null;
      if (parsed) {
        if (parsed.hostname !== localHost || parsed.processStartedAtMs === null) {
          res.skippedLive += 1;
          continue;
        }
        const status = await inspectLocalProcessIdentity(
          parsed.pid,
          parsed.processStartedAtMs,
          { getProcessStartTimeMs: options?.getProcessStartTimeMs }
        );
        if (status !== 'dead' && status !== 'reused') {
          res.skippedLive += 1;
          continue;
        }
      }
      try {
        const reStat = await fs.promises.lstat(fullPath);
        if (reStat.isSymbolicLink() || !reStat.isFile()) {
          res.skippedUnsafe += 1;
          continue;
        }
        await fs.promises.unlink(fullPath);
        res.cleaned += 1;
      } catch (err: unknown) {
        if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
          res.errors += 1;
        }
      }
      continue;
    }

    // Valid C4.3.3/C4.3.4 reclaim token (depth 1..MAX_RECLAIM_DEPTH): validate owner identity first.
    const suffixMatches = name.match(RECLAIM_TOKEN_SUFFIX_REGEX);
    const tokenDepth = suffixMatches ? suffixMatches.length : 1;

    let rawToken = '';
    if (st.size <= MAX_LOCK_FILE_BYTES) {
      try {
        rawToken = await fs.promises.readFile(fullPath, 'utf8');
      } catch (err: unknown) {
        if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
          res.errors += 1;
        }
        continue;
      }
    }

    const tokenOwner = rawToken ? parseRetentionLockOwner(rawToken) : null;
    if (!tokenOwner || tokenOwner.hostname !== localHost || tokenOwner.processStartedAtMs === null) {
      // Unparseable/corrupt, foreign-host, or missing-start-time reclaim token -> fail closed!
      res.skippedLive += 1;
      continue;
    }

    const status = await inspectLocalProcessIdentity(
      tokenOwner.pid,
      tokenOwner.processStartedAtMs,
      { getProcessStartTimeMs: options?.getProcessStartTimeMs }
    );
    if (status !== 'dead' && status !== 'reused') {
      res.skippedLive += 1;
      continue;
    }

    // Enforce bounded MAX_RECLAIM_DEPTH without creating tokens past depth MAX_RECLAIM_DEPTH
    if (tokenDepth >= MAX_RECLAIM_DEPTH) {
      res.skippedLive += 1;
      warn(
        `[SentinelAudit Retention] Reclaim token ${name} at MAX_RECLAIM_DEPTH (${MAX_RECLAIM_DEPTH}); manual intervention required.`
      );
      continue;
    }

    const outcome = await reclaimDeadLockFile(
      realRoot,
      fullPath,
      name,
      tokenOwner.ownerId,
      staleLockMs,
      localHost,
      selfStartMs,
      tokenDepth,
      { getProcessStartTimeMs: options?.getProcessStartTimeMs }
    );
    if (outcome === 'reclaimed') {
      res.cleaned += 1;
    } else if (outcome === 'unsafe') {
      res.skippedUnsafe += 1;
    } else if (outcome === 'contended') {
      res.skippedLive += 1;
    }
  }

  return res;
}

function emptyAttemptsCheckpoint(): AttemptsRetentionCheckpoint {
  return {
    attemptAuditCursor: '',
    attemptIdCursor: '',
    cycleGen: 0,
    updatedAt: '',
  };
}

function emptyScanRunsCheckpoint(): ScanRunsRetentionCheckpoint {
  return {
    auditId: '',
    scanId: '',
    leaseDir: '',
    cycleGen: 0,
    resumeWindowStart: '',
    overflowAudit: '',
    completedWatermarkAuditId: '',
    completedInCycle: [],
    perAuditResume: {},
    updatedAt: '',
  };
}

/**
 * Enumerates existing `<stateFilename>.quarantined.*` artifacts in `workspacesRoot` up to a
 * bounded limit, rejecting symlinks, junctions, and non-regular files.
 */
async function findQuarantinedCheckpointFiles(
  workspacesRoot: string,
  stateFilename: string
): Promise<{ kind: 'none' } | { kind: 'found'; files: string[] } | { kind: 'unsafe'; reason: string }> {
  let realRoot: string;
  try {
    const rootStat = await fs.promises.lstat(workspacesRoot);
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      return { kind: 'unsafe', reason: 'unsafe_workspaces_root' };
    }
    realRoot = await fs.promises.realpath(workspacesRoot);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return { kind: 'none' };
    }
    return { kind: 'unsafe', reason: `root_${sanitizeWorkspaceErrorCode(err)}` };
  }

  let entries: fs.Dirent[];
  try {
    entries = (await fs.promises.readdir(realRoot, { withFileTypes: true })).sort((a, b) =>
      compareCodeUnits(a.name, b.name)
    );
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return { kind: 'none' };
    }
    return { kind: 'unsafe', reason: `readdir_${sanitizeWorkspaceErrorCode(err)}` };
  }

  const prefix = `${stateFilename}.quarantined.`;
  const found: string[] = [];
  for (const entry of entries) {
    if (!entry.name.startsWith(prefix)) {
      continue;
    }
    const fullPath = path.resolve(realRoot, entry.name);
    let st: fs.Stats;
    try {
      st = await fs.promises.lstat(fullPath);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        continue;
      }
      return { kind: 'unsafe', reason: `quarantine_stat_${sanitizeWorkspaceErrorCode(err)}` };
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      return { kind: 'unsafe', reason: 'unsafe_quarantined_checkpoint' };
    }
    found.push(entry.name);
    if (found.length >= MAX_PRUNE_ARTIFACTS_PER_CALL) {
      break;
    }
  }

  return found.length > 0 ? { kind: 'found', files: found } : { kind: 'none' };
}

async function readJsonStateSafelyDetailed<T>(
  workspacesRoot: string,
  stateFilename: string,
  emptyFallback: () => T,
  normalize: (obj: Record<string, unknown>) => T,
  warn: (msg: string) => void
): Promise<CheckpointReadResult<T>> {
  const statePath = path.resolve(workspacesRoot, stateFilename);
  let stat: fs.Stats;
  try {
    stat = await fs.promises.lstat(statePath);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      const quarantined = await findQuarantinedCheckpointFiles(workspacesRoot, stateFilename);
      if (quarantined.kind === 'unsafe') {
        warn(`[SentinelAudit Retention] Unsafe quarantine state detected (${quarantined.reason}).`);
        return { status: 'unsafe', reason: quarantined.reason };
      }
      if (quarantined.kind === 'found') {
        warn(
          `[SentinelAudit Retention] Quarantined checkpoint artifacts exist (${quarantined.files.slice(0, 3).join(', ')}); manual operator recovery required before retention can resume.`
        );
        return {
          status: 'quarantined',
          reason: 'checkpoint_quarantined_manual_recovery_required',
          quarantinedFiles: quarantined.files,
        };
      }
      return { status: 'missing', checkpoint: emptyFallback() };
    }
    warn(
      `[SentinelAudit Retention] Unable to inspect checkpoint file (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
    );
    return { status: 'unsafe', reason: `stat_${sanitizeWorkspaceErrorCode(err)}` };
  }

  if (stat.isSymbolicLink() || !stat.isFile()) {
    warn('[SentinelAudit Retention] Refusing symlink or non-file checkpoint path.');
    return { status: 'unsafe', reason: 'unsafe_checkpoint_target' };
  }

  if (stat.size > MAX_RETENTION_STATE_BYTES) {
    warn(
      `[SentinelAudit Retention] Checkpoint file size (${stat.size} bytes) exceeds max bound (${MAX_RETENTION_STATE_BYTES}); failing closed.`
    );
    return {
      status: 'oversized',
      reason: 'exceeds_max_retention_state_bytes',
      size: stat.size,
    };
  }

  if (stat.size === 0) {
    warn('[SentinelAudit Retention] Checkpoint file is 0 bytes (corrupt); failing closed.');
    return { status: 'corrupt', reason: 'empty_checkpoint_file' };
  }

  try {
    const raw = await fs.promises.readFile(statePath, 'utf8');
    if (Buffer.byteLength(raw, 'utf8') > MAX_RETENTION_STATE_BYTES) {
      return {
        status: 'oversized',
        reason: 'exceeds_max_retention_state_bytes',
        size: Buffer.byteLength(raw, 'utf8'),
      };
    }
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      warn('[SentinelAudit Retention] Malformed checkpoint object; failing closed.');
      return { status: 'corrupt', reason: 'non_object_checkpoint' };
    }
    return { status: 'ok', checkpoint: normalize(parsed as Record<string, unknown>) };
  } catch {
    warn('[SentinelAudit Retention] Unparseable checkpoint JSON; failing closed.');
    return { status: 'corrupt', reason: 'malformed_json' };
  }
}

function normalizeAttemptsCheckpoint(obj: Record<string, unknown>): AttemptsRetentionCheckpoint {
  return {
    attemptAuditCursor:
      typeof obj.attemptAuditCursor === 'string' && obj.attemptAuditCursor.length <= MAX_SAFE_DIR_NAME_LEN
        ? obj.attemptAuditCursor
        : '',
    attemptIdCursor:
      typeof obj.attemptIdCursor === 'string' && obj.attemptIdCursor.length <= MAX_SAFE_DIR_NAME_LEN
        ? obj.attemptIdCursor
        : '',
    cycleGen:
      typeof obj.cycleGen === 'number' && Number.isSafeInteger(obj.cycleGen) && obj.cycleGen >= 0
        ? obj.cycleGen
        : 0,
    updatedAt: typeof obj.updatedAt === 'string' ? obj.updatedAt : '',
  };
}

function normalizeScanRunsCheckpoint(obj: Record<string, unknown>): ScanRunsRetentionCheckpoint {
  const resumeOut: Record<string, ScanRunResumePosition> = {};
  if (obj.perAuditResume && typeof obj.perAuditResume === 'object' && !Array.isArray(obj.perAuditResume)) {
    const entries = Object.entries(obj.perAuditResume as Record<string, unknown>);
    for (const [auditKey, val] of entries.slice(0, MAX_PER_AUDIT_RESUME_ENTRIES)) {
      if (!isSafeDirectoryName(auditKey) || !val || typeof val !== 'object' || Array.isArray(val)) {
        continue;
      }
      const r = val as Record<string, unknown>;
      if (isSafeDirectoryName(String(r.scanId ?? '')) && isSafeDirectoryName(String(r.leaseDir ?? ''))) {
        resumeOut[auditKey] = { scanId: String(r.scanId), leaseDir: String(r.leaseDir) };
      }
    }
  }

  const completedOut: string[] = [];
  if (Array.isArray(obj.completedInCycle)) {
    const seen = new Set<string>();
    for (const item of obj.completedInCycle) {
      if (typeof item === 'string' && isSafeDirectoryName(item) && !seen.has(item)) {
        seen.add(item);
        completedOut.push(item);
        if (completedOut.length >= MAX_COMPLETED_IN_CYCLE_ENTRIES) {
          break;
        }
      }
    }
  }

  return {
    auditId:
      typeof obj.auditId === 'string' && (obj.auditId === '' || isSafeDirectoryName(obj.auditId))
        ? obj.auditId
        : '',
    scanId:
      typeof obj.scanId === 'string' && (obj.scanId === '' || isSafeDirectoryName(obj.scanId))
        ? obj.scanId
        : '',
    leaseDir:
      typeof obj.leaseDir === 'string' && (obj.leaseDir === '' || isSafeDirectoryName(obj.leaseDir))
        ? obj.leaseDir
        : '',
    cycleGen:
      typeof obj.cycleGen === 'number' && Number.isSafeInteger(obj.cycleGen) && obj.cycleGen >= 0
        ? obj.cycleGen
        : 0,
    resumeWindowStart:
      typeof obj.resumeWindowStart === 'string' &&
      (obj.resumeWindowStart === '' || isSafeDirectoryName(obj.resumeWindowStart))
        ? obj.resumeWindowStart
        : '',
    overflowAudit:
      typeof obj.overflowAudit === 'string' &&
      (obj.overflowAudit === '' || isSafeDirectoryName(obj.overflowAudit))
        ? obj.overflowAudit
        : '',
    completedWatermarkAuditId:
      typeof obj.completedWatermarkAuditId === 'string' &&
      (obj.completedWatermarkAuditId === '' || isSafeDirectoryName(obj.completedWatermarkAuditId))
        ? obj.completedWatermarkAuditId
        : '',
    completedInCycle: completedOut,
    perAuditResume: resumeOut,
    updatedAt: typeof obj.updatedAt === 'string' ? obj.updatedAt : '',
  };
}

/**
 * Moves a corrupt or oversized checkpoint file to `<stateFilename>.quarantined.<ts>.<hex>` under the
 * checkpoint lock so diagnostic evidence is preserved without treating broken state as empty.
 */
async function quarantineInvalidCheckpointFile(
  workspacesRoot: string,
  stateFilename: string,
  lockFilename: string,
  emptyFallback: () => unknown,
  normalize: (obj: Record<string, unknown>) => unknown,
  warn: (msg: string) => void
): Promise<boolean> {
  const statePath = path.resolve(workspacesRoot, stateFilename);
  return withInProcessMutex(statePath, async () => {
    const lock = await acquireRetentionLock(workspacesRoot, lockFilename);
    if (!lock.acquired) {
      warn(`[SentinelAudit Retention] Unable to lock checkpoint for quarantine (${lock.reason}).`);
      return false;
    }

    try {
      const check = await readJsonStateSafelyDetailed(
        workspacesRoot,
        stateFilename,
        emptyFallback,
        normalize,
        () => {}
      );
      if (check.status !== 'corrupt' && check.status !== 'oversized') {
        return check.status === 'ok';
      }
      if (!(await lock.verifyOwnership())) {
        return false;
      }
      const quarantinePath = path.resolve(
        workspacesRoot,
        `${stateFilename}.quarantined.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`
      );
      await fs.promises.rename(statePath, quarantinePath);
      warn(
        `[SentinelAudit Retention] Quarantined ${check.status} checkpoint file to ${path.basename(quarantinePath)}. Manual operator recovery is required.`
      );
      return true;
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        return true;
      }
      warn(
        `[SentinelAudit Retention] Failed quarantining invalid checkpoint file (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
      );
      return false;
    } finally {
      await lock.release();
    }
  });
}

/**
 * Coordinates checkpoint updates across threads AND OS worker processes via atomic lockfile,
 * re-reading current state under lock, refusing to overwrite corrupt/oversized/quarantined/unsafe
 * state, merging monotonically, verifying lock ownership prior to atomic rename, and cleaning temps.
 */
async function updateLockedCheckpoint<T extends { updatedAt: string }>(
  workspacesRoot: string,
  stateFilename: string,
  lockFilename: string,
  emptyFallback: () => T,
  normalize: (obj: Record<string, unknown>) => T,
  merge: (latest: T) => T,
  warn: (msg: string) => void
): Promise<boolean> {
  const statePath = path.resolve(workspacesRoot, stateFilename);
  return withInProcessMutex(statePath, async () => {
    const lock = await acquireRetentionLock(workspacesRoot, lockFilename);
    if (!lock.acquired) {
      warn(`[SentinelAudit Retention] Skipping checkpoint write (${lock.reason}).`);
      return false;
    }

    const tmpName = `${stateFilename}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const tmpPath = path.resolve(workspacesRoot, tmpName);

    try {
      await pruneStaleRetentionArtifacts(workspacesRoot, { warn });

      const readRes = await readJsonStateSafelyDetailed(
        workspacesRoot,
        stateFilename,
        emptyFallback,
        normalize,
        warn
      );
      if (readRes.status === 'unsafe') {
        warn('[SentinelAudit Retention] Refusing checkpoint commit against unsafe target.');
        return false;
      }
      if (readRes.status === 'quarantined') {
        warn('[SentinelAudit Retention] Refusing checkpoint commit while quarantine artifact(s) exist.');
        return false;
      }
      if (readRes.status === 'corrupt' || readRes.status === 'oversized') {
        if (await lock.verifyOwnership()) {
          const quarantinePath = path.resolve(
            workspacesRoot,
            `${stateFilename}.quarantined.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`
          );
          await fs.promises.rename(statePath, quarantinePath).catch(() => {});
          warn(
            `[SentinelAudit Retention] Quarantined ${readRes.status} checkpoint file to ${path.basename(quarantinePath)}; skipping commit.`
          );
        }
        return false;
      }

      const merged = {
        ...merge(readRes.checkpoint),
        updatedAt: new Date().toISOString(),
      };
      const serialized = JSON.stringify(merged);
      if (Buffer.byteLength(serialized, 'utf8') > MAX_RETENTION_STATE_BYTES) {
        warn('[SentinelAudit Retention] Serialized checkpoint exceeds maximum safe byte limit; aborting commit.');
        return false;
      }

      await fs.promises.writeFile(tmpPath, serialized, {
        encoding: 'utf8',
        mode: 0o600,
        flag: 'wx',
      });

      if (!(await lock.verifyOwnership())) {
        warn('[SentinelAudit Retention] Lost checkpoint lock ownership before rename; aborting commit.');
        return false;
      }

      try {
        await fs.promises.rename(tmpPath, statePath);
      } catch (renameErr: unknown) {
        const code = (renameErr as NodeJS.ErrnoException | undefined)?.code;
        if (code === 'EPERM' || code === 'EBUSY') {
          await new Promise((r) => setTimeout(r, 15));
          if (!(await lock.verifyOwnership())) {
            warn('[SentinelAudit Retention] Lost checkpoint lock ownership on retry; aborting commit.');
            return false;
          }
          await fs.promises.rename(tmpPath, statePath);
        } else {
          throw renameErr;
        }
      }

      return true;
    } catch (writeErr: unknown) {
      warn(
        `[SentinelAudit Retention] Durable checkpoint update failed (errorCode=${sanitizeWorkspaceErrorCode(writeErr)}).`
      );
      return false;
    } finally {
      await fs.promises.unlink(tmpPath).catch(() => {});
      await lock.release();
    }
  });
}

export async function readAttemptsCheckpointDetailed(
  workspacesRoot: string,
  warn: (msg: string) => void = createBoundedWarnLogger()
): Promise<CheckpointReadResult<AttemptsRetentionCheckpoint>> {
  return readJsonStateSafelyDetailed(
    workspacesRoot,
    RETENTION_ATTEMPTS_STATE_FILENAME,
    emptyAttemptsCheckpoint,
    normalizeAttemptsCheckpoint,
    warn
  );
}

export async function readAttemptsCheckpoint(
  workspacesRoot: string,
  warn: (msg: string) => void = createBoundedWarnLogger()
): Promise<AttemptsRetentionCheckpoint> {
  const res = await readAttemptsCheckpointDetailed(workspacesRoot, warn);
  if (res.status === 'ok' || res.status === 'missing') {
    return res.checkpoint;
  }
  return emptyAttemptsCheckpoint();
}

export async function writeAttemptsCheckpointMonotonic(
  workspacesRoot: string,
  update: {
    startCycleGen: number;
    auditCursor: string;
    attemptCursor: string;
    wrappedToStart: boolean;
  },
  warn: (msg: string) => void = createBoundedWarnLogger()
): Promise<boolean> {
  return updateLockedCheckpoint(
    workspacesRoot,
    RETENTION_ATTEMPTS_STATE_FILENAME,
    RETENTION_ATTEMPTS_LOCK_FILENAME,
    emptyAttemptsCheckpoint,
    normalizeAttemptsCheckpoint,
    (latest) => {
      if (latest.cycleGen > update.startCycleGen) {
        return latest;
      }
      if (update.wrappedToStart) {
        return {
          attemptAuditCursor: '',
          attemptIdCursor: '',
          cycleGen: update.startCycleGen + 1,
          updatedAt: '',
        };
      }
      const nextIsGreater =
        compareCodeUnits(update.auditCursor, latest.attemptAuditCursor) > 0 ||
        (update.auditCursor === latest.attemptAuditCursor &&
          compareCodeUnits(update.attemptCursor, latest.attemptIdCursor) > 0);
      if (!nextIsGreater && latest.cycleGen === update.startCycleGen) {
        return latest;
      }
      return {
        attemptAuditCursor: update.auditCursor,
        attemptIdCursor: update.attemptCursor,
        cycleGen: update.startCycleGen,
        updatedAt: '',
      };
    },
    warn
  );
}

export async function readScanRunsCheckpointDetailed(
  workspacesRoot: string,
  warn: (msg: string) => void = createBoundedWarnLogger()
): Promise<CheckpointReadResult<ScanRunsRetentionCheckpoint>> {
  return readJsonStateSafelyDetailed(
    workspacesRoot,
    RETENTION_SCAN_RUNS_STATE_FILENAME,
    emptyScanRunsCheckpoint,
    normalizeScanRunsCheckpoint,
    warn
  );
}

export async function readScanRunsCheckpoint(
  workspacesRoot: string,
  warn: (msg: string) => void = createBoundedWarnLogger()
): Promise<ScanRunsRetentionCheckpoint> {
  const res = await readScanRunsCheckpointDetailed(workspacesRoot, warn);
  if (res.status === 'ok' || res.status === 'missing') {
    return res.checkpoint;
  }
  return emptyScanRunsCheckpoint();
}

function compareScanRunCursors(
  aAudit: string,
  aScan: string,
  aLease: string,
  bAudit: string,
  bScan: string,
  bLease: string
): number {
  const cmpAudit = compareCodeUnits(aAudit, bAudit);
  if (cmpAudit !== 0) return cmpAudit;
  const cmpScan = compareCodeUnits(aScan, bScan);
  if (cmpScan !== 0) return cmpScan;
  return compareCodeUnits(aLease, bLease);
}

export interface ScanRunsCheckpointUpdateInput {
  snapshotCycleGen: number;
  effectiveCycleGen: number;
  wrappedFromPrevCycle: boolean;
  emptyWorkspace: boolean;
  wrappedToStart: boolean;
  lastTouchedAudit: string;
  lastExaminedScan: string;
  lastExaminedLease: string;
  validAuditNames: string[];
  updatedResumeEntries: Record<string, ScanRunResumePosition>;
  completedAuditNames: string[];
  overflowedAudit?: string;
}

/**
 * Atomically merges scan-run progress under `.retention-scan-runs.lock` guaranteeing:
 * - No regression of `cycleGen` or composite `(auditId, scanId, leaseDir)` cursors.
 * - Older workers cannot resurrect `perAuditResume` entries completed in the same or newer cycle.
 * - Empty workspace scans monotonically advance `cycleGen` instead of resetting to `0`.
 * - Bounded 64-entry `perAuditResume` window rotates cleanly past `overflowAudit` once active
 *   entries drain, guaranteeing eventual coverage even when >64 audits contain >scanCap dirs.
 */
export async function writeScanRunsCheckpointMonotonic(
  workspacesRoot: string,
  update: ScanRunsCheckpointUpdateInput,
  warn: (msg: string) => void = createBoundedWarnLogger()
): Promise<boolean> {
  const validAuditSet = new Set(update.validAuditNames.filter((n) => isSafeDirectoryName(n)));
  const completedKeysSet = new Set(update.completedAuditNames.filter((n) => isSafeDirectoryName(n)));

  return updateLockedCheckpoint(
    workspacesRoot,
    RETENTION_SCAN_RUNS_STATE_FILENAME,
    RETENTION_SCAN_RUNS_LOCK_FILENAME,
    emptyScanRunsCheckpoint,
    normalizeScanRunsCheckpoint,
    (latest) => {
      if (update.emptyWorkspace) {
        return {
          auditId: '',
          scanId: '',
          leaseDir: '',
          cycleGen: Math.max(latest.cycleGen + 1, update.effectiveCycleGen + 1),
          resumeWindowStart: '',
          overflowAudit: '',
          completedWatermarkAuditId: '',
          completedInCycle: [],
          perAuditResume: {},
          updatedAt: '',
        };
      }

      // If another worker already advanced beyond `effectiveCycleGen`, keep newer generation intact
      if (latest.cycleGen > update.effectiveCycleGen) {
        return latest;
      }

      const sameCycleAsLatest = latest.cycleGen === update.effectiveCycleGen;
      const transitioningFromSnapshot =
        update.wrappedFromPrevCycle && latest.cycleGen === update.snapshotCycleGen;

      if (!sameCycleAsLatest && !transitioningFromSnapshot) {
        return latest;
      }

      // 1) Combine completed-in-cycle audits from latest (same cycle) + this sweep
      const combinedCompleted = new Set<string>();
      if (sameCycleAsLatest) {
        for (const name of latest.completedInCycle) {
          if (validAuditSet.has(name)) {
            combinedCompleted.add(name);
          }
        }
      }
      for (const name of completedKeysSet) {
        if (validAuditSet.has(name)) {
          combinedCompleted.add(name);
        }
      }

      // Track monotonic per-cycle completion watermark when >128 audits complete in the same cycle
      let nextWatermark = sameCycleAsLatest ? latest.completedWatermarkAuditId : '';
      const sortedCompleted = Array.from(combinedCompleted).sort(compareCodeUnits);
      let keptCompleted = sortedCompleted;
      if (sortedCompleted.length > MAX_COMPLETED_IN_CYCLE_ENTRIES) {
        const evictCount = sortedCompleted.length - MAX_COMPLETED_IN_CYCLE_ENTRIES;
        const maxEvicted = sortedCompleted[evictCount - 1];
        if (!nextWatermark || compareCodeUnits(maxEvicted, nextWatermark) > 0) {
          nextWatermark = maxEvicted;
        }
        keptCompleted = sortedCompleted.slice(evictCount);
      }

      // 2) Preserve latest perAuditResume entries (FIFO order) minus invalidated/completed audits
      const mergedResume: Record<string, ScanRunResumePosition> = {};
      for (const [k, v] of Object.entries(latest.perAuditResume)) {
        if (validAuditSet.has(k) && !combinedCompleted.has(k)) {
          mergedResume[k] = v;
        }
      }

      // 3) Apply our updated incomplete audit positions without exceeding 64 slots and without
      //    resurrecting any audit already completed in this cycle (including past watermark)
      let windowOverflowCandidate = sameCycleAsLatest ? latest.overflowAudit : '';
      if (
        update.overflowedAudit &&
        isSafeDirectoryName(update.overflowedAudit) &&
        (!windowOverflowCandidate || compareCodeUnits(update.overflowedAudit, windowOverflowCandidate) < 0)
      ) {
        windowOverflowCandidate = update.overflowedAudit;
      }

      for (const [k, ours] of Object.entries(update.updatedResumeEntries)) {
        if (!isSafeDirectoryName(k) || !validAuditSet.has(k) || combinedCompleted.has(k)) {
          continue;
        }
        const prev = mergedResume[k];
        if (prev) {
          const isNewer =
            compareCodeUnits(ours.scanId, prev.scanId) > 0 ||
            (ours.scanId === prev.scanId && compareCodeUnits(ours.leaseDir, prev.leaseDir) > 0);
          if (isNewer) {
            mergedResume[k] = ours;
          }
          continue;
        }

        // Prevent lagging same-cycle workers from resurrecting evicted completed audits
        if (sameCycleAsLatest && nextWatermark && compareCodeUnits(k, nextWatermark) <= 0) {
          continue;
        }

        if (Object.keys(mergedResume).length < MAX_PER_AUDIT_RESUME_ENTRIES) {
          mergedResume[k] = ours;
        } else if (!windowOverflowCandidate || compareCodeUnits(k, windowOverflowCandidate) < 0) {
          windowOverflowCandidate = k;
        }
      }

      const finalResume = Object.fromEntries(
        Object.entries(mergedResume).slice(0, MAX_PER_AUDIT_RESUME_ENTRIES)
      );

      // Update fair window rotation when held resume entries have drained and overflow was observed
      let nextWindowStart = latest.resumeWindowStart;
      let nextOverflowAudit =
        windowOverflowCandidate && validAuditSet.has(windowOverflowCandidate)
          ? windowOverflowCandidate
          : '';
      if (nextWindowStart && !update.validAuditNames.some((n) => compareCodeUnits(n, nextWindowStart) >= 0)) {
        nextWindowStart = '';
      }

      if (update.wrappedToStart) {
        if (Object.keys(finalResume).length === 0) {
          if (nextOverflowAudit) {
            nextWindowStart = nextOverflowAudit;
            nextOverflowAudit = '';
          } else {
            nextWindowStart = '';
          }
        }
        return {
          auditId: '',
          scanId: '',
          leaseDir: '',
          cycleGen: update.effectiveCycleGen + 1,
          resumeWindowStart: nextWindowStart,
          overflowAudit: nextOverflowAudit,
          completedWatermarkAuditId: '',
          completedInCycle: [],
          perAuditResume: finalResume,
          updatedAt: '',
        };
      }

      let nextAuditId = update.lastTouchedAudit;
      let nextScanId = update.lastExaminedScan;
      let nextLeaseDir = update.lastExaminedLease;

      if (sameCycleAsLatest && latest.auditId) {
        const cmp = compareScanRunCursors(
          nextAuditId,
          nextScanId,
          nextLeaseDir,
          latest.auditId,
          latest.scanId,
          latest.leaseDir
        );
        if (cmp < 0) {
          nextAuditId = latest.auditId;
          nextScanId = latest.scanId;
          nextLeaseDir = latest.leaseDir;
        }
      }

      return {
        auditId: nextAuditId,
        scanId: nextScanId,
        leaseDir: nextLeaseDir,
        cycleGen: update.effectiveCycleGen,
        resumeWindowStart: nextWindowStart,
        overflowAudit: nextOverflowAudit,
        completedWatermarkAuditId: nextWatermark,
        completedInCycle: keptCompleted,
        perAuditResume: finalResume,
        updatedAt: '',
      };
    },
    warn
  );
}

/**
 * Claims an exclusive in-process AND cross-process lock on `targetDir` before removing it via
 * C4.2.1's `safeRemoveContainedDir()`. Ensures concurrent processes on supported local/single-host
 * filesystems cannot both report `deleted` for the same directory and already-missing dirs return `'missing'`.
 *
 * Crash recovery of abandoned `.retention-claim-<hash>.lock` files delegates directly to
 * `acquireRetentionLock()`, which uses OS process-identity verification (`PID + processStartedAtMs`)
 * and per-dead-owner `.reclaim.<hash>.lock` exclusive tokens.
 */
export async function tryClaimAndRemoveContainedDir(
  targetDir: string,
  allowedParentDir: string,
  boundaryRootDir: string = allowedParentDir,
  claimRootDir: string = boundaryRootDir,
  lockOptions?: RetentionLockOptions
): Promise<'deleted' | 'missing' | 'already_claimed'> {
  const preChain = verifyCanonicalPathChainSync(targetDir, boundaryRootDir, {
    requireTargetExists: false,
    requireTargetDirectory: true,
    errorCode: 'UNSAFE_CLEANUP_TARGET',
  });
  if (!preChain.targetExists) {
    return 'missing';
  }

  const dedupKey = canonicalKey(preChain.expectedCanonicalTarget);
  const existingPromise = activeDeletionClaims.get(dedupKey);
  if (existingPromise) {
    const outcome = await existingPromise;
    return outcome === 'deleted' ? 'already_claimed' : outcome;
  }

  const runClaimedRemoval = async (): Promise<'deleted' | 'missing' | 'already_claimed'> => {
    const claimHash = crypto.createHash('sha256').update(dedupKey).digest('hex').slice(0, 24);
    const claimLockName = `${RETENTION_CLAIM_LOCK_PREFIX}${claimHash}.lock`;
    const claimLock = await acquireRetentionLock(claimRootDir, claimLockName, {
      acquireTimeoutMs: lockOptions?.acquireTimeoutMs ?? 0,
      staleLockMs: lockOptions?.staleLockMs ?? DEFAULT_STALE_LOCK_MS,
      retryDelayMs: lockOptions?.retryDelayMs,
      getProcessStartTimeMs: lockOptions?.getProcessStartTimeMs,
      onBeforeReclaim: lockOptions?.onBeforeReclaim,
      onAfterCreateBeforeWrite: lockOptions?.onAfterCreateBeforeWrite,
      onAfterCreateBeforeVerify: lockOptions?.onAfterCreateBeforeVerify,
      onAfterReclaimTokenCreateBeforeWrite: lockOptions?.onAfterReclaimTokenCreateBeforeWrite,
      onBeforeReclaimUnlink: lockOptions?.onBeforeReclaimUnlink,
    });

    if (!claimLock.acquired) {
      if (claimLock.reason === 'unsafe_workspaces_root' || claimLock.reason === 'unsafe_lock_target') {
        throw new ScanWorkspaceError(
          'UNSAFE_CLEANUP_TARGET',
          `UNSAFE_CLEANUP_TARGET: Refusing deletion claim due to unsafe control path (${claimLock.reason}).`,
          false
        );
      }
      return 'already_claimed';
    }

    try {
      try {
        const curStat = await fs.promises.lstat(preChain.expectedCanonicalTarget);
        if (curStat.isSymbolicLink() || !curStat.isDirectory()) {
          return (await safeRemoveContainedDir(targetDir, allowedParentDir, boundaryRootDir))
            ? 'deleted'
            : 'missing';
        }
      } catch (statErr: unknown) {
        if ((statErr as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
          return 'missing';
        }
        throw statErr;
      }

      if (!(await claimLock.verifyOwnership())) {
        return 'already_claimed';
      }

      const removed = await safeRemoveContainedDir(targetDir, allowedParentDir, boundaryRootDir);
      return removed ? 'deleted' : 'missing';
    } finally {
      await claimLock.release();
    }
  };

  const promise = runClaimedRemoval();
  activeDeletionClaims.set(dedupKey, promise);
  try {
    return await promise;
  } finally {
    if (activeDeletionClaims.get(dedupKey) === promise) {
      activeDeletionClaims.delete(dedupKey);
    }
  }
}

/**
 * Checks every active inspection and scan signal strictly scoped to `auditId`,
 * including local synchronous inspections with no `inspection_jobs` row and
 * inconsistent/non-terminal `audit_inspections` or `inspection_attempts` rows.
 */
async function isAuditBusyWithActiveWork(auditId: string): Promise<boolean> {
  const db = getDatabaseAdapter();

  const activeInspectionJob = await db.get<{ id: string }>(
    `SELECT id FROM inspection_jobs
     WHERE audit_id = ?
       AND (status IS NULL OR status NOT IN ('completed', 'failed', 'cancelled'))
     LIMIT 1`,
    [auditId]
  );
  if (activeInspectionJob) {
    return true;
  }

  const activeAttempt = await db.get<{ attempt_id: string }>(
    `SELECT attempt_id FROM inspection_attempts
     WHERE audit_id = ?
       AND (status IS NULL OR status NOT IN ('completed', 'failed', 'abandoned'))
     LIMIT 1`,
    [auditId]
  );
  if (activeAttempt) {
    return true;
  }

  const activeInspection = await db.get<{ id: string }>(
    `SELECT id FROM audit_inspections
     WHERE audit_id = ?
       AND (inspection_status IS NULL OR inspection_status NOT IN ('completed', 'failed', 'cancelled'))
     LIMIT 1`,
    [auditId]
  );
  if (activeInspection) {
    return true;
  }

  const activeScanJob = await db.get<{ id: string }>(
    `SELECT id FROM scan_jobs
     WHERE audit_id = ?
       AND (status IS NULL OR status NOT IN ('completed', 'failed', 'cancelled'))
     LIMIT 1`,
    [auditId]
  );
  if (activeScanJob) {
    return true;
  }

  const activeScan = await db.get<{ id: string }>(
    `SELECT id FROM audit_scans
     WHERE audit_id = ?
       AND (scan_status IS NULL OR scan_status NOT IN ('completed', 'failed', 'cancelled'))
     LIMIT 1`,
    [auditId]
  );
  return Boolean(activeScan);
}

/**
 * Re-verifies right before deleting a non-authoritative attempt workspace that:
 * - No active async OR synchronous inspection or scan work is running on `auditId`
 * - `attemptRow` belongs to `auditId` and references a genuine terminal `audit_inspections` record
 * - `authoritative_attempt_id !== attemptId`
 * - `active_run_id` is compared strictly against `attemptRow.run_id` (NEVER `attempt_id`)
 * - Missing or inconsistent identity metadata fails closed (returns `false`)
 * - Effective completion/update timestamp is older than `cutoffMs`
 */
async function canSafelyDeleteAttemptWorkspace(
  auditId: string,
  attemptId: string,
  cutoffMs: number
): Promise<boolean> {
  if (await isAuditBusyWithActiveWork(auditId)) {
    return false;
  }

  const db = getDatabaseAdapter();
  const attemptRow = await db.get<{
    attempt_id: string;
    audit_id: string;
    inspection_id: string | null;
    run_id: string | null;
    status: string | null;
    completed_at: unknown;
    updated_at: unknown;
    created_at: unknown;
  }>(
    `SELECT attempt_id, audit_id, inspection_id, run_id, status, completed_at, updated_at, created_at
     FROM inspection_attempts
     WHERE attempt_id = ? AND audit_id = ?`,
    [attemptId, auditId]
  );

  if (
    !attemptRow ||
    !attemptRow.inspection_id ||
    !TERMINAL_ATTEMPT_STATUSES.has(String(attemptRow.status ?? ''))
  ) {
    return false;
  }

  const inspections = await db.all<{
    id: string;
    audit_id: string;
    inspection_status: string | null;
    authoritative_attempt_id: string | null;
    active_run_id: string | null;
  }>(
    `SELECT id, audit_id, inspection_status, authoritative_attempt_id, active_run_id
     FROM audit_inspections
     WHERE audit_id = ?`,
    [auditId]
  );

  if (inspections.length === 0) {
    return false;
  }

  let matchedParentInspection = false;
  for (const insp of inspections) {
    if (insp.id === attemptRow.inspection_id) {
      matchedParentInspection = true;
    }
    if (!TERMINAL_INSPECTION_STATUSES.has(String(insp.inspection_status ?? ''))) {
      return false;
    }
    if (insp.authoritative_attempt_id === attemptId) {
      return false;
    }
    if (insp.active_run_id !== null && insp.active_run_id !== '') {
      if (!attemptRow.run_id || insp.active_run_id === attemptRow.run_id) {
        return false;
      }
    }
  }

  if (!matchedParentInspection) {
    return false;
  }

  const effectiveMs =
    parseTimestampMs(attemptRow.completed_at) ??
    parseTimestampMs(attemptRow.updated_at) ??
    parseTimestampMs(attemptRow.created_at);

  if (effectiveMs === null || effectiveMs > cutoffMs) {
    return false;
  }

  return true;
}

interface CandidateAttemptRow {
  attempt_id: string;
  audit_id: string;
}

/**
 * Queries a bounded composite keyset-paginated slice of expired, terminal/abandoned,
 * non-authoritative `inspection_attempts` rows whose audits have no active work.
 * Uses portable ANSI SQL compatible with both SQLite and PostgreSQL.
 */
async function fetchCandidateExpiredAttempts(
  cutoffIso: string,
  afterAuditId: string,
  afterAttemptId: string,
  limit: number
): Promise<CandidateAttemptRow[]> {
  const db = getDatabaseAdapter();
  const hasCursor = afterAuditId !== '' || afterAttemptId !== '';

  const baseSelect = `
    SELECT ia.attempt_id, ia.audit_id
    FROM inspection_attempts ia
    INNER JOIN audit_inspections ai
      ON ai.id = ia.inspection_id AND ai.audit_id = ia.audit_id
    WHERE ${hasCursor ? '(ia.audit_id > ? OR (ia.audit_id = ? AND ia.attempt_id > ?)) AND ' : ''}
      ai.inspection_status IN ('completed', 'failed', 'cancelled')
      AND ia.status IN ('completed', 'failed', 'abandoned')
      AND COALESCE(ia.completed_at, ia.updated_at, ia.created_at) <= ?
      AND (ai.authoritative_attempt_id IS NULL OR ia.attempt_id != ai.authoritative_attempt_id)
      AND (
        ai.active_run_id IS NULL
        OR ai.active_run_id = ''
        OR (ia.run_id IS NOT NULL AND ia.run_id != '' AND ia.run_id != ai.active_run_id)
      )
      AND NOT EXISTS (
        SELECT 1 FROM inspection_jobs ij
        WHERE ij.audit_id = ia.audit_id
          AND (ij.status IS NULL OR ij.status NOT IN ('completed', 'failed', 'cancelled'))
      )
      AND NOT EXISTS (
        SELECT 1 FROM inspection_attempts ia_active
        WHERE ia_active.audit_id = ia.audit_id
          AND (ia_active.status IS NULL OR ia_active.status NOT IN ('completed', 'failed', 'abandoned'))
      )
      AND NOT EXISTS (
        SELECT 1 FROM audit_inspections ai_active
        WHERE ai_active.audit_id = ia.audit_id
          AND (ai_active.inspection_status IS NULL OR ai_active.inspection_status NOT IN ('completed', 'failed', 'cancelled'))
      )
      AND NOT EXISTS (
        SELECT 1 FROM scan_jobs sj
        WHERE sj.audit_id = ia.audit_id
          AND (sj.status IS NULL OR sj.status NOT IN ('completed', 'failed', 'cancelled'))
      )
      AND NOT EXISTS (
        SELECT 1 FROM audit_scans asc_row
        WHERE asc_row.audit_id = ia.audit_id
          AND (asc_row.scan_status IS NULL OR asc_row.scan_status NOT IN ('completed', 'failed', 'cancelled'))
      )
    ORDER BY ia.audit_id ASC, ia.attempt_id ASC
    LIMIT ?`;

  const params = hasCursor
    ? [afterAuditId, afterAuditId, afterAttemptId, cutoffIso, limit]
    : [cutoffIso, limit];

  return db.all<CandidateAttemptRow>(baseSelect, params);
}

/**
 * Safely deletes local workspace directories of expired, non-authoritative, terminal/abandoned
 * inspection attempts (`workspaces/<auditId>/attempts/<attemptId>`) while persisting durable
 * composite keyset progress inside `<workspacesRoot>/.retention-attempts.json` under a
 * cross-process `.retention-attempts.lock`.
 */
export async function reapNonAuthoritativeAttemptWorkspaces(
  options?: AttemptRetentionOptions
): Promise<AttemptRetentionResult> {
  const retentionDays = options?.retentionDays ?? config.jobs.attemptWorkspaceRetentionDays;
  const batchLimit = clampBatchLimit(options?.batchLimit);
  const nowMs = options?.nowMs ?? Date.now();
  const workspacesRoot = path.resolve(options?.workspacesDir ?? config.uploads.workspacesDir);
  const cutoffMs = nowMs - Math.max(0, retentionDays) * MS_PER_DAY;
  const cutoffIso = new Date(cutoffMs).toISOString();
  const warn = createBoundedWarnLogger();

  const result: AttemptRetentionResult = {
    scanned: 0,
    deleted: 0,
    skippedProtected: 0,
    skippedMissing: 0,
    skippedClaimed: 0,
    skippedUnsafe: 0,
    errors: 0,
  };

  let rootStat: fs.Stats;
  try {
    rootStat = await fs.promises.lstat(workspacesRoot);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return result;
    }
    result.errors += 1;
    warn(
      `[SentinelAudit Retention] Unable to inspect workspacesRoot for attempts (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
    );
    return result;
  }

  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    result.skippedUnsafe += 1;
    warn('[SentinelAudit Retention] Refusing attempt retention against symlink or non-directory workspacesRoot.');
    return result;
  }

  const cpRead = await readAttemptsCheckpointDetailed(workspacesRoot, warn);
  if (cpRead.status === 'unsafe') {
    result.skippedUnsafe += 1;
    return result;
  }
  if (cpRead.status === 'quarantined') {
    result.errors += 1;
    return result;
  }
  if (cpRead.status === 'corrupt' || cpRead.status === 'oversized') {
    result.errors += 1;
    await quarantineInvalidCheckpointFile(
      workspacesRoot,
      RETENTION_ATTEMPTS_STATE_FILENAME,
      RETENTION_ATTEMPTS_LOCK_FILENAME,
      emptyAttemptsCheckpoint,
      normalizeAttemptsCheckpoint,
      warn
    );
    return result;
  }

  const initialCheckpoint = cpRead.checkpoint;
  const startCycleGen = initialCheckpoint.cycleGen;
  let cursorAuditId = initialCheckpoint.attemptAuditCursor;
  let cursorAttemptId = initialCheckpoint.attemptIdCursor;
  let wrappedOnce = cursorAuditId === '' && cursorAttemptId === '';
  let wrappedToStart = false;
  let queryFailed = false;

  const fetchPageSize = Math.max(batchLimit, DEFAULT_BATCH_LIMIT);

  try {
    for (let page = 0; page < MAX_DB_PAGES_PER_SWEEP && result.deleted < batchLimit; page++) {
      let rows: CandidateAttemptRow[];
      try {
        rows = await fetchCandidateExpiredAttempts(cutoffIso, cursorAuditId, cursorAttemptId, fetchPageSize);
      } catch (err: unknown) {
        result.errors += 1;
        queryFailed = true;
        warn(
          `[SentinelAudit Retention] Candidate attempt query failed (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
        );
        break;
      }

      if (rows.length === 0) {
        if (!wrappedOnce) {
          cursorAuditId = '';
          cursorAttemptId = '';
          wrappedOnce = true;
          wrappedToStart = true;
          continue;
        }
        wrappedToStart = true;
        break;
      }

      let hitBatchCap = false;

      for (const row of rows) {
        if (result.deleted >= batchLimit) {
          hitBatchCap = true;
          break;
        }

        cursorAuditId = row.audit_id;
        cursorAttemptId = row.attempt_id;

        if (!isSafeDirectoryName(row.audit_id) || !isSafeDirectoryName(row.attempt_id)) {
          result.scanned += 1;
          result.skippedUnsafe += 1;
          continue;
        }

        result.scanned += 1;
        const auditDir = path.resolve(workspacesRoot, row.audit_id);
        const attemptsDir = path.resolve(auditDir, 'attempts');
        const attemptDir = path.resolve(attemptsDir, row.attempt_id);

        let targetStat: fs.Stats;
        try {
          targetStat = await fs.promises.lstat(attemptDir);
        } catch (err: unknown) {
          if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
            result.skippedMissing += 1;
            continue;
          }
          result.errors += 1;
          continue;
        }

        if (targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
          result.skippedUnsafe += 1;
          continue;
        }

        if (
          !isContainedRealDirectorySync(auditDir, workspacesRoot) ||
          !isContainedRealDirectorySync(attemptsDir, auditDir)
        ) {
          result.skippedUnsafe += 1;
          continue;
        }

        try {
          const eligible = await canSafelyDeleteAttemptWorkspace(row.audit_id, row.attempt_id, cutoffMs);
          if (!eligible) {
            result.skippedProtected += 1;
            continue;
          }

          const removal = await tryClaimAndRemoveContainedDir(
            attemptDir,
            attemptsDir,
            workspacesRoot,
            workspacesRoot
          );
          if (removal === 'deleted') {
            result.deleted += 1;
          } else if (removal === 'already_claimed') {
            result.skippedClaimed += 1;
          } else {
            result.skippedMissing += 1;
          }
        } catch (err: unknown) {
          if ((err as { errorCode?: string })?.errorCode === 'UNSAFE_CLEANUP_TARGET') {
            result.skippedUnsafe += 1;
          } else {
            result.errors += 1;
            warn(
              `[SentinelAudit Retention] Attempt workspace cleanup warning (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
            );
          }
        }
      }

      if (!hitBatchCap && rows.length < fetchPageSize) {
        cursorAuditId = '';
        cursorAttemptId = '';
        wrappedToStart = true;
        if (wrappedOnce || result.deleted > 0 || result.errors > 0) {
          break;
        }
        wrappedOnce = true;
      }
    }
  } finally {
    if (!queryFailed) {
      await writeAttemptsCheckpointMonotonic(
        workspacesRoot,
        {
          startCycleGen,
          auditCursor: cursorAuditId,
          attemptCursor: cursorAttemptId,
          wrappedToStart,
        },
        warn
      );
    }
  }

  return result;
}

type LeaseMetadataValidationResult =
  | { kind: 'valid'; meta: ScanLeaseMetadataFile }
  | { kind: 'missing' }
  | { kind: 'invalid'; reason: string };

async function readAndValidateLeaseMetadata(
  leaseDir: string,
  expectedAuditId: string,
  expectedScanId: string,
  expectedLeaseDirName: string
): Promise<LeaseMetadataValidationResult> {
  const metaPath = path.resolve(leaseDir, SCAN_LEASE_METADATA_FILENAME);
  let metaStat: fs.Stats;
  try {
    metaStat = await fs.promises.lstat(metaPath);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return { kind: 'missing' };
    }
    return { kind: 'invalid', reason: `stat_${sanitizeWorkspaceErrorCode(err)}` };
  }

  if (
    metaStat.isSymbolicLink() ||
    !metaStat.isFile() ||
    metaStat.size === 0 ||
    metaStat.size > MAX_LEASE_META_BYTES
  ) {
    return { kind: 'invalid', reason: 'unsafe_or_oversized_marker' };
  }

  let parsed: unknown;
  try {
    const raw = await fs.promises.readFile(metaPath, 'utf8');
    parsed = JSON.parse(raw);
  } catch {
    return { kind: 'invalid', reason: 'malformed_json' };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { kind: 'invalid', reason: 'non_object_marker' };
  }

  const candidate = parsed as Record<string, unknown>;
  if (
    !isSafeIdentifierString(candidate.auditId) ||
    !isSafeIdentifierString(candidate.scanId) ||
    !isSafeIdentifierString(candidate.jobId) ||
    typeof candidate.leaseId !== 'string' ||
    !candidate.leaseId.trim() ||
    candidate.leaseId.length > 256 ||
    /[\r\n\0]/.test(candidate.leaseId) ||
    typeof candidate.createdAt !== 'string' ||
    !candidate.createdAt.trim() ||
    !Number.isFinite(Date.parse(candidate.createdAt))
  ) {
    return { kind: 'invalid', reason: 'missing_or_invalid_fields' };
  }

  if (candidate.auditId !== expectedAuditId) {
    return { kind: 'invalid', reason: 'audit_id_mismatch' };
  }
  if (candidate.scanId !== expectedScanId) {
    return { kind: 'invalid', reason: 'scan_id_mismatch' };
  }

  let derivedSegment: string;
  try {
    derivedSegment = deriveSafeLeaseDirSegment(candidate.leaseId);
  } catch {
    return { kind: 'invalid', reason: 'invalid_lease_id' };
  }
  if (derivedSegment !== expectedLeaseDirName) {
    return { kind: 'invalid', reason: 'lease_segment_mismatch' };
  }

  return {
    kind: 'valid',
    meta: {
      auditId: candidate.auditId,
      scanId: candidate.scanId,
      jobId: candidate.jobId,
      leaseId: candidate.leaseId,
      createdAt: candidate.createdAt,
    },
  };
}

type LeaseJobDisposition = 'active' | 'orphaned' | 'unverified';

async function evaluateVerifiedScanJobLease(
  expectedAuditId: string,
  expectedScanId: string,
  meta: ScanLeaseMetadataFile
): Promise<LeaseJobDisposition> {
  const db = getDatabaseAdapter();
  const row = await db.get<{
    id: string;
    audit_id: string;
    scan_id: string;
    status: string;
    worker_id: string | null;
  }>(
    `SELECT id, audit_id, scan_id, status, worker_id
     FROM scan_jobs
     WHERE id = ? AND audit_id = ? AND scan_id = ?`,
    [meta.jobId, expectedAuditId, expectedScanId]
  );

  if (
    !row ||
    row.id !== meta.jobId ||
    row.audit_id !== expectedAuditId ||
    row.scan_id !== expectedScanId
  ) {
    return 'unverified';
  }

  if (ACTIVE_JOB_STATUSES.has(String(row.status)) && row.worker_id === meta.leaseId) {
    return 'active';
  }

  return 'orphaned';
}

/**
 * Reclaims orphaned C4.2 temporary cloud scan workspaces (`workspaces/<auditId>/scan-runs/<scanId>/<leaseSegment>`)
 * left behind by crashed or hard-killed workers past the orphan grace period.
 *
 * Security & fairness invariants:
 * - Strictly requires valid `.lease.json` bound cryptographically to `leaseDirName` (`deriveSafeLeaseDirSegment`)
 *   and verified against `scan_jobs WHERE id = ? AND audit_id = ? AND scan_id = ?`.
 * - Persists monotonic composite progress (`auditId`, `scanId`, `leaseDir`, `cycleGen`, `completedInCycle`,
 *   `perAuditResume[auditId]`, `resumeWindowStart`) via `writeScanRunsCheckpointMonotonic()`.
 * - Fails closed on unsafe/corrupt/oversized checkpoints (quarantining corrupt/oversized evidence).
 */
export async function reapOrphanedScanWorkspaces(
  options?: ScanWorkspaceOrphanOptions
): Promise<ScanWorkspaceOrphanResult> {
  const orphanGraceMs = Math.max(0, options?.orphanGraceMs ?? config.jobs.scanWorkspaceOrphanGraceMs);
  const batchLimit = clampBatchLimit(options?.batchLimit);
  const nowMs = options?.nowMs ?? Date.now();
  const workspacesRoot = path.resolve(options?.workspacesDir ?? config.uploads.workspacesDir);
  const warn = createBoundedWarnLogger();

  const result: ScanWorkspaceOrphanResult = {
    scanned: 0,
    deleted: 0,
    skippedActive: 0,
    skippedRecent: 0,
    skippedMissing: 0,
    skippedClaimed: 0,
    skippedUnsafe: 0,
    errors: 0,
  };

  let rootStat: fs.Stats;
  try {
    rootStat = await fs.promises.lstat(workspacesRoot);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return result;
    }
    result.errors += 1;
    warn(
      `[SentinelAudit Retention] Unable to inspect workspacesRoot for scan-runs (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
    );
    return result;
  }

  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    result.skippedUnsafe += 1;
    warn('[SentinelAudit Retention] Refusing scan-run retention against symlink or non-directory workspacesRoot.');
    return result;
  }

  let auditEntries: fs.Dirent[];
  try {
    auditEntries = await fs.promises.readdir(workspacesRoot, { withFileTypes: true });
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return result;
    }
    result.errors += 1;
    warn(
      `[SentinelAudit Retention] Failed to scan workspacesRoot for scan-runs (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
    );
    return result;
  }

  const sortedAuditNames = auditEntries
    .map((e) => e.name)
    .filter((name) => isSafeDirectoryName(name))
    .sort(compareCodeUnits);

  const cpRead = await readScanRunsCheckpointDetailed(workspacesRoot, warn);
  if (cpRead.status === 'unsafe') {
    result.skippedUnsafe += 1;
    return result;
  }
  if (cpRead.status === 'quarantined') {
    result.errors += 1;
    return result;
  }
  if (cpRead.status === 'corrupt' || cpRead.status === 'oversized') {
    result.errors += 1;
    await quarantineInvalidCheckpointFile(
      workspacesRoot,
      RETENTION_SCAN_RUNS_STATE_FILENAME,
      RETENTION_SCAN_RUNS_LOCK_FILENAME,
      emptyScanRunsCheckpoint,
      normalizeScanRunsCheckpoint,
      warn
    );
    return result;
  }

  const checkpoint = cpRead.checkpoint;

  if (sortedAuditNames.length === 0) {
    await writeScanRunsCheckpointMonotonic(
      workspacesRoot,
      {
        snapshotCycleGen: checkpoint.cycleGen,
        effectiveCycleGen: checkpoint.cycleGen,
        wrappedFromPrevCycle: false,
        emptyWorkspace: true,
        wrappedToStart: true,
        lastTouchedAudit: '',
        lastExaminedScan: '',
        lastExaminedLease: '',
        validAuditNames: [],
        updatedResumeEntries: {},
        completedAuditNames: [],
      },
      warn
    );
    return result;
  }

  const snapshotCycleGen = checkpoint.cycleGen;
  const lastCursorAudit = checkpoint.auditId;
  const startIdxRaw = lastCursorAudit
    ? sortedAuditNames.findIndex((name) => compareCodeUnits(name, lastCursorAudit) > 0)
    : 0;
  const wrappedFromPrevCycle = Boolean(lastCursorAudit && startIdxRaw === -1);
  const startIdx = startIdxRaw === -1 ? 0 : startIdxRaw;
  const effectiveCycleGen = wrappedFromPrevCycle ? snapshotCycleGen + 1 : snapshotCycleGen;

  const workingResume: Record<string, ScanRunResumePosition> = {};
  for (const [k, v] of Object.entries(checkpoint.perAuditResume)) {
    if (sortedAuditNames.includes(k)) {
      workingResume[k] = v;
    }
  }
  const updatedAuditEntries: Record<string, ScanRunResumePosition> = {};
  const completedAuditNames: string[] = [];
  let overflowedAudit: string | undefined;

  let activeWindowStart = checkpoint.resumeWindowStart;
  if (
    activeWindowStart &&
    !sortedAuditNames.some((n) => compareCodeUnits(n, activeWindowStart) >= 0)
  ) {
    activeWindowStart = '';
  }

  const auditSlice = sortedAuditNames.slice(startIdx, startIdx + MAX_AUDIT_DIRS_SCAN_RUNS_PER_SWEEP);
  const truncatedByAuditSliceCap = startIdx + MAX_AUDIT_DIRS_SCAN_RUNS_PER_SWEEP < sortedAuditNames.length;

  const perAuditDeleteCap =
    auditSlice.length > 1 ? Math.max(1, Math.floor(batchLimit / 2)) : batchLimit;
  const maxGlobalScanned = batchLimit * 4;
  const perAuditScanCap =
    auditSlice.length > 1 ? Math.max(4, Math.floor(maxGlobalScanned / 2)) : maxGlobalScanned;

  let globalBudgetExhausted = false;
  let anyAuditHitPerAuditCap = false;
  let lastTouchedAudit = '';
  let lastExaminedScan = '';
  let lastExaminedLease = '';
  let readRootFailed = false;

  try {
    for (const auditName of auditSlice) {
      if (result.deleted >= batchLimit || result.scanned >= maxGlobalScanned) {
        globalBudgetExhausted = true;
        break;
      }

      lastTouchedAudit = auditName;
      lastExaminedScan = '';
      lastExaminedLease = '';

      const auditDir = path.resolve(workspacesRoot, auditName);
      const scanRunsDir = path.resolve(auditDir, SCAN_RUNS_DIRNAME);

      let scanRunsStat: fs.Stats;
      try {
        scanRunsStat = await fs.promises.lstat(scanRunsDir);
      } catch (err: unknown) {
        if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
          result.errors += 1;
        }
        delete workingResume[auditName];
        completedAuditNames.push(auditName);
        continue;
      }

      if (scanRunsStat.isSymbolicLink() || !scanRunsStat.isDirectory()) {
        result.skippedUnsafe += 1;
        delete workingResume[auditName];
        completedAuditNames.push(auditName);
        continue;
      }
      if (
        !isContainedRealDirectorySync(auditDir, workspacesRoot) ||
        !isContainedRealDirectorySync(scanRunsDir, auditDir)
      ) {
        result.skippedUnsafe += 1;
        delete workingResume[auditName];
        completedAuditNames.push(auditName);
        continue;
      }

      let scanEntries: fs.Dirent[];
      try {
        scanEntries = (await fs.promises.readdir(scanRunsDir, { withFileTypes: true })).sort((a, b) =>
          compareCodeUnits(a.name, b.name)
        );
      } catch {
        continue;
      }

      const resumePos = workingResume[auditName];
      let auditDeleted = 0;
      let auditScanned = 0;
      let auditTruncated = false;

      for (const scanEntry of scanEntries) {
        if (result.deleted >= batchLimit || result.scanned >= maxGlobalScanned) {
          globalBudgetExhausted = true;
          auditTruncated = true;
          break;
        }
        if (auditDeleted >= perAuditDeleteCap || auditScanned >= perAuditScanCap) {
          anyAuditHitPerAuditCap = true;
          auditTruncated = true;
          break;
        }

        if (!isSafeDirectoryName(scanEntry.name)) {
          result.skippedUnsafe += 1;
          continue;
        }

        if (resumePos && compareCodeUnits(scanEntry.name, resumePos.scanId) < 0) {
          continue;
        }

        const scanDir = path.resolve(scanRunsDir, scanEntry.name);
        if (!isContainedRealDirectorySync(scanDir, scanRunsDir)) {
          result.skippedUnsafe += 1;
          continue;
        }

        let leaseEntries: fs.Dirent[];
        try {
          leaseEntries = (await fs.promises.readdir(scanDir, { withFileTypes: true })).sort((a, b) =>
            compareCodeUnits(a.name, b.name)
          );
        } catch {
          continue;
        }

        for (const leaseEntry of leaseEntries) {
          if (result.deleted >= batchLimit || result.scanned >= maxGlobalScanned) {
            globalBudgetExhausted = true;
            auditTruncated = true;
            break;
          }
          if (auditDeleted >= perAuditDeleteCap || auditScanned >= perAuditScanCap) {
            anyAuditHitPerAuditCap = true;
            auditTruncated = true;
            break;
          }

          if (!isSafeDirectoryName(leaseEntry.name)) {
            result.skippedUnsafe += 1;
            continue;
          }

          if (
            resumePos &&
            scanEntry.name === resumePos.scanId &&
            compareCodeUnits(leaseEntry.name, resumePos.leaseDir) <= 0
          ) {
            continue;
          }

          lastExaminedScan = scanEntry.name;
          lastExaminedLease = leaseEntry.name;
          result.scanned += 1;
          auditScanned += 1;

          const leaseDir = path.resolve(scanDir, leaseEntry.name);

          let leaseStat: fs.Stats;
          try {
            leaseStat = await fs.promises.lstat(leaseDir);
          } catch (statErr: unknown) {
            if ((statErr as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
              result.skippedMissing += 1;
            } else {
              result.errors += 1;
            }
            continue;
          }

          if (leaseStat.isSymbolicLink() || !leaseStat.isDirectory()) {
            result.skippedUnsafe += 1;
            continue;
          }

          try {
            const metaResult = await readAndValidateLeaseMetadata(
              leaseDir,
              auditName,
              scanEntry.name,
              leaseEntry.name
            );
            if (metaResult.kind !== 'valid') {
              result.skippedUnsafe += 1;
              warn(
                `[SentinelAudit Retention] Refusing scan-run cleanup without valid bound lease marker (reason=${metaResult.kind === 'missing' ? 'missing_lease_marker' : metaResult.reason}).`
              );
              continue;
            }

            const disposition = await evaluateVerifiedScanJobLease(
              auditName,
              scanEntry.name,
              metaResult.meta
            );
            if (disposition === 'unverified') {
              result.skippedUnsafe += 1;
              warn(
                '[SentinelAudit Retention] Refusing scan-run cleanup because scan_jobs identity could not be verified.'
              );
              continue;
            }
            if (disposition === 'active') {
              result.skippedActive += 1;
              continue;
            }

            const ageMs = nowMs - leaseStat.mtimeMs;
            if (ageMs < orphanGraceMs) {
              result.skippedRecent += 1;
              continue;
            }

            const removal = await tryClaimAndRemoveContainedDir(
              leaseDir,
              scanRunsDir,
              workspacesRoot,
              workspacesRoot
            );
            if (removal === 'deleted') {
              result.deleted += 1;
              auditDeleted += 1;
              await pruneEmptyParentDirBestEffort(scanDir, scanRunsDir);
              await pruneEmptyParentDirBestEffort(scanRunsDir, workspacesRoot);
            } else if (removal === 'already_claimed') {
              result.skippedClaimed += 1;
            } else {
              result.skippedMissing += 1;
            }
          } catch (err: unknown) {
            if ((err as { errorCode?: string })?.errorCode === 'UNSAFE_CLEANUP_TARGET') {
              result.skippedUnsafe += 1;
            } else {
              result.errors += 1;
              warn(
                `[SentinelAudit Retention] Orphaned scan workspace cleanup warning (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
              );
            }
          }
        }
      }

      if (auditTruncated && lastExaminedScan && lastExaminedLease) {
        const eligibleForNewSlot =
          Boolean(workingResume[auditName]) ||
          !activeWindowStart ||
          compareCodeUnits(auditName, activeWindowStart) >= 0;

        if (eligibleForNewSlot) {
          if (workingResume[auditName] || Object.keys(workingResume).length < MAX_PER_AUDIT_RESUME_ENTRIES) {
            const pos = { scanId: lastExaminedScan, leaseDir: lastExaminedLease };
            workingResume[auditName] = pos;
            updatedAuditEntries[auditName] = pos;
          } else if (!overflowedAudit || compareCodeUnits(auditName, overflowedAudit) < 0) {
            overflowedAudit = auditName;
          }
        }
      } else if (!auditTruncated) {
        delete workingResume[auditName];
        completedAuditNames.push(auditName);
      }
    }
  } catch {
    readRootFailed = true;
  } finally {
    if (!readRootFailed) {
      const wrappedCycle = !(globalBudgetExhausted || truncatedByAuditSliceCap || anyAuditHitPerAuditCap);
      await writeScanRunsCheckpointMonotonic(
        workspacesRoot,
        {
          snapshotCycleGen,
          effectiveCycleGen,
          wrappedFromPrevCycle,
          emptyWorkspace: false,
          wrappedToStart: wrappedCycle,
          lastTouchedAudit,
          lastExaminedScan,
          lastExaminedLease,
          validAuditNames: sortedAuditNames,
          updatedResumeEntries: updatedAuditEntries,
          completedAuditNames,
          overflowedAudit,
        },
        warn
      );
    }
  }

  return result;
}

/**
 * Runs both non-authoritative inspection-attempt retention cleanup and orphaned
 * cloud scan workspace cleanup independently so a failure in one never blocks the other.
 */
export async function runWorkspaceRetentionCleanup(
  options?: WorkspaceRetentionCleanupOptions
): Promise<WorkspaceRetentionCleanupResult> {
  const emptyAttempts: AttemptRetentionResult = {
    scanned: 0,
    deleted: 0,
    skippedProtected: 0,
    skippedMissing: 0,
    skippedClaimed: 0,
    skippedUnsafe: 0,
    errors: 1,
  };
  const emptyScanRuns: ScanWorkspaceOrphanResult = {
    scanned: 0,
    deleted: 0,
    skippedActive: 0,
    skippedRecent: 0,
    skippedMissing: 0,
    skippedClaimed: 0,
    skippedUnsafe: 0,
    errors: 1,
  };

  const [attempts, scanRuns] = await Promise.all([
    reapNonAuthoritativeAttemptWorkspaces({
      retentionDays: options?.attemptRetentionDays,
      batchLimit: options?.batchLimit,
      nowMs: options?.nowMs,
      workspacesDir: options?.workspacesDir,
    }).catch((err: unknown) => {
      console.warn(
        `[SentinelAudit Retention] Attempt workspace retention sweep failed (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
      );
      return emptyAttempts;
    }),
    reapOrphanedScanWorkspaces({
      orphanGraceMs: options?.scanOrphanGraceMs,
      batchLimit: options?.batchLimit,
      nowMs: options?.nowMs,
      workspacesDir: options?.workspacesDir,
    }).catch((err: unknown) => {
      console.warn(
        `[SentinelAudit Retention] Scan workspace orphan sweep failed (errorCode=${sanitizeWorkspaceErrorCode(err)}).`
      );
      return emptyScanRuns;
    }),
  ]);

  return { attempts, scanRuns };
}
