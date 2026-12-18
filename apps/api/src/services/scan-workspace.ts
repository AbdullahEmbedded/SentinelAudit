// ============================================================
// SentinelAudit — Cloud Scan Workspace Resolution & Hydration
// ============================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Audit, ProjectInspection } from '@sentinelaudit/contracts';
import { config } from '../config/index.js';
import { getDatabaseAdapter } from '../db/index.js';
import { ScanLeaseLostError } from '../jobs/queue.js';
import { ExtractionAbortedError, SecureArchiveExtractor } from '../modules/archive-inspection/extractor.js';
import { getStorage, type IStorageAdapter } from '../storage/index.js';
import {
  getAuthoritativeMaxArchiveBytes,
  InspectionLeaseLostError,
  retrievePrivateBlobArchiveToTempFile,
  validateTenantBlobUploadKey,
} from './inspection.js';

export const SCAN_RUNS_DIRNAME = 'scan-runs';
export const SCAN_LEASE_METADATA_FILENAME = '.lease.json';

export class ScanWorkspaceError extends Error {
  public readonly errorCode: string;
  public readonly retryable: boolean;

  constructor(errorCode: string, message: string, retryable = false) {
    super(message);
    this.name = 'ScanWorkspaceError';
    this.errorCode = errorCode;
    this.retryable = retryable;
  }
}

export interface ScanLeaseMetadataFile {
  auditId: string;
  scanId: string;
  jobId: string;
  leaseId: string;
  createdAt: string;
}

export interface PreparedScanWorkspace {
  workspacePath: string;
  scratchPath: string;
  hydrated: boolean;
  runRoot: string | null;
  cleanup: () => Promise<void>;
}

export interface PrepareScanWorkspaceParams {
  audit: Audit;
  inspection: ProjectInspection;
  scanId: string;
  jobId: string;
  leaseId: string;
  storage?: IStorageAdapter;
  maxArchiveBytes?: number;
  workspacesDir?: string;
  nowMs?: number;
  signal?: AbortSignal;
}

export function sanitizeWorkspaceErrorCode(err: unknown): string {
  const code = (err as NodeJS.ErrnoException | null | undefined)?.code;
  if (typeof code === 'string' && /^[A-Z0-9_]+$/i.test(code)) {
    return code;
  }
  if (err instanceof Error && err.name && /^[A-Za-z0-9_]+$/.test(err.name)) {
    return err.name;
  }
  return 'WORKSPACE_CLEANUP_ERROR';
}

export function assertSafeWorkspaceSegment(value: string, label: string): string {
  if (!value || typeof value !== 'string' || !/^[a-zA-Z0-9._-]+$/.test(value) || value === '.' || value === '..') {
    throw new ScanWorkspaceError(
      'UNSAFE_WORKSPACE_IDENTIFIER',
      `UNSAFE_WORKSPACE_IDENTIFIER: Unsafe ${label} for scan workspace resolution.`,
      false
    );
  }
  return value;
}

/**
 * Maps any worker per-claim lease ID (which includes `:` and cannot appear in Windows paths)
 * to a deterministic, collision-resistant, cross-platform directory segment.
 */
export function deriveSafeLeaseDirSegment(leaseId: string): string {
  if (!leaseId || typeof leaseId !== 'string' || !leaseId.trim()) {
    throw new ScanWorkspaceError(
      'INVALID_SCAN_LEASE',
      'INVALID_SCAN_LEASE: Non-empty scan leaseId is required.',
      false
    );
  }
  const digest = crypto.createHash('sha256').update(leaseId).digest('hex').slice(0, 24);
  return `lease-${digest}`;
}

function canonicalPathsEqual(a: string, b: string): boolean {
  const normA = path.resolve(a);
  const normB = path.resolve(b);
  if (process.platform === 'win32') {
    return normA.toLowerCase() === normB.toLowerCase();
  }
  return normA === normB;
}

function isStrictDescendantRealPath(realParent: string, realTarget: string): boolean {
  const rel = path.relative(realParent, realTarget);
  return Boolean(rel && rel !== '.' && !rel.startsWith('..') && !path.isAbsolute(rel));
}

export interface VerifyCanonicalPathChainOptions {
  requireTargetExists?: boolean;
  requireTargetDirectory?: boolean;
  errorCode?: string;
}

export interface VerifiedCanonicalPathResult {
  realRoot: string;
  expectedCanonicalTarget: string;
  targetExists: boolean;
}

/**
 * Verifies every path segment between `trustedRootDir` and `targetPath` individually via
 * `lstatSync` and `realpathSync`, rejecting symlinks, Windows junctions/reparse points,
 * cross-audit redirections, and canonical path mismatches.
 */
export function verifyCanonicalPathChainSync(
  targetPath: string,
  trustedRootDir: string,
  options?: VerifyCanonicalPathChainOptions
): VerifiedCanonicalPathResult {
  const errorCode = options?.errorCode ?? 'UNSAFE_WORKSPACE_PATH';
  const requireTargetExists = options?.requireTargetExists ?? true;
  const requireTargetDirectory = options?.requireTargetDirectory ?? true;

  let rootStat: fs.Stats;
  try {
    rootStat = fs.lstatSync(trustedRootDir);
  } catch (err: unknown) {
    throw new ScanWorkspaceError(
      errorCode,
      `${errorCode}: Trusted workspace boundary root does not exist (${sanitizeWorkspaceErrorCode(err)}).`,
      false
    );
  }

  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new ScanWorkspaceError(
      errorCode,
      `${errorCode}: Trusted workspace boundary root is a symbolic link or invalid directory.`,
      false
    );
  }

  const resolvedRootLexical = path.resolve(trustedRootDir);
  const resolvedTargetLexical = path.resolve(targetPath);
  const rel = path.relative(resolvedRootLexical, resolvedTargetLexical);
  if (!rel || rel === '.' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new ScanWorkspaceError(
      errorCode,
      `${errorCode}: Target path escapes configured workspace boundary.`,
      false
    );
  }

  const realRoot = fs.realpathSync(resolvedRootLexical);
  const segments = rel.split(/[\\/]+/).filter(Boolean);
  if (segments.length === 0 || segments.some((s) => s === '.' || s === '..')) {
    throw new ScanWorkspaceError(
      errorCode,
      `${errorCode}: Target path contains unsafe relative segments.`,
      false
    );
  }

  let curPath = realRoot;
  let targetExists = false;

  for (let i = 0; i < segments.length; i++) {
    const isFinal = i === segments.length - 1;
    curPath = path.join(curPath, segments[i]);

    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(curPath);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
        if (requireTargetExists) {
          throw new ScanWorkspaceError(
            errorCode,
            `${errorCode}: Required workspace path component does not exist.`,
            false
          );
        }
        return {
          realRoot,
          expectedCanonicalTarget: path.join(realRoot, ...segments),
          targetExists: false,
        };
      }
      throw new ScanWorkspaceError(
        errorCode,
        `${errorCode}: Unable to inspect workspace path component (${sanitizeWorkspaceErrorCode(err)}).`,
        false
      );
    }

    if (stat.isSymbolicLink()) {
      throw new ScanWorkspaceError(
        errorCode,
        `${errorCode}: Symbolic link or reparse point detected in workspace path component.`,
        false
      );
    }

    if ((!isFinal || requireTargetDirectory) && !stat.isDirectory()) {
      throw new ScanWorkspaceError(
        errorCode,
        `${errorCode}: Workspace path component is not a directory.`,
        false
      );
    }

    const realCur = fs.realpathSync(curPath);
    if (!canonicalPathsEqual(realCur, curPath)) {
      throw new ScanWorkspaceError(
        errorCode,
        `${errorCode}: Workspace path component canonical realpath disagrees with expected layout.`,
        false
      );
    }

    if (isFinal) {
      targetExists = true;
    }
  }

  return {
    realRoot,
    expectedCanonicalTarget: curPath,
    targetExists,
  };
}

/**
 * Safely creates each directory segment from `trustedRootDir` to `targetDir`, validating
 * every existing and newly created component against symlinks/junctions and canonical paths.
 */
async function ensureSafeContainedDirectory(
  targetDir: string,
  trustedRootDir: string,
  mode?: number
): Promise<string> {
  const preCheck = verifyCanonicalPathChainSync(targetDir, trustedRootDir, {
    requireTargetExists: false,
    requireTargetDirectory: true,
    errorCode: 'UNSAFE_WORKSPACE_PATH',
  });

  const rel = path.relative(path.resolve(trustedRootDir), path.resolve(targetDir));
  const segments = rel.split(/[\\/]+/).filter(Boolean);
  let curPath = preCheck.realRoot;

  for (let i = 0; i < segments.length; i++) {
    const isFinal = i === segments.length - 1;
    curPath = path.join(curPath, segments[i]);

    let stat: fs.Stats | null = null;
    try {
      stat = await fs.promises.lstat(curPath);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
        throw err;
      }
    }

    if (!stat) {
      try {
        await fs.promises.mkdir(curPath, isFinal && mode !== undefined ? { mode } : undefined);
      } catch (mkdirErr: unknown) {
        if ((mkdirErr as NodeJS.ErrnoException | undefined)?.code !== 'EEXIST') {
          throw mkdirErr;
        }
      }
      stat = await fs.promises.lstat(curPath);
    }

    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new ScanWorkspaceError(
        'UNSAFE_WORKSPACE_PATH',
        'UNSAFE_WORKSPACE_PATH: Intermediate or target workspace component is a symlink or non-directory.',
        false
      );
    }

    const realCur = await fs.promises.realpath(curPath);
    if (!canonicalPathsEqual(realCur, curPath)) {
      throw new ScanWorkspaceError(
        'UNSAFE_WORKSPACE_PATH',
        'UNSAFE_WORKSPACE_PATH: Created workspace component resolves outside canonical layout.',
        false
      );
    }
  }

  return preCheck.expectedCanonicalTarget;
}

export function resolveSafeScanRunsAuditRoot(
  auditId: string,
  workspacesDir: string = config.uploads.workspacesDir
): string {
  const safeAuditId = assertSafeWorkspaceSegment(auditId, 'auditId');
  const root = path.resolve(workspacesDir);
  const resolved = path.resolve(root, safeAuditId, SCAN_RUNS_DIRNAME);
  const rel = path.relative(root, resolved);
  if (!rel || rel === '.' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new ScanWorkspaceError(
      'UNSAFE_WORKSPACE_PATH',
      'UNSAFE_WORKSPACE_PATH: Scan runs root escapes configured workspaces directory.',
      false
    );
  }
  return resolved;
}

export function resolveSafeScanRunRoot(
  auditId: string,
  scanId: string,
  leaseId: string,
  workspacesDir: string = config.uploads.workspacesDir
): {
  workspacesRoot: string;
  scanRunsAuditRoot: string;
  scanDir: string;
  runRoot: string;
  sourceDir: string;
  scratchDir: string;
} {
  const safeAuditId = assertSafeWorkspaceSegment(auditId, 'auditId');
  const safeScanId = assertSafeWorkspaceSegment(scanId, 'scanId');
  const leaseSegment = deriveSafeLeaseDirSegment(leaseId);

  const workspacesRoot = path.resolve(workspacesDir);
  const scanRunsAuditRoot = resolveSafeScanRunsAuditRoot(safeAuditId, workspacesRoot);
  const scanDir = path.resolve(scanRunsAuditRoot, safeScanId);
  const runRoot = path.resolve(scanDir, leaseSegment);
  const sourceDir = path.resolve(runRoot, 'source');
  const scratchDir = path.resolve(runRoot, 'scratch');

  for (const candidate of [scanDir, runRoot, sourceDir, scratchDir]) {
    const rel = path.relative(scanRunsAuditRoot, candidate);
    if (!rel || rel === '.' || rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new ScanWorkspaceError(
        'UNSAFE_WORKSPACE_PATH',
        'UNSAFE_WORKSPACE_PATH: Resolved scan workspace escapes scan-runs root.',
        false
      );
    }
  }

  return {
    workspacesRoot,
    scanRunsAuditRoot,
    scanDir,
    runRoot,
    sourceDir,
    scratchDir,
  };
}

/**
 * Verifies that `targetDir` exists on disk as a real non-symlink directory whose full
 * path chain from `boundaryDir` contains zero symlinks/junctions and matches canonical layout.
 */
export function isContainedRealDirectorySync(targetDir: string, boundaryDir: string): boolean {
  try {
    const res = verifyCanonicalPathChainSync(targetDir, boundaryDir, {
      requireTargetExists: true,
      requireTargetDirectory: true,
    });
    return res.targetExists;
  } catch {
    return false;
  }
}

export async function isContainedRealDirectory(targetDir: string, boundaryDir: string): Promise<boolean> {
  return isContainedRealDirectorySync(targetDir, boundaryDir);
}

/**
 * Safely deletes `targetDir` only after verifying every path component from `boundaryRootDir`
 * and `allowedParentDir` down to `targetDir` via `lstat` and canonical `realpath` equality.
 * Never follows symlinks/junctions or removes targets redirected into another audit.
 */
export async function safeRemoveContainedDir(
  targetDir: string,
  allowedParentDir: string,
  boundaryRootDir: string = allowedParentDir
): Promise<boolean> {
  let boundaryStat: fs.Stats;
  try {
    boundaryStat = await fs.promises.lstat(boundaryRootDir);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return false;
    }
    throw err;
  }

  if (boundaryStat.isSymbolicLink() || !boundaryStat.isDirectory()) {
    throw new ScanWorkspaceError(
      'UNSAFE_CLEANUP_TARGET',
      'UNSAFE_CLEANUP_TARGET: Boundary root directory is a symbolic link or invalid directory.',
      false
    );
  }

  let expectedCanonicalTarget: string;
  try {
    if (!canonicalPathsEqual(path.resolve(allowedParentDir), path.resolve(boundaryRootDir))) {
      const parentChain = verifyCanonicalPathChainSync(allowedParentDir, boundaryRootDir, {
        requireTargetExists: false,
        requireTargetDirectory: true,
        errorCode: 'UNSAFE_CLEANUP_TARGET',
      });
      if (!parentChain.targetExists) {
        return false;
      }
    }
    const targetChain = verifyCanonicalPathChainSync(targetDir, boundaryRootDir, {
      requireTargetExists: false,
      requireTargetDirectory: true,
      errorCode: 'UNSAFE_CLEANUP_TARGET',
    });
    if (!targetChain.targetExists) {
      return false;
    }
    verifyCanonicalPathChainSync(targetDir, allowedParentDir, {
      requireTargetExists: true,
      requireTargetDirectory: true,
      errorCode: 'UNSAFE_CLEANUP_TARGET',
    });
    expectedCanonicalTarget = targetChain.expectedCanonicalTarget;
  } catch (chainErr: unknown) {
    if (chainErr instanceof ScanWorkspaceError) {
      throw chainErr;
    }
    throw new ScanWorkspaceError(
      'UNSAFE_CLEANUP_TARGET',
      'UNSAFE_CLEANUP_TARGET: Workspace cleanup target failed path chain verification.',
      false
    );
  }

  let targetStat: fs.Stats;
  try {
    targetStat = await fs.promises.lstat(expectedCanonicalTarget);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return false;
    }
    throw err;
  }

  if (targetStat.isSymbolicLink()) {
    throw new ScanWorkspaceError(
      'UNSAFE_CLEANUP_TARGET',
      'UNSAFE_CLEANUP_TARGET: Refusing to remove symbolic link workspace directory.',
      false
    );
  }

  if (!targetStat.isDirectory()) {
    throw new ScanWorkspaceError(
      'UNSAFE_CLEANUP_TARGET',
      'UNSAFE_CLEANUP_TARGET: Expected directory target for workspace cleanup.',
      false
    );
  }

  let realTarget: string;
  let realAllowed: string;
  let realBoundary: string;
  try {
    [realTarget, realAllowed, realBoundary] = await Promise.all([
      fs.promises.realpath(targetDir),
      fs.promises.realpath(allowedParentDir),
      fs.promises.realpath(boundaryRootDir),
    ]);
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return false;
    }
    throw err;
  }

  if (!isStrictDescendantRealPath(realAllowed, realTarget)) {
    throw new ScanWorkspaceError(
      'UNSAFE_CLEANUP_TARGET',
      'UNSAFE_CLEANUP_TARGET: Target realpath escapes allowed parent directory.',
      false
    );
  }

  if (
    realAllowed !== realBoundary &&
    !isStrictDescendantRealPath(realBoundary, realAllowed)
  ) {
    throw new ScanWorkspaceError(
      'UNSAFE_CLEANUP_TARGET',
      'UNSAFE_CLEANUP_TARGET: Parent directory realpath escapes configured workspace boundary.',
      false
    );
  }

  if (!isStrictDescendantRealPath(realBoundary, realTarget)) {
    throw new ScanWorkspaceError(
      'UNSAFE_CLEANUP_TARGET',
      'UNSAFE_CLEANUP_TARGET: Target realpath escapes configured workspace boundary.',
      false
    );
  }

  if (!canonicalPathsEqual(realTarget, expectedCanonicalTarget)) {
    throw new ScanWorkspaceError(
      'UNSAFE_CLEANUP_TARGET',
      'UNSAFE_CLEANUP_TARGET: Target realpath does not match expected canonical workspace location.',
      false
    );
  }

  try {
    await fs.promises.rm(expectedCanonicalTarget, {
      recursive: true,
      force: true,
      maxRetries: 3,
      retryDelay: 20,
    });
    return true;
  } catch (rmErr: unknown) {
    const code = (rmErr as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'ENOENT') {
      return false;
    }
    if (code === 'EPERM' || code === 'EBUSY' || code === 'ENOTEMPTY') {
      try {
        await fs.promises.lstat(expectedCanonicalTarget);
      } catch (statErr: unknown) {
        if ((statErr as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
          return false;
        }
      }
    }
    throw rmErr;
  }
}

export async function pruneEmptyParentDirBestEffort(
  dirPath: string,
  strictlyInsideRoot: string
): Promise<void> {
  try {
    if (isContainedRealDirectorySync(dirPath, strictlyInsideRoot)) {
      const entries = await fs.promises.readdir(dirPath);
      if (entries.length === 0) {
        await fs.promises.rmdir(dirPath);
      }
    }
  } catch {
    // Best-effort pruning must never mask scan or cleanup results
  }
}

function throwScanAbortIfTriggered(
  signal: AbortSignal | undefined,
  jobId: string,
  leaseId: string
): void {
  if (!signal?.aborted) {
    return;
  }
  const reason = signal.reason;
  if (reason instanceof Error && reason.name !== 'AbortError') {
    throw reason;
  }
  throw new ScanLeaseLostError(
    `Scan job ${jobId} aborted or lost lease ${leaseId}.`,
    jobId,
    leaseId
  );
}

/**
 * Verifies that `inspection.authoritative_attempt_id` references a genuine completed attempt row
 * in DB matching `auditId`, `inspection.id`, and `audit_inspections.active_run_id` (when set).
 */
async function verifyAuthoritativeAttemptRecord(
  auditId: string,
  inspection: ProjectInspection
): Promise<string> {
  const authoritativeAttemptId = inspection.authoritative_attempt_id;
  if (!authoritativeAttemptId) {
    throw new ScanWorkspaceError(
      'AUTHORITATIVE_ATTEMPT_REQUIRED',
      `AUTHORITATIVE_ATTEMPT_REQUIRED: Authoritative attempt ID is missing for audit ${auditId}.`,
      false
    );
  }
  assertSafeWorkspaceSegment(authoritativeAttemptId, 'authoritative_attempt_id');

  const db = getDatabaseAdapter();
  const dbInsp = await db.get<{
    id: string;
    audit_id: string;
    inspection_status: string;
    authoritative_attempt_id: string | null;
    active_run_id: string | null;
  }>(
    `SELECT id, audit_id, inspection_status, authoritative_attempt_id, active_run_id
     FROM audit_inspections
     WHERE id = ? AND audit_id = ?`,
    [inspection.id, auditId]
  );

  if (
    !dbInsp ||
    dbInsp.inspection_status !== 'completed' ||
    dbInsp.authoritative_attempt_id !== authoritativeAttemptId
  ) {
    throw new ScanWorkspaceError(
      'AUTHORITATIVE_ATTEMPT_STALE',
      `AUTHORITATIVE_ATTEMPT_STALE: Authoritative inspection state changed or is incomplete for audit ${auditId}.`,
      false
    );
  }

  const attemptRow = await db.get<{
    attempt_id: string;
    audit_id: string;
    inspection_id: string;
    run_id: string | null;
    status: string;
  }>(
    `SELECT attempt_id, audit_id, inspection_id, run_id, status
     FROM inspection_attempts
     WHERE attempt_id = ?`,
    [authoritativeAttemptId]
  );

  if (!attemptRow) {
    throw new ScanWorkspaceError(
      'AUTHORITATIVE_ATTEMPT_MISSING',
      `AUTHORITATIVE_ATTEMPT_MISSING: Inspection attempt ${authoritativeAttemptId} not found.`,
      false
    );
  }
  if (attemptRow.audit_id !== auditId) {
    throw new ScanWorkspaceError(
      'AUTHORITATIVE_ATTEMPT_MISMATCH',
      `AUTHORITATIVE_ATTEMPT_MISMATCH: Attempt ${authoritativeAttemptId} does not belong to audit ${auditId}.`,
      false
    );
  }
  if (attemptRow.inspection_id !== dbInsp.id) {
    throw new ScanWorkspaceError(
      'AUTHORITATIVE_ATTEMPT_INSPECTION_MISMATCH',
      `AUTHORITATIVE_ATTEMPT_INSPECTION_MISMATCH: Attempt ${authoritativeAttemptId} does not belong to authoritative inspection ${dbInsp.id}.`,
      false
    );
  }
  if (attemptRow.status !== 'completed') {
    throw new ScanWorkspaceError(
      'AUTHORITATIVE_ATTEMPT_NOT_COMPLETED',
      `AUTHORITATIVE_ATTEMPT_NOT_COMPLETED: Attempt ${authoritativeAttemptId} has status '${attemptRow.status}', expected 'completed'.`,
      false
    );
  }

  // Enforce active_run_id fencing against inspection_attempts.run_id (distinct from attempt_id).
  // Legacy rows created prior to Migration v8/v9 have active_run_id = null and remain compatible.
  if (dbInsp.active_run_id !== null && dbInsp.active_run_id !== '') {
    if (!attemptRow.run_id || attemptRow.run_id !== dbInsp.active_run_id) {
      throw new ScanWorkspaceError(
        'AUTHORITATIVE_ATTEMPT_RUN_MISMATCH',
        `AUTHORITATIVE_ATTEMPT_RUN_MISMATCH: Attempt ${authoritativeAttemptId} run_id does not match active_run_id for inspection ${dbInsp.id}.`,
        false
      );
    }
  }

  return authoritativeAttemptId;
}

/**
 * Verifies exact scan job lease ownership, tenant user ownership, running status,
 * and heartbeat/claim freshness against `scan_jobs`. Fails closed on expiration or mismatch.
 */
async function verifyActiveScanLease(
  jobId: string,
  auditId: string,
  scanId: string,
  leaseId: string,
  expectedUserId: string | null | undefined,
  nowMs: number = Date.now()
): Promise<void> {
  const db = getDatabaseAdapter();
  const row = await db.get<{
    id: string;
    user_id: string | null;
    status: string;
    worker_id: string | null;
    heartbeat_at: unknown;
    claimed_at: unknown;
  }>(
    `SELECT id, user_id, status, worker_id, heartbeat_at, claimed_at
     FROM scan_jobs
     WHERE id = ? AND audit_id = ? AND scan_id = ? AND worker_id = ? AND status = 'running'`,
    [jobId, auditId, scanId, leaseId]
  );
  if (!row) {
    throw new ScanLeaseLostError(
      `Scan job ${jobId} no longer holds active running lease ${leaseId} for scan ${scanId}.`,
      jobId,
      leaseId
    );
  }

  const normalizedOwner = expectedUserId ?? null;
  const normalizedJobUser = row.user_id ?? null;
  if (normalizedJobUser !== normalizedOwner) {
    throw new ScanWorkspaceError(
      'TENANT_OWNERSHIP_MISMATCH',
      `TENANT_OWNERSHIP_MISMATCH: Scan job ${jobId} owner does not match audit owner.`,
      false
    );
  }

  const activityRaw = row.heartbeat_at ?? row.claimed_at;
  const activityMs =
    activityRaw instanceof Date
      ? activityRaw.getTime()
      : typeof activityRaw === 'string' && activityRaw.trim()
        ? Date.parse(activityRaw)
        : NaN;

  if (!Number.isFinite(activityMs)) {
    throw new ScanLeaseLostError(
      `Scan job ${jobId} has missing or invalid lease heartbeat timestamp.`,
      jobId,
      leaseId
    );
  }

  const leaseTimeoutMs = Math.max(1000, (Number(config.jobs.claimTimeoutSeconds) || 300) * 1000);
  if (nowMs - activityMs >= leaseTimeoutMs) {
    throw new ScanLeaseLostError(
      `Scan job ${jobId} lease ${leaseId} expired (stale heartbeat exceeds ${config.jobs.claimTimeoutSeconds}s).`,
      jobId,
      leaseId
    );
  }
}

/**
 * Resolves the scan workspace for a claimed durable scan job:
 * - Verifies authoritative inspection attempt & active scan lease freshness/ownership.
 * - If the verified canonical local workspace exists on disk without symlink escapes, reuses it
 *   read-only without requiring external Blob tokens (local mode & co-located worker).
 * - Otherwise, in `vercel_blob` storage mode, enforces fail-closed tenant key, recorded upload size,
 *   private Blob streaming (with AbortSignal into headers & body), SecureArchiveExtractor extraction
 *   under the single authoritative workspacesRoot into `scan-runs/<scanId>/lease-<hash24>/source`,
 *   full-chain canonical post-extraction verification, and retryable cleanup tracking.
 */
export async function prepareScanWorkspace(
  params: PrepareScanWorkspaceParams
): Promise<PreparedScanWorkspace> {
  throwScanAbortIfTriggered(params.signal, params.jobId, params.leaseId);

  const { audit, inspection, scanId, jobId, leaseId } = params;
  assertSafeWorkspaceSegment(audit.id, 'auditId');
  assertSafeWorkspaceSegment(scanId, 'scanId');

  if (audit.input_mode === 'url_only') {
    throw new ScanWorkspaceError(
      'URL_ONLY_AUDIT',
      'Static security scanning is unavailable for URL-only audits. Source code archive required.',
      false
    );
  }

  if (!inspection || inspection.inspection_status !== 'completed') {
    throw new ScanWorkspaceError(
      'INSPECTION_NOT_COMPLETED',
      'Cannot run security scan: Project structure inspection must be completed first.',
      false
    );
  }

  const workspacesRoot = path.resolve(params.workspacesDir ?? config.uploads.workspacesDir);
  const storage = params.storage ?? getStorage();
  const effectiveNowMs = () => params.nowMs ?? Date.now();

  // 1. Check authoritative local workspace on disk (never mutating it, never following symlink chains)
  if (inspection.authoritative_attempt_id) {
    const verifiedAttemptId = await verifyAuthoritativeAttemptRecord(audit.id, inspection);

    const attemptSourceDir = path.resolve(
      workspacesRoot,
      audit.id,
      'attempts',
      verifiedAttemptId,
      'source'
    );
    if (isContainedRealDirectorySync(attemptSourceDir, workspacesRoot)) {
      throwScanAbortIfTriggered(params.signal, jobId, leaseId);
      await verifyActiveScanLease(jobId, audit.id, scanId, leaseId, audit.user_id, effectiveNowMs());

      const verifiedLocal = verifyCanonicalPathChainSync(attemptSourceDir, workspacesRoot, {
        requireTargetExists: true,
        requireTargetDirectory: true,
      });
      const legacyScratch = path.resolve(workspacesRoot, audit.id, 'scratch');
      return {
        workspacePath: verifiedLocal.expectedCanonicalTarget,
        scratchPath: legacyScratch,
        hydrated: false,
        runRoot: null,
        cleanup: async () => {},
      };
    }
  } else if (storage.type !== 'vercel_blob') {
    // Legacy local pre-C2 fallback strictly limited to non-Blob local mode when on disk
    const legacySourceDir = path.resolve(workspacesRoot, audit.id, 'source');
    if (isContainedRealDirectorySync(legacySourceDir, workspacesRoot)) {
      throwScanAbortIfTriggered(params.signal, jobId, leaseId);
      await verifyActiveScanLease(jobId, audit.id, scanId, leaseId, audit.user_id, effectiveNowMs());

      const verifiedLegacy = verifyCanonicalPathChainSync(legacySourceDir, workspacesRoot, {
        requireTargetExists: true,
        requireTargetDirectory: true,
      });
      const legacyScratch = path.resolve(workspacesRoot, audit.id, 'scratch');
      return {
        workspacePath: verifiedLegacy.expectedCanonicalTarget,
        scratchPath: legacyScratch,
        hydrated: false,
        runRoot: null,
        cleanup: async () => {},
      };
    }
  }

  // 2. Fail closed in local mode when local workspace is missing
  if (storage.type !== 'vercel_blob') {
    throw new ScanWorkspaceError(
      'WORKSPACE_NOT_FOUND',
      `WORKSPACE_NOT_FOUND: Workspace directory missing for audit ${audit.id}.`,
      false
    );
  }

  // 3. Enforce authoritative cloud hydration pre-conditions before touching private Blob storage
  if (!inspection.authoritative_attempt_id) {
    throw new ScanWorkspaceError(
      'AUTHORITATIVE_ATTEMPT_REQUIRED',
      `AUTHORITATIVE_ATTEMPT_REQUIRED: Completed authoritative_attempt_id is required to hydrate cloud scan workspace for audit ${audit.id}.`,
      false
    );
  }

  if (!audit.user_id || typeof audit.user_id !== 'string' || !audit.user_id.trim()) {
    throw new ScanWorkspaceError(
      'TENANT_OWNERSHIP_REQUIRED',
      'TENANT_OWNERSHIP_REQUIRED: Audit owner user_id is missing for private Blob hydration.',
      false
    );
  }

  if (!audit.stored_filename || typeof audit.stored_filename !== 'string') {
    throw new ScanWorkspaceError(
      'NO_SOURCE_ARCHIVE',
      `NO_SOURCE_ARCHIVE: Audit ${audit.id} has no stored private Blob archive key.`,
      false
    );
  }

  validateTenantBlobUploadKey(audit.stored_filename, audit.user_id);

  // Fail closed when recorded uploaded_file_size is missing, non-finite, or non-positive in Blob mode
  if (
    audit.uploaded_file_size === null ||
    audit.uploaded_file_size === undefined ||
    !Number.isFinite(Number(audit.uploaded_file_size)) ||
    Number(audit.uploaded_file_size) <= 0
  ) {
    throw new ScanWorkspaceError(
      'ARCHIVE_SIZE_METADATA_MISSING',
      'ARCHIVE_SIZE_METADATA_MISSING: Valid recorded archive size metadata is required for private Blob hydration.',
      false
    );
  }
  const recordedArchiveSize = Number(audit.uploaded_file_size);
  const maxAllowedBytes = getAuthoritativeMaxArchiveBytes(params.maxArchiveBytes);
  if (recordedArchiveSize > maxAllowedBytes) {
    throw new ScanWorkspaceError(
      'ARCHIVE_TOO_LARGE',
      `ARCHIVE_TOO_LARGE: Recorded archive size (${recordedArchiveSize} bytes) exceeds maximum limit (${maxAllowedBytes} bytes).`,
      false
    );
  }

  // Verify lease ownership, tenant match, and freshness before incurring Blob egress or extraction cost
  throwScanAbortIfTriggered(params.signal, jobId, leaseId);
  await verifyActiveScanLease(jobId, audit.id, scanId, leaseId, audit.user_id, effectiveNowMs());

  const paths = resolveSafeScanRunRoot(audit.id, scanId, leaseId, workspacesRoot);

  // Validate workspacesRoot and existing ancestor path components BEFORE Blob egress
  await fs.promises.mkdir(paths.workspacesRoot, { recursive: true });
  verifyCanonicalPathChainSync(paths.runRoot, paths.workspacesRoot, {
    requireTargetExists: false,
    requireTargetDirectory: true,
    errorCode: 'UNSAFE_WORKSPACE_PATH',
  });

  // 4. Stream private Blob archive to temp file with AbortSignal, magic, truncation, and size checks
  let retrieved: Awaited<ReturnType<typeof retrievePrivateBlobArchiveToTempFile>>;
  try {
    retrieved = await retrievePrivateBlobArchiveToTempFile(audit.stored_filename, audit.user_id, {
      storage,
      maxArchiveBytes: params.maxArchiveBytes,
      signal: params.signal,
    });
  } catch (err: unknown) {
    throwScanAbortIfTriggered(params.signal, jobId, leaseId);
    if (err instanceof InspectionLeaseLostError) {
      throw new ScanLeaseLostError(err.message, jobId, leaseId);
    }
    throw err;
  }

  let cleaned = false;
  let cleanupInFlight: Promise<void> | null = null;
  let workspaceCreated = false;

  const cleanupRunWorkspace = async () => {
    if (cleaned) {
      return;
    }
    if (cleanupInFlight) {
      return cleanupInFlight;
    }
    cleanupInFlight = (async () => {
      try {
        await safeRemoveContainedDir(paths.runRoot, paths.scanRunsAuditRoot, paths.workspacesRoot);
        cleaned = true;
        await pruneEmptyParentDirBestEffort(paths.scanDir, paths.scanRunsAuditRoot);
        await pruneEmptyParentDirBestEffort(paths.scanRunsAuditRoot, paths.workspacesRoot);
      } catch (rmErr: unknown) {
        console.warn(
          `[SentinelAudit] Scan workspace cleanup warning (stage=scan_run, errorCode=${sanitizeWorkspaceErrorCode(rmErr)}).`
        );
        throw rmErr;
      } finally {
        cleanupInFlight = null;
      }
    })();
    return cleanupInFlight;
  };

  let canonicalSourceDir = paths.sourceDir;
  let canonicalScratchDir = paths.scratchDir;

  try {
    // 5. Verify downloaded archive byte length matches authoritative recorded upload size
    if (retrieved.byteLength !== recordedArchiveSize) {
      throw new ScanWorkspaceError(
        'ARCHIVE_INTEGRITY_MISMATCH',
        `ARCHIVE_INTEGRITY_MISMATCH: Downloaded archive size (${retrieved.byteLength} bytes) does not match authoritative metadata (${recordedArchiveSize} bytes).`,
        false
      );
    }

    throwScanAbortIfTriggered(params.signal, jobId, leaseId);

    // 6. Step-by-step directory creation and canonical verification (never blind mkdir + unverified write)
    const canonicalRunRoot = await ensureSafeContainedDirectory(paths.runRoot, paths.workspacesRoot, 0o700);
    workspaceCreated = true;
    canonicalScratchDir = await ensureSafeContainedDirectory(paths.scratchDir, paths.workspacesRoot, 0o700);

    // Revalidate complete runRoot & scratch chains before writing .lease.json
    verifyCanonicalPathChainSync(canonicalRunRoot, paths.workspacesRoot, {
      requireTargetExists: true,
      requireTargetDirectory: true,
    });
    verifyCanonicalPathChainSync(canonicalScratchDir, paths.workspacesRoot, {
      requireTargetExists: true,
      requireTargetDirectory: true,
    });

    const leaseMetadata: ScanLeaseMetadataFile = {
      auditId: audit.id,
      scanId,
      jobId,
      leaseId,
      createdAt: new Date().toISOString(),
    };
    const leaseMetaPath = path.resolve(canonicalRunRoot, SCAN_LEASE_METADATA_FILENAME);
    try {
      const metaStat = await fs.promises.lstat(leaseMetaPath);
      if (metaStat.isSymbolicLink() || metaStat.isDirectory()) {
        throw new ScanWorkspaceError(
          'UNSAFE_WORKSPACE_PATH',
          'UNSAFE_WORKSPACE_PATH: Lease metadata path is a symbolic link or directory.',
          false
        );
      }
    } catch (statErr: unknown) {
      if ((statErr as NodeJS.ErrnoException | undefined)?.code !== 'ENOENT') {
        throw statErr;
      }
    }
    await fs.promises.writeFile(leaseMetaPath, JSON.stringify(leaseMetadata), {
      encoding: 'utf8',
      mode: 0o600,
    });

    // Revalidate runRoot against workspacesRoot immediately prior to extraction
    const verifiedBeforeExtract = verifyCanonicalPathChainSync(paths.runRoot, paths.workspacesRoot, {
      requireTargetExists: true,
      requireTargetDirectory: true,
    });
    const canonicalSourceTarget = path.join(verifiedBeforeExtract.expectedCanonicalTarget, 'source');

    // 7. Extract securely into disposable `<runRoot>/source` using the exact same authoritative workspacesRoot
    const extractor = new SecureArchiveExtractor(audit.id, retrieved.archivePath, undefined, {
      workspaceDir: canonicalSourceTarget,
      workspacesRoot: paths.workspacesRoot,
      signal: params.signal,
    });

    let extractResult: Awaited<ReturnType<SecureArchiveExtractor['extract']>>;
    try {
      extractResult = await extractor.extract();
    } catch (extractErr: unknown) {
      if (extractErr instanceof ExtractionAbortedError) {
        throwScanAbortIfTriggered(params.signal, jobId, leaseId);
        throw new ScanLeaseLostError(extractErr.message, jobId, leaseId);
      }
      throw extractErr;
    }

    if (!extractResult.success) {
      const code = extractResult.errorCode || 'EXTRACTION_FAILED';
      const detail = extractResult.errorMessage || 'Failed to hydrate scan workspace from archive.';
      throw new ScanWorkspaceError(
        `WORKSPACE_HYDRATION_${code}`,
        `WORKSPACE_HYDRATION_FAILED (${code}): ${detail}`,
        false
      );
    }

    // Revalidate the full extracted source chain from workspacesRoot (not merely from runRoot)
    const verifiedSourceAfterExtract = verifyCanonicalPathChainSync(
      canonicalSourceTarget,
      paths.workspacesRoot,
      {
        requireTargetExists: true,
        requireTargetDirectory: true,
        errorCode: 'UNSAFE_WORKSPACE_PATH',
      }
    );
    canonicalSourceDir = verifiedSourceAfterExtract.expectedCanonicalTarget;
  } catch (err: unknown) {
    await retrieved.cleanup().catch((tempCleanupErr: unknown) => {
      console.warn(
        `[SentinelAudit] Temp archive cleanup warning during hydration failure (errorCode=${sanitizeWorkspaceErrorCode(tempCleanupErr)}).`
      );
    });
    if (workspaceCreated || fs.existsSync(paths.runRoot)) {
      await cleanupRunWorkspace().catch(() => {});
    }
    throw err;
  }

  // Delete temporary downloaded ZIP file before running scanners; do not silently swallow real failures
  try {
    await retrieved.cleanup();
  } catch (tempCleanupErr: unknown) {
    await cleanupRunWorkspace().catch(() => {});
    console.warn(
      `[SentinelAudit] Temp archive cleanup failed before scan execution (errorCode=${sanitizeWorkspaceErrorCode(tempCleanupErr)}).`
    );
    throw new ScanWorkspaceError(
      'TEMP_ARCHIVE_CLEANUP_FAILED',
      'TEMP_ARCHIVE_CLEANUP_FAILED: Failed to remove temporary archive before starting scanner.',
      true
    );
  }

  // 8. Re-verify abort state, lease freshness/ownership, and full canonical path containment before scanning
  try {
    throwScanAbortIfTriggered(params.signal, jobId, leaseId);
    await verifyActiveScanLease(jobId, audit.id, scanId, leaseId, audit.user_id, effectiveNowMs());

    const verifiedBeforeScan = verifyCanonicalPathChainSync(canonicalSourceDir, paths.workspacesRoot, {
      requireTargetExists: true,
      requireTargetDirectory: true,
      errorCode: 'WORKSPACE_HYDRATION_INVALID',
    });
    canonicalSourceDir = verifiedBeforeScan.expectedCanonicalTarget;
  } catch (postErr: unknown) {
    await cleanupRunWorkspace().catch(() => {});
    throw postErr;
  }

  return {
    workspacePath: canonicalSourceDir,
    scratchPath: canonicalScratchDir,
    hydrated: true,
    runRoot: paths.runRoot,
    cleanup: cleanupRunWorkspace,
  };
}
