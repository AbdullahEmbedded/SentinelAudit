// ============================================================
// SentinelAudit — Project Inspection Service
// ============================================================

import { v4 as uuidv4 } from 'uuid';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { getDatabaseAdapter, type IDatabaseAdapter, type IDatabaseClient } from '../db/index.js';
import { SqliteAdapterClosedError, SqliteConnectionPoisonedError } from '../db/sqlite-adapter.js';
import { inspectionJobQueue, sanitizeJobErrorMessage } from '../jobs/inspection-queue.js';
import { config } from '../config/index.js';
import { getAuditById } from './audit.js';
import { getStorage, type IStorageAdapter } from '../storage/index.js';
import { ExtractionAbortedError, SecureArchiveExtractor } from '../modules/archive-inspection/extractor.js';
import { ProjectInventoryBuilder } from '../modules/project-inventory/inventory-builder.js';
import type { Audit, ProjectInspection } from '@sentinelaudit/contracts';

const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);

export class InspectionLeaseLostError extends Error {
  constructor(message = 'Inspection job lease was lost or cancelled.') {
    super(message);
    this.name = 'InspectionLeaseLostError';
  }
}

export class InspectionJobTimeoutError extends Error {
  public readonly errorCode = 'JOB_EXECUTION_TIMEOUT';

  constructor(message = 'Inspection job exceeded maximum allowed execution timeout.') {
    super(message);
    this.name = 'InspectionJobTimeoutError';
  }
}

export class InspectionShutdownError extends Error {
  constructor(message = 'WORKER_SHUTDOWN: Worker process terminated by host.') {
    super(message);
    this.name = 'InspectionShutdownError';
  }
}

export class InspectionSupersededError extends Error {
  public readonly errorCode = 'SUPERSEDED_BY_NEWER_RUN';

  constructor(message = 'Inspection run was superseded by a newer inspection execution.') {
    super(message);
    this.name = 'InspectionSupersededError';
  }
}

function sanitizeFsErrorCode(err: unknown): string {
  const code = (err as NodeJS.ErrnoException | null | undefined)?.code;
  if (typeof code === 'string' && /^[A-Z0-9_]+$/i.test(code)) {
    return code;
  }
  if (err instanceof Error && err.name && /^[A-Za-z0-9_]+$/.test(err.name)) {
    return err.name;
  }
  return 'CLEANUP_ERROR';
}

export class ArchiveRetrievalError extends Error {
  public readonly errorCode: string;

  constructor(errorCode: string, message: string) {
    super(message);
    this.name = 'ArchiveRetrievalError';
    this.errorCode = errorCode;
  }
}

export interface InspectionLeaseFence {
  jobId: string;
  workerId: string;
  signal?: AbortSignal;
}

export interface WorkerInspectionOptions {
  lease: InspectionLeaseFence;
  storage?: IStorageAdapter;
  maxArchiveBytes?: number;
}

export interface PreparedArchive {
  archivePath: string;
  isTemporary: boolean;
  byteLength: number;
  cleanup: () => Promise<void>;
}

/**
 * Resolves the strict authoritative archive byte limit across upload and extractor caps.
 */
export function getAuthoritativeMaxArchiveBytes(overrideMaxBytes?: number): number {
  const configuredLimit = Math.min(config.uploads.maxSizeBytes, config.extraction.maxArchiveBytes);
  if (overrideMaxBytes !== undefined) {
    return Math.min(overrideMaxBytes, configuredLimit);
  }
  return configuredLimit;
}

/**
 * Validates that a Vercel Blob archive object key matches `tenants/<userId>/uploads/<filename>.zip`
 * and belongs to `expectedUserId`. Never permits public URLs, traversal, or unowned records.
 */
export function validateTenantBlobUploadKey(
  key: string,
  expectedUserId: string | null | undefined
): string {
  if (!expectedUserId || typeof expectedUserId !== 'string' || !expectedUserId.trim()) {
    throw new ArchiveRetrievalError(
      'TENANT_OWNERSHIP_REQUIRED',
      'Cannot retrieve private Blob archive: Audit owner user_id is missing.'
    );
  }

  if (!key || typeof key !== 'string') {
    throw new ArchiveRetrievalError('INVALID_STORAGE_KEY', 'Archive object key is missing.');
  }

  if (/^https?:\/\//i.test(key) || key.includes('://')) {
    throw new ArchiveRetrievalError(
      'INVALID_STORAGE_KEY',
      'Client or public archive URLs are prohibited; expected a server-owned object key.'
    );
  }

  if (key.includes('\0') || key.includes('\\') || /^[A-Za-z]:/.test(key) || key.startsWith('/') || key.endsWith('/')) {
    throw new ArchiveRetrievalError('INVALID_STORAGE_KEY', 'Archive object key contains prohibited path characters.');
  }

  const segments = key.split('/');
  if (
    segments.length !== 4 ||
    segments.some((seg) => !seg || seg === '.' || seg === '..') ||
    segments[0] !== 'tenants' ||
    segments[2] !== 'uploads'
  ) {
    throw new ArchiveRetrievalError(
      'INVALID_STORAGE_KEY',
      'Archive object key does not match the required tenant upload key format.'
    );
  }

  if (segments[1] !== expectedUserId) {
    throw new ArchiveRetrievalError(
      'TENANT_KEY_MISMATCH',
      'Archive object key tenant segment does not match audit owner.'
    );
  }

  const fileSegment = segments[3];
  if (!/^[a-zA-Z0-9._-]+\.zip$/i.test(fileSegment) || fileSegment.length <= 4) {
    throw new ArchiveRetrievalError('INVALID_STORAGE_KEY', 'Archive object filename must be a safe .zip key.');
  }

  return key;
}

/**
 * Resolves a local upload filename strictly inside `uploadsDir` without path traversal.
 */
export function resolveSafeLocalArchivePath(
  storedFilename: string,
  uploadsDir: string = config.uploads.dir
): string {
  if (!storedFilename || typeof storedFilename !== 'string') {
    throw new ArchiveRetrievalError('INVALID_LOCAL_ARCHIVE_PATH', 'Stored archive filename is missing.');
  }

  if (
    storedFilename.includes('\0') ||
    /^https?:\/\//i.test(storedFilename) ||
    storedFilename.includes('://') ||
    storedFilename.includes('\\') ||
    storedFilename.includes('/') ||
    /^[A-Za-z]:/.test(storedFilename)
  ) {
    throw new ArchiveRetrievalError(
      'UNSAFE_LOCAL_ARCHIVE_PATH',
      'Stored local archive filename contains prohibited path characters.'
    );
  }

  if (storedFilename === '.' || storedFilename === '..' || storedFilename.includes('..')) {
    throw new ArchiveRetrievalError(
      'UNSAFE_LOCAL_ARCHIVE_PATH',
      'Stored local archive filename attempts directory traversal.'
    );
  }

  const resolvedBase = path.resolve(uploadsDir);
  const resolvedTarget = path.resolve(resolvedBase, storedFilename);
  const rel = path.relative(resolvedBase, resolvedTarget);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new ArchiveRetrievalError(
      'UNSAFE_LOCAL_ARCHIVE_PATH',
      'Resolved archive path escapes configured uploads directory.'
    );
  }

  return resolvedTarget;
}

/**
 * Revalidates local archive existence, bounded size, and actual PK\x03\x04 magic bytes.
 */
export function validateLocalArchiveHeaderAndSize(archivePath: string, maxArchiveBytes: number): number {
  if (!fs.existsSync(archivePath)) {
    throw new ArchiveRetrievalError('ARCHIVE_NOT_FOUND', 'Uploaded archive file was not found.');
  }

  const stat = fs.statSync(archivePath);
  if (!stat.isFile()) {
    throw new ArchiveRetrievalError('INVALID_ARCHIVE_FILE', 'Uploaded archive path is not a regular file.');
  }

  if (stat.size > maxArchiveBytes) {
    throw new ArchiveRetrievalError(
      'ARCHIVE_TOO_LARGE',
      `Archive size (${stat.size} bytes) exceeds maximum limit (${maxArchiveBytes} bytes).`
    );
  }

  if (stat.size < ZIP_MAGIC.length) {
    throw new ArchiveRetrievalError('INVALID_ZIP_MAGIC', 'Archive file is truncated or missing ZIP signature.');
  }

  const fd = fs.openSync(archivePath, 'r');
  try {
    const header = Buffer.alloc(ZIP_MAGIC.length);
    const bytesRead = fs.readSync(fd, header, 0, ZIP_MAGIC.length, 0);
    if (bytesRead < ZIP_MAGIC.length || !header.equals(ZIP_MAGIC)) {
      throw new ArchiveRetrievalError('INVALID_ZIP_MAGIC', 'Archive file does not start with valid ZIP magic bytes.');
    }
  } finally {
    fs.closeSync(fd);
  }

  return stat.size;
}

/**
 * Streams a private Vercel Blob archive into a restrictive unique OS temporary file
 * while enforcing byte limits, ZIP magic bytes, truncation detection, and guaranteed cleanup.
 * Does not buffer the archive in memory.
 */
export async function retrievePrivateBlobArchiveToTempFile(
  key: string,
  expectedUserId: string | null | undefined,
  options?: { storage?: IStorageAdapter; maxArchiveBytes?: number; signal?: AbortSignal }
): Promise<PreparedArchive> {
  const storage = options?.storage ?? getStorage();
  if (storage.type !== 'vercel_blob') {
    throw new ArchiveRetrievalError(
      'STORAGE_MODE_MISMATCH',
      `Private Blob retrieval requires vercel_blob storage, received '${storage.type}'.`
    );
  }

  const abortErrorFromSignal = (): Error => {
    const reason = options?.signal?.reason;
    if (reason instanceof Error && reason.name !== 'AbortError') {
      return reason;
    }
    return new InspectionLeaseLostError('Inspection job aborted before archive retrieval.');
  };

  if (options?.signal?.aborted) {
    throw abortErrorFromSignal();
  }

  const validatedKey = validateTenantBlobUploadKey(key, expectedUserId);
  const maxBytes = getAuthoritativeMaxArchiveBytes(options?.maxArchiveBytes);

  let stored: Awaited<ReturnType<IStorageAdapter['getStream']>>;
  try {
    stored = await storage.getStream(validatedKey, { signal: options?.signal });
  } catch (getErr: unknown) {
    if (options?.signal?.aborted) {
      throw abortErrorFromSignal();
    }
    throw getErr;
  }

  if (options?.signal?.aborted) {
    if (stored?.stream && !stored.stream.destroyed) {
      stored.stream.destroy();
    }
    throw abortErrorFromSignal();
  }

  if (!stored || !stored.stream) {
    throw new ArchiveRetrievalError('STORAGE_OBJECT_NOT_FOUND', 'Private archive stream could not be opened.');
  }

  if (stored.size !== undefined && stored.size > maxBytes) {
    stored.stream.destroy();
    throw new ArchiveRetrievalError(
      'ARCHIVE_TOO_LARGE',
      `Archive size (${stored.size} bytes) exceeds maximum limit (${maxBytes} bytes).`
    );
  }

  if (stored.size !== undefined && stored.size < ZIP_MAGIC.length) {
    stored.stream.destroy();
    throw new ArchiveRetrievalError(
      'INVALID_ARCHIVE_TRUNCATED',
      'Private archive stream is smaller than minimum ZIP header.'
    );
  }

  const tempDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'sentinelaudit-blob-'));
  await fs.promises.chmod(tempDir, 0o700).catch(() => {});

  const archivePath = path.join(tempDir, 'archive.zip');
  let cleaned = false;
  let cleanupInFlight: Promise<void> | null = null;
  const cleanup = async () => {
    if (cleaned) return;
    if (cleanupInFlight) {
      return cleanupInFlight;
    }
    cleanupInFlight = (async () => {
      try {
        await fs.promises.rm(tempDir, { recursive: true, force: true });
        cleaned = true;
      } catch (rmErr) {
        console.warn(
          `[SentinelAudit] Temp archive cleanup failed (stage=temp_archive, errorCode=${sanitizeFsErrorCode(rmErr)}).`
        );
        throw rmErr;
      } finally {
        cleanupInFlight = null;
      }
    })();
    return cleanupInFlight;
  };

  let totalBytes = 0;
  let headerChecked = false;
  let headerBuffer = Buffer.alloc(0);

  const streamValidator = new Transform({
    transform(chunk, _encoding, callback) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.byteLength;

      if (totalBytes > maxBytes) {
        callback(
          new ArchiveRetrievalError(
            'ARCHIVE_TOO_LARGE',
            `Streaming archive exceeded maximum allowed size (${maxBytes} bytes).`
          )
        );
        return;
      }

      if (!headerChecked) {
        const needed = ZIP_MAGIC.length - headerBuffer.byteLength;
        headerBuffer = Buffer.concat([headerBuffer, buf.subarray(0, needed)]);

        // Fail fast as soon as any mismatching prefix byte arrives
        for (let i = 0; i < headerBuffer.byteLength; i++) {
          if (headerBuffer[i] !== ZIP_MAGIC[i]) {
            callback(
              new ArchiveRetrievalError(
                'INVALID_ZIP_MAGIC',
                'Private archive content failed ZIP magic signature verification.'
              )
            );
            return;
          }
        }

        if (headerBuffer.byteLength === ZIP_MAGIC.length) {
          headerChecked = true;
          headerBuffer = Buffer.alloc(0);
        }
      }

      callback(null, buf);
    },
    flush(callback) {
      if (totalBytes < ZIP_MAGIC.length || !headerChecked) {
        callback(
          new ArchiveRetrievalError(
            'INVALID_ARCHIVE_TRUNCATED',
            'Private archive stream ended before completing valid ZIP header.'
          )
        );
        return;
      }

      if (stored.size !== undefined && totalBytes < stored.size) {
        callback(
          new ArchiveRetrievalError(
            'ARCHIVE_STREAM_TRUNCATED',
            `Private archive stream ended prematurely (${totalBytes} of ${stored.size} expected bytes).`
          )
        );
        return;
      }

      callback();
    },
  });

  let writeStream: fs.WriteStream | null = null;
  try {
    writeStream = fs.createWriteStream(archivePath, { flags: 'wx', mode: 0o600 });
    await pipeline(stored.stream, streamValidator, writeStream, { signal: options?.signal });
    await fs.promises.chmod(archivePath, 0o600).catch(() => {});

    return {
      archivePath,
      isTemporary: true,
      byteLength: totalBytes,
      cleanup,
    };
  } catch (err) {
    if (!stored.stream.destroyed) {
      stored.stream.destroy();
    }
    if (writeStream && !writeStream.destroyed) {
      writeStream.destroy();
    }
    try {
      await cleanup();
    } catch {
      // Sanitized cleanup warning already logged; preserve original retrieval failure
    }

    if (err instanceof Error && err.name === 'AbortError') {
      const reason = options?.signal?.reason;
      if (reason instanceof Error && reason.name !== 'AbortError') {
        throw reason;
      }
      throw new InspectionLeaseLostError('Inspection archive retrieval aborted due to lease loss or shutdown.');
    }
    throw err;
  }
}

/**
 * Resolves and validates the local or private Blob archive path needed by SecureArchiveExtractor.
 */
export async function prepareArchiveForInspection(
  audit: Audit,
  options?: { storage?: IStorageAdapter; maxArchiveBytes?: number; signal?: AbortSignal }
): Promise<PreparedArchive> {
  if (audit.input_mode === 'url_only' || !audit.stored_filename) {
    throw new ArchiveRetrievalError(
      'NO_SOURCE_ARCHIVE',
      'Cannot inspect audit: No source code archive was uploaded for this audit.'
    );
  }

  const storage = options?.storage ?? getStorage();
  const maxBytes = getAuthoritativeMaxArchiveBytes(options?.maxArchiveBytes);

  if (storage.type === 'local') {
    const archivePath = resolveSafeLocalArchivePath(audit.stored_filename);
    const byteLength = validateLocalArchiveHeaderAndSize(archivePath, maxBytes);
    return {
      archivePath,
      isTemporary: false,
      byteLength,
      cleanup: async () => {},
    };
  }

  if (storage.type === 'vercel_blob') {
    return retrievePrivateBlobArchiveToTempFile(audit.stored_filename, audit.user_id, {
      storage,
      maxArchiveBytes: maxBytes,
      signal: options?.signal,
    });
  }

  throw new ArchiveRetrievalError(
    'STORAGE_UNSUPPORTED',
    `Unsupported storage backend for archive inspection: '${String((storage as { type?: unknown }).type)}'.`
  );
}

/** Map of in-flight inspection promises */
const activePromises = new Map<string, Promise<ProjectInspection>>();

/**
 * Checks if an inspection is currently actively running for the given audit.
 */
export function isInspectionActive(auditId: string): boolean {
  return activePromises.has(auditId);
}

async function assertWorkerOwnsInspectionLease(
  tx: IDatabaseClient,
  dbType: 'sqlite' | 'postgres',
  lease: InspectionLeaseFence,
  auditId: string,
  allowAbortedTimeoutOrShutdown = false
): Promise<void> {
  if (!allowAbortedTimeoutOrShutdown && lease.signal?.aborted) {
    const reason = lease.signal.reason;
    if (reason instanceof InspectionJobTimeoutError || reason instanceof InspectionShutdownError) {
      throw reason;
    }
    throw reason instanceof InspectionLeaseLostError
      ? reason
      : new InspectionLeaseLostError('Inspection job lease was lost or aborted.');
  }

  const sql =
    dbType === 'postgres'
      ? `SELECT id FROM inspection_jobs
         WHERE id = ? AND audit_id = ? AND worker_id = ? AND status = 'running'
         FOR UPDATE`
      : `SELECT id FROM inspection_jobs
         WHERE id = ? AND audit_id = ? AND worker_id = ? AND status = 'running'`;

  const row = await tx.get<{ id: string }>(sql, [lease.jobId, auditId, lease.workerId]);
  if (!row) {
    throw new InspectionLeaseLostError(
      `Worker lease ${lease.workerId} no longer owns active inspection job ${lease.jobId} for audit ${auditId}.`
    );
  }
}

function assertSafeWorkspaceIdentifier(value: string, label: string): void {
  if (!value || !/^[a-zA-Z0-9._-]+$/.test(value) || value === '.' || value === '..') {
    throw new Error(`Unsafe ${label} for workspace resolution.`);
  }
}

function resolveSafeAuditWorkspaceRoot(auditId: string): string {
  assertSafeWorkspaceIdentifier(auditId, 'auditId');
  const workspacesRoot = path.resolve(config.uploads.workspacesDir);
  const resolved = path.resolve(workspacesRoot, auditId);
  const rel = path.relative(workspacesRoot, resolved);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error('Audit workspace path escapes configured workspaces directory.');
  }
  return resolved;
}

export function resolveSafeAttemptSourceDir(auditId: string, attemptId: string): string {
  assertSafeWorkspaceIdentifier(auditId, 'auditId');
  assertSafeWorkspaceIdentifier(attemptId, 'attemptId');
  const workspacesRoot = path.resolve(config.uploads.workspacesDir);
  const canonicalRoot = resolveSafeAuditWorkspaceRoot(auditId);
  const resolved = path.resolve(canonicalRoot, 'attempts', attemptId, 'source');
  const rel = path.relative(workspacesRoot, resolved);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error('Attempt workspace path escapes configured workspaces directory.');
  }
  return resolved;
}

/**
 * Resolves the authoritative workspace directory for scanning an audit.
 * - If `audit_inspections.authoritative_attempt_id` is set, verifies the attempt record belongs
 *   to the audit and is `completed`, validates path containment, and returns
 *   `workspaces/<auditId>/attempts/<authoritative_attempt_id>/source`.
 * - If `authoritative_attempt_id` is NULL, preserves the legacy local path `workspaces/<auditId>/source`.
 */
export async function resolveAuthoritativeWorkspacePath(
  auditId: string,
  inspection?: ProjectInspection | null
): Promise<string> {
  const workspacesRoot = path.resolve(config.uploads.workspacesDir);
  const canonicalRoot = resolveSafeAuditWorkspaceRoot(auditId);
  const insp = inspection ?? (await getInspectionByAuditId(auditId));
  if (!insp) {
    throw new Error('INSPECTION_REQUIRED: Project inspection record not found.');
  }

  if (insp.authoritative_attempt_id) {
    const attemptId = insp.authoritative_attempt_id;
    assertSafeWorkspaceIdentifier(attemptId, 'authoritative_attempt_id');

    const db = getDatabaseAdapter();
    const attemptRow = await db.get<{ attempt_id: string; audit_id: string; status: string }>(
      'SELECT attempt_id, audit_id, status FROM inspection_attempts WHERE attempt_id = ?',
      [attemptId]
    );
    if (!attemptRow) {
      throw new Error(`AUTHORITATIVE_ATTEMPT_MISSING: Inspection attempt ${attemptId} not found.`);
    }
    if (attemptRow.audit_id !== auditId) {
      throw new Error(
        `AUTHORITATIVE_ATTEMPT_MISMATCH: Attempt ${attemptId} does not belong to audit ${auditId}.`
      );
    }
    if (attemptRow.status !== 'completed') {
      throw new Error(
        `AUTHORITATIVE_ATTEMPT_NOT_COMPLETED: Attempt ${attemptId} has status '${attemptRow.status}', expected 'completed'.`
      );
    }

    const attemptSourceDir = resolveSafeAttemptSourceDir(auditId, attemptId);
    if (!fs.existsSync(attemptSourceDir) || !fs.statSync(attemptSourceDir).isDirectory()) {
      throw new Error(`AUTHORITATIVE_WORKSPACE_NOT_FOUND: Workspace directory missing for attempt ${attemptId}.`);
    }
    return attemptSourceDir;
  }

  const legacySourceDir = path.resolve(canonicalRoot, 'source');
  const legacyRel = path.relative(workspacesRoot, legacySourceDir);
  if (!legacyRel || legacyRel.startsWith('..') || path.isAbsolute(legacyRel)) {
    throw new Error('Legacy workspace path escapes configured workspaces directory.');
  }
  return legacySourceDir;
}

function isSqlitePoisonedOrClosedError(err: unknown): boolean {
  return err instanceof SqliteConnectionPoisonedError || err instanceof SqliteAdapterClosedError;
}

/**
 * Retrieves the inspection record for a given audit ID.
 */
export async function getInspectionByAuditId(auditId: string, client?: IDatabaseClient): Promise<ProjectInspection | null> {
  if (client) {
    // SQLite TEXT ordering is only chronological for uniform timestamps.
    const times = await client.all<{ id: string; created_at: string | Date }>(
      'SELECT id, created_at FROM audit_inspections WHERE audit_id = ?', [auditId]);
    if (!times.length) return null;
    const ranked = times.map(row => {
      const value = row.created_at;
      const ms = value instanceof Date ? value.getTime() : Date.parse(value);
      if (!Number.isFinite(ms) || (typeof value === 'string' &&
          (!/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:\d\d)$/.test(value) ||
           !new Date(value.slice(0, 10)).toISOString().startsWith(value.slice(0, 10))))) {
        throw new Error('Ambiguous inspection order');
      }
      return { id: row.id, ms };
    }).sort((a, b) => b.ms - a.ms);
    if (ranked[0].ms === ranked[1]?.ms) throw new Error('Ambiguous inspection order');
    const selected = await client.get<Record<string, unknown>>(
      'SELECT * FROM audit_inspections WHERE audit_id = ? AND id = ?', [auditId, ranked[0].id]);
    if (!selected) throw new Error('Inspection selection changed');
    return mapRowToInspection(selected);
  }
  const db = getDatabaseAdapter();
  const row = await db.get<Record<string, unknown>>(
    'SELECT * FROM audit_inspections WHERE audit_id = ? ORDER BY created_at DESC LIMIT 1',
    [auditId]
  );

  if (!row) return null;
  return mapRowToInspection(row);
}

/**
 * Creates or resets a pending inspection record in the database atomically.
 */
export async function createPendingInspection(
  auditId: string,
  client?: IDatabaseClient
): Promise<ProjectInspection> {
  const db = getDatabaseAdapter();
  const id = uuidv4();
  const now = new Date().toISOString();

  const runInTx = async (tx: IDatabaseClient) => {
    // Remove existing inspection for this audit if any
    await tx.run('DELETE FROM audit_inspections WHERE audit_id = ?', [auditId]);

    await tx.run(
      `INSERT INTO audit_inspections (
        id, audit_id, inspection_status, project_root_count,
        total_files, total_directories, total_uncompressed_bytes,
        total_extracted_bytes, detected_languages, detected_frameworks,
        detected_components, detected_technologies, dependency_manifests,
        lockfiles, configuration_files, api_specifications,
        skipped_entries, error_code, error_message,
        started_at, completed_at, created_at
      ) VALUES (
        ?, ?, 'pending', 0,
        0, 0, 0,
        0, '[]', '[]',
        '[]', '[]', '[]',
        '[]', '[]', '[]',
        '[]', null, null,
        null, null, ?
      )`,
      [id, auditId, now]
    );
  };

  if (client) {
    await runInTx(client);
  } else {
    await db.transaction(runInTx);
  }

  return {
    id,
    audit_id: auditId,
    authoritative_attempt_id: null,
    inspection_status: 'pending',
    project_root_count: 0,
    total_files: 0,
    total_directories: 0,
    total_uncompressed_bytes: 0,
    total_extracted_bytes: 0,
    detected_languages: [],
    detected_frameworks: [],
    detected_components: [],
    detected_technologies: [],
    dependency_manifests: [],
    lockfiles: [],
    configuration_files: [],
    api_specifications: [],
    skipped_entries: [],
    error_code: null,
    error_message: null,
    started_at: null,
    completed_at: null,
    created_at: now,
  };
}

/**
 * Executes secure archive extraction and technology detection for an audit.
 * Re-uses in-flight promise if an inspection is already actively executing locally for this audit.
 */
export function runInspection(auditId: string): Promise<ProjectInspection> {
  const existing = activePromises.get(auditId);
  if (existing) {
    return existing;
  }

  const p = executeInspection(auditId).finally(() => {
    activePromises.delete(auditId);
  });

  activePromises.set(auditId, p);
  return p;
}

/**
 * Executes secure archive retrieval, extraction, and leased inspection persistence for a worker job.
 * Rejects without modifying `audit_inspections` if the worker loses its job lease.
 */
export async function runInspectionForWorker(
  auditId: string,
  options: WorkerInspectionOptions
): Promise<ProjectInspection> {
  return executeInspection(auditId, options, true);
}

function assertSignalNotAbortedForCommit(lease?: InspectionLeaseFence): void {
  if (lease?.signal?.aborted) {
    const reason = lease.signal.reason;
    if (reason instanceof Error) {
      throw reason;
    }
    throw new InspectionLeaseLostError('Inspection job lease was lost or aborted.');
  }
}

async function assertActiveRunOwner(
  tx: IDatabaseClient,
  dbType: 'sqlite' | 'postgres',
  inspectionId: string,
  runId: string
): Promise<void> {
  const sql =
    dbType === 'postgres'
      ? 'SELECT active_run_id FROM audit_inspections WHERE id = ? FOR UPDATE'
      : 'SELECT active_run_id FROM audit_inspections WHERE id = ?';
  const row = await tx.get<{ active_run_id: string | null }>(sql, [inspectionId]);
  if (!row || row.active_run_id !== runId) {
    throw new InspectionSupersededError(
      `Inspection run ${runId} was superseded by newer run ${row?.active_run_id ?? 'none'}.`
    );
  }
}

async function reconcileCommitOutcome(
  db: IDatabaseAdapter,
  auditId: string,
  inspectionId: string,
  attemptId: string,
  runId: string,
  lease?: InspectionLeaseFence
): Promise<'committed' | 'uncommitted' | 'ambiguous'> {
  try {
    return await db.transaction(async (tx) => {
      const lockSuffix = db.type === 'postgres' ? ' FOR UPDATE' : '';

      const jobRow = lease
        ? await tx.get<{ status: string; worker_id: string | null }>(
            `SELECT status, worker_id FROM inspection_jobs WHERE id = ?${lockSuffix}`,
            [lease.jobId]
          )
        : null;
      const inspRow = await tx.get<{
        inspection_status: string;
        authoritative_attempt_id: string | null;
        active_run_id: string | null;
      }>(
        `SELECT inspection_status, authoritative_attempt_id, active_run_id FROM audit_inspections WHERE id = ?${lockSuffix}`,
        [inspectionId]
      );
      const attemptRow = await tx.get<{ status: string; worker_lease_id: string | null; run_id: string | null }>(
        `SELECT status, worker_lease_id, run_id FROM inspection_attempts WHERE attempt_id = ? AND audit_id = ?${lockSuffix}`,
        [attemptId, auditId]
      );

      if (
        inspRow &&
        inspRow.authoritative_attempt_id === attemptId &&
        inspRow.inspection_status === 'completed' &&
        attemptRow &&
        attemptRow.status === 'completed' &&
        attemptRow.run_id === runId &&
        (!lease || (jobRow && jobRow.status === 'completed' && jobRow.worker_id === lease.workerId))
      ) {
        return 'committed';
      }

      if (
        (inspRow && inspRow.active_run_id !== runId) ||
        (attemptRow &&
          attemptRow.status === 'running' &&
          attemptRow.run_id === runId &&
          (!lease || attemptRow.worker_lease_id === lease.workerId) &&
          inspRow?.authoritative_attempt_id !== attemptId)
      ) {
        return 'uncommitted';
      }

      if (attemptRow && (attemptRow.status === 'abandoned' || attemptRow.status === 'failed')) {
        return 'uncommitted';
      }

      return 'ambiguous';
    });
  } catch {
    return 'ambiguous';
  }
}

async function executeInspection(
  auditId: string,
  options?: WorkerInspectionOptions,
  rethrowFailures = false
): Promise<ProjectInspection> {
  const audit = await getAuditById(auditId);
  if (!audit) {
    throw new Error('Audit not found.');
  }

  // URL-only audits do not have an archive to inspect
  if (audit.input_mode === 'url_only' || !audit.stored_filename) {
    throw new Error('Cannot inspect audit: No source code archive was uploaded for this audit.');
  }

  const db = getDatabaseAdapter();
  const startTime = new Date().toISOString();
  const lease = options?.lease;
  const runId = crypto.randomUUID();

  let prepared: PreparedArchive | null = null;
  const attemptId = crypto.randomUUID();
  const canonicalRoot = resolveSafeAuditWorkspaceRoot(auditId);
  const attemptRoot = path.join(canonicalRoot, 'attempts', attemptId);
  const attemptSourceDir = resolveSafeAttemptSourceDir(auditId, attemptId);
  let attemptRowCreated = false;
  type CommitOutcome = 'not_attempted' | 'committed' | 'uncommitted' | 'ambiguous';
  let commitOutcome: CommitOutcome = 'not_attempted';
  const setCommitOutcome = (next: CommitOutcome) => {
    commitOutcome = next;
  };

  const inspectionId = await db.transaction(async (tx) => {
    if (lease) {
      await assertWorkerOwnsInspectionLease(tx, db.type, lease, auditId);
    }

    const existingSql =
      db.type === 'postgres'
        ? 'SELECT id FROM audit_inspections WHERE audit_id = ? ORDER BY created_at DESC LIMIT 1 FOR UPDATE'
        : 'SELECT id FROM audit_inspections WHERE audit_id = ? ORDER BY created_at DESC LIMIT 1';
    const existingRow = await tx.get<Record<string, unknown>>(existingSql, [auditId]);
    const id = existingRow ? (existingRow.id as string) : (await createPendingInspection(auditId, tx)).id;

    await tx.run(
      `UPDATE audit_inspections
       SET inspection_status = 'inspecting',
           active_run_id = ?,
           started_at = ?,
           error_code = null,
           error_message = null,
           completed_at = null
       WHERE id = ?`,
      [runId, startTime, id]
    );

    // Atomically abandon any prior active attempt for this audit so the partial unique
    // active-attempt index never blocks a newer local or durable run from taking ownership.
    await tx.run(
      `UPDATE inspection_attempts
       SET status = 'abandoned',
           error_code = 'SUPERSEDED_BY_NEWER_RUN',
           error_message = 'Inspection attempt abandoned because a newer run took ownership.',
           completed_at = COALESCE(completed_at, ?),
           updated_at = ?
       WHERE audit_id = ? AND status = 'running'`,
      [startTime, startTime, auditId]
    );

    await tx.run(
      `INSERT INTO inspection_attempts (
        attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
        status, error_code, error_message, created_at, started_at, completed_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'running', null, null, ?, ?, null, ?)`,
      [
        attemptId,
        auditId,
        id,
        lease ? lease.jobId : null,
        lease ? lease.workerId : null,
        runId,
        startTime,
        startTime,
        startTime,
      ]
    );
    attemptRowCreated = true;

    return id;
  });

  const markOwnAttemptAbandoned = async (errorCode: string, errorMessage: string) => {
    if (attemptRowCreated) {
      const abandonTime = new Date().toISOString();
      const sql = lease
        ? `UPDATE inspection_attempts
           SET status = 'abandoned',
               error_code = ?,
               error_message = ?,
               completed_at = ?,
               updated_at = ?
           WHERE attempt_id = ? AND audit_id = ? AND run_id = ? AND worker_lease_id = ? AND status = 'running'`
        : `UPDATE inspection_attempts
           SET status = 'abandoned',
               error_code = ?,
               error_message = ?,
               completed_at = ?,
               updated_at = ?
           WHERE attempt_id = ? AND audit_id = ? AND run_id = ? AND job_id IS NULL AND worker_lease_id IS NULL AND status = 'running'`;
      const params = lease
        ? [errorCode, errorMessage, abandonTime, abandonTime, attemptId, auditId, runId, lease.workerId]
        : [errorCode, errorMessage, abandonTime, abandonTime, attemptId, auditId, runId];
      await db.run(sql, params).catch(() => {});
    }
  };

  try {
    await fs.promises.mkdir(attemptRoot, { recursive: true, mode: 0o700 });
    await fs.promises.chmod(attemptRoot, 0o700).catch(() => {});

    prepared = await prepareArchiveForInspection(audit, {
      storage: options?.storage,
      maxArchiveBytes: options?.maxArchiveBytes,
      signal: lease?.signal,
    });

    await db.transaction(async (tx) => {
      if (lease) {
        await assertWorkerOwnsInspectionLease(tx, db.type, lease, auditId);
      }
      await assertActiveRunOwner(tx, db.type, inspectionId, runId);
    });

    // 1. Safe extraction: every local and durable execution extracts into its own immutable attempt workspace
    const extractor = new SecureArchiveExtractor(auditId, prepared.archivePath, undefined, {
      workspaceDir: attemptSourceDir,
      signal: lease?.signal,
    });
    const extractionResult = await extractor.extract();

    if (!extractionResult.success) {
      const errCode = extractionResult.errorCode || 'EXTRACTION_FAILED';
      const errMsg = extractionResult.errorMessage || 'Archive extraction failed.';
      throw new ArchiveRetrievalError(errCode, errMsg);
    }

    assertSignalNotAbortedForCommit(lease);

    // 2. Build Technology & Structure Inventory from the extracted workspace
    const builder = new ProjectInventoryBuilder();
    const inventory = builder.build({
      auditId,
      inspectionId,
      workspaceDir: extractionResult.workspacePath,
      totalFiles: extractionResult.totalFiles,
      totalDirectories: extractionResult.totalDirectories,
      totalUncompressedBytes: extractionResult.totalUncompressedBytes,
      totalExtractedBytes: extractionResult.totalExtractedBytes,
      skippedEntries: extractionResult.skippedEntries,
    });

    assertSignalNotAbortedForCommit(lease);

    const completionTime = new Date().toISOString();

    // 3. Atomic completion transaction: update inspection (including authoritative_attempt_id), attempt, and job together
    try {
      await db.transaction(async (tx) => {
        if (lease) {
          await assertWorkerOwnsInspectionLease(tx, db.type, lease, auditId);
        }

        assertSignalNotAbortedForCommit(lease);
        await assertActiveRunOwner(tx, db.type, inspectionId, runId);

        const attemptLockSuffix = db.type === 'postgres' ? ' FOR UPDATE' : '';
        const attemptSelectSql = lease
          ? `SELECT attempt_id FROM inspection_attempts
             WHERE attempt_id = ? AND audit_id = ? AND run_id = ? AND worker_lease_id = ? AND status = 'running'${attemptLockSuffix}`
          : `SELECT attempt_id FROM inspection_attempts
             WHERE attempt_id = ? AND audit_id = ? AND run_id = ? AND job_id IS NULL AND worker_lease_id IS NULL AND status = 'running'${attemptLockSuffix}`;
        const attemptSelectParams = lease
          ? [attemptId, auditId, runId, lease.workerId]
          : [attemptId, auditId, runId];
        const activeAttempt = await tx.get<{ attempt_id: string }>(attemptSelectSql, attemptSelectParams);
        if (!activeAttempt) {
          if (lease) {
            throw new InspectionLeaseLostError(
              `Inspection attempt ${attemptId} is no longer active for lease ${lease.workerId}.`
            );
          }
          throw new InspectionSupersededError(
            `Local inspection attempt ${attemptId} is no longer active for run ${runId}.`
          );
        }

        const updateRes = await tx.run(
          `UPDATE audit_inspections
           SET inspection_status = 'completed',
               authoritative_attempt_id = ?,
               project_root_count = ?,
               total_files = ?,
               total_directories = ?,
               total_uncompressed_bytes = ?,
               total_extracted_bytes = ?,
               detected_languages = ?,
               detected_frameworks = ?,
               detected_components = ?,
               detected_technologies = ?,
               dependency_manifests = ?,
               lockfiles = ?,
               configuration_files = ?,
               api_specifications = ?,
               skipped_entries = ?,
               completed_at = ?
           WHERE id = ? AND active_run_id = ?`,
          [
            attemptId,
            inventory.project_root_count,
            inventory.total_files,
            inventory.total_directories,
            inventory.total_uncompressed_bytes,
            inventory.total_extracted_bytes,
            JSON.stringify(inventory.detected_languages),
            JSON.stringify(inventory.detected_frameworks),
            JSON.stringify(inventory.detected_components),
            JSON.stringify(inventory.detected_technologies),
            JSON.stringify(inventory.dependency_manifests),
            JSON.stringify(inventory.lockfiles),
            JSON.stringify(inventory.configuration_files),
            JSON.stringify(inventory.api_specifications),
            JSON.stringify(inventory.skipped_entries),
            completionTime,
            inspectionId,
            runId,
          ]
        );
        if (updateRes.changes !== 1) {
          throw new InspectionSupersededError(
            `Inspection run ${runId} was superseded before completion.`
          );
        }

        const attemptUpdateSql = lease
          ? `UPDATE inspection_attempts
             SET status = 'completed',
                 completed_at = ?,
                 updated_at = ?
             WHERE attempt_id = ? AND audit_id = ? AND run_id = ? AND worker_lease_id = ? AND status = 'running'`
          : `UPDATE inspection_attempts
             SET status = 'completed',
                 completed_at = ?,
                 updated_at = ?
             WHERE attempt_id = ? AND audit_id = ? AND run_id = ? AND job_id IS NULL AND worker_lease_id IS NULL AND status = 'running'`;
        const attemptUpdateParams = lease
          ? [completionTime, completionTime, attemptId, auditId, runId, lease.workerId]
          : [completionTime, completionTime, attemptId, auditId, runId];
        const attemptRes = await tx.run(attemptUpdateSql, attemptUpdateParams);
        if (attemptRes.changes !== 1) {
          if (lease) {
            throw new InspectionLeaseLostError(
              `Inspection attempt ${attemptId} state changed concurrently during completion.`
            );
          }
          throw new InspectionSupersededError(
            `Local inspection attempt ${attemptId} state changed concurrently during completion.`
          );
        }

        if (lease) {
          await inspectionJobQueue.markCompleted(lease.jobId, lease.workerId, tx);
        }

        assertSignalNotAbortedForCommit(lease);
      });

      setCommitOutcome('committed');
    } catch (txErr) {
      if (isSqlitePoisonedOrClosedError(txErr)) {
        setCommitOutcome('ambiguous');
        throw txErr;
      }

      if (txErr instanceof InspectionSupersededError || txErr instanceof InspectionLeaseLostError) {
        throw txErr;
      }

      const reconciled = await reconcileCommitOutcome(db, auditId, inspectionId, attemptId, runId, lease);
      if (reconciled === 'committed') {
        setCommitOutcome('committed');
        return (await getInspectionByAuditId(auditId))!;
      }

      setCommitOutcome(reconciled);
      throw txErr;
    }

    return (await getInspectionByAuditId(auditId))!;
  } catch (err) {
    if ((commitOutcome as CommitOutcome) === 'ambiguous') {
      throw err;
    }

    if (err instanceof InspectionSupersededError) {
      await markOwnAttemptAbandoned(
        'SUPERSEDED_BY_NEWER_RUN',
        'Inspection attempt abandoned because a newer run took ownership.'
      );
      throw err;
    }

    const signalReason = lease?.signal?.aborted ? lease.signal.reason : undefined;

    if (err instanceof InspectionLeaseLostError || signalReason instanceof InspectionLeaseLostError) {
      await markOwnAttemptAbandoned('LEASE_LOST', 'Inspection attempt abandoned due to worker lease loss.');
      throw err instanceof InspectionLeaseLostError ? err : signalReason;
    }

    if (err instanceof InspectionShutdownError || signalReason instanceof InspectionShutdownError) {
      await markOwnAttemptAbandoned('WORKER_SHUTDOWN', 'Inspection attempt abandoned due to worker shutdown.');
      throw err instanceof InspectionShutdownError ? err : signalReason;
    }

    const timeoutErr =
      err instanceof InspectionJobTimeoutError
        ? err
        : signalReason instanceof InspectionJobTimeoutError
          ? signalReason
          : null;

    if (!timeoutErr && (err instanceof ExtractionAbortedError || lease?.signal?.aborted)) {
      await markOwnAttemptAbandoned('INSPECTION_ABORTED', 'Inspection attempt aborted before completion.');
      throw new InspectionLeaseLostError(
        err instanceof Error ? err.message : 'Inspection job cancelled before completion.'
      );
    }

    const effectiveErr = timeoutErr ?? err;
    const failTime = new Date().toISOString();
    const errorCode =
      effectiveErr instanceof InspectionJobTimeoutError
        ? effectiveErr.errorCode
        : effectiveErr instanceof ArchiveRetrievalError
          ? effectiveErr.errorCode
          : 'UNHANDLED_ERROR';
    const rawErrMsg = effectiveErr instanceof Error ? effectiveErr.message : 'Unknown inspection error';
    const sanitizedAttemptMsg = sanitizeJobErrorMessage(rawErrMsg);

    try {
      await db.transaction(async (tx) => {
        if (lease) {
          await assertWorkerOwnsInspectionLease(tx, db.type, lease, auditId, Boolean(timeoutErr));
        }
        await assertActiveRunOwner(tx, db.type, inspectionId, runId);

        const failRes = await tx.run(
          `UPDATE audit_inspections
           SET inspection_status = 'failed',
               error_code = ?,
               error_message = ?,
               completed_at = ?
           WHERE id = ? AND active_run_id = ?`,
          [errorCode, sanitizedAttemptMsg, failTime, inspectionId, runId]
        );
        if (failRes.changes !== 1) {
          throw new InspectionSupersededError(
            `Inspection run ${runId} was superseded before recording failure.`
          );
        }

        if (attemptRowCreated) {
          const failAttemptSql = lease
            ? `UPDATE inspection_attempts
               SET status = 'failed',
                   error_code = ?,
                   error_message = ?,
                   completed_at = ?,
                   updated_at = ?
               WHERE attempt_id = ? AND audit_id = ? AND run_id = ? AND worker_lease_id = ? AND status = 'running'`
            : `UPDATE inspection_attempts
               SET status = 'failed',
                   error_code = ?,
                   error_message = ?,
                   completed_at = ?,
                   updated_at = ?
               WHERE attempt_id = ? AND audit_id = ? AND run_id = ? AND job_id IS NULL AND worker_lease_id IS NULL AND status = 'running'`;
          const failAttemptParams = lease
            ? [errorCode, sanitizedAttemptMsg, failTime, failTime, attemptId, auditId, runId, lease.workerId]
            : [errorCode, sanitizedAttemptMsg, failTime, failTime, attemptId, auditId, runId];
          await tx.run(failAttemptSql, failAttemptParams);
        }
      });
    } catch (failTxErr) {
      if (failTxErr instanceof InspectionSupersededError) {
        await markOwnAttemptAbandoned(
          'SUPERSEDED_BY_NEWER_RUN',
          'Inspection attempt abandoned because a newer run took ownership.'
        );
        throw failTxErr;
      }
      throw failTxErr;
    }

    if (rethrowFailures) {
      throw effectiveErr;
    }

    return (await getInspectionByAuditId(auditId))!;
  } finally {
    if (prepared) {
      try {
        await prepared.cleanup();
      } catch (cleanupErr) {
        console.warn(
          `[SentinelAudit] Staging cleanup warning (auditId=${auditId}, stage=temp_archive, errorCode=${sanitizeFsErrorCode(cleanupErr)}).`
        );
      }
    }
    // Preserve attempt directory if committed (authoritative) or ambiguous (DB outcome unverified)
    const finalOutcome = commitOutcome as CommitOutcome;
    if (attemptRoot && finalOutcome !== 'committed' && finalOutcome !== 'ambiguous') {
      try {
        await fs.promises.rm(attemptRoot, { recursive: true, force: true });
      } catch (cleanupErr) {
        console.warn(
          `[SentinelAudit] Staging cleanup warning (auditId=${auditId}, attemptId=${attemptId}, stage=attempt_workspace, errorCode=${sanitizeFsErrorCode(cleanupErr)}).`
        );
      }
    }
  }
}

/**
 * Triggers asynchronous background inspection for an audit without blocking HTTP response.
 */
export function queueInspection(auditId: string): void {
  setImmediate(() => {
    runInspection(auditId).catch((err) => {
      console.error(`[SentinelAudit] Background inspection error for ${auditId}:`, sanitizeJobErrorMessage(err));
    });
  });
}

function mapRowToInspection(row: Record<string, unknown>): ProjectInspection {
  return {
    id: row.id as string,
    audit_id: row.audit_id as string,
    authoritative_attempt_id: (row.authoritative_attempt_id as string) || null,
    inspection_status: row.inspection_status as ProjectInspection['inspection_status'],
    project_root_count: Number(row.project_root_count || 0),
    total_files: Number(row.total_files || 0),
    total_directories: Number(row.total_directories || 0),
    total_uncompressed_bytes: Number(row.total_uncompressed_bytes || 0),
    total_extracted_bytes: Number(row.total_extracted_bytes || 0),
    detected_languages: parseJsonArray<string>(row.detected_languages),
    detected_frameworks: parseJsonArray<string>(row.detected_frameworks),
    detected_components: parseJsonArray(row.detected_components),
    detected_technologies: parseJsonArray(row.detected_technologies),
    dependency_manifests: parseJsonArray<string>(row.dependency_manifests),
    lockfiles: parseJsonArray<string>(row.lockfiles),
    configuration_files: parseJsonArray<string>(row.configuration_files),
    api_specifications: parseJsonArray<string>(row.api_specifications),
    skipped_entries: parseJsonArray<string>(row.skipped_entries),
    error_code: (row.error_code as string) || null,
    error_message: (row.error_message as string) || null,
    started_at: (row.started_at as string) || null,
    completed_at: (row.completed_at as string) || null,
    created_at: row.created_at as string,
  };
}

function parseJsonArray<T>(val: unknown): T[] {
  if (typeof val === 'string') {
    try {
      return JSON.parse(val) as T[];
    } catch {
      return [];
    }
  }
  return Array.isArray(val) ? val : [];
}
