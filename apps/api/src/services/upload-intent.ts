// ============================================================
// SentinelAudit — Private Blob Upload Intent Service
// Implements authenticated upload-intent issuance, server-side
// bounded ZIP verification, atomic inspection job queueing, and
// safe expired/cancelled Blob cleanup.
// ============================================================

import crypto from 'node:crypto';
import path from 'node:path';
import type { Audit, ProjectInspection, User } from '@sentinelaudit/contracts';
import { v4 as uuidv4 } from 'uuid';
import { z } from 'zod';
import { config } from '../config/index.js';
import { getDatabaseAdapter } from '../db/index.js';
import { inspectionJobQueue, sanitizeJobErrorMessage, type InspectionJob } from '../jobs/inspection-queue.js';
import { quotaService } from './quota.js';
import { getAuditById } from './audit.js';
import { createPendingInspection, getInspectionByAuditId } from './inspection.js';
import { getStorage, type IStorageAdapter } from '../storage/index.js';

const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
export const INTENT_TTL_MS = 15 * 60 * 1000;
/** Shortest integer TTL supported by @vercel/blob@2.9.0 presignUrl() (`vercel-blob-ttl-days=1`). */
export const PROVISIONAL_BLOB_TTL_DAYS = 1;
/** Exponential backoff bounds for failed Blob delete retries (no abandonment cap). */
export const CLEANUP_FAILED_BACKOFF_BASE_MS = 15 * 1000;
export const CLEANUP_FAILED_BACKOFF_MAX_MS = 60 * 60 * 1000;
/** Periodic durable reconciliation bounds for post-expiry tombstones (catches slow late-completing PUTs). */
export const CLEANUP_RECONCILE_BASE_MS = 5 * 60 * 1000;
export const CLEANUP_RECONCILE_MAX_MS = 6 * 60 * 60 * 1000;
/** Bounded keyset pagination limits for cleanup reaper scans (prevents starvation and unbounded table scans). */
export const CLEANUP_SCAN_PAGE_SIZE = 100;
export const CLEANUP_MAX_SCAN_PAGES = 10;
const ALLOWED_ZIP_CONTENT_TYPES = [
  'application/zip',
  'application/x-zip-compressed',
  'application/x-zip',
  'application/octet-stream',
];

export class UploadIntentError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = 'UploadIntentError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface CreateUploadIntentInput {
  project_name: string;
  input_mode: 'source_code' | 'source_and_url';
  target_url?: string | null;
  original_filename: string;
  declared_size_bytes: number;
  authorization_confirmed: boolean;
  scope_description?: string;
}

export interface UploadIntentAuthorizationResponse {
  intentId: string;
  auditId: string;
  uploadUrl: string;
  method: 'PUT';
  headers: Record<string, string>;
  expiresAt: string;
  maxBytes: number;
  allowedContentTypes: string[];
}

export interface FinalizeUploadIntentHints {
  key?: string;
  pathname?: string;
  url?: string;
}

export interface FinalizeUploadIntentResponse {
  audit: Audit;
  inspection: ProjectInspection | null;
  job: InspectionJob | null;
  alreadyFinalized: boolean;
}

export interface CancelUploadIntentResponse {
  intentId: string;
  auditId: string | null;
  status: 'failed';
  cleanupStatus: 'none' | 'pending' | 'completed' | 'failed';
}

export interface ReapUploadIntentsResult {
  expiredMarked: number;
  cleanedCount: number;
  failedCount: number;
}

interface UploadIntentRow {
  id: string;
  user_id: string;
  expected_key: string;
  project_name: string;
  input_mode: 'source_code' | 'source_and_url';
  target_url: string | null;
  original_filename: string;
  declared_size_bytes: number | string;
  authorization_confirmed: number | boolean;
  scope_description: string;
  status: 'pending' | 'completed' | 'expired' | 'failed';
  cleanup_status: 'none' | 'pending' | 'completed' | 'failed';
  cleanup_attempts: number | string;
  cleanup_error: string | null;
  cleanup_updated_at: string | null;
  audit_id: string | null;
  expires_at: string;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

function isValidTargetUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    return Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export const createUploadIntentSchema = z.object({
  project_name: z
    .string()
    .trim()
    .min(1, 'Project name is required')
    .max(200, 'Project name must be 200 characters or fewer'),
  input_mode: z.enum(['source_code', 'source_and_url'], {
    errorMap: () => ({ message: 'Direct upload intent requires source_code or source_and_url mode.' }),
  }),
  target_url: z
    .string()
    .optional()
    .nullable()
    .transform((v) => (v && v.trim() ? v.trim() : null))
    .refine((v) => !v || isValidTargetUrl(v), {
      message: 'Invalid URL. Only HTTP/HTTPS URLs without credentials are allowed.',
    }),
  original_filename: z
    .string()
    .trim()
    .min(5, 'A .zip filename is required.')
    .max(255, 'Filename must be 255 characters or fewer'),
  declared_size_bytes: z.number().int().positive('File size must be a positive integer.'),
  authorization_confirmed: z
    .boolean()
    .refine((val) => val === true, {
      message: 'Authorization confirmation is required. You must confirm permission to assess this target.',
    }),
  scope_description: z
    .string()
    .max(2000, 'Scope description must be 2000 characters or fewer')
    .optional()
    .default(''),
});

export const finalizeUploadIntentSchema = z
  .object({
    key: z.string().max(512).optional(),
    pathname: z.string().max(512).optional(),
    url: z.string().max(2048).optional(),
  })
  .optional();

function sanitizeOriginalFilename(raw: string): string {
  const normalized = path.basename(raw.replace(/\\/g, '/')).trim();
  if (!normalized || normalized === '.' || normalized === '..' || !normalized.toLowerCase().endsWith('.zip')) {
    throw new UploadIntentError(400, 'INVALID_FILENAME', 'Only .zip archive filenames are permitted.');
  }
  return normalized.slice(0, 255);
}

function normalizeContentType(raw: string | null | undefined): string {
  return String(raw || '')
    .split(';')[0]
    .trim()
    .toLowerCase();
}

function isAllowedZipContentType(raw: string | null | undefined): boolean {
  const normalized = normalizeContentType(raw);
  return ALLOWED_ZIP_CONTENT_TYPES.includes(normalized);
}

function resolveHintKeyMismatch(expectedKey: string, hints?: FinalizeUploadIntentHints): boolean {
  if (!hints) return false;
  if (hints.key && hints.key !== expectedKey) return true;
  if (hints.pathname && hints.pathname !== expectedKey) return true;
  if (hints.url) {
    try {
      const parsed = new URL(hints.url);
      const urlPath = parsed.pathname.replace(/^\/+/, '');
      if (urlPath !== expectedKey) return true;
    } catch {
      return true;
    }
  }
  return false;
}

function requireCloudStorageAdapter(): IStorageAdapter {
  if (config.storage.type !== 'vercel_blob') {
    throw new UploadIntentError(
      400,
      'DIRECT_UPLOAD_NOT_ENABLED',
      'Direct private Blob upload is only enabled when cloud Blob storage is configured.'
    );
  }
  try {
    return getStorage();
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Storage misconfigured';
    throw new UploadIntentError(503, 'STORAGE_MISCONFIGURED', sanitizeJobErrorMessage(msg));
  }
}

async function markUnfinalizedAuditFailed(auditId: string | null, now: string): Promise<void> {
  if (!auditId) return;
  const db = getDatabaseAdapter();
  await db.run(
    `UPDATE audits
     SET status = 'failed',
         updated_at = ?
     WHERE id = ? AND stored_filename IS NULL AND status = 'created'`,
    [now, auditId]
  );
}

export function computeNextCleanupEligibleMs(
  intent: Pick<
    UploadIntentRow,
    'cleanup_status' | 'cleanup_attempts' | 'cleanup_updated_at' | 'expires_at' | 'cleanup_error'
  >
): number {
  const rawExpiresMs = Date.parse(intent.expires_at);
  const expiresMs = Number.isFinite(rawExpiresMs) ? rawExpiresMs : 0;
  const lastUpdatedMs = intent.cleanup_updated_at ? Date.parse(intent.cleanup_updated_at) : NaN;
  const attempts = Math.max(0, Number(intent.cleanup_attempts) || 0);

  if (intent.cleanup_status === 'failed') {
    if (intent.cleanup_error?.startsWith('UPLOAD_KEY_POLICY_VIOLATION')) {
      return Number.POSITIVE_INFINITY;
    }
    const exponent = Math.min(20, Math.max(0, attempts - 1));
    const delayMs = Math.min(
      CLEANUP_FAILED_BACKOFF_MAX_MS,
      CLEANUP_FAILED_BACKOFF_BASE_MS * Math.pow(2, exponent)
    );
    return Number.isFinite(lastUpdatedMs) ? lastUpdatedMs + delayMs : expiresMs;
  }

  if (intent.cleanup_status === 'completed') {
    // cleanup_status='completed' only records that the most recent cleanup pass succeeded.
    // Because an already-accepted PUT can complete arbitrarily late after signed URL expiry,
    // reconciliation continues indefinitely on an exponential cadence capped at 6h.
    const exponent = Math.min(20, Math.max(0, attempts - 1));
    const delayMs = Math.min(
      CLEANUP_RECONCILE_MAX_MS,
      CLEANUP_RECONCILE_BASE_MS * Math.pow(2, exponent)
    );
    return Number.isFinite(lastUpdatedMs) ? Math.max(expiresMs, lastUpdatedMs + delayMs) : expiresMs;
  }

  if (intent.cleanup_status === 'pending') {
    if (Number.isFinite(lastUpdatedMs)) {
      if (lastUpdatedMs < expiresMs) {
        // Pre-expiry cancel/rejection already executed an immediate best-effort delete; wait until expiry.
        return expiresMs;
      }
      // Post-expiry cleanup remained pending (e.g., crash or DB update error after delete); retry with backoff.
      const exponent = Math.min(20, Math.max(0, attempts - 1));
      const delayMs = Math.min(
        CLEANUP_FAILED_BACKOFF_MAX_MS,
        CLEANUP_FAILED_BACKOFF_BASE_MS * Math.pow(2, exponent)
      );
      return lastUpdatedMs + delayMs;
    }
    return attempts > 0 ? expiresMs : 0;
  }

  return expiresMs;
}

export async function cleanupSingleIntentObject(
  intentId: string,
  storageOverride?: IStorageAdapter,
  options?: { nowMs?: number; allowReconcile?: boolean }
): Promise<'none' | 'pending' | 'completed' | 'failed'> {
  const db = getDatabaseAdapter();
  const intent = await db.get<UploadIntentRow>('SELECT * FROM upload_intents WHERE id = ?', [intentId]);
  if (!intent) return 'none';

  // Never delete completed uploads or still-pending intents
  if (intent.status !== 'expired' && intent.status !== 'failed') {
    return intent.cleanup_status;
  }

  if (intent.cleanup_status === 'completed' && !options?.allowReconcile) {
    return 'completed';
  }

  const nowMs = options?.nowMs ?? Date.now();
  const now = new Date(nowMs).toISOString();
  const expiresMs = Date.parse(intent.expires_at);
  const isPostExpiry = Number.isFinite(expiresMs) && nowMs >= expiresMs;

  // Strictly enforce tenant key prefix + safe single-segment .zip filename before any storage operation
  if (intent.cleanup_error?.startsWith('UPLOAD_KEY_POLICY_VIOLATION')) {
    return 'failed';
  }
  const expectedPrefix = `tenants/${intent.user_id}/uploads/`;
  const remainder = intent.expected_key.startsWith(expectedPrefix)
    ? intent.expected_key.slice(expectedPrefix.length)
    : '';
  if (
    !intent.expected_key.startsWith(expectedPrefix) ||
    !remainder ||
    remainder.includes('/') ||
    remainder.includes('..') ||
    !/^[a-zA-Z0-9._-]+\.zip$/i.test(remainder)
  ) {
    await db.run(
      `UPDATE upload_intents
       SET cleanup_status = 'failed',
           cleanup_error = 'UPLOAD_KEY_POLICY_VIOLATION: Key does not match tenant prefix.',
           cleanup_updated_at = ?,
           updated_at = ?
       WHERE id = ? AND status IN ('expired', 'failed')`,
      [now, now, intent.id]
    );
    return 'failed';
  }

  // Never delete an object referenced by any audit or active/completed inspection work
  const referencedAudit = await db.get<{ id: string }>(
    'SELECT id FROM audits WHERE stored_filename = ? LIMIT 1',
    [intent.expected_key]
  );
  if (referencedAudit) {
    return intent.cleanup_status;
  }

  if (intent.audit_id) {
    const activeOrCompletedAttempt = await db.get<{ attempt_id: string }>(
      `SELECT attempt_id FROM inspection_attempts
       WHERE audit_id = ? AND status IN ('running', 'completed')
       LIMIT 1`,
      [intent.audit_id]
    );
    const activeOrCompletedJob = await db.get<{ id: string }>(
      `SELECT id FROM inspection_jobs
       WHERE audit_id = ? AND status IN ('queued', 'claimed', 'running', 'completed')
       LIMIT 1`,
      [intent.audit_id]
    );
    if (activeOrCompletedAttempt || activeOrCompletedJob) {
      return intent.cleanup_status;
    }
  }

  // Explicit SQL branch for nullable cleanup_updated_at avoids untyped `$n IS NULL` parameters on PostgreSQL.
  const claimSql =
    intent.cleanup_updated_at === null
      ? `UPDATE upload_intents
         SET cleanup_status = 'pending',
             cleanup_attempts = cleanup_attempts + 1,
             cleanup_updated_at = ?,
             updated_at = ?
         WHERE id = ?
           AND status IN ('expired', 'failed')
           AND cleanup_status = ?
           AND cleanup_updated_at IS NULL`
      : `UPDATE upload_intents
         SET cleanup_status = 'pending',
             cleanup_attempts = cleanup_attempts + 1,
             cleanup_updated_at = ?,
             updated_at = ?
         WHERE id = ?
           AND status IN ('expired', 'failed')
           AND cleanup_status = ?
           AND cleanup_updated_at = ?`;
  const claimParams: unknown[] =
    intent.cleanup_updated_at === null
      ? [now, now, intent.id, intent.cleanup_status]
      : [now, now, intent.id, intent.cleanup_status, intent.cleanup_updated_at];

  const claimRes = await db.run(claimSql, claimParams);
  if (claimRes.changes !== 1) {
    const latest = await db.get<{ cleanup_status: 'none' | 'pending' | 'completed' | 'failed' }>(
      'SELECT cleanup_status FROM upload_intents WHERE id = ?',
      [intent.id]
    );
    return latest?.cleanup_status ?? 'none';
  }

  try {
    const storage = storageOverride ?? getStorage();
    await storage.delete(intent.expected_key);
  } catch (err) {
    const safeErr = sanitizeJobErrorMessage(err instanceof Error ? err.message : String(err));
    const failAt = new Date(options?.nowMs ?? Date.now()).toISOString();
    console.warn(`[SentinelAudit UploadCleanup] Cleanup failed for intent ${intent.id}: ${safeErr}`);
    await db.run(
      `UPDATE upload_intents
       SET cleanup_status = 'failed',
           cleanup_error = ?,
           cleanup_updated_at = ?,
           updated_at = ?
       WHERE id = ? AND status IN ('expired', 'failed')`,
      [safeErr, failAt, failAt, intent.id]
    );
    return 'failed';
  }

  const doneMs = options?.nowMs ?? Date.now();
  const doneAt = new Date(doneMs).toISOString();
  // Pre-expiry cleanup stays 'pending' so a post-expiry pass runs at expiry.
  // Post-expiry cleanup sets 'completed' for the most recent pass while durable
  // reconciliation continues periodically for late-completing in-flight PUTs.
  const nextCleanupStatus = isPostExpiry ? 'completed' : 'pending';
  await db.run(
    `UPDATE upload_intents
     SET cleanup_status = ?,
         cleanup_error = null,
         cleanup_updated_at = ?,
         updated_at = ?
     WHERE id = ? AND status IN ('expired', 'failed')`,
    [nextCleanupStatus, doneAt, doneAt, intent.id]
  );
  return nextCleanupStatus;
}

export async function createUploadIntent(
  rawInput: CreateUploadIntentInput,
  user: User,
  storageOverride?: IStorageAdapter,
  options?: { now?: () => number }
): Promise<UploadIntentAuthorizationResponse> {
  if (!user?.id) {
    throw new UploadIntentError(401, 'AUTHENTICATION_REQUIRED', 'Authentication required.');
  }

  const storage = storageOverride ?? requireCloudStorageAdapter();

  const parsed = createUploadIntentSchema.parse(rawInput);
  if (parsed.input_mode === 'source_and_url' && !parsed.target_url) {
    throw new UploadIntentError(400, 'TARGET_URL_REQUIRED', 'A target URL is required for source code + URL mode.');
  }

  const safeFilename = sanitizeOriginalFilename(parsed.original_filename);
  const maxBytes = config.uploads.maxSizeBytes;
  if (parsed.declared_size_bytes > maxBytes) {
    throw new UploadIntentError(
      400,
      'UPLOAD_SIZE_EXCEEDED',
      `File exceeds the maximum allowed upload size of ${config.uploads.maxSizeMB} MB.`
    );
  }

  const nowFn = options?.now ?? (() => Date.now());
  const db = getDatabaseAdapter();
  const initialNowMs = Math.trunc(nowFn());
  const now = new Date(initialNowMs).toISOString();
  const intentId = crypto.randomUUID();
  const auditId = uuidv4();
  const expectedKey = `tenants/${user.id}/uploads/${crypto.randomBytes(32).toString('hex')}.zip`;
  const authoritativeExpiresAtMs = initialNowMs + INTENT_TTL_MS;
  const initialExpiresAt = new Date(authoritativeExpiresAtMs).toISOString();
  const authConfirmedVal = db.type === 'postgres' ? true : 1;

  // Serialize per-user quota evaluation and audit/intent creation atomically inside one transaction:
  // - On SQLite, `db.transaction` acquires the FIFO `connectionGate` and runs `BEGIN IMMEDIATE`.
  // - On PostgreSQL, `SELECT id FROM users WHERE id = ? FOR UPDATE` locks the tenant's user row so
  //   competing requests block until the prior transaction commits and then read committed quota state.
  await db.transaction(async (tx) => {
    if (user.role !== 'admin') {
      if (db.type === 'postgres') {
        await tx.get<{ id: string }>('SELECT id FROM users WHERE id = ? FOR UPDATE', [user.id]);
      }

      const pendingRow = await tx.get<{ total_bytes: number | string }>(
        `SELECT COALESCE(SUM(declared_size_bytes), 0) as total_bytes
         FROM upload_intents
         WHERE user_id = ? AND status = 'pending' AND expires_at > ?`,
        [user.id, now]
      );
      const pendingBytes = Number(pendingRow?.total_bytes || 0);
      const quotaCheck = await quotaService.checkQuota(
        user.id,
        parsed.declared_size_bytes + pendingBytes,
        tx
      );
      if (!quotaCheck.allowed) {
        throw new UploadIntentError(
          429,
          'QUOTA_EXCEEDED',
          quotaCheck.reason || 'Free-tier quota exceeded.'
        );
      }
    }

    await tx.run(
      `INSERT INTO audits (
        id, project_name, input_mode, target_url,
        original_filename, stored_filename, uploaded_file_size,
        authorization_confirmed, scope_description, status,
        user_id, created_at, updated_at
      ) VALUES (
        ?, ?, ?, ?,
        ?, null, null,
        ?, ?, 'created',
        ?, ?, ?
      )`,
      [
        auditId,
        parsed.project_name,
        parsed.input_mode,
        parsed.input_mode === 'source_and_url' ? parsed.target_url : null,
        safeFilename,
        authConfirmedVal,
        parsed.scope_description,
        user.id,
        now,
        now,
      ]
    );

    await tx.run(
      `INSERT INTO upload_intents (
        id, user_id, expected_key, project_name, input_mode, target_url,
        original_filename, declared_size_bytes, authorization_confirmed, scope_description,
        status, cleanup_status, cleanup_attempts, cleanup_error, cleanup_updated_at,
        audit_id, expires_at, completed_at, created_at, updated_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?,
        'pending', 'none', 0, null, null,
        ?, ?, null, ?, ?
      )`,
      [
        intentId,
        user.id,
        expectedKey,
        parsed.project_name,
        parsed.input_mode,
        parsed.input_mode === 'source_and_url' ? parsed.target_url : null,
        safeFilename,
        parsed.declared_size_bytes,
        authConfirmedVal,
        parsed.scope_description,
        auditId,
        initialExpiresAt,
        now,
        now,
      ]
    );
  });

  try {
    const authResult = await storage.generateUploadToken(expectedKey, user.id, maxBytes, {
      allowedContentTypes: ALLOWED_ZIP_CONTENT_TYPES,
      ttlMs: INTENT_TTL_MS,
      expiresAtMs: authoritativeExpiresAtMs,
      ttlDays: PROVISIONAL_BLOB_TTL_DAYS,
    });

    if (!authResult.presignedUrl) {
      throw new Error('Storage adapter did not return a presigned upload URL.');
    }

    const effectiveExpiresMs = Date.parse(authResult.expiresAt);
    if (!Number.isFinite(effectiveExpiresMs) || effectiveExpiresMs <= nowFn()) {
      throw new Error('UPLOAD_EXPIRY_INVALID: Signed upload URL expiration is missing or already expired.');
    }
    const effectiveExpiresAt = new Date(effectiveExpiresMs).toISOString();

    if (effectiveExpiresAt !== initialExpiresAt) {
      const syncNow = new Date(nowFn()).toISOString();
      const syncRes = await db.run(
        `UPDATE upload_intents
         SET expires_at = ?,
             updated_at = ?
         WHERE id = ? AND status = 'pending'`,
        [effectiveExpiresAt, syncNow, intentId]
      );
      if (syncRes.changes !== 1) {
        throw new Error('UPLOAD_EXPIRY_SYNC_FAILED: Failed to align database intent expiry with signed URL.');
      }
    }

    return {
      intentId,
      auditId,
      uploadUrl: authResult.presignedUrl,
      method: 'PUT',
      headers: authResult.headers ?? { 'content-type': 'application/zip' },
      expiresAt: effectiveExpiresAt,
      maxBytes,
      allowedContentTypes: authResult.allowedContentTypes || ALLOWED_ZIP_CONTENT_TYPES,
    };
  } catch (err) {
    const failAt = new Date(nowFn()).toISOString();
    await db
      .run(
        `UPDATE upload_intents
         SET status = 'failed',
             cleanup_status = 'none',
             updated_at = ?
         WHERE id = ? AND status = 'pending'`,
        [failAt, intentId]
      )
      .catch(() => {});
    await markUnfinalizedAuditFailed(auditId, failAt).catch(() => {});

    const safeMsg = sanitizeJobErrorMessage(err instanceof Error ? err.message : String(err));
    throw new UploadIntentError(
      503,
      'UPLOAD_AUTHORIZATION_FAILED',
      `Failed to authorize private cloud upload: ${safeMsg}`
    );
  }
}

export async function finalizeUploadIntent(
  intentId: string,
  user: User,
  hints?: FinalizeUploadIntentHints,
  storageOverride?: IStorageAdapter,
  options?: { now?: () => number; headReadTimeoutMs?: number }
): Promise<FinalizeUploadIntentResponse> {
  if (!user?.id) {
    throw new UploadIntentError(401, 'AUTHENTICATION_REQUIRED', 'Authentication required.');
  }
  if (!intentId || typeof intentId !== 'string') {
    throw new UploadIntentError(400, 'INVALID_INTENT_ID', 'Upload intent ID is required.');
  }

  const nowFn = options?.now ?? (() => Date.now());
  const storage = storageOverride ?? requireCloudStorageAdapter();
  const db = getDatabaseAdapter();

  const intent = await db.get<UploadIntentRow>('SELECT * FROM upload_intents WHERE id = ?', [intentId]);
  if (!intent || intent.user_id !== user.id || !intent.audit_id) {
    throw new UploadIntentError(404, 'UPLOAD_INTENT_NOT_FOUND', 'Upload intent not found.');
  }

  const existingAudit = await getAuditById(intent.audit_id);
  if (!existingAudit || existingAudit.user_id !== intent.user_id || existingAudit.user_id !== user.id) {
    throw new UploadIntentError(404, 'UPLOAD_AUDIT_NOT_FOUND', 'Audit associated with upload intent was not found.');
  }

  if (resolveHintKeyMismatch(intent.expected_key, hints)) {
    throw new UploadIntentError(
      400,
      'UPLOAD_KEY_MISMATCH',
      'Uploaded object reference does not match the server-issued upload intent key.'
    );
  }

  if (intent.status === 'completed') {
    const inspection = await getInspectionByAuditId(intent.audit_id);
    const jobs = await inspectionJobQueue.getJobsForAuditForTenant(intent.audit_id, {
      userId: user.id,
      isAdmin: user.role === 'admin',
    });
    return {
      audit: existingAudit,
      inspection,
      job: jobs[0] ?? null,
      alreadyFinalized: true,
    };
  }

  if (intent.status !== 'pending') {
    throw new UploadIntentError(
      409,
      'UPLOAD_INTENT_NOT_PENDING',
      `Upload intent is in state '${intent.status}' and cannot be finalized.`
    );
  }

  const initialNowMs = nowFn();
  const now = new Date(initialNowMs).toISOString();
  const expiresMs = Date.parse(intent.expires_at);
  if (!Number.isFinite(expiresMs) || initialNowMs > expiresMs) {
    await db.run(
      `UPDATE upload_intents
       SET status = 'expired',
           cleanup_status = 'pending',
           updated_at = ?
       WHERE id = ? AND status = 'pending'`,
      [now, intent.id]
    );
    await markUnfinalizedAuditFailed(intent.audit_id, now);
    await cleanupSingleIntentObject(intent.id, storage, { nowMs: initialNowMs });
    throw new UploadIntentError(410, 'UPLOAD_INTENT_EXPIRED', 'Upload intent has expired.');
  }

  // Server-side verification of private Blob object (never trusts client claims)
  let headInfo: Awaited<ReturnType<IStorageAdapter['readHeadBytes']>>;
  try {
    headInfo = await storage.readHeadBytes(intent.expected_key, ZIP_MAGIC.byteLength, {
      timeoutMs: options?.headReadTimeoutMs,
    });
  } catch (readErr) {
    const msg = readErr instanceof Error ? readErr.message : '';
    if (msg.includes('STORAGE_HEAD_READ_TIMEOUT')) {
      throw new UploadIntentError(
        504,
        'UPLOAD_VERIFICATION_TIMEOUT',
        'Timed out verifying uploaded object header in private storage.'
      );
    }
    throw new UploadIntentError(
      502,
      'UPLOAD_VERIFICATION_FAILED',
      'Failed to read uploaded object from private storage.'
    );
  }
  if (!headInfo) {
    throw new UploadIntentError(
      400,
      'UPLOAD_OBJECT_NOT_FOUND',
      'Uploaded object was not found in private storage.'
    );
  }

  const rejectAndClean = async (
    statusCode: number,
    code: string,
    message: string
  ): Promise<never> => {
    const failMs = nowFn();
    const failAt = new Date(failMs).toISOString();
    await db.run(
      `UPDATE upload_intents
       SET status = 'failed',
           cleanup_status = 'pending',
           updated_at = ?
       WHERE id = ? AND status = 'pending'`,
      [failAt, intent.id]
    );
    await markUnfinalizedAuditFailed(intent.audit_id, failAt);
    await cleanupSingleIntentObject(intent.id, storage, { nowMs: failMs });
    throw new UploadIntentError(statusCode, code, message);
  };

  if (headInfo.key !== intent.expected_key) {
    await rejectAndClean(
      400,
      'UPLOAD_KEY_MISMATCH',
      'Stored object key does not match the authorized upload intent.'
    );
  }

  if (!headInfo.isPrivate) {
    await rejectAndClean(
      400,
      'UPLOAD_OBJECT_NOT_PRIVATE',
      'Public Blob objects are prohibited; private object access is required.'
    );
  }

  const declaredSize = Number(intent.declared_size_bytes);
  if (!Number.isFinite(headInfo.size) || headInfo.size <= 0 || headInfo.size > config.uploads.maxSizeBytes) {
    await rejectAndClean(
      400,
      'UPLOAD_SIZE_EXCEEDED',
      `Uploaded object size exceeds the maximum permitted limit of ${config.uploads.maxSizeMB} MB.`
    );
  }

  if (headInfo.size !== declaredSize) {
    await rejectAndClean(
      400,
      'UPLOAD_METADATA_MISMATCH',
      'Uploaded object size does not match the authorized upload intent.'
    );
  }

  if (!isAllowedZipContentType(headInfo.contentType)) {
    await rejectAndClean(
      400,
      'UPLOAD_METADATA_MISMATCH',
      'Uploaded object content type does not match permitted ZIP archive media types.'
    );
  }

  if (headInfo.bytes.length < ZIP_MAGIC.byteLength || !headInfo.bytes.subarray(0, ZIP_MAGIC.byteLength).equals(ZIP_MAGIC)) {
    await rejectAndClean(
      400,
      'INVALID_ZIP_ARCHIVE',
      'Uploaded file is not a valid ZIP archive.'
    );
  }

  // Clear provisional Blob TTL BEFORE committing completion in the DB so an audit/inspection can never
  // commit pointing to a short-lived archive. Fail closed if a cloud Blob adapter omits clearObjectTtl().
  // If DB commit fails later, the unfinalized object remains eligible for durable cleanup reconciliation.
  if (typeof storage.clearObjectTtl !== 'function') {
    if (storage.type === 'vercel_blob') {
      throw new UploadIntentError(
        503,
        'STORAGE_TTL_CLEAR_UNSUPPORTED',
        'Cloud storage adapter is missing required provisional TTL clearing support.'
      );
    }
  } else {
    try {
      await storage.clearObjectTtl(intent.expected_key);
    } catch {
      throw new UploadIntentError(
        502,
        'UPLOAD_TTL_CLEAR_FAILED',
        'Failed to clear provisional retention TTL on uploaded archive in private storage.'
      );
    }
  }

  // Atomic DB transaction: re-verify expiry inside lock, complete intent, bind audit, create pending inspection, enqueue durable job
  let txResult: {
    inspection: ProjectInspection | null;
    job: InspectionJob | null;
    alreadyFinalized: boolean;
    expiredInTx: boolean;
  };

  txResult = await db.transaction(async (tx) => {
    const lockSql =
      db.type === 'postgres'
        ? 'SELECT id, status, expires_at FROM upload_intents WHERE id = ? AND user_id = ? FOR UPDATE'
        : 'SELECT id, status, expires_at FROM upload_intents WHERE id = ? AND user_id = ?';
    const locked = await tx.get<{ id: string; status: string; expires_at: string }>(lockSql, [
      intent.id,
      user.id,
    ]);

    if (!locked) {
      throw new UploadIntentError(404, 'UPLOAD_INTENT_NOT_FOUND', 'Upload intent not found.');
    }

    if (locked.status === 'completed') {
      return {
        inspection: null,
        job: null,
        alreadyFinalized: true,
        expiredInTx: false,
      };
    }

    if (locked.status !== 'pending') {
      throw new UploadIntentError(
        409,
        'UPLOAD_INTENT_NOT_PENDING',
        `Upload intent is in state '${locked.status}' and cannot be finalized.`
      );
    }

    const txNowMs = nowFn();
    const completionTime = new Date(txNowMs).toISOString();
    const lockedExpiresMs = Date.parse(locked.expires_at);
    if (!Number.isFinite(lockedExpiresMs) || txNowMs > lockedExpiresMs) {
      await tx.run(
        `UPDATE upload_intents
         SET status = 'expired',
             cleanup_status = 'pending',
             updated_at = ?
         WHERE id = ? AND user_id = ? AND status = 'pending'`,
        [completionTime, intent.id, user.id]
      );
      await tx.run(
        `UPDATE audits
         SET status = 'failed',
             updated_at = ?
         WHERE id = ? AND stored_filename IS NULL AND status = 'created'`,
        [completionTime, intent.audit_id]
      );
      return {
        inspection: null,
        job: null,
        alreadyFinalized: false,
        expiredInTx: true,
      };
    }

    const intentUpdateRes = await tx.run(
      `UPDATE upload_intents
       SET status = 'completed',
           completed_at = ?,
           updated_at = ?
       WHERE id = ? AND user_id = ? AND status = 'pending'`,
      [completionTime, completionTime, intent.id, user.id]
    );
    if (intentUpdateRes.changes !== 1) {
      throw new UploadIntentError(409, 'UPLOAD_INTENT_CONFLICT', 'Upload intent state changed concurrently.');
    }

    const auditUpdateRes = await tx.run(
      `UPDATE audits
       SET stored_filename = ?,
           uploaded_file_size = ?,
           updated_at = ?
       WHERE id = ? AND user_id = ?`,
      [intent.expected_key, headInfo.size, completionTime, intent.audit_id, user.id]
    );
    if (auditUpdateRes.changes !== 1) {
      throw new UploadIntentError(404, 'UPLOAD_AUDIT_NOT_FOUND', 'Audit record could not be updated.');
    }

    const inspection = await createPendingInspection(intent.audit_id!, tx);
    const job = await inspectionJobQueue.enqueue(intent.audit_id!, user.id, {}, tx);

    return {
      inspection,
      job,
      alreadyFinalized: false,
      expiredInTx: false,
    };
  });

  if (txResult.expiredInTx) {
    await cleanupSingleIntentObject(intent.id, storage, { nowMs: nowFn() });
    throw new UploadIntentError(410, 'UPLOAD_INTENT_EXPIRED', 'Upload intent has expired.');
  }

  const updatedAudit = (await getAuditById(intent.audit_id))!;
  const finalInspection = (await getInspectionByAuditId(intent.audit_id)) ?? txResult.inspection;
  const jobs = await inspectionJobQueue.getJobsForAuditForTenant(intent.audit_id, {
    userId: user.id,
    isAdmin: user.role === 'admin',
  });

  return {
    audit: updatedAudit,
    inspection: finalInspection,
    job: jobs[0] ?? txResult.job,
    alreadyFinalized: txResult.alreadyFinalized,
  };
}

export async function cancelUploadIntent(
  intentId: string,
  user: User,
  storageOverride?: IStorageAdapter,
  options?: { nowMs?: number }
): Promise<CancelUploadIntentResponse> {
  if (!user?.id) {
    throw new UploadIntentError(401, 'AUTHENTICATION_REQUIRED', 'Authentication required.');
  }
  if (!intentId || typeof intentId !== 'string') {
    throw new UploadIntentError(400, 'INVALID_INTENT_ID', 'Upload intent ID is required.');
  }

  const storage = storageOverride ?? requireCloudStorageAdapter();
  const db = getDatabaseAdapter();

  const intent = await db.get<UploadIntentRow>('SELECT * FROM upload_intents WHERE id = ?', [intentId]);
  if (!intent || intent.user_id !== user.id) {
    throw new UploadIntentError(404, 'UPLOAD_INTENT_NOT_FOUND', 'Upload intent not found.');
  }

  if (intent.status === 'completed') {
    throw new UploadIntentError(
      409,
      'UPLOAD_ALREADY_COMPLETED',
      'Completed uploads cannot be cancelled or deleted via intent cancellation.'
    );
  }

  const nowMs = options?.nowMs ?? Date.now();
  const now = new Date(nowMs).toISOString();
  if (intent.status === 'pending') {
    await db.run(
      `UPDATE upload_intents
       SET status = 'failed',
           cleanup_status = 'pending',
           updated_at = ?
       WHERE id = ? AND user_id = ? AND status = 'pending'`,
      [now, intent.id, user.id]
    );
    await markUnfinalizedAuditFailed(intent.audit_id, now);
  }

  const cleanupStatus = await cleanupSingleIntentObject(intent.id, storage, { nowMs });
  return {
    intentId: intent.id,
    auditId: intent.audit_id,
    status: 'failed',
    cleanupStatus,
  };
}

function buildAttemptBackoffCutoffs(
  nowMs: number,
  baseMs: number,
  maxMs: number,
  maxExponent: number
): string[] {
  const cutoffs: string[] = [];
  for (let exp = 0; exp <= maxExponent; exp += 1) {
    const delayMs = Math.min(maxMs, baseMs * Math.pow(2, exp));
    cutoffs.push(new Date(nowMs - delayMs).toISOString());
  }
  return cutoffs;
}

export async function reapExpiredUploadIntents(
  limit = 50,
  storageOverride?: IStorageAdapter,
  options?: { nowMs?: number }
): Promise<ReapUploadIntentsResult> {
  if (config.storage.type !== 'vercel_blob' && !storageOverride) {
    return { expiredMarked: 0, cleanedCount: 0, failedCount: 0 };
  }

  const db = getDatabaseAdapter();
  const nowMs = options?.nowMs ?? Date.now();
  const now = new Date(nowMs).toISOString();

  // 1. Find and transition expired pending intents + mark their unfinalized audits failed
  const newlyExpired = await db.all<{ id: string; audit_id: string | null }>(
    `SELECT id, audit_id FROM upload_intents
     WHERE status = 'pending' AND expires_at < ?
     ORDER BY expires_at ASC
     LIMIT ?`,
    [now, limit]
  );

  let expiredMarked = 0;
  for (const row of newlyExpired) {
    const res = await db.run(
      `UPDATE upload_intents
       SET status = 'expired',
           cleanup_status = 'pending',
           updated_at = ?
       WHERE id = ? AND status = 'pending'`,
      [now, row.id]
    );
    if (res.changes === 1) {
      expiredMarked += 1;
      await markUnfinalizedAuditFailed(row.audit_id, now);
    }
  }

  // 2. Starvation-free collection of due cleanup work using SQL-level eligibility predicates
  //    plus bounded keyset pagination (eliminates both old-row starvation and full-table scans):
  //    - Excludes UPLOAD_KEY_POLICY_VIOLATION rows in SQL so invalid keys remain diagnosed without stalling queues.
  //    - Query 1A: never-attempted active rows (cleanup_updated_at IS NULL).
  //    - Query 1B: previously attempted active/retry rows (exact 15s..1h attempt-tier cutoffs, attempts ASC).
  //    - Query 2: durable reconciliation tombstones ('completed', exact 5m..6h attempt-tier cutoffs).
  type CleanupCandidateRow = Pick<
    UploadIntentRow,
    'id' | 'cleanup_status' | 'cleanup_attempts' | 'cleanup_updated_at' | 'expires_at' | 'cleanup_error'
  >;

  const dueIds: string[] = [];
  const seenIds = new Set<string>();
  const pushDueRow = (row: CleanupCandidateRow) => {
    if (dueIds.length >= limit || seenIds.has(row.id)) return;
    if (computeNextCleanupEligibleMs(row) <= nowMs) {
      seenIds.add(row.id);
      dueIds.push(row.id);
    }
  };

  // Query 1A: Never-attempted active rows (cleanup_updated_at IS NULL)
  const nullAttempted = await db.all<CleanupCandidateRow>(
    `SELECT id, cleanup_status, cleanup_attempts, cleanup_updated_at, expires_at, cleanup_error
     FROM upload_intents
     WHERE status IN ('expired', 'failed')
       AND cleanup_status IN ('none', 'pending', 'failed')
       AND cleanup_updated_at IS NULL
       AND (cleanup_error IS NULL OR cleanup_error NOT LIKE 'UPLOAD_KEY_POLICY_VIOLATION%')
       AND ((cleanup_status = 'pending' AND cleanup_attempts = 0) OR expires_at <= ?)
     ORDER BY expires_at ASC, id ASC
     LIMIT ?`,
    [now, Math.max(limit, CLEANUP_SCAN_PAGE_SIZE)]
  );
  for (const row of nullAttempted) {
    pushDueRow(row);
    if (dueIds.length >= limit) break;
  }

  // Query 1B: Previously attempted active/retry rows (cleanup_updated_at IS NOT NULL) via bounded keyset pagination
  if (dueIds.length < limit) {
    const failedCutoffs = buildAttemptBackoffCutoffs(
      nowMs,
      CLEANUP_FAILED_BACKOFF_BASE_MS,
      CLEANUP_FAILED_BACKOFF_MAX_MS,
      8
    );
    let cursorAttempts: number | null = null;
    let cursorUpdatedAt: string | null = null;
    let cursorId: string | null = null;

    for (let pageIdx = 0; pageIdx < CLEANUP_MAX_SCAN_PAGES && dueIds.length < limit; pageIdx += 1) {
      const hasCursor: boolean = cursorAttempts !== null && cursorUpdatedAt !== null && cursorId !== null;
      const cursorSql: string = hasCursor
        ? 'AND (cleanup_attempts > ? OR (cleanup_attempts = ? AND cleanup_updated_at > ?) OR (cleanup_attempts = ? AND cleanup_updated_at = ? AND id > ?))'
        : '';
      const params: unknown[] = [
        now,
        ...failedCutoffs,
        ...(hasCursor
          ? [cursorAttempts, cursorAttempts, cursorUpdatedAt, cursorAttempts, cursorUpdatedAt, cursorId]
          : []),
        CLEANUP_SCAN_PAGE_SIZE,
      ];

      const page: CleanupCandidateRow[] = await db.all<CleanupCandidateRow>(
        `SELECT id, cleanup_status, cleanup_attempts, cleanup_updated_at, expires_at, cleanup_error
         FROM upload_intents
         WHERE status IN ('expired', 'failed')
           AND cleanup_status IN ('none', 'pending', 'failed')
           AND cleanup_updated_at IS NOT NULL
           AND (cleanup_error IS NULL OR cleanup_error NOT LIKE 'UPLOAD_KEY_POLICY_VIOLATION%')
           AND (
             (cleanup_status IN ('none', 'pending') AND expires_at <= ? AND cleanup_updated_at < expires_at)
             OR (
               (cleanup_status = 'failed' OR (cleanup_status = 'pending' AND cleanup_updated_at >= expires_at))
               AND (
                 (cleanup_attempts <= 1 AND cleanup_updated_at <= ?)
                 OR (cleanup_attempts = 2 AND cleanup_updated_at <= ?)
                 OR (cleanup_attempts = 3 AND cleanup_updated_at <= ?)
                 OR (cleanup_attempts = 4 AND cleanup_updated_at <= ?)
                 OR (cleanup_attempts = 5 AND cleanup_updated_at <= ?)
                 OR (cleanup_attempts = 6 AND cleanup_updated_at <= ?)
                 OR (cleanup_attempts = 7 AND cleanup_updated_at <= ?)
                 OR (cleanup_attempts = 8 AND cleanup_updated_at <= ?)
                 OR (cleanup_attempts >= 9 AND cleanup_updated_at <= ?)
               )
             )
           )
           ${cursorSql}
         ORDER BY cleanup_attempts ASC, cleanup_updated_at ASC, id ASC
         LIMIT ?`,
        params
      );

      for (const row of page) {
        pushDueRow(row);
        if (dueIds.length >= limit) break;
      }

      if (page.length < CLEANUP_SCAN_PAGE_SIZE) break;
      const last: CleanupCandidateRow = page[page.length - 1];
      if (!last.cleanup_updated_at) break;
      cursorAttempts = Number(last.cleanup_attempts) || 0;
      cursorUpdatedAt = last.cleanup_updated_at;
      cursorId = last.id;
    }
  }

  // Query 2: Durable reconciliation tombstones ('completed') via bounded keyset pagination
  if (dueIds.length < limit) {
    const reconcileCutoffs = buildAttemptBackoffCutoffs(
      nowMs,
      CLEANUP_RECONCILE_BASE_MS,
      CLEANUP_RECONCILE_MAX_MS,
      7
    );
    let cursorUpdatedAt: string | null = null;
    let cursorId: string | null = null;

    for (let pageIdx = 0; pageIdx < CLEANUP_MAX_SCAN_PAGES && dueIds.length < limit; pageIdx += 1) {
      const hasCursor: boolean = cursorUpdatedAt !== null && cursorId !== null;
      const cursorSql: string = hasCursor
        ? 'AND (cleanup_updated_at > ? OR (cleanup_updated_at = ? AND id > ?))'
        : '';
      const params: unknown[] = [
        now,
        ...reconcileCutoffs,
        ...(hasCursor ? [cursorUpdatedAt, cursorUpdatedAt, cursorId] : []),
        CLEANUP_SCAN_PAGE_SIZE,
      ];

      const page: CleanupCandidateRow[] = await db.all<CleanupCandidateRow>(
        `SELECT id, cleanup_status, cleanup_attempts, cleanup_updated_at, expires_at, cleanup_error
         FROM upload_intents
         WHERE status IN ('expired', 'failed')
           AND cleanup_status = 'completed'
           AND expires_at <= ?
           AND (cleanup_error IS NULL OR cleanup_error NOT LIKE 'UPLOAD_KEY_POLICY_VIOLATION%')
           AND (
             cleanup_updated_at IS NULL
             OR (
               (cleanup_attempts <= 1 AND cleanup_updated_at <= ?)
               OR (cleanup_attempts = 2 AND cleanup_updated_at <= ?)
               OR (cleanup_attempts = 3 AND cleanup_updated_at <= ?)
               OR (cleanup_attempts = 4 AND cleanup_updated_at <= ?)
               OR (cleanup_attempts = 5 AND cleanup_updated_at <= ?)
               OR (cleanup_attempts = 6 AND cleanup_updated_at <= ?)
               OR (cleanup_attempts = 7 AND cleanup_updated_at <= ?)
               OR (cleanup_attempts >= 8 AND cleanup_updated_at <= ?)
             )
           )
           ${cursorSql}
         ORDER BY cleanup_updated_at ASC, id ASC
         LIMIT ?`,
        params
      );

      for (const row of page) {
        pushDueRow(row);
        if (dueIds.length >= limit) break;
      }

      if (page.length < CLEANUP_SCAN_PAGE_SIZE) break;
      const last: CleanupCandidateRow = page[page.length - 1];
      if (!last.cleanup_updated_at) break;
      cursorUpdatedAt = last.cleanup_updated_at;
      cursorId = last.id;
    }
  }

  let cleanedCount = 0;
  let failedCount = 0;
  for (const id of dueIds) {
    try {
      const outcome = await cleanupSingleIntentObject(id, storageOverride, {
        nowMs,
        allowReconcile: true,
      });
      if (outcome === 'completed') {
        cleanedCount += 1;
      } else if (outcome === 'failed') {
        failedCount += 1;
      }
    } catch (err) {
      failedCount += 1;
      const safeErr = sanitizeJobErrorMessage(err instanceof Error ? err.message : String(err));
      console.warn(`[SentinelAudit UploadCleanup] Reconciliation pass error for intent ${id}: ${safeErr}`);
    }
  }

  return { expiredMarked, cleanedCount, failedCount };
}
