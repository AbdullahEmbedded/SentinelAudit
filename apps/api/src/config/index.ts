// ============================================================
// SentinelAudit — Application Configuration
// ============================================================

import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..', '..', '..', '..');

/**
 * Resolves authentication enforcement and fails closed if AUTH_ENABLED=false
 * is configured in a production environment.
 */
export function resolveAuthEnabled(
  nodeEnv: string | undefined,
  authEnabledEnv: string | undefined
): boolean {
  const isProd = nodeEnv === 'production';
  if (isProd && authEnabledEnv === 'false') {
    throw new Error(
      'FATAL SECURITY CONFIGURATION ERROR: AUTH_ENABLED=false is prohibited when NODE_ENV=production.'
    );
  }
  return isProd || authEnabledEnv === 'true';
}

function resolveScannerDefaultTimeoutMs(raw: string | undefined): number {
  if (raw === undefined) return 30000;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid SCANNER_TIMEOUT_MS: "${raw}". Must be an integer between 1 and 300000 ms.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 300000) {
    throw new Error(`Invalid SCANNER_TIMEOUT_MS: ${parsed}. Must be between 1 and 300000 ms.`);
  }
  return parsed;
}

function resolvePositiveInt(name: string, raw: string | undefined, fallback: number, max: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid ${name}: must be a positive integer.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0 || parsed > max) {
    throw new Error(`Invalid ${name}: must be between 1 and ${max}.`);
  }
  return parsed;
}

/** Minimum allowed interval for worker stale-job reaping (10 seconds, in ms). */
export const MIN_STALE_JOB_REAP_INTERVAL_MS = 10_000;
/** Minimum allowed interval for workspace retention sweeps (1 minute, in ms). */
export const MIN_WORKSPACE_RETENTION_INTERVAL_MS = 60_000;
/** Minimum allowed age before non-authoritative attempt workspaces become eligible for deletion (1 day, in days). */
export const MIN_ATTEMPT_WORKSPACE_RETENTION_DAYS = 1;
/** Minimum allowed orphan grace window before cleaning unleased scan-run directories (1 minute, in ms). */
export const MIN_SCAN_WORKSPACE_ORPHAN_GRACE_MS = 60_000;

/**
 * Resolves an integer environment configuration setting with explicit lower and upper bounds.
 * Rejects non-digit strings, non-finite values, non-safe integers, and out-of-range settings.
 */
export function resolveBoundedInt(
  name: string,
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number
): number {
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid ${name}: "${raw}" must be an integer between ${min} and ${max}.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || !Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`Invalid ${name}: ${parsed} must be between ${min} and ${max}.`);
  }
  return parsed;
}

/**
 * Optional server-side HMAC key for pseudonymizing rate-limit identifiers.
 * If unset, a random per-deployment key is generated and stored in the database.
 * A configured-but-weak value is rejected (no weak fallback).
 */
export function resolveRateLimitSecret(raw: string | undefined): string {
  if (raw === undefined || raw === '') return '';
  if (raw.length < 32) {
    throw new Error('Invalid AUTH_RATE_LIMIT_SECRET: must be at least 32 characters.');
  }
  return raw;
}

/**
 * Resolves Vercel Blob store access policy and fails closed.
 * When Blob storage is selected, explicit BLOB_STORE_ACCESS=private is mandatory (no silent default).
 * Note: this is an explicit operator configuration assertion; live cloud store mode must still be provisioned as Private.
 */
export function resolveBlobAccess(
  raw: string | undefined,
  storageType: 'local' | 'vercel_blob' = 'vercel_blob'
): 'private' | '' {
  const normalized = raw?.trim().toLowerCase() ?? '';
  if (storageType === 'local') {
    if (normalized === '') {
      return '';
    }
    if (normalized === 'private') {
      return 'private';
    }
    throw new Error(
      'STORAGE_POLICY_VIOLATION: Public Vercel Blob stores are prohibited. BLOB_STORE_ACCESS must be "private".'
    );
  }

  if (normalized === 'private') {
    return 'private';
  }
  throw new Error(
    'STORAGE_POLICY_VIOLATION: Explicit BLOB_STORE_ACCESS=private is required when Vercel Blob storage is enabled.'
  );
}

/**
 * Number of trusted reverse-proxy hops for Express `trust proxy`.
 * Default 0: X-Forwarded-For is ignored and the TCP peer address is used.
 */
export function resolveTrustProxyHops(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === '') return 0;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed) || Number(trimmed) > 10) {
    throw new Error('Invalid TRUST_PROXY_HOPS: must be an integer between 0 and 10.');
  }
  return Number(trimmed);
}

export type ScanExecutionMode = 'local' | 'durable';

/**
 * Resolves scan execution mode centrally and fails closed if cloud/serverless
 * deployment attempts to force local synchronous scan execution.
 */
export function resolveScanExecutionMode(params: {
  rawMode: string | undefined;
  storageType: 'local' | 'vercel_blob';
  dbType: 'sqlite' | 'postgres';
  isVercel: boolean;
}): ScanExecutionMode {
  const normalized = params.rawMode?.trim().toLowerCase() ?? '';
  if (normalized === 'durable') {
    return 'durable';
  }
  if (normalized === 'local') {
    if (params.storageType === 'vercel_blob' || params.isVercel) {
      throw new Error(
        'INVALID_CONFIGURATION: SCAN_EXECUTION_MODE=local is prohibited when Vercel or vercel_blob storage is active.'
      );
    }
    return 'local';
  }
  if (normalized !== '') {
    throw new Error(
      `INVALID_CONFIGURATION: Invalid SCAN_EXECUTION_MODE "${params.rawMode}". Expected "local" or "durable".`
    );
  }
  if (params.storageType === 'vercel_blob' || params.isVercel || params.dbType === 'postgres') {
    return 'durable';
  }
  return 'local';
}

const resolvedStorageType = (process.env.STORAGE_TYPE ||
  (process.env.BLOB_READ_WRITE_TOKEN ? 'vercel_blob' : 'local')) as 'local' | 'vercel_blob';
const resolvedDbType = (process.env.DB_TYPE || (process.env.DATABASE_URL ? 'postgres' : 'sqlite')) as
  | 'sqlite'
  | 'postgres';
const resolvedScanExecutionMode = resolveScanExecutionMode({
  rawMode: process.env.SCAN_EXECUTION_MODE,
  storageType: resolvedStorageType,
  dbType: resolvedDbType,
  isVercel: Boolean(process.env.VERCEL),
});

export function resolveLocalHost(raw: string | undefined): '127.0.0.1' {
  if (raw !== undefined && raw !== '127.0.0.1') {
    throw new Error('Invalid API_HOST. The local listener requires 127.0.0.1.');
  }
  return '127.0.0.1';
}

export function resolveLocalListener(env: NodeJS.ProcessEnv) {
  const host = resolveLocalHost(env.API_HOST);
  if (env.API_PORT !== undefined && env.API_PORT !== '4170') {
    throw new Error('Invalid API_PORT for the standard local listener.');
  }
  return { host, port: 4170 } as const;
}

// Defaults double as hard ceilings. Reject explicit blanks and partial numeric values.
export function resolveArchiveLimits(env: NodeJS.ProcessEnv) {
  const limit = (name: string, ceiling: number) => {
    const raw = env[name];
    if (raw !== undefined && !/^[0-9]+$/.test(raw)) throw new Error(`Invalid ${name}. Expected decimal digits.`);
    try {
      return resolveBoundedInt(name, raw, ceiling, 1, ceiling);
    } catch {
      throw new Error(`Invalid ${name}. Expected an integer from 1 to ${ceiling}.`);
    }
  };
  const bytes = (mb: number) => {
    const result = mb * 1024 * 1024;
    if (!Number.isSafeInteger(result) || result <= 0) throw new Error('Invalid archive byte limit.');
    return result;
  };
  const maxSizeMB = limit('MAX_UPLOAD_SIZE_MB', 50);
  return {
    maxSizeMB,
    maxArchiveBytes: bytes(maxSizeMB),
    maxUncompressedBytes: bytes(limit('MAX_UNCOMPRESSED_MB', 500)),
    maxFileBytes: bytes(limit('MAX_INDIVIDUAL_FILE_MB', 100)),
    maxEntries: limit('MAX_ARCHIVE_ENTRIES', 20000),
    maxRatio: limit('MAX_COMPRESSION_RATIO', 100),
    maxPathLength: limit('MAX_PATH_LENGTH', 240),
  };
}

const archiveLimits = resolveArchiveLimits(process.env);

export const config = {
  port: parseInt(process.env.API_PORT || '4170', 10),
  host: process.env.VERCEL ? '127.0.0.1' : resolveLocalHost(process.env.API_HOST),
  version: '1.0.0',

  env: process.env.NODE_ENV || 'development',
  isProduction: process.env.NODE_ENV === 'production',

  db: {
    type: resolvedDbType,
    path: path.resolve(projectRoot, process.env.DB_PATH || 'data/sentinelaudit.db'),
    url: process.env.DATABASE_URL || '',
    ssl: process.env.DB_SSL === 'false' ? false : (process.env.NODE_ENV === 'production' || !!process.env.DATABASE_URL),
    maxConnections: parseInt(process.env.DB_MAX_CONNECTIONS || '10', 10),
  },

  storage: {
    type: resolvedStorageType,
    blobToken: process.env.BLOB_READ_WRITE_TOKEN || '',
    blobAccess: resolveBlobAccess(process.env.BLOB_STORE_ACCESS, resolvedStorageType),
  },

  auth: {
    enabled: resolveAuthEnabled(process.env.NODE_ENV, process.env.AUTH_ENABLED),
    sessionExpiryDays: parseInt(process.env.SESSION_EXPIRY_DAYS || '7', 10),
    bootstrapSecret: process.env.AUTH_BOOTSTRAP_SECRET || '',
    cookieName: 'sentinel_session',
    rateLimitSecret: resolveRateLimitSecret(process.env.AUTH_RATE_LIMIT_SECRET),
    trustProxyHops: resolveTrustProxyHops(process.env.TRUST_PROXY_HOPS),
    rateLimit: {
      // Login: per source IP (failed + in-flight attempts)
      loginIpMax: resolvePositiveInt('AUTH_LOGIN_IP_MAX', process.env.AUTH_LOGIN_IP_MAX, 30, 100000),
      loginIpWindowMs: 15 * 60 * 1000,
      // Login: per (account, source IP) pair — primary brute-force control
      loginAccountIpMax: resolvePositiveInt('AUTH_LOGIN_ACCOUNT_IP_MAX', process.env.AUTH_LOGIN_ACCOUNT_IP_MAX, 5, 100000),
      loginAccountIpWindowMs: 15 * 60 * 1000,
      // Login: per account across all IPs — high ceiling against distributed guessing
      loginAccountMax: resolvePositiveInt('AUTH_LOGIN_ACCOUNT_MAX', process.env.AUTH_LOGIN_ACCOUNT_MAX, 50, 100000),
      loginAccountWindowMs: 60 * 60 * 1000,
      // Bootstrap: per source IP and global (identifier-independent)
      bootstrapIpMax: resolvePositiveInt('AUTH_BOOTSTRAP_IP_MAX', process.env.AUTH_BOOTSTRAP_IP_MAX, 5, 100000),
      bootstrapIpWindowMs: 60 * 60 * 1000,
      bootstrapGlobalMax: resolvePositiveInt('AUTH_BOOTSTRAP_GLOBAL_MAX', process.env.AUTH_BOOTSTRAP_GLOBAL_MAX, 20, 100000),
      bootstrapGlobalWindowMs: 60 * 60 * 1000,
      // Storage bound for rate-limit records
      maxRecords: resolvePositiveInt('AUTH_RATE_LIMIT_MAX_RECORDS', process.env.AUTH_RATE_LIMIT_MAX_RECORDS, 100000, 10000000),
      cleanupEvery: 50,
    },
  },

  scanners: {
    executorType: (process.env.SCANNER_EXECUTOR || 'auto') as 'auto' | 'windows' | 'linux_sandbox',
    defaultTimeoutMs: resolveScannerDefaultTimeoutMs(process.env.SCANNER_TIMEOUT_MS),
    maxMemoryMb: parseInt(process.env.SCANNER_MAX_MEMORY_MB || '512', 10),
    maxCpuPercent: parseInt(process.env.SCANNER_MAX_CPU_PERCENT || '50', 10),
    networkEgressAllowed: process.env.SCANNER_NETWORK_EGRESS === 'true',
  },

  jobs: {
    concurrency: parseInt(process.env.JOB_WORKER_CONCURRENCY || '2', 10),
    pollIntervalMs: parseInt(process.env.JOB_POLL_INTERVAL_MS || '3000', 10),
    claimTimeoutSeconds: parseInt(process.env.JOB_CLAIM_TIMEOUT_SEC || '300', 10),
    maxRetries: parseInt(process.env.JOB_MAX_RETRIES || '2', 10),
    scanExecutionMode: resolvedScanExecutionMode,
    staleJobReapIntervalMs: resolveBoundedInt(
      'JOB_STALE_REAP_INTERVAL_MS',
      process.env.JOB_STALE_REAP_INTERVAL_MS,
      60_000,
      MIN_STALE_JOB_REAP_INTERVAL_MS,
      86_400_000
    ),
    workspaceRetentionIntervalMs: resolveBoundedInt(
      'WORKSPACE_RETENTION_INTERVAL_MS',
      process.env.WORKSPACE_RETENTION_INTERVAL_MS,
      3_600_000,
      MIN_WORKSPACE_RETENTION_INTERVAL_MS,
      86_400_000
    ),
    attemptWorkspaceRetentionDays: resolveBoundedInt(
      'ATTEMPT_WORKSPACE_RETENTION_DAYS',
      process.env.ATTEMPT_WORKSPACE_RETENTION_DAYS,
      7,
      MIN_ATTEMPT_WORKSPACE_RETENTION_DAYS,
      365
    ),
    scanWorkspaceOrphanGraceMs: resolveBoundedInt(
      'SCAN_WORKSPACE_ORPHAN_GRACE_MS',
      process.env.SCAN_WORKSPACE_ORPHAN_GRACE_MS,
      3_600_000,
      MIN_SCAN_WORKSPACE_ORPHAN_GRACE_MS,
      86_400_000
    ),
  },

  quotas: {
    dailyScansLimit: parseInt(process.env.QUOTA_DAILY_SCANS || '25', 10),
    maxStorageBytes: parseInt(process.env.QUOTA_MAX_STORAGE_MB || '250', 10) * 1024 * 1024,
    concurrentScansLimit: parseInt(process.env.QUOTA_CONCURRENT_SCANS || '2', 10),
  },

  uploads: {
    dir: path.resolve(projectRoot, process.env.UPLOAD_DIR || 'data/uploads'),
    quarantineDir: path.resolve(projectRoot, process.env.QUARANTINE_DIR || 'data/quarantine'),
    workspacesDir: path.resolve(projectRoot, process.env.WORKSPACES_DIR || 'data/workspaces'),
    maxSizeMB: archiveLimits.maxSizeMB,
    maxSizeBytes: archiveLimits.maxArchiveBytes,
  },

  extraction: {
    maxArchiveBytes: archiveLimits.maxArchiveBytes,
    maxUncompressedBytes: archiveLimits.maxUncompressedBytes,
    maxFileBytes: archiveLimits.maxFileBytes,
    maxEntries: archiveLimits.maxEntries,
    maxRatio: archiveLimits.maxRatio,
    maxPathLength: archiveLimits.maxPathLength,
    maxMetadataFileBytes: 1024 * 1024, // 1 MB
    concurrency: 2,
  },

  cors: {
    origin: process.env.CORS_ORIGIN || 'http://127.0.0.1:5173',
  },

  rateLimit: {
    windowMs: 15 * 60 * 1000, // 15 minutes
    maxRequests: 100,
    uploadMaxRequests: 20,
  },
} as const;

/**
 * Centralized check for whether scan execution must be queued durably for worker processing
 * instead of executing synchronously inside the API request lifecycle.
 */
export function isDurableScanMode(): boolean {
  return (
    config.jobs.scanExecutionMode === 'durable' ||
    config.storage.type === 'vercel_blob' ||
    config.db.type === 'postgres'
  );
}
