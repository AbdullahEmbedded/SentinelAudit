// ============================================================
// SentinelAudit — Static Security Scan Orchestrator
// ============================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AdvisoryDatabaseMetadata,
  AuditScan,
  NormalizedFinding,
  ScanCoverageLimitation,
  ScanCoverageStatus,
  ScanCoverageSummary,
  ScanExecution,
  ScannerAdapter,
  ScannerExecutionResult,
  ScannerExecutionStatus,
  ScannerOutcomeMetadata,
  ScanFindingOutcome,
  VulnerabilitySeverity,
} from '@sentinelaudit/contracts';
import { getDatabaseAdapter, type IDatabaseClient } from '../../db/index.js';
import { config } from '../../config/index.js';
import { getAuditById, updateAuditStatus } from '../../services/audit.js';
import { getInspectionByAuditId, resolveAuthoritativeWorkspacePath } from '../../services/inspection.js';
import { prepareScanWorkspace, sanitizeWorkspaceErrorCode } from '../../services/scan-workspace.js';
import type { IStorageAdapter } from '../../storage/index.js';
import {
  DuplicateActiveScanError,
  InvalidScanStateError,
  ScanLeaseLostError,
  scanJobQueue,
} from '../../jobs/queue.js';
import { scannerRegistry } from './registry.js';
import { FindingDeduplicator } from './deduplicator.js';
import { FindingNormalizer } from './normalizer.js';
import { MAX_SCANNER_TIMEOUT_MS, resolveScannerTimeoutMs } from './isolation/isolation-runner.js';

export interface ScanOptions {
  timeoutMs?: number;
  networkAllowed?: boolean;
  /** Explicit policy controlling whether scanners with stale advisory DBs may still complete as partial coverage. */
  allowStaleAdvisoryDb?: boolean;
}

export interface QueuedScanExecutionOptions extends ScanOptions {
  jobId: string;
  leaseId: string;
  signal?: AbortSignal;
  scanQueue?: typeof scanJobQueue;
  storage?: IStorageAdapter;
  maxArchiveBytes?: number;
}

export interface QueuedScanExecutionResult {
  scan: AuditScan;
  queueJobCompleted: boolean;
  queueJobOutcome: 'completed' | 'failed';
}

export class ScanAbortedError extends Error {
  public readonly code = 'SCAN_ABORTED';

  constructor(message = 'SCAN_ABORTED: Scan execution cancelled.') {
    super(message);
    this.name = 'ScanAbortedError';
  }
}

export class ScanTimeoutError extends Error {
  public readonly code = 'SCAN_TIMEOUT';

  constructor(message = 'SCAN_TIMEOUT: Scan job exceeded execution timeout.') {
    super(message);
    this.name = 'ScanTimeoutError';
  }
}

interface PendingExecutionRecord {
  id: string;
  scan_id: string;
  scanner_id: string;
  category: string;
  execution_status: string;
  duration_ms: number;
  findings_count: number;
  network_used: boolean;
  error_message: string | null;
  created_at: string;
}

const METADATA_MARKER = 'SA_META_V1:';
const MAX_PERSISTED_META_BYTES = 32_768;

const VALID_FINDING_OUTCOMES = new Set<ScanFindingOutcome>([
  'vulnerability_found',
  'no_vulnerabilities_found',
  'unknown',
]);
const VALID_COVERAGE_STATUSES = new Set<ScanCoverageStatus>([
  'complete',
  'partial_coverage',
  'unsupported_ecosystem',
  'missing_lockfile',
  'db_unavailable',
  'scanner_unavailable',
  'scanner_execution_failure',
]);
const VALID_COVERAGE_LIMITATIONS = new Set<ScanCoverageLimitation>([
  'unsupported_ecosystem',
  'missing_lockfile',
  'db_unavailable',
  'db_stale',
  'scanner_unavailable',
  'scanner_execution_failure',
  'partial_coverage',
]);
const BLOCKING_COVERAGE_REASONS = new Set<ScanCoverageLimitation>([
  'unsupported_ecosystem',
  'db_unavailable',
  'scanner_unavailable',
  'scanner_execution_failure',
]);

function uniqueLimitations(items: Array<ScanCoverageLimitation | null | undefined>): ScanCoverageLimitation[] {
  const out: ScanCoverageLimitation[] = [];
  const seen = new Set<ScanCoverageLimitation>();
  for (const item of items) {
    if (item && VALID_COVERAGE_LIMITATIONS.has(item) && !seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

function stripControlChars(value: string): string {
  return value.replace(/[\x00-\x1f\x7f]/g, '').trim();
}

function validateSafeStringList(raw: unknown, maxItems = 32, maxLen = 128): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw.slice(0, maxItems)) {
    if (typeof item === 'string') {
      const cleaned = FindingNormalizer.scrubMetadataCredentials(stripControlChars(item));
      if (cleaned.length > 0 && cleaned.length <= maxLen) {
        out.push(cleaned);
      }
    }
  }
  return out;
}

/**
 * Sanitizes advisory database version identifiers (e.g. Trivy `sha256:<64hex>` digests,
 * OSV Git commit SHAs, semver, or timestamps) without triggering generic 32-64 hex redaction.
 */
function sanitizeAdvisoryDbVersion(raw: unknown): string | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const noCtrl = stripControlChars(raw);
  if (!noCtrl || noCtrl.length > 512) {
    return null;
  }
  const scrubbed = FindingNormalizer.scrubMetadataCredentials(noCtrl)
    .replace(/SA_META_V1:/gi, '[REDACTED_META_MARKER]')
    .trim();
  if (!scrubbed) {
    return null;
  }
  return scrubbed.length <= 128 ? scrubbed : scrubbed.slice(0, 128);
}

function validateAdvisoryDbMetadata(raw: unknown): AdvisoryDatabaseMetadata | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const version = sanitizeAdvisoryDbVersion(obj.version);
  let updatedAt: string | null = null;
  if (typeof obj.updatedAt === 'string' && obj.updatedAt.trim().length > 0 && obj.updatedAt.length <= 64) {
    const parsedMs = Date.parse(obj.updatedAt);
    if (Number.isFinite(parsedMs)) {
      updatedAt = new Date(parsedMs).toISOString();
    }
  }
  return {
    version,
    updatedAt,
    isStale: obj.isStale === true,
    stalePolicy: obj.stalePolicy === 'fail' ? 'fail' : obj.stalePolicy === 'allow' ? 'allow' : undefined,
    verified: obj.verified === true,
  };
}

function validateScannerOutcomeMetadata(
  raw: unknown,
  fallbackScannerId: string,
  fallbackStatus: string
): ScannerOutcomeMetadata | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const findingOutcome: ScanFindingOutcome =
    typeof obj.findingOutcome === 'string' && VALID_FINDING_OUTCOMES.has(obj.findingOutcome as ScanFindingOutcome)
      ? (obj.findingOutcome as ScanFindingOutcome)
      : 'unknown';
  const coverageStatus: ScanCoverageStatus =
    typeof obj.coverageStatus === 'string' && VALID_COVERAGE_STATUSES.has(obj.coverageStatus as ScanCoverageStatus)
      ? (obj.coverageStatus as ScanCoverageStatus)
      : fallbackStatus === 'completed'
        ? 'complete'
        : fallbackStatus === 'skipped'
          ? 'scanner_unavailable'
          : 'scanner_execution_failure';
  const coverageReason: ScanCoverageLimitation | null =
    typeof obj.coverageReason === 'string' && VALID_COVERAGE_LIMITATIONS.has(obj.coverageReason as ScanCoverageLimitation)
      ? (obj.coverageReason as ScanCoverageLimitation)
      : null;
  const limitations = Array.isArray(obj.limitations)
    ? uniqueLimitations(obj.limitations as ScanCoverageLimitation[])
    : [];
  const advisoryDb = obj.advisoryDb ? validateAdvisoryDbMetadata(obj.advisoryDb) : null;
  const rawScannerVersion =
    typeof obj.scannerVersion === 'string'
      ? FindingNormalizer.scrubMetadataCredentials(stripControlChars(obj.scannerVersion))
      : '';
  const scannerVersion =
    rawScannerVersion.length > 0 && rawScannerVersion.length <= 64 ? rawScannerVersion : null;
  const rawScannerId =
    typeof obj.scannerId === 'string'
      ? FindingNormalizer.scrubMetadataCredentials(stripControlChars(obj.scannerId))
      : '';

  return {
    scannerId: rawScannerId.length > 0 && rawScannerId.length <= 64 ? rawScannerId : fallbackScannerId,
    scannerVersion,
    executionCompleted: obj.executionCompleted === true,
    findingOutcome,
    coverageStatus,
    coverageReason,
    limitations,
    advisoryDb,
  };
}

function validateScanCoverageSummary(raw: unknown): ScanCoverageSummary | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.findingOutcome !== 'string' ||
    !VALID_FINDING_OUTCOMES.has(obj.findingOutcome as ScanFindingOutcome) ||
    typeof obj.coverageStatus !== 'string' ||
    !VALID_COVERAGE_STATUSES.has(obj.coverageStatus as ScanCoverageStatus)
  ) {
    return null;
  }

  const scanners: ScannerOutcomeMetadata[] = [];
  if (Array.isArray(obj.scanners)) {
    for (const s of obj.scanners.slice(0, 32)) {
      const validated = validateScannerOutcomeMetadata(s, 'unknown', 'failed');
      if (validated) {
        scanners.push(validated);
      }
    }
  }

  return {
    findingOutcome: obj.findingOutcome as ScanFindingOutcome,
    coverageStatus: obj.coverageStatus as ScanCoverageStatus,
    limitations: Array.isArray(obj.limitations)
      ? uniqueLimitations(obj.limitations as ScanCoverageLimitation[])
      : [],
    applicableScanners: validateSafeStringList(obj.applicableScanners),
    completedScanners: validateSafeStringList(obj.completedScanners),
    failedScanners: validateSafeStringList(obj.failedScanners),
    skippedScanners: validateSafeStringList(obj.skippedScanners),
    scanners,
    partialCoverage: obj.partialCoverage === true,
  };
}

function isScanCoverageSummaryShape(meta: unknown): meta is ScanCoverageSummary {
  return Boolean(
    meta &&
      typeof meta === 'object' &&
      !Array.isArray(meta) &&
      'applicableScanners' in (meta as Record<string, unknown>) &&
      'coverageStatus' in (meta as Record<string, unknown>)
  );
}

function isScannerOutcomeShape(meta: unknown): meta is ScannerOutcomeMetadata {
  return Boolean(
    meta &&
      typeof meta === 'object' &&
      !Array.isArray(meta) &&
      'scannerId' in (meta as Record<string, unknown>) &&
      'executionCompleted' in (meta as Record<string, unknown>)
  );
}

/**
 * Produces a fail-closed compact summary when full coverage metadata exceeds MAX_PERSISTED_META_BYTES,
 * ensuring staleness, partial-coverage flags, and essential counts are never silently dropped.
 */
function compactMetadataForPersistence(meta: unknown): unknown {
  if (isScanCoverageSummaryShape(meta)) {
    const anyStale = meta.scanners.some((s) => Boolean(s.advisoryDb?.isStale));
    const trustIncomplete = meta.scanners.some(s =>
      (s.advisoryDb && s.advisoryDb.verified !== true) || !s.executionCompleted ||
      s.coverageStatus !== 'complete' || !!s.coverageReason || s.limitations.length > 0 ||
      s.findingOutcome === 'unknown' ||
      (meta.findingOutcome === 'no_vulnerabilities_found' && s.findingOutcome === 'vulnerability_found'));
    const limitations = uniqueLimitations([
      ...meta.limitations,
      ...(anyStale ? (['db_stale'] as ScanCoverageLimitation[]) : []),
      ...(trustIncomplete || meta.partialCoverage || meta.coverageStatus === 'partial_coverage'
        ? (['partial_coverage'] as ScanCoverageLimitation[])
        : []),
    ]);

    const compactScanners: ScannerOutcomeMetadata[] = meta.scanners.slice(0, 32).map((s) => ({
      scannerId: s.scannerId,
      scannerVersion: null,
      executionCompleted: s.executionCompleted,
      findingOutcome: s.findingOutcome,
      coverageStatus: s.coverageStatus,
      coverageReason: s.coverageReason ?? null,
      limitations: s.limitations,
      advisoryDb: s.advisoryDb
        ? {
            version: s.advisoryDb.version ? s.advisoryDb.version.slice(0, 32) : null,
            updatedAt: s.advisoryDb.updatedAt ?? null,
            isStale: s.advisoryDb.isStale === true,
            ...(s.advisoryDb.stalePolicy ? { stalePolicy: s.advisoryDb.stalePolicy } : {}),
            verified: s.advisoryDb.verified === true,
          }
        : null,
    }));

    const tier1: ScanCoverageSummary = {
      findingOutcome: meta.findingOutcome,
      coverageStatus: meta.coverageStatus,
      limitations,
      applicableScanners: meta.applicableScanners.slice(0, 32),
      completedScanners: meta.completedScanners.slice(0, 32),
      failedScanners: meta.failedScanners.slice(0, 32),
      skippedScanners: meta.skippedScanners.slice(0, 32),
      scanners: compactScanners,
      partialCoverage: meta.partialCoverage,
    };
    if (Buffer.byteLength(JSON.stringify(tier1), 'utf8') <= MAX_PERSISTED_META_BYTES) {
      return tier1;
    }

    const tier2: ScanCoverageSummary = {
      findingOutcome: meta.findingOutcome,
      coverageStatus: meta.coverageStatus,
      limitations,
      applicableScanners: meta.applicableScanners.slice(0, 16),
      completedScanners: meta.completedScanners.slice(0, 16),
      failedScanners: meta.failedScanners.slice(0, 16),
      skippedScanners: meta.skippedScanners.slice(0, 16),
      scanners: [],
      // Scanner-level evidence was discarded. It cannot support a complete result.
      partialCoverage: true,
    };
    if (Buffer.byteLength(JSON.stringify(tier2), 'utf8') <= MAX_PERSISTED_META_BYTES) {
      return tier2;
    }

    return {
      findingOutcome: meta.findingOutcome,
      coverageStatus: meta.coverageStatus,
      limitations,
      applicableScanners: [],
      completedScanners: [],
      failedScanners: [],
      skippedScanners: [],
      scanners: [],
      // Scanner-level evidence was discarded. It cannot support a complete result.
      partialCoverage: true,
    } satisfies ScanCoverageSummary;
  }

  if (isScannerOutcomeShape(meta)) {
    const tier1: ScannerOutcomeMetadata = {
      scannerId: meta.scannerId,
      scannerVersion: null,
      executionCompleted: meta.executionCompleted,
      findingOutcome: meta.findingOutcome,
      coverageStatus: meta.coverageStatus,
      coverageReason: meta.coverageReason ?? null,
      limitations: meta.limitations,
      advisoryDb: meta.advisoryDb
        ? {
            version: null,
            updatedAt: meta.advisoryDb.updatedAt ?? null,
            isStale: meta.advisoryDb.isStale === true,
            ...(meta.advisoryDb.stalePolicy ? { stalePolicy: meta.advisoryDb.stalePolicy } : {}),
            verified: meta.advisoryDb.verified === true,
          }
        : null,
    };
    return tier1;
  }

  return null;
}

function sanitizeHumanMessageLine(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const sanitized = FindingNormalizer.sanitizeErrorMessage(raw, 480);
  if (!sanitized) return null;
  // Flatten newlines & strip any residual marker text so `\nSA_META_V1:` is uniquely reserved
  const flattened = sanitized
    .replace(/[\r\n]+/g, ' ')
    .replace(/SA_META_V1:/gi, '[REDACTED_META_MARKER]')
    .trim();
  if (!flattened) return null;
  return flattened.length > 500 ? flattened.slice(0, 500) : flattened;
}

function encodeErrorWithMeta(humanMessage: string | null | undefined, meta: unknown | null): string | null {
  const sanitizedHuman = sanitizeHumanMessageLine(humanMessage);
  if (!meta) {
    return sanitizedHuman;
  }
  let payload: unknown = meta;
  let metaJson = JSON.stringify(payload);
  if (Buffer.byteLength(metaJson, 'utf8') > MAX_PERSISTED_META_BYTES) {
    payload = compactMetadataForPersistence(meta);
    if (!payload) {
      return sanitizedHuman;
    }
    metaJson = JSON.stringify(payload);
    if (Buffer.byteLength(metaJson, 'utf8') > MAX_PERSISTED_META_BYTES) {
      return sanitizedHuman;
    }
  }
  return sanitizedHuman ? `${sanitizedHuman}\n${METADATA_MARKER}${metaJson}` : `${METADATA_MARKER}${metaJson}`;
}

function decodeErrorWithMeta(
  stored: unknown
): { message: string | null; meta: Record<string, unknown> | null; metaInvalid: boolean } {
  if (typeof stored !== 'string' || stored.length === 0) {
    return { message: null, meta: null, metaInvalid: false };
  }
  let humanPart: string | null = stored;
  let metaRaw: string | null = null;
  let markerPresent = false;

  const trailingMarkerIdx = stored.lastIndexOf(`\n${METADATA_MARKER}`);
  if (trailingMarkerIdx !== -1) {
    markerPresent = true;
    humanPart = stored.slice(0, trailingMarkerIdx).trim() || null;
    metaRaw = stored.slice(trailingMarkerIdx + 1 + METADATA_MARKER.length);
  } else if (stored.startsWith(METADATA_MARKER)) {
    markerPresent = true;
    humanPart = null;
    metaRaw = stored.slice(METADATA_MARKER.length);
  }

  const sanitizedHuman = humanPart ? FindingNormalizer.sanitizeErrorMessage(humanPart) : null;

  if (!markerPresent || metaRaw === null) {
    return { message: sanitizedHuman, meta: null, metaInvalid: false };
  }

  if (metaRaw.length === 0 || Buffer.byteLength(metaRaw, 'utf8') > MAX_PERSISTED_META_BYTES) {
    return { message: sanitizedHuman, meta: null, metaInvalid: true };
  }

  try {
    const parsed = JSON.parse(metaRaw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return {
        message: sanitizedHuman,
        meta: parsed as Record<string, unknown>,
        metaInvalid: false,
      };
    }
  } catch {
    // Corrupted metadata JSON — flag metaInvalid so caller fails closed
  }

  return { message: sanitizedHuman, meta: null, metaInvalid: true };
}

function mapReasonToCoverageStatus(reason: ScanCoverageLimitation | null): ScanCoverageStatus {
  switch (reason) {
    case 'unsupported_ecosystem':
      return 'unsupported_ecosystem';
    case 'missing_lockfile':
      return 'missing_lockfile';
    case 'db_unavailable':
    case 'db_stale':
      return 'db_unavailable';
    case 'scanner_unavailable':
      return 'scanner_unavailable';
    case 'partial_coverage':
      return 'partial_coverage';
    case 'scanner_execution_failure':
    default:
      return 'scanner_execution_failure';
  }
}

function inferSkipReasonFromMessage(msg: string | null): ScanCoverageLimitation {
  const lower = (msg || '').toLowerCase();
  if (lower.includes('stale')) {
    return 'db_stale';
  }
  if ((lower.includes('database') || lower.includes('advisory db') || lower.includes('db ')) &&
      (lower.includes('unavailable') || lower.includes('missing') || lower.includes('not found') || lower.includes('offline'))) {
    return 'db_unavailable';
  }
  if (lower.includes('lockfile') || lower.includes('package-lock') || lower.includes('yarn.lock') || lower.includes('pnpm-lock')) {
    return 'missing_lockfile';
  }
  if (lower.includes('unsupported') || lower.includes('ecosystem')) {
    return 'unsupported_ecosystem';
  }
  return 'scanner_unavailable';
}

function evaluateScannerOutcome(
  adapter: ScannerAdapter,
  result: ScannerExecutionResult,
  allowStaleAdvisoryDb: boolean
): {
  effectiveStatus: ScannerExecutionStatus;
  outcome: ScannerOutcomeMetadata;
  sanitizedError: string | null;
} {
  let sanitizedError = FindingNormalizer.sanitizeErrorMessage(result.errorMessage);
  const advisoryDb = result.advisoryDb ? validateAdvisoryDbMetadata(result.advisoryDb) : null;
  const scannerVersion = result.scannerVersion || adapter.version || null;
  const explicitLimitations = uniqueLimitations([
    ...(result.limitations ?? []),
    result.coverageReason,
  ]);

  if (advisoryDb?.isStale) {
    const stalePolicy = advisoryDb.stalePolicy ?? (allowStaleAdvisoryDb ? 'allow' : 'fail');
    advisoryDb.stalePolicy = stalePolicy;
    if (stalePolicy === 'fail') {
      const staleError =
        sanitizedError || 'ADVISORY_DB_STALE: Advisory database is stale and scan policy disallows stale data.';
      const limitations = uniqueLimitations([...explicitLimitations, 'db_stale']);
      return {
        effectiveStatus: 'failed',
        sanitizedError: staleError,
        outcome: {
          scannerId: adapter.id,
          scannerVersion,
          executionCompleted: false,
          findingOutcome: 'unknown',
          coverageStatus: 'db_unavailable',
          coverageReason: 'db_stale',
          limitations,
          advisoryDb,
        },
      };
    }
  }

  if (result.status === 'completed') {
    const blockingReason = explicitLimitations.find((r) => BLOCKING_COVERAGE_REASONS.has(r));
    if (blockingReason) {
      return {
        effectiveStatus:
          blockingReason === 'scanner_execution_failure' ? 'failed' : 'skipped',
        sanitizedError: sanitizedError || `Scanner ${adapter.id} could not cover target (${blockingReason}).`,
        outcome: {
          scannerId: adapter.id,
          scannerVersion,
          executionCompleted: false,
          findingOutcome: 'unknown',
          coverageStatus: mapReasonToCoverageStatus(blockingReason),
          coverageReason: blockingReason,
          limitations: explicitLimitations,
          advisoryDb,
        },
      };
    }

    if (explicitLimitations.includes('missing_lockfile') && result.findings.length === 0) {
      return {
        effectiveStatus: 'skipped',
        sanitizedError: sanitizedError || `Missing dependency lockfile prevented complete coverage by ${adapter.id}.`,
        outcome: {
          scannerId: adapter.id,
          scannerVersion,
          executionCompleted: false,
          findingOutcome: 'unknown',
          coverageStatus: 'missing_lockfile',
          coverageReason: 'missing_lockfile',
          limitations: explicitLimitations,
          advisoryDb,
        },
      };
    }

    const isStaleAllowed = Boolean(advisoryDb?.isStale);
    const hasPartialLimitation =
      isStaleAllowed ||
      explicitLimitations.includes('partial_coverage') ||
      explicitLimitations.includes('missing_lockfile');
    const limitations = uniqueLimitations([
      ...explicitLimitations,
      ...(isStaleAllowed ? (['db_stale'] as ScanCoverageLimitation[]) : []),
      ...(hasPartialLimitation ? (['partial_coverage'] as ScanCoverageLimitation[]) : []),
    ]);
    const coverageStatus: ScanCoverageStatus = hasPartialLimitation ? 'partial_coverage' : 'complete';
    const coverageReason: ScanCoverageLimitation | null =
      result.coverageReason ?? (isStaleAllowed ? 'db_stale' : hasPartialLimitation ? 'partial_coverage' : null);
    const findingOutcome: ScanFindingOutcome =
      result.findings.length > 0
        ? 'vulnerability_found'
        : hasPartialLimitation
          ? 'unknown'
          : 'no_vulnerabilities_found';

    return {
      effectiveStatus: 'completed',
      sanitizedError,
      outcome: {
        scannerId: adapter.id,
        scannerVersion,
        executionCompleted: true,
        findingOutcome,
        coverageStatus,
        coverageReason,
        limitations,
        advisoryDb,
      },
    };
  }

  if (result.status === 'skipped') {
    const reason =
      result.coverageReason ??
      (advisoryDb?.isStale ? 'db_stale' : inferSkipReasonFromMessage(sanitizedError));
    const limitations = uniqueLimitations([...explicitLimitations, reason]);
    return {
      effectiveStatus: 'skipped',
      sanitizedError: sanitizedError || `Scanner ${adapter.id} skipped (${reason}).`,
      outcome: {
        scannerId: adapter.id,
        scannerVersion,
        executionCompleted: false,
        findingOutcome: 'unknown',
        coverageStatus: mapReasonToCoverageStatus(reason),
        coverageReason: reason,
        limitations,
        advisoryDb,
      },
    };
  }

  // 'failed' or 'timed_out' (or any unexpected non-completed status -> fail closed)
  const failReason: ScanCoverageLimitation =
    result.coverageReason ??
    (advisoryDb?.isStale ? 'db_stale' : 'scanner_execution_failure');
  const limitations = uniqueLimitations([...explicitLimitations, failReason]);
  if (!sanitizedError) {
    sanitizedError =
      result.status === 'timed_out'
        ? `Scanner ${adapter.id} timed out.`
        : `Scanner ${adapter.id} execution failed.`;
  }
  return {
    effectiveStatus: result.status === 'timed_out' ? 'timed_out' : 'failed',
    sanitizedError,
    outcome: {
      scannerId: adapter.id,
      scannerVersion,
      executionCompleted: false,
      findingOutcome: 'unknown',
      coverageStatus: mapReasonToCoverageStatus(failReason),
      coverageReason: failReason,
      limitations,
      advisoryDb,
    },
  };
}

function aggregateScanOutcome(params: {
  applicableScanners: string[];
  outcomes: ScannerOutcomeMetadata[];
  completedScanners: string[];
  failedScanners: string[];
  skippedScanners: string[];
  canonicalFindingsCount: number;
  errorSnippets: string[];
}): {
  scanStatus: 'completed' | 'failed';
  summary: ScanCoverageSummary;
  humanErrorMessage: string | null;
} {
  const {
    applicableScanners,
    outcomes,
    completedScanners,
    failedScanners,
    skippedScanners,
    canonicalFindingsCount,
    errorSnippets,
  } = params;

  if (applicableScanners.length === 0) {
    const summary: ScanCoverageSummary = {
      findingOutcome: 'unknown',
      coverageStatus: 'unsupported_ecosystem',
      limitations: ['unsupported_ecosystem'],
      applicableScanners: [],
      completedScanners: [],
      failedScanners: [],
      skippedScanners: [],
      scanners: [],
      partialCoverage: false,
    };
    return {
      scanStatus: 'failed',
      summary,
      humanErrorMessage:
        'UNSUPPORTED_ECOSYSTEM: No applicable security scanners support the inspected project ecosystem.',
    };
  }

  const allLimitations = uniqueLimitations(outcomes.flatMap((o) => o.limitations));

  if (completedScanners.length === 0) {
    // Zero scanners achieved valid completion -> scan MUST be failed, never clean/completed
    const distinctStatuses = new Set(outcomes.map((o) => o.coverageStatus));
    let coverageStatus: ScanCoverageStatus = 'scanner_execution_failure';
    if (outcomes.length > 0 && distinctStatuses.size === 1) {
      coverageStatus = outcomes[0].coverageStatus;
    } else if (distinctStatuses.has('scanner_execution_failure')) {
      coverageStatus = 'scanner_execution_failure';
    } else if (distinctStatuses.has('db_unavailable')) {
      coverageStatus = 'db_unavailable';
    } else if (distinctStatuses.has('missing_lockfile')) {
      coverageStatus = 'missing_lockfile';
    } else if (distinctStatuses.has('scanner_unavailable')) {
      coverageStatus = 'scanner_unavailable';
    } else if (distinctStatuses.has('unsupported_ecosystem')) {
      coverageStatus = 'unsupported_ecosystem';
    }

    const summary: ScanCoverageSummary = {
      findingOutcome: 'unknown',
      coverageStatus,
      limitations: allLimitations.length > 0 ? allLimitations : ['scanner_execution_failure'],
      applicableScanners,
      completedScanners,
      failedScanners,
      skippedScanners,
      scanners: outcomes,
      partialCoverage: false,
    };

    const cleanSnippets = errorSnippets
      .map((s) => FindingNormalizer.sanitizeErrorMessage(s, 200))
      .filter((s): s is string => Boolean(s));
    const humanErrorMessage =
      cleanSnippets.length > 0
        ? cleanSnippets.slice(0, 3).join(' | ')
        : `No applicable scanner completed successfully (${coverageStatus}).`;

    return {
      scanStatus: 'failed',
      summary,
      humanErrorMessage: FindingNormalizer.sanitizeErrorMessage(humanErrorMessage, 480) ?? humanErrorMessage,
    };
  }

  const hasPartialConditions =
    failedScanners.length > 0 ||
    skippedScanners.length > 0 ||
    outcomes.some((o) => !o.executionCompleted || o.coverageStatus !== 'complete' || o.limitations.length > 0);

  const findingOutcome: ScanFindingOutcome =
    canonicalFindingsCount > 0
      ? 'vulnerability_found'
      : hasPartialConditions
        ? 'unknown'
        : 'no_vulnerabilities_found';

  if (hasPartialConditions) {
    const limitations = uniqueLimitations([...allLimitations, 'partial_coverage']);
    const summary: ScanCoverageSummary = {
      findingOutcome,
      coverageStatus: 'partial_coverage',
      limitations,
      applicableScanners,
      completedScanners,
      failedScanners,
      skippedScanners,
      scanners: outcomes,
      partialCoverage: true,
    };
    const cleanSnippets = errorSnippets
      .map((s) => FindingNormalizer.sanitizeErrorMessage(s, 180))
      .filter((s): s is string => Boolean(s));
    const partialMsg =
      cleanSnippets.length > 0
        ? `Partial scan coverage (${limitations.join(', ')}): ${cleanSnippets.slice(0, 2).join(' | ')}`
        : `Partial scan coverage (${limitations.join(', ')}).`;
    return {
      scanStatus: 'completed',
      summary,
      humanErrorMessage: FindingNormalizer.sanitizeErrorMessage(partialMsg, 480) ?? partialMsg,
    };
  }

  const summary: ScanCoverageSummary = {
    findingOutcome,
    coverageStatus: 'complete',
    limitations: [],
    applicableScanners,
    completedScanners,
    failedScanners,
    skippedScanners,
    scanners: outcomes,
    partialCoverage: false,
  };
  return {
    scanStatus: 'completed',
    summary,
    humanErrorMessage: null,
  };
}

function toAbortError(signal?: AbortSignal): Error {
  if (!signal?.aborted) {
    return new ScanAbortedError();
  }
  const reason = signal.reason;
  if (reason instanceof Error) {
    return reason;
  }
  return new ScanAbortedError(typeof reason === 'string' && reason ? reason : 'SCAN_ABORTED: Scan execution cancelled.');
}

function assertNotAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw toAbortError(signal);
  }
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

export class ScanOrchestrator {
  private activeScans = new Map<string, Promise<AuditScan>>();

  /**
   * Triggers a static security scan for an audit (local synchronous mode).
   * Prevents concurrent duplicate in-process scan runs for the same audit.
   */
  public async runScan(auditId: string, options?: ScanOptions): Promise<AuditScan> {
    const existing = this.activeScans.get(auditId);
    if (existing) {
      return existing;
    }

    const p = this.executeScan(auditId, options).finally(() => {
      this.activeScans.delete(auditId);
    });

    this.activeScans.set(auditId, p);
    return p;
  }

  /**
   * Atomically creates a single authoritative `audit_scans` row and durable `scan_jobs` row
   * while serializing competing enqueues on the parent `audits` row (`FOR UPDATE` on Postgres,
   * `BEGIN IMMEDIATE` on SQLite) to reject duplicate active scans without extra migrations.
   */
  public async queueScan(auditId: string, userId?: string | null): Promise<{ scanId: string; jobId: string }> {
    const db = getDatabaseAdapter();

    const job = await db.transaction(async (tx) => {
      const lockSql =
        db.type === 'postgres'
          ? 'SELECT id, user_id, input_mode FROM audits WHERE id = ? FOR UPDATE'
          : 'SELECT id, user_id, input_mode FROM audits WHERE id = ?';
      const auditRow = await tx.get<{ id: string; user_id: string | null; input_mode: string }>(lockSql, [auditId]);
      if (!auditRow) {
        throw new Error(`Audit not found: ${auditId}`);
      }

      if (auditRow.input_mode === 'url_only') {
        throw new Error('Static security scanning is unavailable for URL-only audits. Source code archive required.');
      }

      const inspectionRow = await tx.get<{ id: string; inspection_status: string }>(
        'SELECT id, inspection_status FROM audit_inspections WHERE audit_id = ? ORDER BY created_at DESC LIMIT 1',
        [auditId]
      );
      if (!inspectionRow || inspectionRow.inspection_status !== 'completed') {
        throw new Error('Cannot run security scan: Project structure inspection must be completed first.');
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

      const activeScan = await tx.get<{ id: string }>(
        `SELECT id FROM audit_scans
         WHERE audit_id = ? AND scan_status IN ('queued', 'scanning')
         LIMIT 1`,
        [auditId]
      );
      if (activeScan) {
        throw new DuplicateActiveScanError(auditId, undefined, activeScan.id);
      }

      const scanId = crypto.randomUUID();
      const now = new Date().toISOString();

      await tx.run(
        `INSERT INTO audit_scans (
          id, audit_id, scan_status, total_findings,
          critical_count, high_count, medium_count, low_count, info_count,
          scanners_run, scanners_failed, scanners_skipped,
          isolation_type, error_message, started_at, completed_at, created_at
        ) VALUES (
          ?, ?, 'queued', 0,
          0, 0, 0, 0, 0,
          '[]', '[]', '[]',
          'pending_worker', null, null, null, ?
        )`,
        [scanId, auditId, now]
      );

      return scanJobQueue.enqueue(auditId, scanId, userId, undefined, tx);
    });

    return { scanId: job.scan_id, jobId: job.id };
  }

  /**
   * Executes a queued durable scan against its single pre-created authoritative `scanId`,
   * rejecting terminal/non-queued/cross-audit scans, enforcing lease ownership at start
   * and before committing findings/completion, and never creating duplicate `audit_scans` rows.
   */
  public async executeQueuedScan(
    scanId: string,
    auditId: string,
    options: QueuedScanExecutionOptions
  ): Promise<QueuedScanExecutionResult> {
    assertNotAborted(options.signal);

    if (!scanId || !auditId || !options.jobId || !options.leaseId) {
      throw new Error('executeQueuedScan: scanId, auditId, jobId, and leaseId are required.');
    }

    const db = getDatabaseAdapter();
    const queue = options.scanQueue ?? scanJobQueue;
    const isolationType = process.platform === 'win32' ? 'windows_job_object' : 'linux_sandbox';

    const existingScanRow = await db.get<Record<string, unknown>>(
      'SELECT * FROM audit_scans WHERE id = ? AND audit_id = ?',
      [scanId, auditId]
    );
    if (!existingScanRow) {
      throw new InvalidScanStateError(
        `INVALID_SCAN_STATE: Authoritative scan record ${scanId} not found for audit ${auditId}.`,
        scanId,
        auditId
      );
    }

    const currentStatus = String(existingScanRow.scan_status ?? '');
    if (currentStatus !== 'queued') {
      throw new InvalidScanStateError(
        `INVALID_SCAN_STATE: Scan record ${scanId} is in '${currentStatus}' state and cannot be executed (expected 'queued').`,
        scanId,
        auditId
      );
    }

    const audit = await getAuditById(auditId);
    if (!audit) {
      throw new Error(`Audit not found: ${auditId}`);
    }
    if (audit.input_mode === 'url_only') {
      throw new Error('Static security scanning is unavailable for URL-only audits. Source code archive required.');
    }

    const inspection = await getInspectionByAuditId(auditId);
    if (!inspection || inspection.inspection_status !== 'completed') {
      throw new Error('Cannot run security scan: Project structure inspection must be completed first.');
    }

    assertNotAborted(options.signal);

    // Transition claimed job -> running and existing audit_scans ('queued' -> 'scanning') atomically under lease check
    await db.transaction(async (tx) => {
      assertNotAborted(options.signal);
      await queue.startJob(options.jobId, options.leaseId, tx);

      const startedAt = new Date().toISOString();
      const upd = await tx.run(
        `UPDATE audit_scans
         SET scan_status = 'scanning',
             isolation_type = ?,
             error_message = null,
             started_at = COALESCE(started_at, ?)
         WHERE id = ? AND audit_id = ? AND scan_status = 'queued'`,
        [isolationType, startedAt, scanId, auditId]
      );
      if (upd.changes !== 1) {
        throw new InvalidScanStateError(
          `INVALID_SCAN_STATE: Scan record ${scanId} could not transition from 'queued' to 'scanning'.`,
          scanId,
          auditId
        );
      }

      await updateAuditStatus(auditId, 'scanning', tx);
    });

    assertNotAborted(options.signal);

    let queueJobOutcome: 'completed' | 'failed' = 'completed';
    const preparedWorkspace = await prepareScanWorkspace({
      audit,
      inspection,
      scanId,
      jobId: options.jobId,
      leaseId: options.leaseId,
      storage: options.storage,
      maxArchiveBytes: options.maxArchiveBytes,
      signal: options.signal,
    });

    try {
      const workspacePath = preparedWorkspace.workspacePath;
      const scratchPath = preparedWorkspace.scratchPath;
      const networkAllowed = options.networkAllowed ?? false;
      const allowStaleAdvisoryDb = Boolean(options.allowStaleAdvisoryDb);
      const totalBudgetMs =
        options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
          ? Math.floor(options.timeoutMs)
          : resolveScannerTimeoutMs(config.scanners.defaultTimeoutMs);
      const deadlineMs = Date.now() + totalBudgetMs;

      const applicableAdapters = scannerRegistry.getApplicable(inspection);
      const pendingExecutions: PendingExecutionRecord[] = [];
      const outcomes: ScannerOutcomeMetadata[] = [];
      const scannersRun: string[] = [];
      const scannersFailed: string[] = [];
      const scannersSkipped: string[] = [];
      const allFindings: NormalizedFinding[] = [];
      const errorSnippets: string[] = [];

      for (const adapter of applicableAdapters) {
        assertNotAborted(options.signal);

        const remainingMs = deadlineMs - Date.now();
        if (remainingMs <= 0) {
          throw new ScanTimeoutError('JOB_EXECUTION_TIMEOUT: Security scan exceeded allocated timeout budget.');
        }

        const scannerTimeoutMs = Math.max(
          1,
          Math.min(config.scanners.defaultTimeoutMs, remainingMs, MAX_SCANNER_TIMEOUT_MS)
        );
        const execId = crypto.randomUUID();
        const execCreatedAt = new Date().toISOString();

        const evalRes = await this.runSingleAdapter(adapter, {
          auditId,
          scanId,
          workspacePath,
          scratchPath,
          inspection,
          timeoutMs: scannerTimeoutMs,
          networkAllowed,
          signal: options.signal,
          allowStaleAdvisoryDb,
        });

        assertNotAborted(options.signal);

        pendingExecutions.push({
          id: execId,
          scan_id: scanId,
          scanner_id: adapter.id,
          category: adapter.category,
          execution_status: evalRes.effectiveStatus,
          duration_ms: evalRes.durationMs,
          findings_count: evalRes.findings.length,
          network_used: evalRes.networkUsed,
          error_message: evalRes.persistedExecError,
          created_at: execCreatedAt,
        });

        outcomes.push(evalRes.outcome);
        if (evalRes.effectiveStatus === 'completed' && evalRes.outcome.executionCompleted) {
          scannersRun.push(adapter.id);
          allFindings.push(...evalRes.findings);
        } else if (evalRes.effectiveStatus === 'skipped') {
          scannersSkipped.push(adapter.id);
        } else {
          scannersFailed.push(adapter.id);
        }
        if (evalRes.sanitizedError) {
          errorSnippets.push(evalRes.sanitizedError);
        }
      }

      assertNotAborted(options.signal);

      queueJobOutcome = await this.commitScanCompletion({
        auditId,
        scanId,
        isolationType,
        applicableScanners: applicableAdapters.map((a) => a.id),
        outcomes,
        allFindings,
        scannersRun,
        scannersFailed,
        scannersSkipped,
        errorSnippets,
        pendingExecutions,
        leaseFence: {
          jobId: options.jobId,
          leaseId: options.leaseId,
          queue,
          signal: options.signal,
        },
      });
    } finally {
      await preparedWorkspace.cleanup().catch((cleanupErr: unknown) => {
        console.warn(
          `[SentinelAudit Orchestrator] Temporary scan workspace cleanup failed (scan=${scanId}, errorCode=${sanitizeWorkspaceErrorCode(cleanupErr)}).`
        );
      });
    }

    const completedScan = await this.getScanById(scanId);
    if (!completedScan) {
      throw new Error(`Completed scan ${scanId} missing after transaction commit.`);
    }
    return {
      scan: completedScan,
      queueJobCompleted: true,
      queueJobOutcome,
    };
  }

  private async runSingleAdapter(
    adapter: ScannerAdapter,
    params: {
      auditId: string;
      scanId: string;
      workspacePath: string;
      scratchPath: string;
      inspection: Awaited<ReturnType<typeof getInspectionByAuditId>> & object;
      timeoutMs: number;
      networkAllowed: boolean;
      signal?: AbortSignal;
      allowStaleAdvisoryDb: boolean;
    }
  ): Promise<{
    effectiveStatus: ScannerExecutionStatus;
    outcome: ScannerOutcomeMetadata;
    findings: NormalizedFinding[];
    durationMs: number;
    networkUsed: boolean;
    sanitizedError: string | null;
    persistedExecError: string | null;
  }> {
    let result: ScannerExecutionResult;
    try {
      result = await adapter.scan({
        auditId: params.auditId,
        scanId: params.scanId,
        workspacePath: params.workspacePath,
        scratchPath: params.scratchPath,
        inspection: params.inspection,
        timeoutMs: params.timeoutMs,
        networkAllowed: params.networkAllowed,
        ...(params.signal ? { signal: params.signal } : {}),
      });
    } catch (err: unknown) {
      if (params.signal?.aborted) {
        throw toAbortError(params.signal);
      }
      const rawMsg = err instanceof Error ? err.message : String(err);
      const sanitizedMsg = FindingNormalizer.sanitizeErrorMessage(rawMsg) || 'Scanner execution failed';
      result = {
        scannerId: adapter.id,
        status: 'failed',
        executionTimeMs: 0,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        errorMessage: sanitizedMsg,
      };
    }

    const evaluated = evaluateScannerOutcome(adapter, result, params.allowStaleAdvisoryDb);
    const findings =
      evaluated.effectiveStatus === 'completed' && evaluated.outcome.executionCompleted
        ? result.findings
        : [];
    const needsMeta =
      Boolean(evaluated.outcome.advisoryDb) ||
      evaluated.outcome.limitations.length > 0 ||
      !evaluated.outcome.executionCompleted;
    const persistedExecError = encodeErrorWithMeta(
      evaluated.sanitizedError,
      needsMeta ? evaluated.outcome : null
    );

    return {
      effectiveStatus: evaluated.effectiveStatus,
      outcome: evaluated.outcome,
      findings,
      durationMs: result.executionTimeMs,
      networkUsed: result.networkUsed,
      sanitizedError: evaluated.sanitizedError,
      persistedExecError,
    };
  }

  private async commitScanCompletion(params: {
    auditId: string;
    scanId: string;
    isolationType?: string;
    applicableScanners?: string[];
    outcomes?: ScannerOutcomeMetadata[];
    allFindings: NormalizedFinding[];
    scannersRun: string[];
    scannersFailed: string[];
    scannersSkipped: string[];
    errorSnippets?: string[];
    pendingExecutions?: PendingExecutionRecord[];
    leaseFence?: {
      jobId: string;
      leaseId: string;
      queue: typeof scanJobQueue;
      signal?: AbortSignal;
    };
  }): Promise<'completed' | 'failed'> {
    const db = getDatabaseAdapter();
    const boolParam = (val: boolean): boolean | number => (db.type === 'postgres' ? Boolean(val) : val ? 1 : 0);
    const canonicalFindings = FindingDeduplicator.deduplicate(params.allFindings);
    const applicableScanners = params.applicableScanners ?? [
      ...params.scannersRun,
      ...params.scannersFailed,
      ...params.scannersSkipped,
    ];
    const outcomes = params.outcomes ?? [];
    const aggregate = aggregateScanOutcome({
      applicableScanners,
      outcomes,
      completedScanners: params.scannersRun,
      failedScanners: params.scannersFailed,
      skippedScanners: params.scannersSkipped,
      canonicalFindingsCount: canonicalFindings.length,
      errorSnippets: params.errorSnippets ?? [],
    });

    const effectiveFindings = aggregate.scanStatus === 'completed' ? canonicalFindings : [];
    const counts: Record<VulnerabilitySeverity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const finding of effectiveFindings) {
      counts[finding.severity] = (counts[finding.severity] || 0) + 1;
    }

    const completedAt = new Date().toISOString();
    const shouldPersistSummary =
      aggregate.scanStatus === 'failed' ||
      aggregate.summary.partialCoverage ||
      aggregate.summary.scanners.some((s) => Boolean(s.advisoryDb) || s.limitations.length > 0);
    const persistedScanError = encodeErrorWithMeta(
      aggregate.humanErrorMessage,
      shouldPersistSummary ? aggregate.summary : null
    );

    const insertPendingExecutions = async (tx: IDatabaseClient) => {
      await tx.run('DELETE FROM scan_executions WHERE scan_id = ?', [params.scanId]);
      await tx.run('DELETE FROM vulnerability_findings WHERE scan_id = ?', [params.scanId]);

      for (const exec of params.pendingExecutions ?? []) {
        await tx.run(
          `INSERT INTO scan_executions (
            id, scan_id, scanner_id, category,
            execution_status, duration_ms, findings_count,
            network_used, error_message, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            exec.id,
            exec.scan_id,
            exec.scanner_id,
            exec.category,
            exec.execution_status,
            exec.duration_ms,
            exec.findings_count,
            boolParam(exec.network_used),
            exec.error_message,
            exec.created_at,
          ]
        );
      }
    };

    await db.transaction(async (tx) => {
      if (params.leaseFence && aggregate.scanStatus === 'completed') {
        assertNotAborted(params.leaseFence.signal);
        // Fence completion strictly on the worker's lease (locks scan_jobs first)
        await params.leaseFence.queue.markCompleted(params.leaseFence.jobId, params.leaseFence.leaseId, tx);
      } else if (params.leaseFence && aggregate.scanStatus === 'failed') {
        assertNotAborted(params.leaseFence.signal);
        // Lock scan_jobs BEFORE audit_scans to match markCompleted/reapStaleJobs PostgreSQL lock order
        const lockJobSql =
          db.type === 'postgres'
            ? `SELECT id, retry_count, max_retries FROM scan_jobs
               WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')
               FOR UPDATE`
            : `SELECT id, retry_count, max_retries FROM scan_jobs
               WHERE id = ? AND worker_id = ? AND status IN ('claimed', 'running')`;
        const lockedJob = await tx.get<{ id: string; retry_count: number; max_retries: number }>(lockJobSql, [
          params.leaseFence.jobId,
          params.leaseFence.leaseId,
        ]);
        if (!lockedJob) {
          throw new ScanLeaseLostError(
            `Cannot fail scan job ${params.leaseFence.jobId}: job is not claimed/running for worker ${params.leaseFence.leaseId}.`,
            params.leaseFence.jobId,
            params.leaseFence.leaseId
          );
        }

        const hasPermanentLimitation = aggregate.summary.limitations.some(
          (l) =>
            l === 'unsupported_ecosystem' ||
            l === 'missing_lockfile' ||
            l === 'db_unavailable' ||
            l === 'db_stale' ||
            l === 'scanner_unavailable'
        );
        const isTransientExecutionFailure =
          aggregate.summary.coverageStatus === 'scanner_execution_failure' && !hasPermanentLimitation;

        if (isTransientExecutionFailure && Number(lockedJob.retry_count) < Number(lockedJob.max_retries)) {
          const failReason =
            aggregate.humanErrorMessage ||
            `SECURITY_SCAN_FAILED: Transient scanner execution failure (${aggregate.summary.coverageStatus}).`;
          await params.leaseFence.queue.markFailed(
            params.leaseFence.jobId,
            params.leaseFence.leaseId,
            failReason,
            true,
            tx
          );
          await insertPendingExecutions(tx);
          return;
        }
      }

      // Guard and update audit_scans BEFORE replacing child rows so wrong-audit or non-scanning rows fail safely
      const scanUpdateRes = params.isolationType
        ? await tx.run(
            `UPDATE audit_scans
             SET scan_status = ?,
                 isolation_type = ?,
                 error_message = ?,
                 total_findings = ?,
                 critical_count = ?,
                 high_count = ?,
                 medium_count = ?,
                 low_count = ?,
                 info_count = ?,
                 scanners_run = ?,
                 scanners_failed = ?,
                 scanners_skipped = ?,
                 completed_at = ?
             WHERE id = ? AND audit_id = ? AND scan_status = 'scanning'`,
            [
              aggregate.scanStatus,
              params.isolationType,
              persistedScanError,
              effectiveFindings.length,
              counts.critical,
              counts.high,
              counts.medium,
              counts.low,
              counts.info,
              JSON.stringify(params.scannersRun),
              JSON.stringify(params.scannersFailed),
              JSON.stringify(params.scannersSkipped),
              completedAt,
              params.scanId,
              params.auditId,
            ]
          )
        : await tx.run(
            `UPDATE audit_scans
             SET scan_status = ?,
                 error_message = ?,
                 total_findings = ?,
                 critical_count = ?,
                 high_count = ?,
                 medium_count = ?,
                 low_count = ?,
                 info_count = ?,
                 scanners_run = ?,
                 scanners_failed = ?,
                 scanners_skipped = ?,
                 completed_at = ?
             WHERE id = ? AND audit_id = ? AND scan_status = 'scanning'`,
            [
              aggregate.scanStatus,
              persistedScanError,
              effectiveFindings.length,
              counts.critical,
              counts.high,
              counts.medium,
              counts.low,
              counts.info,
              JSON.stringify(params.scannersRun),
              JSON.stringify(params.scannersFailed),
              JSON.stringify(params.scannersSkipped),
              completedAt,
              params.scanId,
              params.auditId,
            ]
          );

      if (scanUpdateRes.changes !== 1) {
        throw new InvalidScanStateError(
          `INVALID_SCAN_STATE: Cannot complete scan ${params.scanId} for audit ${params.auditId}; expected 'scanning' state.`,
          params.scanId,
          params.auditId
        );
      }

      if (params.leaseFence) {
        await insertPendingExecutions(tx);
      } else if (params.pendingExecutions) {
        for (const exec of params.pendingExecutions) {
          await tx.run(
            `UPDATE scan_executions
             SET execution_status = ?,
                 duration_ms = ?,
                 findings_count = ?,
                 network_used = ?,
                 error_message = ?
             WHERE id = ?`,
            [
              exec.execution_status,
              exec.duration_ms,
              exec.findings_count,
              boolParam(exec.network_used),
              exec.error_message,
              exec.id,
            ]
          );
        }
      }

      for (const finding of effectiveFindings) {
        await tx.run(
          `INSERT INTO vulnerability_findings (
            id, audit_id, scan_id, scanner_id, rule_id,
            category, severity, title, description,
            file_path, line_number, end_line_number,
            cve_id, cwe_ids, evidence, recommendation,
            confidence, fingerprint, correlated_findings, created_at
          ) VALUES (
            ?, ?, ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?, ?
          )`,
          [
            finding.id,
            finding.audit_id,
            finding.scan_id,
            finding.scanner_id,
            finding.rule_id,
            finding.category,
            finding.severity,
            finding.title,
            finding.description,
            finding.file_path,
            finding.line_number,
            finding.end_line_number,
            finding.cve_id,
            JSON.stringify(finding.cwe_ids),
            finding.evidence,
            finding.recommendation,
            finding.confidence,
            finding.fingerprint,
            JSON.stringify(finding.correlated_findings),
            finding.created_at,
          ]
        );
      }

      if (aggregate.scanStatus === 'completed') {
        await updateAuditStatus(params.auditId, 'scan_complete', tx);
      } else if (params.leaseFence) {
        assertNotAborted(params.leaseFence.signal);
        const failReason =
          aggregate.humanErrorMessage ||
          `SECURITY_SCAN_FAILED: Scan could not cover target (${aggregate.summary.coverageStatus}).`;
        await params.leaseFence.queue.markFailed(
          params.leaseFence.jobId,
          params.leaseFence.leaseId,
          failReason,
          false,
          tx
        );
      } else {
        await updateAuditStatus(params.auditId, 'failed', tx);
      }
    });

    return aggregate.scanStatus;
  }

  private async executeScan(auditId: string, options?: ScanOptions): Promise<AuditScan> {
    const audit = await getAuditById(auditId);
    if (!audit) {
      throw new Error(`Audit not found: ${auditId}`);
    }

    if (audit.input_mode === 'url_only') {
      throw new Error('Static security scanning is unavailable for URL-only audits. Source code archive required.');
    }

    const inspection = await getInspectionByAuditId(auditId);
    if (!inspection || inspection.inspection_status !== 'completed') {
      throw new Error('Cannot run security scan: Project structure inspection must be completed first.');
    }

    const db = getDatabaseAdapter();
    const boolParam = (val: boolean): boolean | number => (db.type === 'postgres' ? Boolean(val) : val ? 1 : 0);
    const scanId = crypto.randomUUID();
    const now = new Date().toISOString();
    const isolationType = process.platform === 'win32' ? 'windows_job_object' : 'linux_sandbox';

    // 1. Initialize audit_scans record and update audit status atomically
    await db.transaction(async (tx) => {
      await tx.run(
        `INSERT INTO audit_scans (
          id, audit_id, scan_status, total_findings,
          critical_count, high_count, medium_count, low_count, info_count,
          scanners_run, scanners_failed, scanners_skipped,
          isolation_type, error_message, started_at, completed_at, created_at
        ) VALUES (
          ?, ?, 'scanning', 0,
          0, 0, 0, 0, 0,
          '[]', '[]', '[]',
          ?, null, ?, null, ?
        )`,
        [scanId, auditId, isolationType, now, now]
      );

      await updateAuditStatus(auditId, 'scanning', tx);
    });

    const workspacePath = await resolveAuthoritativeWorkspacePath(auditId, inspection);
    const scratchPath = path.resolve(config.uploads.workspacesDir, auditId, 'scratch');

    const timeoutMs = resolveScannerTimeoutMs(
      options?.timeoutMs !== undefined ? options.timeoutMs : config.scanners.defaultTimeoutMs
    );
    const networkAllowed = options?.networkAllowed ?? false;
    const allowStaleAdvisoryDb = Boolean(options?.allowStaleAdvisoryDb);

    const pendingExecutions: PendingExecutionRecord[] = [];
    const outcomes: ScannerOutcomeMetadata[] = [];
    const scannersRun: string[] = [];
    const scannersFailed: string[] = [];
    const scannersSkipped: string[] = [];
    const allFindings: NormalizedFinding[] = [];
    const errorSnippets: string[] = [];

    try {
      const applicableAdapters = scannerRegistry.getApplicable(inspection);

      for (const adapter of applicableAdapters) {
        const execId = crypto.randomUUID();
        const execStart = new Date().toISOString();

        await db.run(
          `INSERT INTO scan_executions (
            id, scan_id, scanner_id, category,
            execution_status, duration_ms, findings_count,
            network_used, error_message, created_at
          ) VALUES (?, ?, ?, ?, 'running', 0, 0, ?, null, ?)`,
          [execId, scanId, adapter.id, adapter.category, boolParam(false), execStart]
        );

        const evalRes = await this.runSingleAdapter(adapter, {
          auditId,
          scanId,
          workspacePath,
          scratchPath,
          inspection,
          timeoutMs,
          networkAllowed,
          allowStaleAdvisoryDb,
        });

        pendingExecutions.push({
          id: execId,
          scan_id: scanId,
          scanner_id: adapter.id,
          category: adapter.category,
          execution_status: evalRes.effectiveStatus,
          duration_ms: evalRes.durationMs,
          findings_count: evalRes.findings.length,
          network_used: evalRes.networkUsed,
          error_message: evalRes.persistedExecError,
          created_at: execStart,
        });

        outcomes.push(evalRes.outcome);
        if (evalRes.effectiveStatus === 'completed' && evalRes.outcome.executionCompleted) {
          scannersRun.push(adapter.id);
          allFindings.push(...evalRes.findings);
        } else if (evalRes.effectiveStatus === 'skipped') {
          scannersSkipped.push(adapter.id);
        } else {
          scannersFailed.push(adapter.id);
        }
        if (evalRes.sanitizedError) {
          errorSnippets.push(evalRes.sanitizedError);
        }
      }

      await this.commitScanCompletion({
        auditId,
        scanId,
        applicableScanners: applicableAdapters.map((a) => a.id),
        outcomes,
        allFindings,
        scannersRun,
        scannersFailed,
        scannersSkipped,
        errorSnippets,
        pendingExecutions,
      });

      return (await this.getScanById(scanId))!;
    } catch (err: unknown) {
      const rawErrMsg = err instanceof Error ? err.message : String(err);
      const sanitizedErrMsg = sanitizeHumanMessageLine(rawErrMsg) || 'Scan execution failed';
      const failTime = new Date().toISOString();

      await db.transaction(async (tx) => {
        await tx.run(
          `UPDATE audit_scans
           SET scan_status = 'failed',
               error_message = ?,
               completed_at = ?
           WHERE id = ? AND audit_id = ? AND scan_status = 'scanning'`,
          [sanitizedErrMsg, failTime, scanId, auditId]
        );

        await tx.run(
          `UPDATE scan_executions
           SET execution_status = 'failed',
               findings_count = 0,
               error_message = COALESCE(error_message, ?)
           WHERE scan_id = ? AND execution_status IN ('pending', 'running')`,
          [sanitizedErrMsg, scanId]
        );

        await updateAuditStatus(auditId, 'failed', tx);
      });

      throw new Error(sanitizedErrMsg);
    }
  }

  public async getScanById(scanId: string): Promise<AuditScan | null> {
    const db = getDatabaseAdapter();
    const row = await db.get<Record<string, unknown>>('SELECT * FROM audit_scans WHERE id = ?', [scanId]);
    if (!row) return null;
    return this.mapRowToAuditScan(row);
  }

  public async getLatestScanByAuditId(auditId: string, db: IDatabaseClient = getDatabaseAdapter()): Promise<AuditScan | null> {
    const row = await db.get<Record<string, unknown>>(
      'SELECT * FROM audit_scans WHERE audit_id = ? ORDER BY created_at DESC LIMIT 1',
      [auditId]
    );
    if (!row) return null;
    return this.mapRowToAuditScan(row);
  }

  public async getFindingsByScanId(scanId: string): Promise<NormalizedFinding[]> {
    const db = getDatabaseAdapter();
    const rows = await db.all<Record<string, unknown>>(
      'SELECT * FROM vulnerability_findings WHERE scan_id = ? ORDER BY line_number ASC',
      [scanId]
    );
    return rows.map((r) => this.mapRowToFinding(r));
  }

  public async getFindingsByAuditId(auditId: string, db: IDatabaseClient = getDatabaseAdapter()): Promise<NormalizedFinding[]> {
    const rows = await db.all<Record<string, unknown>>(
      'SELECT * FROM vulnerability_findings WHERE audit_id = ? ORDER BY line_number ASC',
      [auditId]
    );
    return rows.map((r) => this.mapRowToFinding(r));
  }

  public async getScanExecutions(scanId: string): Promise<ScanExecution[]> {
    const db = getDatabaseAdapter();
    const rows = await db.all<Record<string, unknown>>(
      'SELECT * FROM scan_executions WHERE scan_id = ? ORDER BY created_at ASC',
      [scanId]
    );
    return rows.map((r) => {
      const scannerId = r.scanner_id as string;
      const executionStatus = r.execution_status as ScanExecution['execution_status'];
      const findingsCount = Number(r.findings_count || 0);
      const decoded = decodeErrorWithMeta(r.error_message);
      const validatedOutcome = decoded.meta
        ? validateScannerOutcomeMetadata(decoded.meta, scannerId, executionStatus)
        : null;
      const metaCorrupt = decoded.metaInvalid || (decoded.meta !== null && !validatedOutcome);

      let effectiveOutcome: ScannerOutcomeMetadata | null = null;
      if (executionStatus === 'completed') {
        if (validatedOutcome) {
          const isPartial =
            validatedOutcome.coverageStatus !== 'complete' || validatedOutcome.limitations.length > 0;
          const covStatus: ScanCoverageStatus = isPartial ? 'partial_coverage' : 'complete';
          const covLimitations = isPartial
            ? uniqueLimitations([...validatedOutcome.limitations, 'partial_coverage'])
            : [];
          effectiveOutcome = {
            ...validatedOutcome,
            scannerId,
            executionCompleted: true,
            findingOutcome:
              findingsCount > 0 ? 'vulnerability_found' : isPartial ? 'unknown' : 'no_vulnerabilities_found',
            coverageStatus: covStatus,
            limitations: covLimitations,
          };
        } else if (metaCorrupt) {
          effectiveOutcome = {
            scannerId,
            executionCompleted: true,
            findingOutcome: findingsCount > 0 ? 'vulnerability_found' : 'unknown',
            coverageStatus: 'partial_coverage',
            coverageReason: 'partial_coverage',
            limitations: ['partial_coverage'],
            advisoryDb: null,
          };
        } else {
          effectiveOutcome = {
            scannerId,
            executionCompleted: true,
            findingOutcome: findingsCount > 0 ? 'vulnerability_found' : 'no_vulnerabilities_found',
            coverageStatus: 'complete',
            coverageReason: null,
            limitations: [],
            advisoryDb: null,
          };
        }
      } else if (executionStatus === 'skipped' || executionStatus === 'failed' || executionStatus === 'timed_out') {
        if (validatedOutcome) {
          const fallbackCovStatus: ScanCoverageStatus =
            executionStatus === 'skipped'
              ? mapReasonToCoverageStatus(inferSkipReasonFromMessage(decoded.message))
              : 'scanner_execution_failure';
          const clampedCovStatus: ScanCoverageStatus =
            validatedOutcome.coverageStatus === 'complete' || validatedOutcome.coverageStatus === 'partial_coverage'
              ? fallbackCovStatus
              : validatedOutcome.coverageStatus;
          const clampedLimitations = uniqueLimitations([
            ...validatedOutcome.limitations.filter((l) => l !== 'partial_coverage'),
            validatedOutcome.coverageReason ?? (clampedCovStatus === 'db_unavailable' ? 'db_unavailable' : (clampedCovStatus as ScanCoverageLimitation)),
          ]);
          effectiveOutcome = {
            ...validatedOutcome,
            scannerId,
            executionCompleted: false,
            findingOutcome: 'unknown',
            coverageStatus: clampedCovStatus,
            limitations: clampedLimitations.length > 0 ? clampedLimitations : ['scanner_execution_failure'],
          };
        } else {
          const inferredReason =
            executionStatus === 'skipped'
              ? inferSkipReasonFromMessage(decoded.message)
              : 'scanner_execution_failure';
          effectiveOutcome = {
            scannerId,
            executionCompleted: false,
            findingOutcome: 'unknown',
            coverageStatus: mapReasonToCoverageStatus(inferredReason),
            coverageReason: inferredReason,
            limitations: [inferredReason],
            advisoryDb: null,
          };
        }
      }

      return {
        id: r.id as string,
        scan_id: r.scan_id as string,
        scanner_id: scannerId,
        category: r.category as ScanExecution['category'],
        execution_status: executionStatus,
        duration_ms: Number(r.duration_ms || 0),
        findings_count: findingsCount,
        network_used: Boolean(r.network_used),
        error_message: decoded.message,
        outcome: effectiveOutcome,
        created_at: toIsoString(r.created_at),
      };
    });
  }

  private mapRowToAuditScan(row: Record<string, unknown>): AuditScan {
    const scanStatus = row.scan_status as AuditScan['scan_status'];
    const totalFindings = Number(row.total_findings || 0);
    const scannersRun = this.parseJsonArray<string>(row.scanners_run);
    const scannersFailed = this.parseJsonArray<string>(row.scanners_failed);
    const scannersSkipped = this.parseJsonArray<string>(row.scanners_skipped);
    const decoded = decodeErrorWithMeta(row.error_message);
    const validatedSummary = decoded.meta ? validateScanCoverageSummary(decoded.meta) : null;
    const metaCorrupt = decoded.metaInvalid || (decoded.meta !== null && !validatedSummary);
    // Preserve contradictions before reconstructing the public summary from row counters.
    const sameSet = (ids: string[]) => ids.length === scannersRun.length &&
      new Set(ids).size === ids.length && scannersRun.every(id => ids.includes(id));
    const expected = totalFindings > 0 ? 'vulnerability_found' : 'no_vulnerabilities_found';
    const detailsLost = decoded.meta && (!Array.isArray(decoded.meta.scanners) ||
      decoded.meta.scanners.length !== validatedSummary?.scanners.length);
    const inconsistent = scanStatus === 'completed' && validatedSummary?.coverageStatus === 'complete' &&
      (detailsLost || validatedSummary.findingOutcome !== expected || !sameSet(validatedSummary.completedScanners) ||
       !sameSet(validatedSummary.applicableScanners) || !!validatedSummary.failedScanners.length ||
       !!validatedSummary.skippedScanners.length ||
       (validatedSummary.scanners.length > 0 && (
         !sameSet(validatedSummary.scanners.map(item => item.scannerId)) ||
         !validatedSummary.scanners.some(item => item.findingOutcome === expected) ||
         validatedSummary.scanners.some(item => !item.executionCompleted || item.coverageStatus !== 'complete' ||
           item.findingOutcome === 'unknown' || (!totalFindings && item.findingOutcome === 'vulnerability_found') ||
           !!item.coverageReason || !!item.limitations.length || (item.advisoryDb && !item.advisoryDb.verified)))));

    let findingOutcome: ScanFindingOutcome = 'unknown';
    let coverageStatus: ScanCoverageStatus | undefined = undefined;
    let coverageSummary: ScanCoverageSummary | null = null;

    if (scanStatus === 'queued' || scanStatus === 'scanning') {
      // Active/pending scans must not carry failure or forged coverage status before completion
      findingOutcome = 'unknown';
      coverageStatus = undefined;
      coverageSummary = null;
    } else if (scanStatus === 'failed') {
      findingOutcome = 'unknown';
      const applicable = [...scannersRun, ...scannersFailed, ...scannersSkipped];
      const fallbackCov: ScanCoverageStatus =
        applicable.length === 0 && validatedSummary?.coverageStatus === 'unsupported_ecosystem'
          ? 'unsupported_ecosystem'
          : scannersSkipped.length > 0 && scannersFailed.length === 0 && scannersRun.length === 0
            ? 'scanner_unavailable'
            : 'scanner_execution_failure';

      if (validatedSummary) {
        const coercedCov: ScanCoverageStatus =
          validatedSummary.coverageStatus === 'complete' || validatedSummary.coverageStatus === 'partial_coverage'
            ? fallbackCov
            : validatedSummary.coverageStatus;
        const cleanedLimitations = uniqueLimitations([
          ...validatedSummary.limitations.filter((l) => l !== 'partial_coverage'),
          ...(coercedCov !== 'db_unavailable' &&
          validatedSummary.limitations.filter((l) => l !== 'partial_coverage').length === 0
            ? [coercedCov as ScanCoverageLimitation]
            : []),
        ]);
        coverageStatus = coercedCov;
        coverageSummary = {
          findingOutcome: 'unknown',
          coverageStatus: coercedCov,
          limitations: cleanedLimitations.length > 0 ? cleanedLimitations : ['scanner_execution_failure'],
          applicableScanners: applicable.length > 0 ? applicable : validatedSummary.applicableScanners,
          completedScanners: scannersRun,
          failedScanners: scannersFailed,
          skippedScanners: scannersSkipped,
          scanners: validatedSummary.scanners,
          partialCoverage: false,
        };
      } else {
        coverageStatus = fallbackCov;
        coverageSummary = {
          findingOutcome: 'unknown',
          coverageStatus: fallbackCov,
          limitations: [fallbackCov],
          applicableScanners: applicable,
          completedScanners: scannersRun,
          failedScanners: scannersFailed,
          skippedScanners: scannersSkipped,
          scanners: [],
          partialCoverage: false,
        };
      }
    } else if (scanStatus === 'completed') {
      const applicable = [...scannersRun, ...scannersFailed, ...scannersSkipped];
      if (applicable.length === 0) {
        findingOutcome = 'unknown';
        coverageStatus = 'unsupported_ecosystem';
        coverageSummary = {
          findingOutcome,
          coverageStatus,
          limitations: ['unsupported_ecosystem'],
          applicableScanners: [],
          completedScanners: [],
          failedScanners: [],
          skippedScanners: [],
          scanners: validatedSummary?.scanners ?? [],
          partialCoverage: false,
        };
      } else if (scannersRun.length === 0) {
        const fallbackCov: ScanCoverageStatus =
          scannersSkipped.length > 0 && scannersFailed.length === 0
            ? 'scanner_unavailable'
            : 'scanner_execution_failure';
        findingOutcome = 'unknown';
        coverageStatus = fallbackCov;
        coverageSummary = {
          findingOutcome,
          coverageStatus,
          limitations: [fallbackCov],
          applicableScanners: applicable,
          completedScanners: [],
          failedScanners: scannersFailed,
          skippedScanners: scannersSkipped,
          scanners: validatedSummary?.scanners ?? [],
          partialCoverage: false,
        };
      } else {
        const hasPartialFromRow = scannersFailed.length > 0 || scannersSkipped.length > 0;
        const hasPartialFromMeta = Boolean(
          validatedSummary &&
            (validatedSummary.partialCoverage ||
              validatedSummary.coverageStatus !== 'complete' ||
              validatedSummary.limitations.length > 0 ||
              validatedSummary.scanners.some((s) => Boolean(s.advisoryDb?.isStale)))
        );

        if (hasPartialFromRow || hasPartialFromMeta || inconsistent || metaCorrupt) {
          coverageStatus = 'partial_coverage';
          findingOutcome = totalFindings > 0 ? 'vulnerability_found' : 'unknown';
          const mergedLimitations = uniqueLimitations([
            ...(validatedSummary?.limitations ?? []),
            'partial_coverage',
          ]);
          coverageSummary = {
            findingOutcome,
            coverageStatus,
            limitations: mergedLimitations,
            applicableScanners: applicable,
            completedScanners: scannersRun,
            failedScanners: scannersFailed,
            skippedScanners: scannersSkipped,
            scanners: validatedSummary?.scanners ?? [],
            partialCoverage: true,
          };
        } else {
          findingOutcome = totalFindings > 0 ? 'vulnerability_found' : 'no_vulnerabilities_found';
          coverageStatus = 'complete';
          coverageSummary = {
            findingOutcome,
            coverageStatus,
            limitations: [],
            applicableScanners: applicable,
            completedScanners: scannersRun,
            failedScanners: [],
            skippedScanners: [],
            scanners: validatedSummary?.scanners ?? [],
            partialCoverage: false,
          };
        }
      }
    }

    return {
      id: row.id as string,
      audit_id: row.audit_id as string,
      scan_status: scanStatus,
      total_findings: totalFindings,
      critical_count: Number(row.critical_count || 0),
      high_count: Number(row.high_count || 0),
      medium_count: Number(row.medium_count || 0),
      low_count: Number(row.low_count || 0),
      info_count: Number(row.info_count || 0),
      scanners_run: scannersRun,
      scanners_failed: scannersFailed,
      scanners_skipped: scannersSkipped,
      isolation_type: (row.isolation_type as string) || 'windows_job_object',
      error_message: inconsistent
        ? [decoded.message, 'Inconsistent stored assessment. Coverage unconfirmed.'].filter(Boolean).join(' ')
        : decoded.message,
      finding_outcome: findingOutcome,
      ...(coverageStatus !== undefined ? { coverage_status: coverageStatus } : {}),
      coverage_summary: coverageSummary,
      started_at: toNullableIsoString(row.started_at),
      completed_at: toNullableIsoString(row.completed_at),
      created_at: toIsoString(row.created_at),
    };
  }

  private mapRowToFinding(r: Record<string, unknown>): NormalizedFinding {
    return {
      id: r.id as string,
      audit_id: r.audit_id as string,
      scan_id: r.scan_id as string,
      scanner_id: r.scanner_id as string,
      rule_id: r.rule_id as string,
      category: r.category as NormalizedFinding['category'],
      severity: r.severity as NormalizedFinding['severity'],
      title: r.title as string,
      description: r.description as string,
      file_path: (r.file_path as string) || null,
      line_number: r.line_number != null ? Number(r.line_number) : null,
      end_line_number: r.end_line_number != null ? Number(r.end_line_number) : null,
      cve_id: (r.cve_id as string) || null,
      cwe_ids: this.parseJsonArray<string>(r.cwe_ids),
      evidence: (r.evidence as string) || null,
      recommendation: r.recommendation as string,
      confidence: (r.confidence as NormalizedFinding['confidence']) || 'medium',
      fingerprint: r.fingerprint as string,
      correlated_findings: this.parseJsonArray(r.correlated_findings),
      created_at: toIsoString(r.created_at),
    };
  }

  private parseJsonArray<T>(val: unknown): T[] {
    if (typeof val === 'string') {
      try {
        return JSON.parse(val);
      } catch {
        return [];
      }
    }
    if (Array.isArray(val)) return val as T[];
    return [];
  }
}

// Global orchestrator singleton
export const scanOrchestrator = new ScanOrchestrator();
