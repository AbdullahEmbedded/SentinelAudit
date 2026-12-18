// ============================================================
// SentinelAudit — SQLite-to-PostgreSQL Data Migration Types
// Defines data classification policy, export bundle format,
// canonical fingerprinting, and sanitized report contracts.
// ============================================================

import crypto from 'node:crypto';

export const REQUIRED_SCHEMA_VERSION = 9;
export const EXPORT_FORMAT_VERSION = 1;
export const LOCAL_DEV_USER_ID = '00000000-0000-0000-0000-000000000001';

/** Target scrypt format from apps/api/src/auth/crypto.ts: scrypt$<16-byte hex salt>$<64-byte hex key> */
export const SCRYPT_HASH_REGEX = /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}$/;

/** Eligible tables in strict foreign-key insertion order. */
export const ELIGIBLE_TABLES = [
  'users',
  'audits',
  'audit_inspections',
  'audit_scans',
  'scan_executions',
  'vulnerability_findings',
  'reports',
  'security_audit_events',
] as const;

export type EligibleTable = (typeof ELIGIBLE_TABLES)[number];

/** Tables excluded by security/operational policy (never migrated into production). */
export const EXCLUDED_TABLES = [
  'sessions',
  'scan_jobs',
  'inspection_attempts',
  'auth_rate_limits',
  'auth_secrets',
  'auth_bootstrap_state',
  'schema_migrations',
] as const;

export type ExcludedTable = (typeof EXCLUDED_TABLES)[number];

export type DataClassificationCategory =
  | 'safe_to_migrate'
  | 'migrate_after_ownership_validation'
  | 'sensitive_special_handling'
  | 'do_not_migrate'
  | 'unresolved_manual_review';

export interface DataClassificationEntry {
  resource: string;
  category: DataClassificationCategory;
  reason: string;
}

export const DATA_CLASSIFICATIONS: readonly DataClassificationEntry[] = [
  {
    resource: 'users',
    category: 'sensitive_special_handling',
    reason:
      'Contains scrypt password hashes. Migrate only real accounts whose hash matches scrypt$<32hex>$<128hex>; exclude the non-loginable local-dev seed account and quarantine invalid hashes without logging secrets.',
  },
  {
    resource: 'audits',
    category: 'migrate_after_ownership_validation',
    reason:
      'Multi-tenant root resource. Requires non-null user_id referencing an eligible migrated user. Machine-specific stored_filename paths are cleared rather than migrated as server storage paths.',
  },
  {
    resource: 'audit_inspections',
    category: 'migrate_after_ownership_validation',
    reason: 'Child of audits. Migrate only if parent audit is eligible and migrated.',
  },
  {
    resource: 'audit_scans',
    category: 'migrate_after_ownership_validation',
    reason: 'Child of audits. Migrate only if parent audit is eligible and migrated.',
  },
  {
    resource: 'scan_executions',
    category: 'migrate_after_ownership_validation',
    reason: 'Child of audit_scans. Migrate only if parent scan and audit are eligible.',
  },
  {
    resource: 'vulnerability_findings',
    category: 'migrate_after_ownership_validation',
    reason:
      'Child of both audits and audit_scans. Migrate only if parent audit and scan exist and scan.audit_id matches finding.audit_id.',
  },
  {
    resource: 'reports',
    category: 'migrate_after_ownership_validation',
    reason:
      'Report metadata referencing audits, users, and storage keys. Migrate only if audit exists, user_id matches parent audit user_id, and stored_key is a safe relative storage key (not a local filesystem path).',
  },
  {
    resource: 'security_audit_events',
    category: 'migrate_after_ownership_validation',
    reason:
      'Compliance audit trail. Migrate system events (user_id IS NULL) and events whose user_id maps to an eligible migrated user; quarantine events pointing to excluded/missing users.',
  },
  {
    resource: 'sessions',
    category: 'do_not_migrate',
    reason:
      'Active session token digests must be revoked on platform cutover; users authenticate fresh on the target environment.',
  },
  {
    resource: 'scan_jobs',
    category: 'do_not_migrate',
    reason:
      'Ephemeral/local_windows background queue state with worker IDs and stale lock timestamps; must not be replayed as active cloud jobs.',
  },
  {
    resource: 'inspection_attempts',
    category: 'do_not_migrate',
    reason:
      'Host-local execution attempt records with worker lease IDs and host-local attempt workspace directories; must not be exported or imported into destination databases.',
  },
  {
    resource: 'auth_rate_limits',
    category: 'do_not_migrate',
    reason:
      'Ephemeral HMAC buckets keyed to local deployment HMAC secrets and local loopback IPs; invalidated in target environment.',
  },
  {
    resource: 'auth_secrets',
    category: 'do_not_migrate',
    reason:
      'Deployment-specific cryptographic key material (rate-limit HMAC key); target deployment must generate or configure its own secret.',
  },
  {
    resource: 'auth_bootstrap_state',
    category: 'do_not_migrate',
    reason:
      'Target environment bootstrap latch belongs exclusively to the target PostgreSQL deployment.',
  },
  {
    resource: 'schema_migrations',
    category: 'do_not_migrate',
    reason:
      'Schema version history is managed independently by the target PostgreSQL migration runner (Batch B2).',
  },
  {
    resource: 'uploaded_archives_and_workspaces',
    category: 'do_not_migrate',
    reason:
      'Local filesystem quarantine/upload/workspace files are machine-specific and outside Batch B3 object storage migration scope.',
  },
  {
    resource: 'quarantined_orphan_or_ambiguous_records',
    category: 'unresolved_manual_review',
    reason:
      'Records with NULL/local-dev ownership, broken parent FKs, mismatched tenant IDs, invalid password hash formats, or machine-specific report paths are quarantined for manual review and never auto-assigned.',
  },
];

export interface ExportedUser {
  id: string;
  email: string;
  password_hash: string;
  role: 'admin' | 'auditor' | 'viewer';
  created_at: string;
  updated_at: string;
}

export interface ExportedAudit {
  id: string;
  user_id: string;
  project_name: string;
  input_mode: 'source_code' | 'url_only' | 'source_and_url';
  target_url: string | null;
  original_filename: string | null;
  stored_filename: string | null;
  uploaded_file_size: number | null;
  authorization_confirmed: boolean;
  scope_description: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface ExportedAuditInspection {
  id: string;
  audit_id: string;
  inspection_status: string;
  project_root_count: number;
  total_files: number;
  total_directories: number;
  total_uncompressed_bytes: number;
  total_extracted_bytes: number;
  detected_languages: string;
  detected_frameworks: string;
  detected_components: string;
  detected_technologies: string;
  dependency_manifests: string;
  lockfiles: string;
  configuration_files: string;
  api_specifications: string;
  skipped_entries: string;
  error_code: string | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface ExportedAuditScan {
  id: string;
  audit_id: string;
  scan_status: string;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  scanners_run: string;
  scanners_failed: string;
  scanners_skipped: string;
  isolation_type: string;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface ExportedScanExecution {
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

export interface ExportedVulnerabilityFinding {
  id: string;
  audit_id: string;
  scan_id: string;
  scanner_id: string;
  rule_id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  file_path: string | null;
  line_number: number | null;
  end_line_number: number | null;
  cve_id: string | null;
  cwe_ids: string;
  evidence: string | null;
  recommendation: string;
  confidence: string;
  fingerprint: string;
  correlated_findings: string;
  created_at: string;
}

export interface ExportedReport {
  id: string;
  audit_id: string;
  user_id: string;
  format: 'json' | 'markdown' | 'pdf';
  stored_key: string;
  size_bytes: number;
  created_at: string;
}

export interface ExportedSecurityAuditEvent {
  id: string;
  event_type: string;
  user_id: string | null;
  ip_address: string | null;
  resource_id: string | null;
  details: string | null;
  created_at: string;
}

export interface ExportRecords {
  users: ExportedUser[];
  audits: ExportedAudit[];
  audit_inspections: ExportedAuditInspection[];
  audit_scans: ExportedAuditScan[];
  scan_executions: ExportedScanExecution[];
  vulnerability_findings: ExportedVulnerabilityFinding[];
  reports: ExportedReport[];
  security_audit_events: ExportedSecurityAuditEvent[];
}

export interface QuarantinedRecord {
  table: EligibleTable;
  id: string;
  reason: string;
  parentId?: string | null;
}

export interface ExcludedCounts {
  local_dev_users: number;
  sessions: number;
  scan_jobs: number;
  auth_rate_limits: number;
  auth_secrets: number;
  auth_bootstrap_state: number;
}

export interface MigrationExportPayload {
  formatVersion: number;
  batchId: string;
  exportedAt: string;
  source: {
    engine: 'sqlite';
    schemaVersion: number;
    appliedVersions: number[];
    sourceFingerprint: string;
  };
  records: ExportRecords;
  counts: Record<EligibleTable, number>;
  quarantined: QuarantinedRecord[];
  excludedCounts: ExcludedCounts;
  warnings: string[];
}

export interface MigrationExportBundle extends MigrationExportPayload {
  integrity: {
    payloadSha256: string;
  };
}

export interface InspectReport {
  schemaVersion: number;
  appliedVersions: number[];
  tableCounts: Record<string, number>;
  anomalies: {
    localDevUsers: number;
    invalidPasswordHashUsers: number;
    nullOwnerAudits: number;
    localDevOwnerAudits: number;
    orphanAudits: number;
    orphanInspections: number;
    orphanScans: number;
    orphanExecutions: number;
    orphanOrMismatchedFindings: number;
    orphanOrMismatchedReports: number;
    machinePathAudits: number;
    machinePathReports: number;
    orphanSecurityEvents: number;
  };
  classifications: readonly DataClassificationEntry[];
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  summary: {
    formatVersion: number | null;
    schemaVersion: number | null;
    batchId: string | null;
    payloadSha256: string | null;
    eligibleCounts: Record<EligibleTable, number>;
    quarantinedCount: number;
    excludedCounts: ExcludedCounts;
  };
}

export interface ConflictRecord {
  table: EligibleTable;
  conflictType: 'primary_key' | 'unique_email';
  id: string;
  detail: string;
}

export interface DryRunReport {
  canImport: boolean;
  validation: ValidationResult;
  targetSchemaVersion: number | null;
  ledgerStatus: 'none' | 'completed' | 'in_progress' | 'failed' | 'rolled_back';
  conflicts: ConflictRecord[];
  plannedCounts: Record<EligibleTable, number>;
  quarantinedCount: number;
  excludedCounts: ExcludedCounts;
  warnings: string[];
}

export interface ImportResult {
  batchId: string;
  exportFingerprint: string;
  status: 'completed';
  importedCounts: Record<EligibleTable, number>;
  quarantinedCount: number;
  excludedCounts: ExcludedCounts;
  verification: VerificationReport;
}

export interface VerificationCheck {
  name: string;
  passed: boolean;
  detail: string;
}

export interface VerificationReport {
  passed: boolean;
  batchId: string;
  exportFingerprint: string;
  tableCounts: Record<EligibleTable, { sourceEligible: number; targetPresent: number }>;
  checks: VerificationCheck[];
  mismatches: string[];
  quarantinedCount: number;
  excludedCounts: ExcludedCounts;
}

/**
 * Detects machine-specific filesystem paths (Windows drive letters, leading slashes, or `..` traversal).
 * Relative object-storage keys such as `reports/<uuid>.json` or random filenames return false.
 */
export function isMachineSpecificPath(value: string | null | undefined): boolean {
  if (!value) return false;
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (/^[A-Za-z]:[\\/]/.test(trimmed)) return true;
  if (/^[A-Za-z]:/.test(trimmed)) return true;
  if (trimmed.startsWith('/') || trimmed.startsWith('\\')) return true;
  if (trimmed.includes('\\')) return true;
  if (trimmed.split('/').some((seg) => seg === '..')) return true;
  return false;
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      const v = obj[key];
      if (v !== undefined) {
        sorted[key] = canonicalizeValue(v);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a deterministic SHA-256 checksum over the canonicalized export payload.
 */
export function computeExportFingerprint(payload: MigrationExportPayload): string {
  const canonicalJson = JSON.stringify(canonicalizeValue(payload));
  return crypto.createHash('sha256').update(canonicalJson, 'utf8').digest('hex');
}
