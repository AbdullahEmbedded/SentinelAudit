// ============================================================
// SentinelAudit — Transactional Importer, Conflict Detector,
// Dry-Run Engine & Idempotent Migration Ledger
// ============================================================

import type { IDatabaseAdapter, IDatabaseClient } from '../adapter.js';
import { sanitizeMigrationErrorMessage } from '../postgres-migrations.js';
import { validateExportBundle } from './validator.js';
import { verifyMigration } from './verifier.js';
import {
  ELIGIBLE_TABLES,
  REQUIRED_SCHEMA_VERSION,
  type ConflictRecord,
  type DryRunReport,
  type EligibleTable,
  type ImportResult,
  type MigrationExportBundle,
} from './types.js';

const QUERY_CHUNK_SIZE = 200;
const MAX_PARAMS_PER_BATCH = 800;

export async function ensureMigrationLedger(target: IDatabaseAdapter): Promise<void> {
  await target.exec(`
    CREATE TABLE IF NOT EXISTS data_migration_batches (
      batch_id TEXT PRIMARY KEY NOT NULL,
      export_fingerprint TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('in_progress', 'completed', 'failed', 'rolled_back')),
      started_at TEXT NOT NULL,
      completed_at TEXT,
      imported_counts TEXT NOT NULL DEFAULT '{}',
      quarantined_counts TEXT NOT NULL DEFAULT '{}',
      rejected_counts TEXT NOT NULL DEFAULT '{}',
      failure_summary TEXT
    );
  `);
  await target.exec(
    'CREATE INDEX IF NOT EXISTS idx_data_migration_batches_fingerprint ON data_migration_batches(export_fingerprint);'
  );
  await target.exec(
    'CREATE INDEX IF NOT EXISTS idx_data_migration_batches_status ON data_migration_batches(status);'
  );
}

/**
 * Verifies the target database has schema_migrations at REQUIRED_SCHEMA_VERSION (6).
 */
export async function checkTargetSchemaVersion(target: IDatabaseClient): Promise<number> {
  let row: { max_version: number | string | null } | null;
  try {
    row = await target.get<{ max_version: number | string | null }>(
      'SELECT MAX(version) AS max_version FROM schema_migrations'
    );
  } catch (err) {
    throw new Error(
      `Target database is missing schema_migrations or is uninitialized (${sanitizeMigrationErrorMessage(err)}). Run database migrations before importing.`
    );
  }
  const version = Number(row?.max_version || 0);
  if (version !== REQUIRED_SCHEMA_VERSION) {
    throw new Error(
      `Target schema version mismatch: expected version ${REQUIRED_SCHEMA_VERSION}, found version ${version}.`
    );
  }
  return version;
}

function toDbBoolean(val: boolean, dialect: 'sqlite' | 'postgres'): boolean | number {
  return dialect === 'sqlite' ? (val ? 1 : 0) : Boolean(val);
}

function summarizeQuarantinedByTable(bundle: MigrationExportBundle): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const q of bundle.quarantined) {
    counts[q.table] = (counts[q.table] || 0) + 1;
  }
  return counts;
}

async function getLedgerStatus(
  target: IDatabaseClient,
  batchId: string,
  exportFingerprint: string
): Promise<'none' | 'completed' | 'in_progress' | 'failed' | 'rolled_back'> {
  try {
    const rows = await target.all<{ batch_id: string; status: string }>(
      'SELECT batch_id, status FROM data_migration_batches WHERE batch_id = ? OR export_fingerprint = ? ORDER BY started_at DESC',
      [batchId, exportFingerprint]
    );
    if (rows.length === 0) return 'none';
    if (rows.some((r) => r.status === 'completed')) return 'completed';
    if (rows.some((r) => r.status === 'in_progress')) return 'in_progress';
    const latest = rows[0].status;
    if (latest === 'failed' || latest === 'rolled_back') return latest;
    return 'none';
  } catch {
    // Ledger table does not exist yet on clean target during dry-run
    return 'none';
  }
}

async function detectConflicts(
  bundle: MigrationExportBundle,
  target: IDatabaseClient
): Promise<ConflictRecord[]> {
  const conflicts: ConflictRecord[] = [];

  for (const tbl of ELIGIBLE_TABLES) {
    const ids = bundle.records[tbl].map((r) => r.id);
    for (let i = 0; i < ids.length; i += QUERY_CHUNK_SIZE) {
      const chunk = ids.slice(i, i + QUERY_CHUNK_SIZE);
      const placeholders = chunk.map(() => '?').join(', ');
      const existing = await target.all<{ id: string }>(
        `SELECT id FROM ${tbl} WHERE id IN (${placeholders})`,
        chunk
      );
      for (const row of existing) {
        conflicts.push({
          table: tbl,
          conflictType: 'primary_key',
          id: row.id,
          detail: `Target ${tbl} already contains primary key ${row.id}.`,
        });
      }
    }
  }

  // Unique email conflict check (even if user IDs differ)
  const emails = bundle.records.users.map((u) => u.email.trim().toLowerCase());
  const sourceEmailToId = new Map(bundle.records.users.map((u) => [u.email.trim().toLowerCase(), u.id]));
  for (let i = 0; i < emails.length; i += QUERY_CHUNK_SIZE) {
    const chunk = emails.slice(i, i + QUERY_CHUNK_SIZE);
    const placeholders = chunk.map(() => '?').join(', ');
    const existingUsers = await target.all<{ id: string; email: string }>(
      `SELECT id, LOWER(email) AS email FROM users WHERE LOWER(email) IN (${placeholders})`,
      chunk
    );
    for (const row of existingUsers) {
      const sourceId = sourceEmailToId.get(row.email.toLowerCase()) ?? 'unknown';
      if (row.id !== sourceId) {
        conflicts.push({
          table: 'users',
          conflictType: 'unique_email',
          id: sourceId,
          detail: `Target users already contains an account for that email with different id (${row.id}).`,
        });
      }
    }
  }

  return conflicts;
}

/**
 * Simulates import on the target database without mutating any data or creating tables.
 */
export async function dryRunImport(
  bundle: MigrationExportBundle,
  target: IDatabaseAdapter
): Promise<DryRunReport> {
  const validation = validateExportBundle(bundle);
  const warnings = [...validation.warnings];

  let targetSchemaVersion: number | null = null;
  if (validation.valid) {
    try {
      targetSchemaVersion = await checkTargetSchemaVersion(target);
    } catch (err) {
      validation.errors.push(sanitizeMigrationErrorMessage(err));
    }
  }

  const isSchemaReady = validation.errors.length === 0 && targetSchemaVersion === REQUIRED_SCHEMA_VERSION;
  const ledgerStatus = isSchemaReady
    ? await getLedgerStatus(target, bundle.batchId, bundle.integrity.payloadSha256)
    : 'none';

  const conflicts = isSchemaReady ? await detectConflicts(bundle, target) : [];

  if (ledgerStatus === 'completed') {
    warnings.push('Export batch or fingerprint has already been completed on this target.');
  } else if (ledgerStatus === 'in_progress') {
    warnings.push('An interrupted in_progress batch exists for this export; recovery requires --resume.');
  }

  const canImport =
    validation.valid &&
    targetSchemaVersion === REQUIRED_SCHEMA_VERSION &&
    ledgerStatus !== 'completed' &&
    ledgerStatus !== 'in_progress' &&
    conflicts.length === 0;

  return {
    canImport,
    validation: {
      ...validation,
      valid: validation.valid && targetSchemaVersion === REQUIRED_SCHEMA_VERSION,
    },
    targetSchemaVersion,
    ledgerStatus,
    conflicts,
    plannedCounts: bundle.counts,
    quarantinedCount: bundle.quarantined.length,
    excludedCounts: bundle.excludedCounts,
    warnings,
  };
}

async function insertBatch<T>(
  tx: IDatabaseClient,
  table: EligibleTable,
  columns: readonly string[],
  rows: readonly T[],
  mapRow: (row: T) => unknown[],
  batchSize: number
): Promise<void> {
  if (rows.length === 0) return;
  const safeBatchSize = Math.max(1, Math.min(batchSize, Math.floor(MAX_PARAMS_PER_BATCH / columns.length)));
  const rowPlaceholder = `(${columns.map(() => '?').join(', ')})`;

  for (let i = 0; i < rows.length; i += safeBatchSize) {
    const chunk = rows.slice(i, i + safeBatchSize);
    const valuesSql = chunk.map(() => rowPlaceholder).join(', ');
    const params: unknown[] = [];
    for (const r of chunk) {
      params.push(...mapRow(r));
    }
    await tx.run(`INSERT INTO ${table} (${columns.join(', ')}) VALUES ${valuesSql}`, params);
  }
}

/**
 * Validates, checks conflicts and ledger idempotency, imports eligible records
 * inside a single atomic transaction in strict FK order, and verifies target state.
 */
export async function importExportBundle(
  bundle: MigrationExportBundle,
  target: IDatabaseAdapter,
  options?: { batchSize?: number; allowResume?: boolean }
): Promise<ImportResult> {
  const batchSize = Math.max(1, options?.batchSize ?? 100);
  const validation = validateExportBundle(bundle);
  if (!validation.valid) {
    throw new Error(`Export validation failed: ${validation.errors.join(' | ')}`);
  }

  await checkTargetSchemaVersion(target);
  await ensureMigrationLedger(target);

  const exportFingerprint = bundle.integrity.payloadSha256;
  const existingLedger = await target.all<{ batch_id: string; status: string }>(
    'SELECT batch_id, status FROM data_migration_batches WHERE batch_id = ? OR export_fingerprint = ? ORDER BY started_at DESC',
    [bundle.batchId, exportFingerprint]
  );

  if (existingLedger.some((r) => r.status === 'completed')) {
    throw new Error(
      `Duplicate import blocked: batch ${bundle.batchId} (or matching export fingerprint) is already marked completed.`
    );
  }

  const interrupted = existingLedger.filter((r) => r.status === 'in_progress');
  if (interrupted.length > 0 && !options?.allowResume) {
    throw new Error(
      `Interrupted import detected for batch ${interrupted[0].batch_id} (status=in_progress). Inspect target database and pass --resume to recover safely.`
    );
  }

  const now = new Date().toISOString();
  if (interrupted.length > 0 && options?.allowResume) {
    for (const row of interrupted) {
      await target.run(
        "UPDATE data_migration_batches SET status = 'rolled_back', completed_at = ?, failure_summary = ? WHERE batch_id = ?",
        [now, 'Superseded by resumed import run.', row.batch_id]
      );
    }
  }

  const conflicts = await detectConflicts(bundle, target);
  if (conflicts.length > 0) {
    const preview = conflicts.slice(0, 5).map((c) => `${c.table}:${c.id}(${c.conflictType})`).join(', ');
    throw new Error(
      `Target conflict check failed with ${conflicts.length} conflict(s): ${preview}. No records were modified.`
    );
  }

  // Record or reset ledger entry as in_progress BEFORE starting the data transaction
  const quarantinedJson = JSON.stringify(summarizeQuarantinedByTable(bundle));
  const excludedJson = JSON.stringify(bundle.excludedCounts);
  const existingSameBatch = await target.get<{ batch_id: string }>(
    'SELECT batch_id FROM data_migration_batches WHERE batch_id = ?',
    [bundle.batchId]
  );

  if (existingSameBatch) {
    await target.run(
      `UPDATE data_migration_batches
       SET export_fingerprint = ?, status = 'in_progress', started_at = ?, completed_at = NULL,
           imported_counts = '{}', quarantined_counts = ?, rejected_counts = ?, failure_summary = NULL
       WHERE batch_id = ?`,
      [exportFingerprint, now, quarantinedJson, excludedJson, bundle.batchId]
    );
  } else {
    await target.run(
      `INSERT INTO data_migration_batches
       (batch_id, export_fingerprint, status, started_at, completed_at, imported_counts, quarantined_counts, rejected_counts, failure_summary)
       VALUES (?, ?, 'in_progress', ?, NULL, '{}', ?, ?, NULL)`,
      [bundle.batchId, exportFingerprint, now, quarantinedJson, excludedJson]
    );
  }

  try {
    await target.transaction(async (tx) => {
      const dialect = target.type;

      // 1. users
      await insertBatch(
        tx,
        'users',
        ['id', 'email', 'password_hash', 'role', 'created_at', 'updated_at'],
        bundle.records.users,
        (u) => [u.id, u.email.trim().toLowerCase(), u.password_hash, u.role, u.created_at, u.updated_at],
        batchSize
      );

      // 2. audits
      await insertBatch(
        tx,
        'audits',
        [
          'id',
          'user_id',
          'project_name',
          'input_mode',
          'target_url',
          'original_filename',
          'stored_filename',
          'uploaded_file_size',
          'authorization_confirmed',
          'scope_description',
          'status',
          'created_at',
          'updated_at',
        ],
        bundle.records.audits,
        (a) => [
          a.id,
          a.user_id,
          a.project_name,
          a.input_mode,
          a.target_url,
          a.original_filename,
          a.stored_filename,
          a.uploaded_file_size,
          toDbBoolean(a.authorization_confirmed, dialect),
          a.scope_description,
          a.status,
          a.created_at,
          a.updated_at,
        ],
        batchSize
      );

      // 3. audit_inspections
      await insertBatch(
        tx,
        'audit_inspections',
        [
          'id',
          'audit_id',
          'authoritative_attempt_id',
          'active_run_id',
          'inspection_status',
          'project_root_count',
          'total_files',
          'total_directories',
          'total_uncompressed_bytes',
          'total_extracted_bytes',
          'detected_languages',
          'detected_frameworks',
          'detected_components',
          'detected_technologies',
          'dependency_manifests',
          'lockfiles',
          'configuration_files',
          'api_specifications',
          'skipped_entries',
          'error_code',
          'error_message',
          'started_at',
          'completed_at',
          'created_at',
        ],
        bundle.records.audit_inspections,
        (i) => [
          i.id,
          i.audit_id,
          null,
          null,
          i.inspection_status,
          i.project_root_count,
          i.total_files,
          i.total_directories,
          i.total_uncompressed_bytes,
          i.total_extracted_bytes,
          i.detected_languages,
          i.detected_frameworks,
          i.detected_components,
          i.detected_technologies,
          i.dependency_manifests,
          i.lockfiles,
          i.configuration_files,
          i.api_specifications,
          i.skipped_entries,
          i.error_code,
          i.error_message,
          i.started_at,
          i.completed_at,
          i.created_at,
        ],
        batchSize
      );

      // 4. audit_scans
      await insertBatch(
        tx,
        'audit_scans',
        [
          'id',
          'audit_id',
          'scan_status',
          'total_findings',
          'critical_count',
          'high_count',
          'medium_count',
          'low_count',
          'info_count',
          'scanners_run',
          'scanners_failed',
          'scanners_skipped',
          'isolation_type',
          'error_message',
          'started_at',
          'completed_at',
          'created_at',
        ],
        bundle.records.audit_scans,
        (s) => [
          s.id,
          s.audit_id,
          s.scan_status,
          s.total_findings,
          s.critical_count,
          s.high_count,
          s.medium_count,
          s.low_count,
          s.info_count,
          s.scanners_run,
          s.scanners_failed,
          s.scanners_skipped,
          s.isolation_type,
          s.error_message,
          s.started_at,
          s.completed_at,
          s.created_at,
        ],
        batchSize
      );

      // 5. scan_executions
      await insertBatch(
        tx,
        'scan_executions',
        [
          'id',
          'scan_id',
          'scanner_id',
          'category',
          'execution_status',
          'duration_ms',
          'findings_count',
          'network_used',
          'error_message',
          'created_at',
        ],
        bundle.records.scan_executions,
        (e) => [
          e.id,
          e.scan_id,
          e.scanner_id,
          e.category,
          e.execution_status,
          e.duration_ms,
          e.findings_count,
          toDbBoolean(e.network_used, dialect),
          e.error_message,
          e.created_at,
        ],
        batchSize
      );

      // 6. vulnerability_findings
      await insertBatch(
        tx,
        'vulnerability_findings',
        [
          'id',
          'audit_id',
          'scan_id',
          'scanner_id',
          'rule_id',
          'category',
          'severity',
          'title',
          'description',
          'file_path',
          'line_number',
          'end_line_number',
          'cve_id',
          'cwe_ids',
          'evidence',
          'recommendation',
          'confidence',
          'fingerprint',
          'correlated_findings',
          'created_at',
        ],
        bundle.records.vulnerability_findings,
        (f) => [
          f.id,
          f.audit_id,
          f.scan_id,
          f.scanner_id,
          f.rule_id,
          f.category,
          f.severity,
          f.title,
          f.description,
          f.file_path,
          f.line_number,
          f.end_line_number,
          f.cve_id,
          f.cwe_ids,
          f.evidence,
          f.recommendation,
          f.confidence,
          f.fingerprint,
          f.correlated_findings,
          f.created_at,
        ],
        batchSize
      );

      // 7. reports
      await insertBatch(
        tx,
        'reports',
        ['id', 'audit_id', 'user_id', 'format', 'stored_key', 'size_bytes', 'created_at'],
        bundle.records.reports,
        (r) => [r.id, r.audit_id, r.user_id, r.format, r.stored_key, r.size_bytes, r.created_at],
        batchSize
      );

      // 8. security_audit_events
      await insertBatch(
        tx,
        'security_audit_events',
        ['id', 'event_type', 'user_id', 'ip_address', 'resource_id', 'details', 'created_at'],
        bundle.records.security_audit_events,
        (ev) => [ev.id, ev.event_type, ev.user_id, ev.ip_address, ev.resource_id, ev.details, ev.created_at],
        batchSize
      );
    });

    const verification = await verifyMigration(bundle, target);
    if (!verification.passed) {
      throw new Error(`Post-import verification failed: ${verification.mismatches.join('; ')}`);
    }

    const completedAt = new Date().toISOString();
    await target.run(
      `UPDATE data_migration_batches
       SET status = 'completed', completed_at = ?, imported_counts = ?, failure_summary = NULL
       WHERE batch_id = ?`,
      [completedAt, JSON.stringify(bundle.counts), bundle.batchId]
    );

    return {
      batchId: bundle.batchId,
      exportFingerprint,
      status: 'completed',
      importedCounts: bundle.counts,
      quarantinedCount: bundle.quarantined.length,
      excludedCounts: bundle.excludedCounts,
      verification,
    };
  } catch (err) {
    const sanitized = sanitizeMigrationErrorMessage(err);
    try {
      await target.run(
        `UPDATE data_migration_batches
         SET status = 'failed', completed_at = ?, failure_summary = ?
         WHERE batch_id = ?`,
        [new Date().toISOString(), sanitized, bundle.batchId]
      );
    } catch {
      // Ignore secondary ledger update failure; primary error is still thrown
    }
    throw new Error(`Data migration import failed: ${sanitized}`);
  }
}
