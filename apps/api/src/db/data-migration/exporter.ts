// ============================================================
// SentinelAudit — Read-Only SQLite Inspector & Exporter
// Opens source SQLite in readOnly mode inside a consistent
// transaction snapshot. Never mutates or deletes source data.
// ============================================================

import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  DATA_CLASSIFICATIONS,
  ELIGIBLE_TABLES,
  EXCLUDED_TABLES,
  EXPORT_FORMAT_VERSION,
  LOCAL_DEV_USER_ID,
  REQUIRED_SCHEMA_VERSION,
  SCRYPT_HASH_REGEX,
  computeExportFingerprint,
  isMachineSpecificPath,
  type EligibleTable,
  type ExcludedCounts,
  type ExportRecords,
  type ExportedAudit,
  type ExportedAuditInspection,
  type ExportedAuditScan,
  type ExportedReport,
  type ExportedScanExecution,
  type ExportedSecurityAuditEvent,
  type ExportedUser,
  type ExportedVulnerabilityFinding,
  type InspectReport,
  type MigrationExportBundle,
  type MigrationExportPayload,
  type QuarantinedRecord,
} from './types.js';

function openReadOnlySqlite(sourcePath: string): DatabaseSync {
  const resolved = path.resolve(sourcePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Source SQLite database does not exist: ${resolved}`);
  }
  return new DatabaseSync(resolved, { readOnly: true });
}

function getTableSet(db: DatabaseSync): Set<string> {
  const rows = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
    .all() as Array<{ name: string }>;
  return new Set(rows.map((r) => r.name));
}

function countTableIfExists(db: DatabaseSync, tables: Set<string>, table: string): number {
  if (!tables.has(table)) return 0;
  const row = db.prepare(`SELECT COUNT(*) AS count FROM "${table}"`).get() as { count: number | string } | undefined;
  return Number(row?.count || 0);
}

function getSchemaVersions(db: DatabaseSync, tables: Set<string>): { schemaVersion: number; appliedVersions: number[] } {
  if (!tables.has('schema_migrations')) {
    throw new Error('Source database has no schema_migrations table; cannot determine schema version.');
  }
  const rows = db
    .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
    .all() as Array<{ version: number }>;
  const appliedVersions = rows.map((r) => Number(r.version));
  const schemaVersion = appliedVersions.length > 0 ? Math.max(...appliedVersions) : 0;
  return { schemaVersion, appliedVersions };
}

function computeSourceFingerprint(sourcePath: string, appliedVersions: number[], tableCounts: Record<string, number>): string {
  const canonical = JSON.stringify({
    basename: path.basename(path.resolve(sourcePath)),
    appliedVersions,
    tableCounts,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function filterSourceRecords(db: DatabaseSync, tables: Set<string>): {
  records: ExportRecords;
  quarantined: QuarantinedRecord[];
  excludedCounts: ExcludedCounts;
  warnings: string[];
  anomalies: InspectReport['anomalies'];
} {
  const quarantined: QuarantinedRecord[] = [];
  const warnings: string[] = [];

  const excludedCounts: ExcludedCounts = {
    local_dev_users: 0,
    sessions: countTableIfExists(db, tables, 'sessions'),
    scan_jobs: countTableIfExists(db, tables, 'scan_jobs'),
    auth_rate_limits: countTableIfExists(db, tables, 'auth_rate_limits'),
    auth_secrets: countTableIfExists(db, tables, 'auth_secrets'),
    auth_bootstrap_state: countTableIfExists(db, tables, 'auth_bootstrap_state'),
  };

  const anomalies: InspectReport['anomalies'] = {
    localDevUsers: 0,
    invalidPasswordHashUsers: 0,
    nullOwnerAudits: 0,
    localDevOwnerAudits: 0,
    orphanAudits: 0,
    orphanInspections: 0,
    orphanScans: 0,
    orphanExecutions: 0,
    orphanOrMismatchedFindings: 0,
    orphanOrMismatchedReports: 0,
    machinePathAudits: 0,
    machinePathReports: 0,
    orphanSecurityEvents: 0,
  };

  // 1. Users: exclude non-loginable local-dev account; quarantine invalid password hashes
  const rawUsers = tables.has('users')
    ? (db.prepare('SELECT id, email, password_hash, role, created_at, updated_at FROM users ORDER BY created_at ASC, id ASC').all() as Array<{
        id: string;
        email: string;
        password_hash: string;
        role: string;
        created_at: string;
        updated_at: string;
      }>)
    : [];

  const users: ExportedUser[] = [];
  const eligibleUserIds = new Set<string>();

  for (const row of rawUsers) {
    if (row.id === LOCAL_DEV_USER_ID) {
      excludedCounts.local_dev_users++;
      anomalies.localDevUsers++;
      continue;
    }
    if (typeof row.password_hash !== 'string' || !SCRYPT_HASH_REGEX.test(row.password_hash)) {
      anomalies.invalidPasswordHashUsers++;
      quarantined.push({
        table: 'users',
        id: row.id,
        reason: 'Incompatible or disabled password_hash format.',
      });
      continue;
    }
    if (row.role !== 'admin' && row.role !== 'auditor' && row.role !== 'viewer') {
      quarantined.push({
        table: 'users',
        id: row.id,
        reason: 'Unsupported user role.',
      });
      continue;
    }
    const normalizedEmail = String(row.email || '').trim().toLowerCase();
    eligibleUserIds.add(row.id);
    users.push({
      id: row.id,
      email: normalizedEmail,
      password_hash: row.password_hash,
      role: row.role,
      created_at: row.created_at,
      updated_at: row.updated_at,
    });
  }

  // 2. Audits: require non-null user_id belonging to an eligible user
  const rawAudits = tables.has('audits')
    ? (db
        .prepare(
          `SELECT id, user_id, project_name, input_mode, target_url, original_filename, stored_filename,
                  uploaded_file_size, authorization_confirmed, scope_description, status, created_at, updated_at
           FROM audits ORDER BY created_at ASC, id ASC`
        )
        .all() as Array<Record<string, unknown>>)
    : [];

  const audits: ExportedAudit[] = [];
  const auditOwnerMap = new Map<string, string>();

  for (const row of rawAudits) {
    const id = String(row.id);
    const userId = row.user_id === null || row.user_id === undefined ? null : String(row.user_id);

    if (userId === null) {
      anomalies.nullOwnerAudits++;
      quarantined.push({
        table: 'audits',
        id,
        reason: 'Missing user_id (NULL ownership cannot be auto-assigned).',
      });
      continue;
    }
    if (userId === LOCAL_DEV_USER_ID) {
      anomalies.localDevOwnerAudits++;
      quarantined.push({
        table: 'audits',
        id,
        parentId: userId,
        reason: 'Owned by excluded local-dev seed account.',
      });
      continue;
    }
    if (!eligibleUserIds.has(userId)) {
      anomalies.orphanAudits++;
      quarantined.push({
        table: 'audits',
        id,
        parentId: userId,
        reason: 'References missing or quarantined user.',
      });
      continue;
    }

    let storedFilename = row.stored_filename === null || row.stored_filename === undefined ? null : String(row.stored_filename);
    if (storedFilename && isMachineSpecificPath(storedFilename)) {
      anomalies.machinePathAudits++;
      warnings.push(`Cleared machine-specific stored_filename on audit ${id}.`);
      storedFilename = null;
    }

    auditOwnerMap.set(id, userId);
    audits.push({
      id,
      user_id: userId,
      project_name: String(row.project_name),
      input_mode: row.input_mode as ExportedAudit['input_mode'],
      target_url: row.target_url === null || row.target_url === undefined ? null : String(row.target_url),
      original_filename: row.original_filename === null || row.original_filename === undefined ? null : String(row.original_filename),
      stored_filename: storedFilename,
      uploaded_file_size: row.uploaded_file_size === null || row.uploaded_file_size === undefined ? null : Number(row.uploaded_file_size),
      authorization_confirmed: Boolean(Number(row.authorization_confirmed)),
      scope_description: String(row.scope_description ?? ''),
      status: String(row.status),
      created_at: String(row.created_at),
      updated_at: String(row.updated_at),
    });
  }

  // 3. Audit inspections: require eligible audit
  const rawInspections = tables.has('audit_inspections')
    ? (db.prepare('SELECT * FROM audit_inspections ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const audit_inspections: ExportedAuditInspection[] = [];

  for (const row of rawInspections) {
    const id = String(row.id);
    const auditId = String(row.audit_id);
    if (!auditOwnerMap.has(auditId)) {
      anomalies.orphanInspections++;
      quarantined.push({
        table: 'audit_inspections',
        id,
        parentId: auditId,
        reason: 'Parent audit was quarantined or does not exist.',
      });
      continue;
    }
    audit_inspections.push({
      id,
      audit_id: auditId,
      inspection_status: String(row.inspection_status),
      project_root_count: Number(row.project_root_count ?? 0),
      total_files: Number(row.total_files ?? 0),
      total_directories: Number(row.total_directories ?? 0),
      total_uncompressed_bytes: Number(row.total_uncompressed_bytes ?? 0),
      total_extracted_bytes: Number(row.total_extracted_bytes ?? 0),
      detected_languages: String(row.detected_languages ?? '[]'),
      detected_frameworks: String(row.detected_frameworks ?? '[]'),
      detected_components: String(row.detected_components ?? '[]'),
      detected_technologies: String(row.detected_technologies ?? '[]'),
      dependency_manifests: String(row.dependency_manifests ?? '[]'),
      lockfiles: String(row.lockfiles ?? '[]'),
      configuration_files: String(row.configuration_files ?? '[]'),
      api_specifications: String(row.api_specifications ?? '[]'),
      skipped_entries: String(row.skipped_entries ?? '[]'),
      error_code: row.error_code == null ? null : String(row.error_code),
      error_message: row.error_message == null ? null : String(row.error_message),
      started_at: row.started_at == null ? null : String(row.started_at),
      completed_at: row.completed_at == null ? null : String(row.completed_at),
      created_at: String(row.created_at),
    });
  }

  // 4. Audit scans: require eligible audit
  const rawScans = tables.has('audit_scans')
    ? (db.prepare('SELECT * FROM audit_scans ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const audit_scans: ExportedAuditScan[] = [];
  const scanAuditMap = new Map<string, string>();

  for (const row of rawScans) {
    const id = String(row.id);
    const auditId = String(row.audit_id);
    if (!auditOwnerMap.has(auditId)) {
      anomalies.orphanScans++;
      quarantined.push({
        table: 'audit_scans',
        id,
        parentId: auditId,
        reason: 'Parent audit was quarantined or does not exist.',
      });
      continue;
    }
    scanAuditMap.set(id, auditId);
    audit_scans.push({
      id,
      audit_id: auditId,
      scan_status: String(row.scan_status),
      total_findings: Number(row.total_findings ?? 0),
      critical_count: Number(row.critical_count ?? 0),
      high_count: Number(row.high_count ?? 0),
      medium_count: Number(row.medium_count ?? 0),
      low_count: Number(row.low_count ?? 0),
      info_count: Number(row.info_count ?? 0),
      scanners_run: String(row.scanners_run ?? '[]'),
      scanners_failed: String(row.scanners_failed ?? '[]'),
      scanners_skipped: String(row.scanners_skipped ?? '[]'),
      isolation_type: String(row.isolation_type ?? 'windows_job_object'),
      error_message: row.error_message == null ? null : String(row.error_message),
      started_at: row.started_at == null ? null : String(row.started_at),
      completed_at: row.completed_at == null ? null : String(row.completed_at),
      created_at: String(row.created_at),
    });
  }

  // 5. Scan executions: require eligible scan
  const rawExecutions = tables.has('scan_executions')
    ? (db.prepare('SELECT * FROM scan_executions ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const scan_executions: ExportedScanExecution[] = [];

  for (const row of rawExecutions) {
    const id = String(row.id);
    const scanId = String(row.scan_id);
    if (!scanAuditMap.has(scanId)) {
      anomalies.orphanExecutions++;
      quarantined.push({
        table: 'scan_executions',
        id,
        parentId: scanId,
        reason: 'Parent audit_scan was quarantined or does not exist.',
      });
      continue;
    }
    scan_executions.push({
      id,
      scan_id: scanId,
      scanner_id: String(row.scanner_id),
      category: String(row.category),
      execution_status: String(row.execution_status),
      duration_ms: Number(row.duration_ms ?? 0),
      findings_count: Number(row.findings_count ?? 0),
      network_used: Boolean(Number(row.network_used)),
      error_message: row.error_message == null ? null : String(row.error_message),
      created_at: String(row.created_at),
    });
  }

  // 6. Vulnerability findings: require eligible audit, eligible scan, and matching scan.audit_id
  const rawFindings = tables.has('vulnerability_findings')
    ? (db.prepare('SELECT * FROM vulnerability_findings ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const vulnerability_findings: ExportedVulnerabilityFinding[] = [];

  for (const row of rawFindings) {
    const id = String(row.id);
    const auditId = String(row.audit_id);
    const scanId = String(row.scan_id);
    const scanParentAudit = scanAuditMap.get(scanId);

    if (!auditOwnerMap.has(auditId) || !scanParentAudit || scanParentAudit !== auditId) {
      anomalies.orphanOrMismatchedFindings++;
      quarantined.push({
        table: 'vulnerability_findings',
        id,
        parentId: `${auditId}:${scanId}`,
        reason: !scanParentAudit
          ? 'Parent audit_scan was quarantined or does not exist.'
          : scanParentAudit !== auditId
          ? 'Cross-audit mismatch between finding.audit_id and scan.audit_id.'
          : 'Parent audit was quarantined or does not exist.',
      });
      continue;
    }

    vulnerability_findings.push({
      id,
      audit_id: auditId,
      scan_id: scanId,
      scanner_id: String(row.scanner_id),
      rule_id: String(row.rule_id),
      category: String(row.category),
      severity: String(row.severity),
      title: String(row.title),
      description: String(row.description),
      file_path: row.file_path == null ? null : String(row.file_path),
      line_number: row.line_number == null ? null : Number(row.line_number),
      end_line_number: row.end_line_number == null ? null : Number(row.end_line_number),
      cve_id: row.cve_id == null ? null : String(row.cve_id),
      cwe_ids: String(row.cwe_ids ?? '[]'),
      evidence: row.evidence == null ? null : String(row.evidence),
      recommendation: String(row.recommendation),
      confidence: String(row.confidence ?? 'medium'),
      fingerprint: String(row.fingerprint),
      correlated_findings: String(row.correlated_findings ?? '[]'),
      created_at: String(row.created_at),
    });
  }

  // 7. Reports: require eligible audit, matching user_id === parentAudit.user_id, safe relative stored_key
  const rawReports = tables.has('reports')
    ? (db.prepare('SELECT * FROM reports ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const reports: ExportedReport[] = [];

  for (const row of rawReports) {
    const id = String(row.id);
    const auditId = String(row.audit_id);
    const userId = row.user_id == null ? null : String(row.user_id);
    const storedKey = String(row.stored_key ?? '');
    const auditOwner = auditOwnerMap.get(auditId);

    if (!auditOwner) {
      anomalies.orphanOrMismatchedReports++;
      quarantined.push({
        table: 'reports',
        id,
        parentId: auditId,
        reason: 'Parent audit was quarantined or does not exist.',
      });
      continue;
    }
    if (!userId || userId !== auditOwner) {
      anomalies.orphanOrMismatchedReports++;
      quarantined.push({
        table: 'reports',
        id,
        parentId: auditId,
        reason: 'Report user_id is missing or does not match parent audit owner.',
      });
      continue;
    }
    if (!storedKey || isMachineSpecificPath(storedKey)) {
      anomalies.machinePathReports++;
      quarantined.push({
        table: 'reports',
        id,
        parentId: auditId,
        reason: 'Report stored_key is empty or contains a machine-specific filesystem path.',
      });
      continue;
    }

    reports.push({
      id,
      audit_id: auditId,
      user_id: userId,
      format: row.format as ExportedReport['format'],
      stored_key: storedKey,
      size_bytes: Number(row.size_bytes ?? 0),
      created_at: String(row.created_at),
    });
  }

  // 8. Security audit events: user_id IS NULL (system) or maps to eligible user
  const rawEvents = tables.has('security_audit_events')
    ? (db.prepare('SELECT * FROM security_audit_events ORDER BY created_at ASC, id ASC').all() as Array<Record<string, unknown>>)
    : [];
  const security_audit_events: ExportedSecurityAuditEvent[] = [];

  for (const row of rawEvents) {
    const id = String(row.id);
    const userId = row.user_id == null ? null : String(row.user_id);
    if (userId !== null && !eligibleUserIds.has(userId)) {
      anomalies.orphanSecurityEvents++;
      quarantined.push({
        table: 'security_audit_events',
        id,
        parentId: userId,
        reason: 'Event references excluded local-dev, quarantined, or missing user.',
      });
      continue;
    }
    security_audit_events.push({
      id,
      event_type: String(row.event_type),
      user_id: userId,
      ip_address: row.ip_address == null ? null : String(row.ip_address),
      resource_id: row.resource_id == null ? null : String(row.resource_id),
      details: row.details == null ? null : String(row.details),
      created_at: String(row.created_at),
    });
  }

  return {
    records: {
      users,
      audits,
      audit_inspections,
      audit_scans,
      scan_executions,
      vulnerability_findings,
      reports,
      security_audit_events,
    },
    quarantined,
    excludedCounts,
    warnings,
    anomalies,
  };
}

/**
 * Inspects a SQLite database read-only and returns inventory counts,
 * ownership anomaly counts, and the data classification policy.
 */
export function inspectSqliteDatabase(sourcePath: string): InspectReport {
  const db = openReadOnlySqlite(sourcePath);
  try {
    db.exec('BEGIN DEFERRED');
    try {
      const tables = getTableSet(db);
      const { schemaVersion, appliedVersions } = getSchemaVersions(db, tables);
      const tableCounts: Record<string, number> = {};
      for (const tbl of [...ELIGIBLE_TABLES, ...EXCLUDED_TABLES]) {
        tableCounts[tbl] = countTableIfExists(db, tables, tbl);
      }
      const { anomalies } = filterSourceRecords(db, tables);
      return {
        schemaVersion,
        appliedVersions,
        tableCounts,
        anomalies,
        classifications: DATA_CLASSIFICATIONS,
      };
    } finally {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore rollback of read-only tx
      }
    }
  } finally {
    db.close();
  }
}

/**
 * Exports eligible records from a read-only SQLite snapshot into a structured,
 * checksummed MigrationExportBundle. Never modifies the source database.
 */
export function exportSqliteDatabase(
  sourcePath: string,
  options?: { outputPath?: string }
): MigrationExportBundle {
  const db = openReadOnlySqlite(sourcePath);
  try {
    db.exec('BEGIN DEFERRED');
    try {
      const tables = getTableSet(db);
      const { schemaVersion, appliedVersions } = getSchemaVersions(db, tables);
      if (schemaVersion !== REQUIRED_SCHEMA_VERSION) {
        throw new Error(
          `Source SQLite schema version is ${schemaVersion}, expected version ${REQUIRED_SCHEMA_VERSION}. Run database migrations before exporting.`
        );
      }

      const tableCounts: Record<string, number> = {};
      for (const tbl of [...ELIGIBLE_TABLES, ...EXCLUDED_TABLES]) {
        tableCounts[tbl] = countTableIfExists(db, tables, tbl);
      }

      const { records, quarantined, excludedCounts, warnings } = filterSourceRecords(db, tables);
      const counts = {} as Record<EligibleTable, number>;
      for (const tbl of ELIGIBLE_TABLES) {
        counts[tbl] = records[tbl].length;
      }

      const payload: MigrationExportPayload = {
        formatVersion: EXPORT_FORMAT_VERSION,
        batchId: crypto.randomUUID(),
        exportedAt: new Date().toISOString(),
        source: {
          engine: 'sqlite',
          schemaVersion,
          appliedVersions,
          sourceFingerprint: computeSourceFingerprint(sourcePath, appliedVersions, tableCounts),
        },
        records,
        counts,
        quarantined,
        excludedCounts,
        warnings,
      };

      const bundle: MigrationExportBundle = {
        ...payload,
        integrity: {
          payloadSha256: computeExportFingerprint(payload),
        },
      };

      if (options?.outputPath) {
        writeBundleFileSecurely(options.outputPath, bundle);
      }

      return bundle;
    } finally {
      try {
        db.exec('ROLLBACK');
      } catch {
        // ignore rollback of read-only tx
      }
    }
  } finally {
    db.close();
  }
}

function writeBundleFileSecurely(outputPath: string, bundle: MigrationExportBundle): void {
  const resolved = path.resolve(outputPath);
  const dir = path.dirname(resolved);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmpPath = `${resolved}.tmp-${crypto.randomBytes(6).toString('hex')}`;
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(bundle, null, 2), { encoding: 'utf8', mode: 0o600 });
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // Best-effort on Windows NTFS
    }
    fs.renameSync(tmpPath, resolved);
    try {
      fs.chmodSync(resolved, 0o600);
    } catch {
      // Best-effort on Windows NTFS
    }
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}
