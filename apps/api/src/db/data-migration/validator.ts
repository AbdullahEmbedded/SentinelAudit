// ============================================================
// SentinelAudit — Independent Export Bundle Validator
// Verifies schema version, canonical SHA-256 checksum, record
// counts, scrypt hash formats, and strict tenant/FK integrity.
// ============================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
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
  type MigrationExportBundle,
  type MigrationExportPayload,
  type ValidationResult,
} from './types.js';

function emptyCounts(): Record<EligibleTable, number> {
  return {
    users: 0,
    audits: 0,
    audit_inspections: 0,
    audit_scans: 0,
    scan_executions: 0,
    vulnerability_findings: 0,
    reports: 0,
    security_audit_events: 0,
  };
}

function emptyExcludedCounts(): ExcludedCounts {
  return {
    local_dev_users: 0,
    sessions: 0,
    scan_jobs: 0,
    auth_rate_limits: 0,
    auth_secrets: 0,
    auth_bootstrap_state: 0,
  };
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * Validates an export bundle structure, integrity checksum, schema version,
 * and referential/tenant ownership invariants without mutating any database.
 */
export function validateExportBundle(input: unknown): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!isPlainObject(input)) {
    return {
      valid: false,
      errors: ['Export payload must be a JSON object.'],
      warnings,
      summary: {
        formatVersion: null,
        schemaVersion: null,
        batchId: null,
        payloadSha256: null,
        eligibleCounts: emptyCounts(),
        quarantinedCount: 0,
        excludedCounts: emptyExcludedCounts(),
      },
    };
  }

  const formatVersion = typeof input.formatVersion === 'number' ? input.formatVersion : null;
  const batchId = typeof input.batchId === 'string' && input.batchId.trim() ? input.batchId : null;
  const sourceObj = isPlainObject(input.source) ? input.source : null;
  const schemaVersion = sourceObj && typeof sourceObj.schemaVersion === 'number' ? sourceObj.schemaVersion : null;
  const integrityObj = isPlainObject(input.integrity) ? input.integrity : null;
  const payloadSha256 =
    integrityObj && typeof integrityObj.payloadSha256 === 'string' ? integrityObj.payloadSha256 : null;

  if (formatVersion !== EXPORT_FORMAT_VERSION) {
    errors.push(`Unsupported export formatVersion: ${String(formatVersion)} (expected ${EXPORT_FORMAT_VERSION}).`);
  }
  if (!batchId) {
    errors.push('Export is missing a valid batchId.');
  }
  if (typeof input.exportedAt !== 'string' || Number.isNaN(Date.parse(input.exportedAt))) {
    errors.push('Export is missing a valid exportedAt timestamp.');
  }
  if (!sourceObj || sourceObj.engine !== 'sqlite') {
    errors.push('Export source.engine must be "sqlite".');
  }
  if (schemaVersion !== REQUIRED_SCHEMA_VERSION) {
    errors.push(
      `Schema version mismatch: export schemaVersion is ${String(schemaVersion)}, expected ${REQUIRED_SCHEMA_VERSION}.`
    );
  }
  if (!payloadSha256 || !/^[0-9a-f]{64}$/.test(payloadSha256)) {
    errors.push('Export integrity.payloadSha256 must be a 64-character lowercase hex SHA-256 digest.');
  }

  const recordsObj = isPlainObject(input.records) ? input.records : null;
  const countsObj = isPlainObject(input.counts) ? input.counts : null;
  const quarantinedArr = Array.isArray(input.quarantined) ? input.quarantined : null;
  const excludedObj = isPlainObject(input.excludedCounts) ? input.excludedCounts : null;

  if (!recordsObj) errors.push('Export is missing records object.');
  if (!countsObj) errors.push('Export is missing counts object.');
  if (!quarantinedArr) errors.push('Export is missing quarantined array.');
  if (!excludedObj) errors.push('Export is missing excludedCounts object.');

  if (recordsObj) {
    for (const excluded of EXCLUDED_TABLES) {
      if (excluded in recordsObj) {
        errors.push(`Export records must not contain excluded table "${excluded}".`);
      }
    }
  }

  const eligibleCounts = emptyCounts();
  if (recordsObj && countsObj) {
    for (const tbl of ELIGIBLE_TABLES) {
      const rows = recordsObj[tbl];
      if (!Array.isArray(rows)) {
        errors.push(`Export records.${tbl} must be an array.`);
        continue;
      }
      eligibleCounts[tbl] = rows.length;
      if (countsObj[tbl] !== rows.length) {
        errors.push(`Count mismatch for ${tbl}: counts.${tbl}=${String(countsObj[tbl])}, actual=${rows.length}.`);
      }
    }
  }

  const excludedCounts: ExcludedCounts = excludedObj
    ? {
        local_dev_users: Number(excludedObj.local_dev_users ?? 0),
        sessions: Number(excludedObj.sessions ?? 0),
        scan_jobs: Number(excludedObj.scan_jobs ?? 0),
        auth_rate_limits: Number(excludedObj.auth_rate_limits ?? 0),
        auth_secrets: Number(excludedObj.auth_secrets ?? 0),
        auth_bootstrap_state: Number(excludedObj.auth_bootstrap_state ?? 0),
      }
    : emptyExcludedCounts();

  // Verify canonical SHA-256 integrity checksum before trusting payload contents
  if (
    payloadSha256 &&
    /^[0-9a-f]{64}$/.test(payloadSha256) &&
    formatVersion !== null &&
    batchId !== null &&
    sourceObj &&
    recordsObj &&
    countsObj &&
    quarantinedArr &&
    excludedObj &&
    typeof input.exportedAt === 'string' &&
    Array.isArray(input.warnings)
  ) {
    const payload: MigrationExportPayload = {
      formatVersion,
      batchId,
      exportedAt: input.exportedAt,
      source: sourceObj as MigrationExportPayload['source'],
      records: recordsObj as unknown as MigrationExportPayload['records'],
      counts: countsObj as unknown as MigrationExportPayload['counts'],
      quarantined: quarantinedArr as MigrationExportPayload['quarantined'],
      excludedCounts,
      warnings: input.warnings as string[],
    };
    const actualSha = computeExportFingerprint(payload);
    const expectedBuf = Buffer.from(payloadSha256, 'hex');
    const actualBuf = Buffer.from(actualSha, 'hex');
    if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
      errors.push('Export integrity checksum verification failed (payload has been modified or corrupted).');
    }
  }

  // Validate individual tables, primary keys, unique emails, scrypt hashes, and FK/tenant invariants
  if (recordsObj && errors.length === 0) {
    const bundle = input as unknown as MigrationExportBundle;

    // 1. Users
    const userIds = new Set<string>();
    const userEmails = new Set<string>();
    for (const u of bundle.records.users) {
      if (!u.id || typeof u.id !== 'string') {
        errors.push('User record missing valid id.');
        continue;
      }
      if (u.id === LOCAL_DEV_USER_ID) {
        errors.push('Exported users must not contain the local-dev seed account.');
      }
      if (userIds.has(u.id)) {
        errors.push(`Duplicate user id detected in export: ${u.id}.`);
      }
      userIds.add(u.id);

      const normalizedEmail = typeof u.email === 'string' ? u.email.trim().toLowerCase() : '';
      if (!normalizedEmail || !normalizedEmail.includes('@')) {
        errors.push(`User ${u.id} has invalid email.`);
      } else if (userEmails.has(normalizedEmail)) {
        errors.push(`Duplicate user email detected for user ${u.id}.`);
      } else {
        userEmails.add(normalizedEmail);
      }

      if (typeof u.password_hash !== 'string' || !SCRYPT_HASH_REGEX.test(u.password_hash)) {
        errors.push(`User ${u.id} has an incompatible password hash format.`);
      }
      if (u.role !== 'admin' && u.role !== 'auditor' && u.role !== 'viewer') {
        errors.push(`User ${u.id} has invalid role.`);
      }
    }

    // 2. Audits
    const auditOwnerMap = new Map<string, string>();
    for (const a of bundle.records.audits) {
      if (!a.id || auditOwnerMap.has(a.id)) {
        errors.push(`Invalid or duplicate audit id: ${String(a.id)}.`);
        continue;
      }
      if (!a.user_id || !userIds.has(a.user_id)) {
        errors.push(`Audit ${a.id} has missing or non-exported owner user_id.`);
        continue;
      }
      if (typeof a.authorization_confirmed !== 'boolean') {
        errors.push(`Audit ${a.id} authorization_confirmed must be boolean.`);
      }
      if (a.stored_filename && isMachineSpecificPath(a.stored_filename)) {
        errors.push(`Audit ${a.id} contains a machine-specific stored_filename path.`);
      }
      auditOwnerMap.set(a.id, a.user_id);
    }

    // 3. Audit inspections
    const inspectionIds = new Set<string>();
    for (const insp of bundle.records.audit_inspections) {
      if (!insp.id || inspectionIds.has(insp.id)) {
        errors.push(`Invalid or duplicate audit_inspection id: ${String(insp.id)}.`);
        continue;
      }
      inspectionIds.add(insp.id);
      if (!auditOwnerMap.has(insp.audit_id)) {
        errors.push(`Audit inspection ${insp.id} references missing audit ${insp.audit_id}.`);
      }
    }

    // 4. Audit scans
    const scanAuditMap = new Map<string, string>();
    for (const s of bundle.records.audit_scans) {
      if (!s.id || scanAuditMap.has(s.id)) {
        errors.push(`Invalid or duplicate audit_scan id: ${String(s.id)}.`);
        continue;
      }
      if (!auditOwnerMap.has(s.audit_id)) {
        errors.push(`Audit scan ${s.id} references missing audit ${s.audit_id}.`);
        continue;
      }
      scanAuditMap.set(s.id, s.audit_id);
    }

    // 5. Scan executions
    const execIds = new Set<string>();
    for (const ex of bundle.records.scan_executions) {
      if (!ex.id || execIds.has(ex.id)) {
        errors.push(`Invalid or duplicate scan_execution id: ${String(ex.id)}.`);
        continue;
      }
      execIds.add(ex.id);
      if (!scanAuditMap.has(ex.scan_id)) {
        errors.push(`Scan execution ${ex.id} references missing scan ${ex.scan_id}.`);
      }
      if (typeof ex.network_used !== 'boolean') {
        errors.push(`Scan execution ${ex.id} network_used must be boolean.`);
      }
    }

    // 6. Vulnerability findings
    const findingIds = new Set<string>();
    for (const f of bundle.records.vulnerability_findings) {
      if (!f.id || findingIds.has(f.id)) {
        errors.push(`Invalid or duplicate vulnerability_finding id: ${String(f.id)}.`);
        continue;
      }
      findingIds.add(f.id);
      const scanAudit = scanAuditMap.get(f.scan_id);
      if (!auditOwnerMap.has(f.audit_id) || !scanAudit || scanAudit !== f.audit_id) {
        errors.push(`Vulnerability finding ${f.id} fails audit/scan ownership integrity.`);
      }
    }

    // 7. Reports
    const reportIds = new Set<string>();
    for (const r of bundle.records.reports) {
      if (!r.id || reportIds.has(r.id)) {
        errors.push(`Invalid or duplicate report id: ${String(r.id)}.`);
        continue;
      }
      reportIds.add(r.id);
      const auditOwner = auditOwnerMap.get(r.audit_id);
      if (!auditOwner || r.user_id !== auditOwner) {
        errors.push(`Report ${r.id} fails tenant ownership match against audit ${r.audit_id}.`);
      }
      if (!r.stored_key || isMachineSpecificPath(r.stored_key)) {
        errors.push(`Report ${r.id} contains an invalid or machine-specific stored_key.`);
      }
    }

    // 8. Security audit events
    const eventIds = new Set<string>();
    for (const ev of bundle.records.security_audit_events) {
      if (!ev.id || eventIds.has(ev.id)) {
        errors.push(`Invalid or duplicate security_audit_event id: ${String(ev.id)}.`);
        continue;
      }
      eventIds.add(ev.id);
      if (ev.user_id !== null && !userIds.has(ev.user_id)) {
        errors.push(`Security audit event ${ev.id} references non-exported user ${ev.user_id}.`);
      }
    }

    if (bundle.quarantined.length > 0) {
      warnings.push(`${bundle.quarantined.length} record(s) quarantined during export and excluded from import.`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    summary: {
      formatVersion,
      schemaVersion,
      batchId,
      payloadSha256,
      eligibleCounts,
      quarantinedCount: quarantinedArr ? quarantinedArr.length : 0,
      excludedCounts,
    },
  };
}

/**
 * Safely parses a JSON export file (without executing code) and validates it.
 */
export function loadAndValidateExportFile(filePath: string): {
  bundle: MigrationExportBundle | null;
  validation: ValidationResult;
} {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Export file not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON';
    return {
      bundle: null,
      validation: {
        valid: false,
        errors: [`Malformed JSON export file: ${msg}`],
        warnings: [],
        summary: {
          formatVersion: null,
          schemaVersion: null,
          batchId: null,
          payloadSha256: null,
          eligibleCounts: emptyCounts(),
          quarantinedCount: 0,
          excludedCounts: emptyExcludedCounts(),
        },
      },
    };
  }

  const validation = validateExportBundle(parsed);
  return {
    bundle: validation.valid ? (parsed as MigrationExportBundle) : null,
    validation,
  };
}
