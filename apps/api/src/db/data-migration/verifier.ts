// ============================================================
// SentinelAudit — Post-Import Verification & Sanitized Reporting
// Compares eligible source counts, primary keys, foreign keys,
// tenant ownership, and email uniqueness against target DB.
// Never includes password hashes, tokens, or row secrets.
// ============================================================

import type { IDatabaseClient } from '../adapter.js';
import {
  ELIGIBLE_TABLES,
  type EligibleTable,
  type MigrationExportBundle,
  type VerificationCheck,
  type VerificationReport,
} from './types.js';

const QUERY_CHUNK_SIZE = 200;

async function fetchByIds<T>(
  client: IDatabaseClient,
  table: EligibleTable,
  columns: string,
  ids: string[]
): Promise<T[]> {
  if (ids.length === 0) return [];
  const rows: T[] = [];
  for (let i = 0; i < ids.length; i += QUERY_CHUNK_SIZE) {
    const chunk = ids.slice(i, i + QUERY_CHUNK_SIZE);
    const placeholders = chunk.map(() => '?').join(', ');
    const batch = await client.all<T>(
      `SELECT ${columns} FROM ${table} WHERE id IN (${placeholders})`,
      chunk
    );
    rows.push(...batch);
  }
  return rows;
}

/**
 * Verifies migrated data on the target database client against the validated export bundle.
 */
export async function verifyMigration(
  bundle: MigrationExportBundle,
  target: IDatabaseClient
): Promise<VerificationReport> {
  const mismatches: string[] = [];
  const checks: VerificationCheck[] = [];
  const tableCounts = {} as Record<EligibleTable, { sourceEligible: number; targetPresent: number }>;

  // 1. Users: PK presence & email uniqueness
  const userIds = bundle.records.users.map((u) => u.id);
  const targetUsers = await fetchByIds<{ id: string; email: string }>(target, 'users', 'id, email', userIds);
  const targetUserMap = new Map(targetUsers.map((u) => [u.id, String(u.email).toLowerCase()]));
  tableCounts.users = { sourceEligible: userIds.length, targetPresent: targetUserMap.size };
  for (const u of bundle.records.users) {
    const actualEmail = targetUserMap.get(u.id);
    if (!actualEmail) {
      mismatches.push(`users: missing migrated id ${u.id}`);
    } else if (actualEmail !== u.email.toLowerCase()) {
      mismatches.push(`users: email mismatch for id ${u.id}`);
    }
  }
  const dupEmailRows = await target.all<{ email: string }>(
    'SELECT LOWER(email) AS email FROM users GROUP BY LOWER(email) HAVING COUNT(*) > 1'
  );
  const uniqueEmailOk = dupEmailRows.length === 0;
  if (!uniqueEmailOk) {
    mismatches.push(`users: detected ${dupEmailRows.length} duplicate email group(s) in target`);
  }
  checks.push({
    name: 'users_uniqueness_and_presence',
    passed: tableCounts.users.sourceEligible === tableCounts.users.targetPresent && uniqueEmailOk,
    detail: `${tableCounts.users.targetPresent}/${tableCounts.users.sourceEligible} users present; email uniqueness=${uniqueEmailOk}`,
  });

  // 2. Audits: PK presence & strict tenant ownership preservation
  const auditIds = bundle.records.audits.map((a) => a.id);
  const targetAudits = await fetchByIds<{ id: string; user_id: string | null }>(
    target,
    'audits',
    'id, user_id',
    auditIds
  );
  const targetAuditMap = new Map(targetAudits.map((a) => [a.id, a.user_id]));
  tableCounts.audits = { sourceEligible: auditIds.length, targetPresent: targetAuditMap.size };
  let auditOwnershipOk = true;
  for (const a of bundle.records.audits) {
    if (!targetAuditMap.has(a.id)) {
      mismatches.push(`audits: missing migrated id ${a.id}`);
      auditOwnershipOk = false;
    } else if (targetAuditMap.get(a.id) !== a.user_id) {
      mismatches.push(`audits: ownership mismatch on audit ${a.id}`);
      auditOwnershipOk = false;
    }
  }
  checks.push({
    name: 'audits_tenant_ownership',
    passed: auditOwnershipOk && tableCounts.audits.sourceEligible === tableCounts.audits.targetPresent,
    detail: `${tableCounts.audits.targetPresent}/${tableCounts.audits.sourceEligible} audits present with preserved user_id`,
  });

  // 3. Audit inspections: PK & audit_id FK
  const inspIds = bundle.records.audit_inspections.map((i) => i.id);
  const targetInsps = await fetchByIds<{ id: string; audit_id: string }>(
    target,
    'audit_inspections',
    'id, audit_id',
    inspIds
  );
  const targetInspMap = new Map(targetInsps.map((i) => [i.id, i.audit_id]));
  tableCounts.audit_inspections = { sourceEligible: inspIds.length, targetPresent: targetInspMap.size };
  let inspOk = true;
  for (const i of bundle.records.audit_inspections) {
    if (targetInspMap.get(i.id) !== i.audit_id) {
      mismatches.push(`audit_inspections: missing or mislinked id ${i.id}`);
      inspOk = false;
    }
  }
  checks.push({
    name: 'audit_inspections_fk_integrity',
    passed: inspOk,
    detail: `${tableCounts.audit_inspections.targetPresent}/${tableCounts.audit_inspections.sourceEligible} inspections linked`,
  });

  // 4. Audit scans: PK & audit_id FK
  const scanIds = bundle.records.audit_scans.map((s) => s.id);
  const targetScans = await fetchByIds<{ id: string; audit_id: string }>(
    target,
    'audit_scans',
    'id, audit_id',
    scanIds
  );
  const targetScanMap = new Map(targetScans.map((s) => [s.id, s.audit_id]));
  tableCounts.audit_scans = { sourceEligible: scanIds.length, targetPresent: targetScanMap.size };
  let scansOk = true;
  for (const s of bundle.records.audit_scans) {
    if (targetScanMap.get(s.id) !== s.audit_id) {
      mismatches.push(`audit_scans: missing or mislinked id ${s.id}`);
      scansOk = false;
    }
  }
  checks.push({
    name: 'audit_scans_fk_integrity',
    passed: scansOk,
    detail: `${tableCounts.audit_scans.targetPresent}/${tableCounts.audit_scans.sourceEligible} scans linked`,
  });

  // 5. Scan executions: PK & scan_id FK
  const execIds = bundle.records.scan_executions.map((e) => e.id);
  const targetExecs = await fetchByIds<{ id: string; scan_id: string }>(
    target,
    'scan_executions',
    'id, scan_id',
    execIds
  );
  const targetExecMap = new Map(targetExecs.map((e) => [e.id, e.scan_id]));
  tableCounts.scan_executions = { sourceEligible: execIds.length, targetPresent: targetExecMap.size };
  let execOk = true;
  for (const e of bundle.records.scan_executions) {
    if (targetExecMap.get(e.id) !== e.scan_id) {
      mismatches.push(`scan_executions: missing or mislinked id ${e.id}`);
      execOk = false;
    }
  }
  checks.push({
    name: 'scan_executions_fk_integrity',
    passed: execOk,
    detail: `${tableCounts.scan_executions.targetPresent}/${tableCounts.scan_executions.sourceEligible} executions linked`,
  });

  // 6. Vulnerability findings: PK, audit_id, and scan_id consistency
  const findingIds = bundle.records.vulnerability_findings.map((f) => f.id);
  const targetFindings = await fetchByIds<{ id: string; audit_id: string; scan_id: string }>(
    target,
    'vulnerability_findings',
    'id, audit_id, scan_id',
    findingIds
  );
  const targetFindingMap = new Map(targetFindings.map((f) => [f.id, f]));
  tableCounts.vulnerability_findings = {
    sourceEligible: findingIds.length,
    targetPresent: targetFindingMap.size,
  };
  let findingsOk = true;
  for (const f of bundle.records.vulnerability_findings) {
    const tf = targetFindingMap.get(f.id);
    if (!tf || tf.audit_id !== f.audit_id || tf.scan_id !== f.scan_id) {
      mismatches.push(`vulnerability_findings: missing or mislinked id ${f.id}`);
      findingsOk = false;
    }
  }
  checks.push({
    name: 'vulnerability_findings_associations',
    passed: findingsOk,
    detail: `${tableCounts.vulnerability_findings.targetPresent}/${tableCounts.vulnerability_findings.sourceEligible} findings linked to matching audit and scan`,
  });

  // 7. Reports: PK, audit_id, user_id, and stored_key
  const reportIds = bundle.records.reports.map((r) => r.id);
  const targetReports = await fetchByIds<{
    id: string;
    audit_id: string;
    user_id: string | null;
    stored_key: string;
  }>(target, 'reports', 'id, audit_id, user_id, stored_key', reportIds);
  const targetReportMap = new Map(targetReports.map((r) => [r.id, r]));
  tableCounts.reports = { sourceEligible: reportIds.length, targetPresent: targetReportMap.size };
  let reportsOk = true;
  for (const r of bundle.records.reports) {
    const tr = targetReports.length ? targetReportMap.get(r.id) : undefined;
    if (!tr || tr.audit_id !== r.audit_id || tr.user_id !== r.user_id || tr.stored_key !== r.stored_key) {
      mismatches.push(`reports: missing or mismatched metadata/ownership on id ${r.id}`);
      reportsOk = false;
    }
  }
  checks.push({
    name: 'reports_metadata_and_ownership',
    passed: reportsOk,
    detail: `${tableCounts.reports.targetPresent}/${tableCounts.reports.sourceEligible} report metadata rows verified`,
  });

  // 8. Security audit events: PK & user_id
  const eventIds = bundle.records.security_audit_events.map((ev) => ev.id);
  const targetEvents = await fetchByIds<{ id: string; user_id: string | null }>(
    target,
    'security_audit_events',
    'id, user_id',
    eventIds
  );
  const targetEventMap = new Map(targetEvents.map((ev) => [ev.id, ev.user_id ?? null]));
  tableCounts.security_audit_events = {
    sourceEligible: eventIds.length,
    targetPresent: targetEventMap.size,
  };
  let eventsOk = true;
  for (const ev of bundle.records.security_audit_events) {
    if (!targetEventMap.has(ev.id) || targetEventMap.get(ev.id) !== (ev.user_id ?? null)) {
      mismatches.push(`security_audit_events: missing or mislinked id ${ev.id}`);
      eventsOk = false;
    }
  }
  checks.push({
    name: 'security_audit_events_integrity',
    passed: eventsOk,
    detail: `${tableCounts.security_audit_events.targetPresent}/${tableCounts.security_audit_events.sourceEligible} audit events verified`,
  });

  const passed = mismatches.length === 0 && checks.every((c) => c.passed);

  return {
    passed,
    batchId: bundle.batchId,
    exportFingerprint: bundle.integrity.payloadSha256,
    tableCounts,
    checks,
    mismatches,
    quarantinedCount: bundle.quarantined.length,
    excludedCounts: bundle.excludedCounts,
  };
}

/**
 * Formats a human-readable verification report free of hashes, credentials, or sensitive fields.
 */
export function formatVerificationReport(report: VerificationReport): string {
  const lines: string[] = [
    `=== SentinelAudit Data Migration Verification ===`,
    `Batch ID:           ${report.batchId}`,
    `Export Fingerprint: ${report.exportFingerprint}`,
    `Overall Result:     ${report.passed ? 'PASSED' : 'FAILED'}`,
    `Quarantined Source: ${report.quarantinedCount}`,
    `Excluded Counts:    sessions=${report.excludedCounts.sessions}, scan_jobs=${report.excludedCounts.scan_jobs}, local_dev_users=${report.excludedCounts.local_dev_users}, rate_limits=${report.excludedCounts.auth_rate_limits}, auth_secrets=${report.excludedCounts.auth_secrets}, bootstrap_state=${report.excludedCounts.auth_bootstrap_state}`,
    '',
    'Table Counts (sourceEligible -> targetPresent):',
  ];

  for (const tbl of ELIGIBLE_TABLES) {
    const c = report.tableCounts[tbl];
    lines.push(`  - ${tbl}: ${c.sourceEligible} -> ${c.targetPresent}`);
  }

  lines.push('', 'Integrity Checks:');
  for (const ch of report.checks) {
    lines.push(`  [${ch.passed ? 'PASS' : 'FAIL'}] ${ch.name}: ${ch.detail}`);
  }

  if (report.mismatches.length > 0) {
    lines.push('', 'Mismatches:');
    for (const m of report.mismatches) {
      lines.push(`  * ${m}`);
    }
  }

  return lines.join('\n');
}
