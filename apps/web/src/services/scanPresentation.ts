import type { AuditScan, ScanCoverageStatus, ScanFindingOutcome } from '@sentinelaudit/contracts';

export interface QueueReceipt {
  status: 'queued';
  scanId: string;
  jobId: string;
  message: string;
}
export type ScanResponse = AuditScan | QueueReceipt;

export function identifier(value: unknown): value is string {
  return typeof value === 'string' && !!value && !/[\s\x00-\x1f\x7f]/.test(value);
}

export function timestamp(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\d(?:T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))?$/.test(value)) return false;
  const date = value.slice(0, 10);
  return Number.isFinite(Date.parse(value)) && new Date(date).toISOString().startsWith(date);
}

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}
function names(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(identifier);
}
const optionalText = (v: unknown) => v == null || typeof v === 'string';
const outcome = (v: unknown) => v === 'unknown' || v === 'vulnerability_found' || v === 'no_vulnerabilities_found';
const coverage = (v: unknown) => v === 'complete' || v === 'partial_coverage' ||
  (typeof v === 'string' && Object.hasOwn(reasons, v));
const limitation = (v: unknown) => v === 'db_stale' || (v !== 'complete' && coverage(v));
const limitations = (v: unknown) => Array.isArray(v) && v.every(limitation);

function validOutcome(item: unknown) {
  if (!object(item) || !identifier(item.scannerId) || !optionalText(item.scannerVersion) ||
      typeof item.executionCompleted !== 'boolean' || !outcome(item.findingOutcome) ||
      !coverage(item.coverageStatus) || !limitations(item.limitations) ||
      (item.coverageReason != null && !limitation(item.coverageReason))) return false;
  const db = item.advisoryDb;
  return db == null || (object(db) && optionalText(db.version) &&
    (db.updatedAt == null || timestamp(db.updatedAt)) &&
    (db.isStale === undefined || typeof db.isStale === 'boolean') &&
    (db.verified === undefined || typeof db.verified === 'boolean') &&
    (db.stalePolicy === undefined || db.stalePolicy === 'allow' || db.stalePolicy === 'fail'));
}

function validSummary(s: unknown) {
  return object(s) && outcome(s.findingOutcome) && coverage(s.coverageStatus) &&
    typeof s.partialCoverage === 'boolean' && limitations(s.limitations) &&
    [s.applicableScanners, s.completedScanners, s.failedScanners, s.skippedScanners].every(names) &&
    Array.isArray(s.scanners) && s.scanners.every(validOutcome);
}

export const levels = ['critical', 'high', 'medium', 'low', 'info'] as const;
export class InvalidScan extends Error {}

// The server serializes scan instants to ISO milliseconds. Never silently
// truncate finer precision when comparing evidence. Keep legacy date-only records.
function scanTime(value: unknown): value is string {
  return timestamp(value) && !/\.\d{4}/.test(value);
}

function persisted(s: unknown, auditId: string): s is AuditScan {
  if (!object(s) || 'scanId' in s || 'jobId' in s || 'status' in s ||
      !identifier(s.id) || !identifier(s.audit_id) || s.audit_id !== auditId ||
      !scanTime(s.created_at) || typeof s.isolation_type !== 'string' || !s.isolation_type.trim() ||
      !optionalText(s.error_message) || (s.started_at != null && (!scanTime(s.started_at) || Date.parse(s.started_at) < Date.parse(s.created_at))) ||
      (s.completed_at != null && (!scanTime(s.completed_at) || Date.parse(s.completed_at) < Date.parse(s.created_at))) ||
      (s.started_at && s.completed_at && Date.parse(s.completed_at) < Date.parse(s.started_at)) ||
      (s.finding_outcome !== undefined && !outcome(s.finding_outcome)) ||
      (s.coverage_status !== undefined && !coverage(s.coverage_status)) ||
      (s.coverage_summary != null && !validSummary(s.coverage_summary)) ||
      !['queued','scanning','completed','failed'].some(status => status === s.scan_status) ||
      ![s.scanners_run, s.scanners_failed, s.scanners_skipped].every(names)) return false;
  const counts = levels.map(level => s[`${level}_count`]);
  return typeof s.total_findings === 'number' && Number.isSafeInteger(s.total_findings) &&
    counts.every(n => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0) &&
    counts.reduce<number>((sum, n) => sum + Number(n), 0) === s.total_findings;
}

export function validateScan(scan: unknown, auditId: string) {
  // The shared lifecycle has no cancelled member. Carry an explicit cancellation
  // through the failed-state path, without admitting any other unknown status.
  if (object(scan) && typeof scan.scan_status === 'string' &&
      /^(?:cancelled|canceled|aborted)$/i.test(scan.scan_status) && optionalText(scan.error_message)) {
    scan = { ...scan, scan_status: 'failed', error_message: 'SCAN_ABORTED: Recorded cancellation.' };
  }
  if (!persisted(scan, auditId)) throw new InvalidScan('Invalid scan record');
  return scan;
}

export function validateStart(response: unknown, auditId: string): ScanResponse {
  if (object(response) && response.status === 'queued' &&
      !['scan_status', 'id', 'audit_id', 'scanners_run', 'scanners_failed', 'scanners_skipped',
        'created_at', 'started_at', 'completed_at', 'total_findings', 'coverage_status',
        'coverage_summary', 'finding_outcome', 'isolation_type', 'error_message',
        ...levels.map(level => level + '_count')].some(key => key in response) &&
      identifier(response.scanId) && identifier(response.jobId) && typeof response.message === 'string' && response.message.trim()) {
    return { status: 'queued', scanId: response.scanId, jobId: response.jobId, message: response.message };
  }
  return validateScan(response, auditId);
}

// A conflict provides no receipt. Only a strictly newer server record can replace prior evidence.
export function newer(previous: AuditScan | null, next: AuditScan | null) {
  return !!previous && !!next && previous.audit_id === next.audit_id && next.id !== previous.id &&
    scanTime(previous.created_at) && scanTime(next.created_at) &&
    Date.parse(next.created_at) > Date.parse(previous.created_at) + (previous.created_at.length === 10 ? 86_399_999 : 0);
}

function sameMembers(a: string[], b: string[]) {
  const members = new Set(b);
  return a.length === b.length && members.size === b.length &&
    new Set(a).size === a.length && a.every(id => members.has(id));
}

// Only called for terminal records of one assessment. The execution lists
// survive summary compaction, so compare them before using optional details.
function reconcileTerminal(start: AuditScan, next: AuditScan): AuditScan | null {
  if (start.scan_status !== next.scan_status || start.total_findings !== next.total_findings ||
      (start.coverage_status ?? start.coverage_summary?.coverageStatus) !==
        (next.coverage_status ?? next.coverage_summary?.coverageStatus) ||
      (start.finding_outcome ?? start.coverage_summary?.findingOutcome) !==
        (next.finding_outcome ?? next.coverage_summary?.findingOutcome) ||
      levels.some(level => start[`${level}_count`] !== next[`${level}_count`])) return null;

  const members = [...start.scanners_run, ...start.scanners_failed, ...start.scanners_skipped];
  if (new Set(members).size !== members.length ||
      !sameMembers(start.scanners_run, next.scanners_run) ||
      !sameMembers(start.scanners_failed, next.scanners_failed) ||
      !sameMembers(start.scanners_skipped, next.scanners_skipped)) return null;

  // Only detection evidence is enriched. Keep each record's own execution
  // flags and coverage limitations when checking that the two scopes agree.
  const outcomes = new Map<string, ScanFindingOutcome>();
  for (const record of [start, next]) {
    const details = record.coverage_summary?.scanners;
    if (!details?.length) continue;
    if (!sameMembers(members, details.map(item => item.scannerId))) return null;
    for (const { scannerId, findingOutcome } of details) {
      if (findingOutcome === 'unknown') continue;
      const known = outcomes.get(scannerId);
      if (known && known !== findingOutcome) return null;
      outcomes.set(scannerId, findingOutcome);
    }
  }

  function enriched(record: AuditScan): AuditScan {
    const summary = record.coverage_summary;
    if (!summary?.scanners.length) return record;
    const scanners = summary.scanners.map(item => ({
      ...item, findingOutcome: outcomes.get(item.scannerId) ?? item.findingOutcome,
    }));
    return { ...record, coverage_summary: { ...summary, scanners } };
  }
  const first = enriched(start);
  const last = enriched(next);
  if (describeCoverage(first).label !== describeCoverage(last).label) return null;
  if (!last.coverage_summary?.scanners.length && first.coverage_summary) return first;
  return last;
}

export function reconcile(start: ScanResponse, next: AuditScan | null, previous: AuditScan | null = null): ScanResponse | null {
  if (!('scan_status' in start)) {
    if (!next || next.id !== start.scanId) return start;
    return !previous || newer(previous, next) ? next : null;
  }
  if (!next) return start;
  if (next.audit_id !== start.audit_id) return null;
  if (next.id !== start.id) return newer(next, start) ? start : null;
  if (Date.parse(start.created_at) !== Date.parse(next.created_at)) return null;
  if (start.scan_status === 'queued') return next;
  if (next.scan_status === 'queued') return start;
  if (start.scan_status === 'scanning') return next;
  if (next.scan_status === 'scanning') return start;
  return reconcileTerminal(start, next);
}

// A POST receipt may precede publication. Never lend it the previous snapshot's coverage.
export function reconcileSnapshot(start: ScanResponse, snapshot: AuditScan | null, previous: AuditScan | null) {
  if (!('scan_status' in start) && (!snapshot || snapshot.id === previous?.id)) return start;
  if (!snapshot || snapshot.id !== ('scan_status' in start ? start.id : start.scanId)) return null;
  if (previous && !newer(previous, snapshot)) return null;
  const result = reconcile(start, snapshot, previous);
  if (!result || !('scan_status' in result)) return null;
  // Keep a terminal POST status visible. The caller disputes coverage on a lagging GET.
  return result;
}

const reasons: Record<Exclude<ScanCoverageStatus, 'complete' | 'partial_coverage'>, string> = {
  unsupported_ecosystem: 'Unsupported ecosystem',
  missing_lockfile: 'Required lockfile missing',
  db_unavailable: 'Scanner database unavailable',
  scanner_unavailable: 'Scanner unavailable',
  scanner_execution_failure: 'Scanner execution failed',
};

function describeCoverage(record: AuditScan) {
  const unknown = { label: 'Coverage unconfirmed', complete: false };
  const summary = record.coverage_summary;
  const status = record.coverage_status ?? summary?.coverageStatus;
  const outcome = record.finding_outcome ?? summary?.findingOutcome;
  if (/^(?:cancelled|canceled|aborted)$/i.test(record.scan_status) ||
      /^(?:SCAN_ABORTED:|(?:scan |assessment )?(?:cancelled|canceled|aborted)\b)/i.test(record.error_message?.trim() ?? '')) {
    return { ...unknown, label: 'Scan cancelled · Coverage incomplete' };
  }
  if (record.scan_status === 'failed') return { ...unknown, label: 'Scan failed · Coverage incomplete' };
  if (record.scan_status !== 'completed') return unknown;
  if (summary != null && !validSummary(summary)) return unknown;
  const run = record.scanners_run;
  const all = [...run, ...record.scanners_failed, ...record.scanners_skipped];
  if (new Set(all).size !== all.length) return unknown;
  if (summary) {
    const details = summary.scanners;
    if (summary.coverageStatus !== status || summary.findingOutcome !== outcome ||
        summary.partialCoverage !== (status === 'partial_coverage') ||
        !sameMembers(summary.completedScanners, run) || !sameMembers(summary.failedScanners, record.scanners_failed) ||
        !sameMembers(summary.skippedScanners, record.scanners_skipped) || !sameMembers(summary.applicableScanners, all) ||
        (details.length && !sameMembers(details.map(item => item.scannerId), all))) return unknown;
    // The server may compact historical evidence to an empty details array.
    for (const item of details) {
      const completed = run.includes(item.scannerId);
      if (completed !== item.executionCompleted ||
          (completed && !['complete','partial_coverage'].includes(item.coverageStatus)) ||
          (!completed && (item.coverageStatus === 'complete' || item.findingOutcome !== 'unknown')) ||
          (!record.total_findings && item.findingOutcome === 'vulnerability_found') ||
          (status === 'complete' && (item.coverageStatus !== 'complete' || item.limitations.length ||
            item.coverageReason || item.advisoryDb?.isStale ||
            (item.advisoryDb && item.advisoryDb.verified !== true) || item.findingOutcome === 'unknown'))) return unknown;
    }
    if (details.length && record.total_findings && !details.some(s => s.findingOutcome === 'vulnerability_found')) return unknown;
  }
  if (!record.scanners_run.length) {
    const reason = status && Object.hasOwn(reasons, status) && status !== 'complete' && status !== 'partial_coverage'
      ? reasons[status] : record.scanners_failed.length ? 'Scanner execution failed' : '';
    return { ...unknown, label: [reason, 'No applicable scanner coverage established'].filter(Boolean).join(' · ') };
  }
  if (!status || (status !== 'complete' && status !== 'partial_coverage' && !Object.hasOwn(reasons, status))) return unknown;
  if (status === 'partial_coverage') {
    if (record.total_findings && outcome !== 'vulnerability_found' ||
        !record.total_findings && outcome === 'vulnerability_found') return unknown;
    return { ...unknown, label: 'Partial coverage' };
  }
  if (status !== 'complete' || record.scanners_failed.length || record.scanners_skipped.length ||
      summary?.limitations.length) return unknown;
  const expected = record.total_findings ? 'vulnerability_found' : 'no_vulnerabilities_found';
  if (outcome !== expected || (summary && summary.findingOutcome !== expected) ||
      record.total_findings !== record.critical_count + record.high_count + record.medium_count +
        record.low_count + record.info_count) return unknown;
  return { label: 'Coverage complete for the reported scope', complete: true };
}

export function presentScan(response: ScanResponse | null, unavailable: boolean, submitting: boolean) {
  const current = unavailable || submitting ? null : response;
  const record = current && 'scan_status' in current ? current : null;
  const state = record?.scan_status ?? (current ? 'queued' : null);
  const status = submitting ? 'Submitting scan' : unavailable ? 'Status unavailable' :
    state === 'queued' ? 'Queued' : state === 'scanning' ? 'Scanning' : state ?? 'No scan recorded';
  const assessment = record && state !== 'queued' && state !== 'scanning' ? describeCoverage(record) : {
    complete: false,
    label: submitting || unavailable ? 'Coverage unavailable' : state ? 'Coverage unconfirmed' : 'No scan recorded',
  };
  return { record, status, active: state === 'queued' || state === 'scanning',
    id: current && ('scan_status' in current ? current.id : current.scanId), ...assessment };
}

export type ScanView = ReturnType<typeof presentScan>;
