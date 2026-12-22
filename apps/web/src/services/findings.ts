import type { NormalizedFinding } from './api';
import { InvalidScan, validateScan, identifier, levels, timestamp, type ScanView } from './scanPresentation';

type Row = NormalizedFinding & { uncertain?: boolean };
export type Findings = {
  state: 'ready' | 'incomplete' | 'failed' | 'malformed' | 'denied';
  rows: Row[] | null;
  snapshot?: { selected: string | null; complete: boolean; disputed: boolean };
};

function recognized(value: unknown): value is Row['severity'] {
  return levels.some(level => level === value);
}

function object(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === 'object' && !Array.isArray(value);
}

// Construct only the display projection. Raw evidence never enters the rendered snapshot.
export function normalizeFindings(input: unknown, auditId: string): Findings {
  if (!Array.isArray(input)) return { state: 'malformed', rows: null };
  const rows: Row[] = [];
  const seen = new Set<string>();
  let incomplete = false;
  for (const item of input) {
    if (!object(item) || item.audit_id !== auditId || !identifier(item.id) ||
        !identifier(item.scan_id) || seen.has(item.id) || !recognized(item.severity) ||
        !identifier(item.scanner_id) || !identifier(item.rule_id) || !timestamp(item.created_at) ||
        typeof item.title !== 'string' || !item.title.trim() || typeof item.category !== 'string' ||
        typeof item.description !== 'string') {
      incomplete = true;
      continue;
    }
    seen.add(item.id);
    const text = (v: unknown) => {
      if (typeof v === 'string') return v;
      if (v != null) incomplete = true;
      return null;
    };
    const line = (v: unknown) => {
      if (typeof v === 'number' && Number.isSafeInteger(v) && v > 0) return v;
      if (v != null) incomplete = true;
      return null;
    };
    const cwes = item.cwe_ids;
    const validCwes = Array.isArray(cwes) && cwes.every(identifier);
    if (cwes !== undefined && !validCwes) incomplete = true;
    if (typeof item.recommendation !== 'string') incomplete = true;
    const start = line(item.line_number);
    const end = line(item.end_line_number);
    if (end && start && end < start) incomplete = true;
    if (item.confidence !== undefined && !['high','medium','low'].some(v => v === item.confidence)) incomplete = true;
    if (item.fingerprint !== undefined && !identifier(item.fingerprint)) incomplete = true;
    if (item.correlated_findings !== undefined && (!Array.isArray(item.correlated_findings) ||
        !item.correlated_findings.every(ref => object(ref) && identifier(ref.scanner_id) &&
          (ref.execution_id === undefined || identifier(ref.execution_id)) &&
          (ref.detected_at === undefined || timestamp(ref.detected_at))))) incomplete = true;
    text(item.package_name);
    text(item.advisory_id);
    rows.push({
      id: item.id, audit_id: auditId, scan_id: item.scan_id, scanner_id: item.scanner_id,
      rule_id: item.rule_id, severity: item.severity, category: item.category, title: item.title,
      description: item.description, created_at: item.created_at, file_path: text(item.file_path),
      line_number: start, cve_id: text(item.cve_id), cwe_ids: validCwes ? cwes : undefined,
      recommendation: text(item.recommendation) ?? '', evidence: text(item.evidence) ? 'redacted' : null,
    });
  }
  if (incomplete && !rows.length) return { state: 'malformed', rows: null };
  return { state: incomplete ? 'incomplete' : 'ready', rows };
}

// A single tenant-scoped response carries both the rows and the server's link decisions.
export function readAssessment(input: unknown, auditId: string) {
  if (!object(input) || input.auditId !== auditId || !Array.isArray(input.findings) ||
      !object(input.assessment)) throw new InvalidScan('Invalid assessment');
  // A legacy display alias must never override an explicit failure.
  const rawScan = object(input.scan) && input.scan.scan_status === 'failed' && 'status' in input.scan
    ? Object.fromEntries(Object.entries(input.scan).filter(([key]) => key !== 'status')) : input.scan;
  const scan = rawScan === null ? null : validateScan(rawScan, auditId);
  const a = input.assessment;
  const selected = scan?.id ?? null;
  if (a.selectedScanId !== selected || !object(a.findingIndexes) || !object(a.counts) ||
      typeof a.complete !== 'boolean') throw new InvalidScan('Invalid assessment identity');
  const raw: unknown[] = input.findings;
  const seen = new Set<number>();
  const uncertain = new Set<string>();
  for (const group of ['selected', 'historical', 'uncertain'] as const) {
    const indexes = a.findingIndexes[group];
    if (!Array.isArray(indexes)) throw new InvalidScan('Invalid assessment indexes');
    for (const index of indexes) {
      if (!Number.isSafeInteger(index) || index < 0 || index >= raw.length || seen.has(index)) {
        throw new InvalidScan('Invalid assessment row index');
      }
      const item = raw[index];
      // Quarantine malformed rows in normalizeFindings while retaining valid observations.
      if (!object(item)) { seen.add(index); continue; }
      if (
          (group === 'selected') !== (!!scan && item.scan_id === selected) ||
          (group === 'historical' && (!scan || !identifier(item.scan_id)))) {
        throw new InvalidScan('Conflicting assessment rows');
      }
      seen.add(index);
      if (group === 'uncertain' && identifier(item.id)) uncertain.add(item.id);
    }
  }
  if (seen.size !== raw.length) throw new InvalidScan('Missing assessment rows');
  const findings = normalizeFindings(raw.map(item =>
    object(item) && identifier(item.id) && uncertain.has(item.id) && !identifier(item.scan_id)
      ? { ...item, scan_id: 'unavailable' } : item), auditId);
  findings.rows = findings.rows?.map(row => uncertain.has(row.id) ? { ...row, uncertain: true } : row) ?? null;
  const current = findings.rows?.filter(row => !row.uncertain && row.scan_id === selected) ?? [];
  const counts = a.counts;
  const disputed = (a.complete && selected === null) || uncertain.size > 0 || a.total !== current.length ||
    levels.some(level => counts[level] !== current.filter(row => row.severity === level).length) ||
    a.outcome !== (current.length ? 'vulnerability_found' : a.complete ? 'no_vulnerabilities_found' : 'unknown') ||
    (a.complete && (a.coverage !== 'complete' ||
      [a.limitations, a.warnings, a.advisoryWarnings].some(values => !Array.isArray(values) || values.length > 0)));
  findings.snapshot = { selected, complete: a.complete && !disputed, disputed };
  return { scan, findings };
}

export function retainSnapshot(previous: Findings, next: Findings): Findings {
  return next.state === 'failed' || next.state === 'malformed' ? { ...next, rows: previous.rows } : next;
}

export function assessFindings(view: ScanView, findings: Findings) {
  const historical = findings.state === 'failed' || findings.state === 'malformed';
  const latest = view.active || historical ? null : view.record;
  // GET /findings is audit-wide and unpaginated. Compare only rows from this scan.
  const current = findings.rows?.filter(row => !row.uncertain && row.scan_id === latest?.id);
  const mismatch = latest && current && findings.state === 'ready'
    ? latest.total_findings !== current.length ? 'total'
    : levels.some(level => current.filter(row => row.severity === level).length !== latest[`${level}_count`])
      ? 'severity' : null
    : null;
  // Correlation references may describe other executions. Only the primary
  // scanner of a current row must have successfully contributed to this scan.
  const provenanceMismatch = !!latest && !!current?.some(row =>
    !latest.scanners_run.includes(row.scanner_id) || latest.scanners_failed.includes(row.scanner_id) ||
    latest.scanners_skipped.includes(row.scanner_id));
  // Missing/compacted details say nothing about a primary scanner's detections.
  // A detection by a different scanner cannot resolve an explicit negative.
  const negative = new Set(latest?.coverage_summary?.scanners
    .filter(item => item.findingOutcome === 'no_vulnerabilities_found')
    .map(item => item.scannerId));
  const outcomeMismatch = !!current?.some(row => negative.has(row.scanner_id));
  const snapshot = findings.snapshot;
  const uncertain = outcomeMismatch || provenanceMismatch || mismatch || findings.state !== 'ready' ||
    (snapshot && (snapshot.disputed || snapshot.selected !== latest?.id || (view.complete && !snapshot.complete)));
  const assessment = uncertain && view.record?.scan_status === 'completed'
    ? { ...view, label: 'Coverage unconfirmed', complete: false } : view;
  return { ...assessment, historical, mismatch, provenanceMismatch, outcomeMismatch, findingsState: findings.state };
}
export type Assessment = ReturnType<typeof assessFindings>;
