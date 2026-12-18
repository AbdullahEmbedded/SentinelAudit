import { expect, test } from 'vitest';
import { validateScan, validateStart, presentScan, newer, reconcile } from '../scanPresentation';
import { normalizeFindings, retainSnapshot, assessFindings } from '../findings';

const scan = {
  id: 'one', audit_id: 'audit', scan_status: 'completed', created_at: '2026-12-10T00:00:00Z',
  scanners_run: ['a'], scanners_failed: [], scanners_skipped: [], isolation_type: 'windows_job_object',
  coverage_status: 'complete', finding_outcome: 'no_vulnerabilities_found',
  critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, info_count: 0, total_findings: 0,
} as const;
const outcome = { scannerId: 'a', executionCompleted: true, limitations: [],
  findingOutcome: scan.finding_outcome, coverageStatus: 'complete' };
const summary = { completedScanners: ['a'], failedScanners: [], skippedScanners: [], applicableScanners: ['a'],
  scanners: [outcome], partialCoverage: false, limitations: [], coverageStatus: 'complete', findingOutcome: scan.finding_outcome };
const read = (patch: object = {}) => validateScan({ ...scan, ...patch }, 'audit');
const show = (patch: object = {}) => presentScan(read(patch), false, false);

test.each([
  { created_at: undefined }, { created_at: '2026-02-30' }, { created_at: 'yesterday' },
  { isolation_type: undefined }, { isolation_type: false }, { isolation_type: ' ' },
  { completed_at: 4 }, { started_at: 'bad' }, { error_message: {} }, { high_count: -1 },
  { total_findings: 1 }, { medium_count: 0.1 }, { finding_outcome: 'clean' },
  { coverage_summary: { ...summary, scanners: [null] } }, { coverage_summary: { ...summary, scanners: ['a'] } },
  { coverage_summary: { ...summary, scanners: [{ ...outcome, advisoryDb: { isStale: 'no' } }] } },
])('invalid persisted fields %j', patch => {
  expect(() => read(patch)).toThrow();
  expect(() => validateStart({ ...scan, ...patch }, 'audit')).toThrow();
});

test.each([
  { scanners_failed: ['a'] }, { scanners_skipped: ['a'] }, { scanners_run: ['a','a'] },
  { coverage_summary: { ...summary, completedScanners: ['b'] } },
  { coverage_summary: { ...summary, coverageStatus: 'partial_coverage' } },
  { coverage_summary: { ...summary, scanners: [{ ...outcome, scannerId: 'b' }] } },
  { coverage_summary: { ...summary, scanners: [{ ...outcome, executionCompleted: false }] } },
  { coverage_summary: { ...summary, scanners: [{ ...outcome, limitations: ['scanner_execution_failure'] }] } },
])('inconsistent execution %j', patch => expect(show(patch).label).toBe('Coverage unconfirmed'));

test('legacy, compact and detailed scope remain usable', () => {
  for (const coverage_summary of [undefined, null, summary, { ...summary, scanners: [] }])
    expect(show({ coverage_summary }).complete).toBe(true);
  const partial = { ...outcome, coverageStatus: 'partial_coverage', limitations: ['db_stale'], findingOutcome: 'unknown' };
  expect(show({ coverage_status: 'partial_coverage', finding_outcome: 'unknown', coverage_summary: {
    ...summary, partialCoverage: true, coverageStatus: 'partial_coverage', limitations: ['db_stale'],
    scanners: [partial], findingOutcome: 'unknown',
  }}).label).toBe('Partial coverage');
});

test('only ordered creation and supported transitions establish progress', () => {
  expect(newer(read(), read({ id: 'two', created_at: '2026-12-11T00:00:00Z' }))).toBe(true);
  expect(newer(read(), read({ id: 'two' }))).toBe(false);
  const queued = read({ scan_status: 'queued' });
  const running = read({ scan_status: 'scanning' });
  expect(reconcile(queued, running)).toBe(running);
  expect(reconcile(running, queued)).toBe(running);
  expect(reconcile(running, read())).toEqual(read());
  expect(reconcile(read(), read({ scan_status: 'failed' }))).toBeNull();
  expect(reconcile(read(), read({ created_at: '2026-12-12' }))).toBeNull();
});

const row = { id: 'f', scan_id: scan.id, audit_id: 'audit', scanner_id: 'a', rule_id: 'r',
  created_at: scan.created_at, category: 'secrets', severity: 'high', title: 'Example', description: 'Test',
  recommendation: 'Remove', evidence: 'private-test-value' };
const parse = (data: unknown) => normalizeFindings(data, 'audit');
test.each([null, undefined, {}, 'invalid', [null], [1]])('malformed refresh %j preserves historical rows', data => {
  const snapshot = retainSnapshot(parse([row]), parse(data));
  expect(snapshot.state).toBe('malformed');
  expect(snapshot.rows).toHaveLength(1);
  expect(assessFindings(show(), snapshot).complete).toBe(false);
  expect(JSON.stringify(snapshot)).not.toContain('private-test-value');
});
test.each([{id:''}, {audit_id:'other'}, {scan_id:null}, {title:{}}, {evidence:{}}, {line_number:-1},
  {file_path:[]}, {cve_id:{}}, {correlated_findings:[null]}, {severity:'other'}, {recommendation:{}}])(
  'invalid field %j preserves separate valid row', patch => {
    const result = parse([row, {...row, id:'other', ...patch}]);
    expect(result.state).toBe('incomplete');
    expect(result.rows?.[0].title).toBe('Example');
    expect(assessFindings(show(), result).complete).toBe(false);
  });
test('compares all five severities only within the current scan', () => {
  const mixed = parse([row, {...row, id:'old', scan_id:'zero', severity:'critical'}]);
  const high = show({total_findings:1, high_count:1, finding_outcome:'vulnerability_found'});
  expect(assessFindings(high, mixed).complete).toBe(true);
  expect(assessFindings(show({total_findings:1, medium_count:1, finding_outcome:'vulnerability_found'}), mixed).mismatch).toBe('severity');
  expect(assessFindings(show(), mixed).mismatch).toBe('total');
  expect(parse([row,row]).state).toBe('incomplete');
  expect(assessFindings(show(), retainSnapshot(mixed, parse([]))).complete).toBe(true);
  expect(retainSnapshot(mixed,parse([row])).rows).toHaveLength(1);
});
