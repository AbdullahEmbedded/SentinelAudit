import { afterEach, expect, test, vi } from 'vitest';
import { api } from '../api';
import { beginIdentity } from '../session';
import { assessFindings, normalizeFindings } from '../findings';
import { InvalidScan, presentScan, reconcile, validateScan } from '../scanPresentation';

const time = '2026-02-03T09:00:00Z';
const earlier = '2026-02-03T08:59:59Z';
const later = '2026-02-03T09:00:00.001Z';
const equivalent = '2026-02-03T14:00:00+05:00';
const scan = {
  id: 'current', audit_id: 'audit', scan_status: 'completed', created_at: time,
  isolation_type: 'arbitrary runtime', scanners_run: ['gitleaks'], scanners_failed: [], scanners_skipped: [],
  total_findings: 0, high_count: 0, medium_count: 0, low_count: 0, critical_count: 0, info_count: 0,
  coverage_status: 'complete', finding_outcome: 'no_vulnerabilities_found',
};
const ack = { scanId: scan.id, status: 'queued', jobId: 'job', message: 'Queued' } as const;
const read = (patch: object = {}) => validateScan({ ...scan, ...patch }, scan.audit_id);
const previous = read({ id: 'previous' });
function wire(data: unknown, status = 200) {
  const fetch = vi.fn(async () => new Response(JSON.stringify({ data }), { status }));
  vi.stubGlobal('fetch', fetch);
  return fetch;
}
afterEach(() => { vi.unstubAllGlobals(); beginIdentity(); });

test.each([
  { started_at: earlier }, { completed_at: earlier }, { started_at: later, completed_at: time },
  { started_at: earlier, completed_at: earlier }, { started_at: 'bad' }, { completed_at: '2026-02-03T09:00:00.0001Z' },
  { created_at: undefined }, { created_at: 'invalid' }, { created_at: '2026-02-03T09:00:00.0009Z' },
  { isolation_type: 4 }, { scanners_failed: undefined }, { audit_id: 'wrong' },
  { ...ack }, { ...ack, scanId: 'other' }, { jobId: 'job' }, { status: 'queued' }, { scanId: scan.id },
])('both wire routes reject %j', async patch => {
  const transport = wire({ ...scan, ...patch });
  await expect(api.getScan('audit')).rejects.toBeInstanceOf(InvalidScan);
  await expect(api.triggerScan('audit')).rejects.toBeInstanceOf(InvalidScan);
  expect(transport).toHaveBeenCalledTimes(2);
});

test.each([
  { started_at: time, completed_at: later }, { started_at: time, completed_at: time },
  { started_at: equivalent, completed_at: time }, { completed_at: later }, { started_at: later },
  { scan_status: 'failed', started_at: null }, { scan_status: 'queued', scanners_run: [] },
  { scan_status: 'scanning', started_at: later }, { unrelated: true },
])('valid wire record survives GET and synchronous POST %j', async patch => {
  const record = { ...scan, ...patch };
  wire(record);
  await expect(api.getScan('audit')).resolves.toEqual(record);
  await expect(api.triggerScan('audit')).resolves.toEqual(record);
});

test.each([{ jobId: ' ' }, { jobId: 7 }, { message: undefined }, { scanId: undefined },
  { status: 'scanning' }, { total_findings: 0 }, { scan_status: 'queued' }])('invalid receipt %j', async patch => {
  wire({ ...ack, ...patch }, 202);
  await expect(api.triggerScan('audit')).rejects.toBeInstanceOf(InvalidScan);
});
test('receipt is only an acknowledgement and cannot satisfy GET', async () => {
  wire({ ...ack, extra: true }, 202);
  await expect(api.triggerScan('audit')).resolves.toEqual(ack);
  await expect(api.getScan('audit')).rejects.toBeInstanceOf(InvalidScan);
});

test.each([earlier, time, equivalent, '2026-02-03'])('receipt cannot promote %s', created_at => {
  expect(reconcile(ack, read({ created_at }), previous)).toBeNull();
});
test('receipt needs a related record and strict advancement only when a prior record exists', () => {
  expect(reconcile(ack, read(), null)).toEqual(read());
  expect(reconcile(ack, previous, previous)).toBe(ack);
  expect(reconcile(ack, null, previous)).toBe(ack);
  const fresh = read({ created_at: later });
  expect(reconcile(ack, fresh, previous)).toBe(fresh);
  expect(reconcile(ack, fresh, read({ id: 'previous', created_at: '2026-02-03' }))).toBeNull();
});

const row = { id: 'r', audit_id: 'audit', scan_id: scan.id, scanner_id: 'gitleaks', severity: 'high',
  title: 'Check', rule_id: 'rule', description: 'Example', category: 'secret', recommendation: 'Review',
  created_at: time, correlated_findings: [{ scanner_id: 'alternate', execution_id: 'x', detected_at: time }] };
function assess(rows: unknown[], patch: object = {}) {
  const record = read({ total_findings: 1, high_count: 1, finding_outcome: 'vulnerability_found', ...patch });
  return assessFindings(presentScan(record, false, false), normalizeFindings(rows, 'audit'));
}
test.each([{}, { scanners_failed: ['other'] }, { scanners_skipped: ['other'] }, { scanners_run: [] }])(
  'a correlation cannot validate an unsuccessful primary scanner %j', patch => {
    const result = assess([{ ...row, scanner_id: 'other', correlated_findings: [{ scanner_id: 'gitleaks' }] }], patch);
    expect(result.provenanceMismatch).toBe(true);
    expect(result.complete).toBe(false);
    expect(result.mismatch).toBeNull();
  });
test('each current primary scanner matters even with exact totals', () => {
  const rows = [row, { ...row, id: 'two', scanner_id: 'another' }];
  const counts = { total_findings: 2, high_count: 2 };
  expect(assess(rows, counts).provenanceMismatch).toBe(true);
  expect(assess(rows, { ...counts, scanners_run: ['gitleaks', 'another'] }).complete).toBe(true);
});
test('historical rows and references do not constrain the primary scanner', () => {
  const mixed = [row, { ...row, id: 'old', scan_id: 'other', scanner_id: 'legacy' }];
  expect(assess(mixed).complete).toBe(true);
  expect(assess(mixed, { coverage_summary: { completedScanners: scan.scanners_run, failedScanners: [],
    skippedScanners: [], applicableScanners: scan.scanners_run, scanners: [], partialCoverage: false,
    limitations: [], coverageStatus: 'complete', findingOutcome: 'vulnerability_found' } }).complete).toBe(true);
  expect(assess(mixed, { coverage_status: 'partial_coverage', scanners_failed: ['other'] }).label).toBe('Partial coverage');
  expect(assess(mixed.slice(1), scan).complete).toBe(true);
});
test('identity and distribution checks remain independent', () => {
  expect(assess([row, row]).complete).toBe(false);
  expect(assess([{ ...row, scanner_id: ' ' }]).complete).toBe(false);
  expect(assess([{ ...row, severity: 'critical' }]).mismatch).toBe('severity');
});
