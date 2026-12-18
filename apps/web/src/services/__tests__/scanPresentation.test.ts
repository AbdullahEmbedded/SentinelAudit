import { expect, test } from 'vitest';
import type { AuditScan } from '@sentinelaudit/contracts';
import { presentScan, validateScan, validateStart } from '../scanPresentation';

const record: AuditScan = {
  id: 'scan', audit_id: 'audit', scan_status: 'completed', total_findings: 0, critical_count: 0,
  high_count: 0, medium_count: 0, low_count: 0, info_count: 0, isolation_type: 'fixture',
  scanners_run: ['gitleaks'], scanners_skipped: [], scanners_failed: [], created_at: '2026-12-13',
  coverage_status: 'complete', finding_outcome: 'no_vulnerabilities_found',
};

test.each([
  ['unsupported_ecosystem', 'Unsupported ecosystem'], ['scanner_unavailable', 'Scanner unavailable'],
  ['missing_lockfile', 'Required lockfile missing'], ['db_unavailable', 'Scanner database unavailable'],
  ['scanner_execution_failure', 'Scanner execution failed'], ['partial_coverage', 'No applicable scanner'],
] as const)('no assessed scope for %s without execution', (status, label) => {
  const view = presentScan({ ...record, scanners_run: [], coverage_status: status, finding_outcome: 'unknown' }, false, false);
  expect(view.complete).toBe(false);
  expect(view.label).toContain(label);
  expect(view.label).not.toMatch(/Partial coverage/);
});

test('partial and complete require evidence, explicit status and consistent outcomes', () => {
  expect(presentScan(record, false, false).complete).toBe(true);
  expect(presentScan({ ...record, coverage_status: 'partial_coverage', scanners_failed: ['fixture'] }, false, false).label).toBe('Partial coverage');
  expect(presentScan({ ...record, finding_outcome: 'unknown' }, false, false).complete).toBe(false);
  expect(presentScan({ ...record, coverage_status: undefined }, false, false).complete).toBe(false);
  expect(presentScan({ ...record, scanners_run: [] }, false, false).complete).toBe(false);
  expect(presentScan({ ...record, scan_status: 'failed' }, false, false).label).toContain('Scan failed');
  expect(presentScan(null, false, false).label).toBe('No scan recorded');
});

test('validates persisted, queued, wrong-audit and malformed wire shapes separately', () => {
  expect(validateStart(record, 'audit')).toEqual(record);
  const receipt = { status: 'queued' as const, scanId: 's', jobId: 'j', message: 'Queued' };
  expect(validateStart(receipt, 'audit')).toEqual(receipt);
  expect(() => validateScan(record, 'other')).toThrow();
  for (const invalid of [{ status: 'queued' }, { ...record, scanners_run: null }, { ...receipt, jobId: '' }, {}]) {
    expect(() => validateStart(JSON.parse(JSON.stringify(invalid)), 'audit')).toThrow();
  }
});
