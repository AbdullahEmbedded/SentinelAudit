import { afterEach, expect, test, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes, Link } from 'react-router-dom';
import { Layout } from '../../components/Layout';
import { beginIdentity } from '../../services/session';
import { AuditDetail } from '../AuditDetail';

const found = 'vulnerability_found';
const none = 'no_vulnerabilities_found';
const ids = ['gitleaks', 'semgrep'];
const time = '2026-11-01T12:00:00Z';
const audit = { id: 'a', project_name: 'Example', created_at: time, status: 'scan_complete',
  input_mode: 'source_code', authorization_confirmed: true };
const row = { id: 'f', audit_id: 'a', scan_id: 'one', scanner_id: ids[0], severity: 'medium',
  rule_id: 'check', title: 'Review this row', category: 'test', description: 'Fixture',
  recommendation: 'Check', evidence: 'PRIVATE_SENTINEL', created_at: time };
function record(outcomes = [none, found]) {
  return {
    id: 'one', audit_id: 'a', scan_status: 'completed', created_at: time, isolation_type: 'local',
    total_findings: 1, critical_count: 0, high_count: 0, medium_count: 1, low_count: 0, info_count: 0,
    scanners_run: ids, scanners_failed: [], scanners_skipped: [],
    coverage_status: 'complete', finding_outcome: found,
    coverage_summary: { applicableScanners: ids, completedScanners: ids, failedScanners: [],
      skippedScanners: [], partialCoverage: false, limitations: [], coverageStatus: 'complete',
      findingOutcome: found, scanners: outcomes.map((findingOutcome, i) => ({
        scannerId: ids[i], executionCompleted: true, coverageStatus: 'complete', findingOutcome, limitations: [],
      })) },
  };
}
const valid = record([found, none]);
const fresh = { ...valid, id: 'two', created_at: '2026-11-02T12:00:00Z' };
const ack = { status: 'queued', scanId: 'two', jobId: 'job', message: 'Accepted' };
const current = { ...row, id: 'new', scan_id: 'two', title: 'New result' };
const history = () => document.querySelector('#scanning aside');
const overview = () => document.querySelector('.flow-meta');
const post = () => fireEvent.click(screen.getByText('Re-run Security Scan'));

afterEach(() => { vi.unstubAllGlobals(); beginIdentity(); });

function wrapAssessment(auditId: string, scanRec: Record<string, unknown> | null, raw: unknown[]) {
  const groups = { selected: [] as number[], historical: [] as number[], uncertain: [] as number[] };
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const scanId = typeof scanRec?.id === 'string' ? scanRec.id : null;
  raw.forEach((value, index) => {
    const item = value as { scan_id?: string; severity?: keyof typeof counts } | null;
    if (!scanId || !item?.scan_id) groups.uncertain.push(index);
    else if (item.scan_id !== scanId) groups.historical.push(index);
    else {
      groups.selected.push(index);
      if (item.severity && Object.hasOwn(counts, item.severity)) counts[item.severity]++;
    }
  });
  const complete = scanRec?.scan_status === 'completed' && scanRec?.coverage_status === 'complete';
  const total = groups.selected.length;
  return {
    auditId,
    scan: scanRec,
    findings: raw,
    assessment: {
      selectedScanId: scanId,
      complete,
      counts,
      total,
      findingIndexes: groups,
      coverage: typeof scanRec?.coverage_status === 'string' ? scanRec.coverage_status : null,
      warnings: [],
      advisoryWarnings: [],
      limitations: [],
      outcome: total ? 'vulnerability_found' : complete ? 'no_vulnerabilities_found' : 'unknown',
    },
  };
}

// Only replace HTTP. The real service, validation, session and workspace all run.
async function mount(scan: object, rows: unknown[], options: {
  code?: number; start?: object; next?: object; refresh?: number;
} = {}) {
  beginIdentity();
  let posts = 0;
  let replaced = false;
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const response = (data: unknown, status = 200) => Response.json({ data }, { status });
    if (url.endsWith('/auth/me')) return response({ id: 'first', role: 'auditor', email: 'a@example.invalid' });
    if (url.endsWith('/auth/login')) {
      replaced = true;
      return response({ user: { id: 'second', role: 'viewer', email: 'b@example.invalid' } });
    }
    if (url.endsWith('/reports')) return response([]);
    if (replaced && url.includes('/findings?assessment=1')) return response(wrapAssessment(url.includes('/b/') ? 'b' : 'a', null, []));
    if (replaced && url.endsWith('/scan')) return response(null, 404);
    if (replaced && url.endsWith('/findings')) return response([]);
    if (url.endsWith('/b')) return response({ ...audit, id: 'b', project_name: 'Second project' });
    if (url.includes('/b/scan')) return response(null, 404);
    if (url.includes('/b/findings?assessment=1')) return response(wrapAssessment('b', null, []));
    if (url.includes('/b/findings')) return response([]);
    if (url.endsWith('/a')) return response(audit);
    if (url.endsWith('/inspection')) return response({ inspection_status: 'completed' });
    if (url.includes('/findings?assessment=1')) {
      const currentScan = (posts ? options.next ?? scan : scan) as Record<string, unknown>;
      const currentRows = posts ? [...rows, current] : rows;
      return posts && options.refresh && options.refresh >= 400
        ? response({}, options.refresh)
        : response(wrapAssessment('a', currentScan, currentRows));
    }
    if (url.endsWith('/findings')) return posts ? response([...rows, current], options.refresh) : response(rows);
    if (!url.endsWith('/scan')) throw Error(url);
    if (init.method === 'POST') {
      posts++;
      return posts > 1 ? response({}, 500) : response(options.start, options.code ?? 500);
    }
    return response(posts ? options.next ?? scan : scan);
  });
  render(<MemoryRouter initialEntries={['/audits/a']}>
    <Link to="/audits/b">Switch audit</Link>
    <Routes><Route element={<Layout />}><Route path="/audits/:id" element={<AuditDetail />} /></Route></Routes>
  </MemoryRouter>);
  await screen.findByText('Back to Audit History');
  return () => posts;
}

test('matching totals cannot override the primary negative outcome on any surface', async () => {
  await mount(record(), [{ ...row, correlated_findings: [{ scanner_id: ids[1] }] }]);
  for (const selector of ['.flow-meta', '#scanning', '#findings', '#reports'])
    expect(document.querySelector(selector)).toHaveTextContent('Coverage unconfirmed');
  expect(screen.getByRole('alert')).toHaveTextContent('reported no vulnerabilities');
  expect(document.querySelector('#findings dl')).toBeNull();
  expect(document.querySelector('#reports')).toHaveTextContent('Latest scan findings unavailable');
  expect(screen.getByText(row.title)).toBeVisible();
  expect(document.body.innerHTML).not.toContain(row.evidence);
});

test('one conflicting primary invalidates a mixed assessment without hiding either row', async () => {
  await mount({ ...record(), medium_count: 2, total_findings: 2 },
    [row, { ...row, id: 'second', scanner_id: ids[1] }]);
  expect(overview()).toHaveTextContent('Coverage unconfirmed');
  expect(screen.getAllByText(row.title)).toHaveLength(2);
});

test.each([
  ['separate outcomes', valid], ['correlated detections', record([found, found])],
  ['compacted', record([])], ['omitted', { ...valid, coverage_summary: undefined }],
] as const)('accepts %s and unrelated historical detection', async (_, scan) => {
  await mount(scan, [{ ...row, correlated_findings: [{ scanner_id: 'secondary' }] },
    { ...row, id: 'past', scanner_id: ids[1], scan_id: 'older' }]);
  expect(overview()).toHaveTextContent('Coverage complete');
  expect(screen.getByText('Other scan')).toBeVisible();
  expect(document.querySelector('#reports')).toHaveTextContent('Latest scan findings 1');
});

test('scoped zero findings are valid with two negative outcomes', async () => {
  const zero = record([none, none]);
  await mount({ ...zero, total_findings: 0, medium_count: 0, finding_outcome: none,
    coverage_summary: { ...zero.coverage_summary, findingOutcome: none } }, []);
  expect(overview()).toHaveTextContent('Coverage complete');
  expect(screen.getByText(/No findings reported in the completed/)).toBeVisible();
});

test.each([found, none])('partial assessment checks explicit primary outcome %s', async primary => {
  const partial = record([primary, found]);
  await mount({ ...partial, coverage_status: 'partial_coverage', coverage_summary: {
    ...partial.coverage_summary, partialCoverage: true, coverageStatus: 'partial_coverage',
    limitations: ['db_stale'], scanners: partial.coverage_summary.scanners.map(detail => ({
      ...detail, limitations: ['db_stale'], coverageStatus: 'partial_coverage',
    })) } }, [row]);
  expect(overview()).toHaveTextContent(primary === found ? 'Partial coverage' : 'Coverage unconfirmed');
});

test.each([
  ['origin', valid, { ...row, scanner_id: 'missing' }, 500],
  ['severity', valid, { ...row, severity: 'critical' }, 409],
  ['outcome', record(), row, 500], ['valid', valid, row, 500],
] as const)('historical confidence survives %s transition', async (name, scan, finding, code) => {
  const calls = await mount(scan, [finding], { code });
  const label = name === 'valid' ? 'Coverage complete' : 'Coverage unconfirmed';
  expect(overview()).toHaveTextContent(label);
  post();
  await waitFor(() => expect(overview()).toHaveTextContent('Coverage unavailable'));
  expect(history()).toHaveTextContent(label);
  expect(screen.getByText(row.title)).toBeVisible();
  expect(calls()).toBe(1);
});

test.each([202, 409, 200])('outcome contradiction survives reconciliation %i', async code => {
  const disputed = { ...fresh, coverage_summary: record().coverage_summary };
  await mount(valid, [row], { code, start: code === 202 ? ack : disputed, next: disputed });
  post();
  await screen.findByText(current.title);
  await waitFor(() => expect(overview()).toHaveTextContent('Coverage unconfirmed'));
  expect(screen.getByText(/reported no vulnerabilities/)).toBeVisible();
});

test('a fresh valid scan replaces current confidence and bounds prior history to one assessment', async () => {
  const calls = await mount(record(), [row], { code: 202, start: ack, next: fresh });
  post();
  await waitFor(() => expect(overview()).toHaveTextContent('Coverage complete'));
  expect(history()).toHaveTextContent('Coverage unconfirmed');
  expect(screen.getByText('Other scan')).toBeVisible();
  post();
  await waitFor(() => expect(overview()).toHaveTextContent('Coverage unavailable'));
  expect(history()).toHaveTextContent('Coverage complete');
  expect(document.querySelectorAll('#scanning aside')).toHaveLength(1);
  expect(calls()).toBe(2);
  fireEvent.click(screen.getByText('Switch audit'));
  await screen.findByText('Second project');
  expect(history()).toBeNull();
  expect(screen.queryByText(row.title)).toBeNull();
});

test.each([500, 401, 403])('refresh %i retains history only with continuing access', async refresh => {
  await mount(record(), [row], { code: 202, start: ack, next: fresh, refresh });
  post();
  if (refresh === 500) {
    await screen.findByText(/Showing historical results only/);
    expect(history()).toHaveTextContent('Coverage unconfirmed');
    expect(screen.getByText(row.title)).toBeVisible();
  } else {
    if (refresh === 401) {
      await screen.findByText(/session has expired/);
      expect(history()).toBeNull();
      expect(screen.queryByText(row.title)).toBeNull();
      fireEvent.change(screen.getByLabelText('Email address'), { target: { value: 'b@example.invalid' } });
      fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'synthetic' } });
      fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
      expect(await screen.findByText('Run Security Scan')).toBeDisabled();
    } else await screen.findByText('Audit access unavailable.');
    expect(history()).toBeNull();
    expect(screen.queryByText(row.title)).toBeNull();
  }
});
test.each(['failed', 'skipped', 'unrecorded'])('a %s scanner cannot supply a current finding', async disposition => {
  await mount({ ...valid, coverage_summary: undefined, scanners_run: [ids[1]],
    scanners_failed: disposition === 'failed' ? [ids[0]] : [],
    scanners_skipped: disposition === 'skipped' ? [ids[0]] : [] }, [row]);
  expect(overview()).toHaveTextContent('Coverage unconfirmed');
  expect(screen.getByRole('alert')).toHaveTextContent('without a recorded successful run');
  expect(screen.getByText(row.title)).toBeVisible();
});

test('malformed detail cannot become an omitted scanner outcome', async () => {
  await mount(record(['invalid', found]), [row]);
  expect(overview()).toHaveTextContent('Coverage unavailable');
  expect(screen.getByRole('alert')).toHaveTextContent('incomplete or invalid');
});

test.each(['exchange', 'compaction'])('terminal %s cannot silently erase negative evidence', async mode => {
  const start = { ...fresh, coverage_summary: record().coverage_summary };
  const next = mode === 'exchange' ? fresh : { ...fresh, coverage_summary: undefined };
  await mount(valid, [row], { code: 200, start, next });
  post();
  await screen.findByText(current.title);
  const message = mode === 'exchange' ? /Scan responses disagree/ : /reported no vulnerabilities/;
  expect(await screen.findByText(message)).toBeVisible();
  expect(overview()).not.toHaveTextContent('Coverage complete');
  expect(document.querySelector('#findings dl')).toBeNull();
});
