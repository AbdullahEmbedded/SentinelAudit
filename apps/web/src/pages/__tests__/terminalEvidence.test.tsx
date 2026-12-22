import { afterEach, expect, test, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import type { AuditScan, ScanFindingOutcome } from '@sentinelaudit/contracts';
import { Layout } from '../../components/Layout';
import { AuditDetail } from '../AuditDetail';
import { api } from '../../services/api';
import { assessFindings, normalizeFindings } from '../../services/findings';
import { presentScan, reconcile, validateScan } from '../../services/scanPresentation';
import { beginIdentity } from '../../services/session';

const yes = 'vulnerability_found', no = 'no_vulnerabilities_found', unknown = 'unknown';
const time = '2026-06-11T08:10:00.000Z';
const row = { audit_id: 'a', id: 'f', scan_id: 'new', scanner_id: 'alpha', title: 'Check configuration',
  severity: 'medium', rule_id: 'demo', created_at: time, category: 'test', description: 'Example',
  recommendation: 'Review', evidence: 'PRIVATE_FIXTURE' };

function terminal(outcomes: Record<string, ScanFindingOutcome>, partial = false, count = 1) {
  const ids = Object.keys(outcomes);
  const status = partial ? 'partial_coverage' : 'complete';
  const outcome = count ? yes : no;
  return validateScan({
    id: 'new', audit_id: 'a', scan_status: 'completed', created_at: time, isolation_type: 'local',
    total_findings: count, medium_count: count, high_count: 0, low_count: 0, info_count: 0, critical_count: 0,
    scanners_run: ids, scanners_failed: [], scanners_skipped: [], coverage_status: status, finding_outcome: outcome,
    coverage_summary: { applicableScanners: ids, completedScanners: ids, failedScanners: [], skippedScanners: [],
      findingOutcome: outcome, coverageStatus: status, partialCoverage: partial, limitations: partial ? ['db_stale'] : [],
      scanners: ids.map(scannerId => ({ scannerId, executionCompleted: true, findingOutcome: outcomes[scannerId],
        coverageStatus: partial && outcomes[scannerId] === unknown ? status : 'complete', limitations: [] })) },
  }, 'a');
}
const single = terminal({ alpha: yes });
const both = terminal({ alpha: yes, beta: no });
const disputed = terminal({ alpha: no, beta: yes }, true);
const vague = terminal({ beta: yes, alpha: unknown }, true);
const compact = (scan: AuditScan) => ({ ...scan, coverage_summary: { ...scan.coverage_summary!, scanners: [] } });
const omit = (scan: AuditScan) => ({ ...scan, coverage_summary: undefined });
const previous = { ...single, id: 'previous', created_at: '2026-06-01T00:00:00Z' };
const ack = { status: 'queued', scanId: 'new', jobId: 'job', message: 'Accepted' } as const;

function combine(start: AuditScan, next: AuditScan) {
  const result = reconcile(start, next);
  if (!result || !('scan_status' in result)) throw Error('Expected compatible terminal evidence');
  return result;
}
function assess(record: AuditScan) {
  return assessFindings(presentScan(record, false, false), normalizeFindings([row], 'a'));
}
afterEach(() => { vi.unstubAllGlobals(); beginIdentity(); });

test.each([
  ['replacement', terminal({ beta: yes }), single], ['addition', single, both], ['removal', both, single],
  ['compact substitution', compact(single), compact(terminal({ beta: yes }))],
  ['omitted details', omit(single), omit(both)], ['zero results', terminal({ alpha: no }, false, 0), terminal({ beta: no }, false, 0)],
  ['empty run', single, { ...single, scanners_run: [] }], ['duplicate run', both, { ...both, scanners_run: ['alpha', 'alpha'] }],
  ['cross-audit', single, { ...single, audit_id: 'b' }], ['failed membership', single, { ...single, scanners_failed: ['other'] }],
  ['skipped membership', single, { ...single, scanners_skipped: ['other'] }],
  ['outcome exchange', both, terminal({ alpha: no, beta: yes })],
  ['negative becomes positive', disputed, terminal({ alpha: yes, beta: yes }, true)],
  ['positive becomes negative', terminal({ alpha: yes, beta: yes }, true), disputed],
] satisfies [string, AuditScan, AuditScan][])('terminal disagreement: %s', (_, first, last) => {
  expect(reconcile(first, last)).toBeNull();
});

test.each([
  ['repeat', both], ['reorder', terminal({ beta: no, alpha: yes })], ['compact', compact(both)],
  ['omit', omit(both)], ['unknown', terminal({ alpha: unknown, beta: unknown })],
] as const)('compatible details in either direction: %s', (_, other) => {
  for (const result of [combine(both, other), combine(other, both)]) {
    expect(assess(result).complete).toBe(true);
    expect(result.coverage_summary?.scanners.map(s => s.findingOutcome).sort()).toEqual([no, yes]);
  }
});

test.each([
  [disputed, compact(disputed), vague], [vague, disputed, omit(disputed)],
  [disputed, vague, compact(vague)], [compact(vague), vague, disputed],
])('definitive negative survives sequence %#', (first, second, third) => {
  const record = combine(combine(first, second), third);
  expect(assess(record)).toMatchObject({ label: 'Coverage unconfirmed', outcomeMismatch: true });
  expect(vague.coverage_summary?.scanners.find(item => item.scannerId === 'alpha')?.findingOutcome).toBe(unknown);
});

test('complementary knowledge is retained by scanner, regardless of position', () => {
  const a = terminal({ alpha: yes, beta: unknown }, true);
  const b = terminal({ beta: no, alpha: unknown }, true);
  const merged = combine(a, b);
  expect(assess(merged).label).toBe('Partial coverage');
  expect(reconcile(merged, terminal({ alpha: yes, beta: yes }, true))).toBeNull();
  expect(reconcile(merged, disputed)).toBeNull();
});

test('queue freshness and lifecycle are separate from same-terminal comparison', () => {
  const newer = terminal({ beta: yes });
  expect(reconcile(ack, newer, previous)).toEqual(newer);
  expect(reconcile(ack, { ...newer, created_at: previous.created_at }, previous)).toBeNull();
  expect(reconcile(ack, { ...newer, created_at: '2026-05-01T00:00:00Z' }, previous)).toBeNull();
  const running = { ...newer, scan_status: 'scanning' as const, scanners_run: [] };
  expect(reconcile(running, newer)).toBe(newer);
  expect(reconcile(newer, running)).toBe(newer);
});

test('successive real service responses retain negative evidence through compaction', async () => {
  const records = [disputed, compact(disputed), vague];
  vi.stubGlobal('fetch', async () => Response.json({ data: records.shift() }));
  const initial = await api.triggerScan('a');
  if (!('scan_status' in initial)) throw Error('expected synchronous result');
  const middle = combine(initial, (await api.getScan('a'))!);
  const final = combine(middle, (await api.getScan('a'))!);
  expect(assess(final).outcomeMismatch).toBe(true);
  expect(records).toHaveLength(0);
});

test.each([
  ['replacement', terminal({ beta: yes }), single, 'Coverage unavailable', /Scan responses disagree/],
  ['negative to unknown', disputed, vague, 'Coverage unconfirmed', /reported no vulnerabilities/],
] as const)('real POST and GET render %s consistently', async (_, start, next, label, warning) => {
  let posts = 0, reads = 0;
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const reply = (data: unknown) => Response.json({ data });
    if (url.endsWith('/auth/me')) return reply({ id: 'user', role: 'auditor', email: 'user@example.invalid' });
    if (url.endsWith('/a')) return reply({ id: 'a', project_name: 'Example', input_mode: 'source_code',
      authorization_confirmed: true, status: 'scan_complete', created_at: time });
    if (url.endsWith('/inspection')) return reply({ inspection_status: 'completed' });
    if (url.endsWith('/reports')) return reply([]);
    if (url.includes('/findings?assessment=1')) {
      reads++;
      const currentScan = reads === 1 ? previous : reads === 2 ? next : start;
      const currentRows = posts ? [row] : [{ ...row, scan_id: previous.id }];
      const groups = { selected: [] as number[], historical: [] as number[], uncertain: [] as number[] };
      const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      const scanId = typeof currentScan?.id === 'string' ? currentScan.id : null;
      currentRows.forEach((item, index) => {
        if (!scanId || !item?.scan_id) groups.uncertain.push(index);
        else if (item.scan_id !== scanId) groups.historical.push(index);
        else {
          groups.selected.push(index);
          if (item.severity && Object.hasOwn(counts, item.severity)) counts[item.severity as keyof typeof counts]++;
        }
      });
      const complete = currentScan?.scan_status === 'completed' && currentScan?.coverage_status === 'complete';
      const total = groups.selected.length;
      return reply({
        auditId: 'a',
        scan: currentScan,
        findings: currentRows,
        assessment: {
          selectedScanId: scanId,
          complete,
          counts,
          total,
          findingIndexes: groups,
          coverage: typeof currentScan?.coverage_status === 'string' ? currentScan.coverage_status : null,
          warnings: [],
          advisoryWarnings: [],
          limitations: [],
          outcome: total ? 'vulnerability_found' : complete ? 'no_vulnerabilities_found' : 'unknown',
        },
      });
    }
    if (url.endsWith('/findings')) return reply(posts ? [row] : [{ ...row, scan_id: previous.id }]);
    if (!url.endsWith('/scan')) throw Error(url);
    if (init.method === 'POST') { posts++; return reply(start); }
    reads++;
    return reply(reads === 1 ? previous : reads === 2 ? next : start);
  });
  render(<MemoryRouter initialEntries={['/audits/a']}><Routes><Route element={<Layout />}>
    <Route path="/audits/:id" element={<AuditDetail />} />
  </Route></Routes></MemoryRouter>);
  fireEvent.click(await screen.findByText('Re-run Security Scan'));
  await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(warning));
  for (const selector of ['.flow-meta', '#scanning > .flow-note', '#findings header', '#reports'])
    expect(document.querySelector(selector)).toHaveTextContent(label);
  expect(document.querySelector('#findings dl')).toBeNull();
  expect(document.querySelector('#reports')).toHaveTextContent('Latest scan findings unavailable');
  expect(screen.getByText(row.title)).toBeVisible();
  expect(document.body.innerHTML).not.toContain(row.evidence);
  expect(document.querySelector('#scanning aside')).toHaveTextContent('Coverage complete');
  if (label === 'Coverage unavailable') {
    const button = screen.getByText('Re-run Security Scan');
    expect(button).toBeDisabled();
    fireEvent.click(button);
    expect(document.querySelector('.flow-meta')).toHaveTextContent(label);
  }
  expect([posts, reads]).toEqual([1, 2]);
});
