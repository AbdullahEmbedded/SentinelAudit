import { validateScan } from '../../services/scanPresentation';
import type { AuditScan } from '@sentinelaudit/contracts';
import { AuditRole } from '../../components/AuditAccess';
import { act, render, within, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { vi, describe, beforeEach, test, expect } from 'vitest';
import { AuditDetail } from '../AuditDetail';
import { api, ApiClientError } from '../../services/api';

vi.mock('../../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../services/api')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      getAudit: vi.fn(),
      getInspection: vi.fn(),
      getAssessment: vi.fn(fixtureAssessment),
      getScan: vi.fn(),
      getFindings: vi.fn(),
      downloadReport: vi.fn(),
      listSavedReports: vi.fn().mockResolvedValue([]),
      saveReport: vi.fn(),
      downloadSavedReport: vi.fn(),
      deleteAudit: vi.fn(),
      triggerInspection: vi.fn(),
      triggerScan: vi.fn(),
    },
  };
});

// Adapt the existing per-scan fixtures to one wire response. Production fetches it once.
async function fixtureAssessment(auditId: string) {
  const [record, raw] = await Promise.all([api.getScan(auditId), api.getFindings(auditId)]);
  const rows: unknown[] = Array.isArray(raw) ? raw : [];
  const groups = { selected: [] as number[], historical: [] as number[], uncertain: [] as number[] };
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  rows.forEach((value, index) => {
    const row = value as { scan_id?: string; severity?: keyof typeof counts } | null;
    if (!record || !row?.scan_id) groups.uncertain.push(index);
    else if (row.scan_id !== record.id) groups.historical.push(index);
    else {
      groups.selected.push(index);
      if (row.severity && Object.hasOwn(counts, row.severity)) counts[row.severity]++;
    }
  });
  const complete = record?.scan_status === 'completed' && record.coverage_status === 'complete';
  const total = groups.selected.length;
  return { auditId, scan: record, findings: raw, assessment: {
    selectedScanId: record?.id ?? null, complete, counts, total, findingIndexes: groups,
    coverage: record?.coverage_status ?? null, warnings: [], advisoryWarnings: [], limitations: [],
    outcome: total ? 'vulnerability_found' : complete ? 'no_vulnerabilities_found' : 'unknown',
  } };
}

function renderDetail(id = 'audit-1', role = 'auditor') {
  return render(
    <MemoryRouter initialEntries={[`/audits/${id}`]}>
      <Routes>
        <Route path="/audits/:id" element={<AuditRole.Provider value={role}><AuditDetail /></AuditRole.Provider>} />
      </Routes>
    </MemoryRouter>
  );
}

describe('AuditDetail', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  test('loads audit, scan severity counts, findings, and triggers report download', async () => {
    vi.mocked(api.getAudit).mockResolvedValueOnce({
      id: 'audit-1',
      project_name: 'Demo Service',
      input_mode: 'source_code',
      target_url: null,
      original_filename: 'demo.zip',
      stored_filename: 'rand.zip',
      uploaded_file_size: 4096,
      authorization_confirmed: true,
      scope_description: 'API',
      status: 'completed',
      created_at: '2026-11-01T00:00:00.000Z',
      updated_at: '2026-11-01T00:00:00.000Z',
    });
    vi.mocked(api.getInspection).mockResolvedValueOnce(null);
    vi.mocked(api.getScan).mockResolvedValueOnce({
      id: 'scan-1',
      audit_id: 'audit-1',
      scan_status: 'completed', scanners_run: ['gitleaks'], scanners_failed: [], scanners_skipped: [],
      isolation_type: 'fixture', coverage_status: 'complete', finding_outcome: 'vulnerability_found',
      total_findings: 1,
      critical_count: 1,
      high_count: 0,
      medium_count: 0,
      low_count: 0,
      info_count: 0,
      created_at: '2026-11-01T00:01:00.000Z',
    });
    vi.mocked(api.getFindings).mockResolvedValueOnce([
      {
        id: 'find-1',
        scan_id: 'scan-1',
        audit_id: 'audit-1',
        scanner_id: 'gitleaks',
        rule_id: 'aws-access-token',
        category: 'secret',
        severity: 'critical',
        title: 'Hardcoded AWS Key',
        description: 'Fake AWS key detected in config.ts',
        file_path: 'src/config.ts',
        line_number: 12,
        recommendation: 'Move secret to environment variable.',
        created_at: '2026-11-01T00:01:00.000Z',
      },
    ]);

    const blob = new Blob(['# Report'], { type: 'text/markdown' });
    vi.mocked(api.downloadReport).mockResolvedValueOnce({
      blob,
      filename: 'sentinelaudit-report-audit-1.md',
    });
    const createObjectUrl = vi.fn(() => 'blob:mock-url');
    const revokeObjectUrl = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    vi.stubGlobal('URL', { ...URL, createObjectURL: createObjectUrl, revokeObjectURL: revokeObjectUrl });

    renderDetail('audit-1');

    expect(await screen.findByRole('heading', { name: 'Demo Service' })).toBeInTheDocument();
    expect(screen.getByText('Hardcoded AWS Key')).toBeInTheDocument();
    expect(screen.getByText(/gitleaks · aws-access-token · src\/config\.ts:12/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Report \(MD\)/i }));
    await waitFor(() => expect(api.downloadReport).toHaveBeenCalledWith('audit-1', 'markdown'));

    vi.mocked(api.downloadReport).mockRejectedValueOnce(new ApiClientError('Report unavailable', 500));
    fireEvent.click(screen.getByRole('button', { name: /Report \(JSON\)/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Report unavailable');

    expect(click).toHaveBeenCalledTimes(1);
    expect(revokeObjectUrl).toHaveBeenCalledWith('blob:mock-url');
    click.mockRestore();
    vi.unstubAllGlobals();
  });

  test('renders not-found state when getAudit rejects with 404', async () => {
    vi.mocked(api.getAudit).mockRejectedValueOnce(new ApiClientError('Audit not found.', 404));

    renderDetail('missing-id');

    expect(await screen.findByText('Audit not found.')).toBeInTheDocument();
  });

  test('C3.1 Retry Inspection displays pending status returned from cloud durable queue', async () => {
    vi.mocked(api.getAudit).mockResolvedValueOnce({
      id: 'audit-retry-1',
      project_name: 'Cloud Retry App',
      input_mode: 'source_code',
      target_url: null,
      original_filename: 'cloud.zip',
      stored_filename: 'tenants/u1/uploads/rand.zip',
      uploaded_file_size: 2048,
      authorization_confirmed: true,
      scope_description: 'Cloud',
      status: 'created',
      created_at: '2026-12-07T00:00:00.000Z',
      updated_at: '2026-12-07T00:00:00.000Z',
    });
    vi.mocked(api.getInspection).mockResolvedValueOnce({
      id: 'insp-retry-1',
      audit_id: 'audit-retry-1',
      inspection_status: 'failed',
      project_root_count: 0,
      total_files: 0,
      total_directories: 0,
      total_uncompressed_bytes: 0,
      total_extracted_bytes: 0,
      detected_languages: [],
      detected_frameworks: [],
      detected_components: [],
      detected_technologies: [],
      dependency_manifests: [],
      lockfiles: [],
      configuration_files: [],
      api_specifications: [],
      skipped_entries: [],
      error_message: 'Previous attempt timed out',
      created_at: '2026-12-07T00:00:00.000Z',
    });
    vi.mocked(api.getScan).mockResolvedValueOnce(null);
    vi.mocked(api.getFindings).mockResolvedValueOnce([]);
    vi.mocked(api.triggerInspection).mockResolvedValueOnce({
      id: 'insp-retry-1',
      audit_id: 'audit-retry-1',
      inspection_status: 'pending',
      project_root_count: 0,
      total_files: 0,
      total_directories: 0,
      total_uncompressed_bytes: 0,
      total_extracted_bytes: 0,
      detected_languages: [],
      detected_frameworks: [],
      detected_components: [],
      detected_technologies: [],
      dependency_manifests: [],
      lockfiles: [],
      configuration_files: [],
      api_specifications: [],
      skipped_entries: [],
      created_at: '2026-12-07T00:00:00.000Z',
    });

    renderDetail('audit-retry-1');

    const retryBtn = await screen.findByRole('button', { name: /Retry Inspection/i });
    fireEvent.click(retryBtn);

    await waitFor(() => expect(api.triggerInspection).toHaveBeenCalledWith('audit-retry-1'));
    expect(await screen.findByText(/Waiting for Inspection/i)).toBeInTheDocument();
  });
});

const audit = {
  id: 'audit-1', project_name: 'Fixture', input_mode: 'source_code' as const,
  target_url: null, original_filename: 'fixture.zip', stored_filename: 'private-name',
  uploaded_file_size: 1024, authorization_confirmed: true, scope_description: '',
  status: 'created', created_at: '2026-01-01', updated_at: '2026-01-01',
};
const inspection = {
  id: 'inspection', audit_id: audit.id, inspection_status: 'completed' as const,
  project_root_count: 1, total_files: 3, total_directories: 1, total_uncompressed_bytes: 123,
  total_extracted_bytes: 123, detected_languages: [], detected_frameworks: [],
  detected_components: [], detected_technologies: [], dependency_manifests: [],
  lockfiles: [], configuration_files: [], api_specifications: [], skipped_entries: [], created_at: audit.created_at,
};
function prepare() {
  vi.resetAllMocks();
  vi.mocked(api.getAssessment).mockImplementation(fixtureAssessment);
  vi.mocked(api.getAudit).mockResolvedValue(audit);
  vi.mocked(api.getInspection).mockResolvedValue(inspection);
  vi.mocked(api.getScan).mockResolvedValue(null);
  vi.mocked(api.getFindings).mockResolvedValue([]);
  vi.mocked(api.listSavedReports).mockResolvedValue([]);
}

describe('Technology inspection', () => {
  beforeEach(prepare);
  test('shows scoped evidence and keeps absent versions unknown', async () => {
    vi.mocked(api.getInspection).mockResolvedValue({
      ...inspection, skipped_entries: ['private-name'], lockfiles: ['/private-name/lock'],
      detected_technologies: [{ name: 'TypeScript', category: 'language', confidence: 'high', evidence: '<img src=x>' }],
    });
    renderDetail();
    expect(screen.getByLabelText('Loading audit')).toBeVisible();
    expect(await screen.findByText('TypeScript')).toBeVisible();
    expect(screen.getByText(/Version unknown/)).toBeVisible();
    expect(screen.getByText(/entries skipped/)).toBeVisible();
    expect(screen.getByText('<img src=x>').querySelector('img')).toBeNull();
    expect(document.body.textContent).not.toContain('private-name');
    expect(screen.getByText('Back to Audit History')).toHaveAttribute('href', '/audits');
    expect(screen.getByText('Review security scanning')).toHaveAttribute('href', '#scanning');
  });
  test('polls inspecting records until a terminal empty inventory', async () => {
    vi.mocked(api.getInspection).mockResolvedValueOnce({ ...inspection, inspection_status: 'inspecting' });
    renderDetail();
    expect(await screen.findByText('Inspecting archive')).toBeVisible();
    expect(await screen.findByText('No technologies detected.', {}, { timeout: 3500 })).toBeVisible();
    expect(api.getInspection).toHaveBeenCalledTimes(2);
  });
  test('does not request inspection for URL submissions', async () => {
    vi.mocked(api.getAudit).mockResolvedValue({ ...audit, input_mode: 'url_only' });
    renderDetail();
    expect(await screen.findByText(/Source-Code Inspection Unavailable/)).toBeVisible();
    expect(api.getInspection).not.toHaveBeenCalled();
  });
  test('separates unavailable inspection from completed detection', async () => {
    vi.mocked(api.getInspection).mockRejectedValue(new Error('private-name'));
    renderDetail();
    expect(await screen.findByText(/Inspection data unavailable/)).toBeVisible();
    expect(screen.queryByText(/private-name/)).toBeNull();
  });
});
const scan: AuditScan = {
  id: 'scan-1', audit_id: audit.id, scan_status: 'completed', scanners_run: ['gitleaks'],
  scanners_failed: [], scanners_skipped: [], isolation_type: 'fixture',
  coverage_status: 'complete', finding_outcome: 'no_vulnerabilities_found', total_findings: 0,
  critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, info_count: 0,
  created_at: audit.created_at,
};
describe('Scanner command center', () => {
  beforeEach(prepare);
  test('submits only the audit ID once and respects queue status', async () => {
    vi.mocked(api.triggerScan).mockResolvedValue({ scanId: 'new', jobId: 'job', status: 'queued', message: 'Security scan job enqueued for isolated worker execution.' });
    renderDetail();
    const button = await screen.findByText('Run Security Scan');
    fireEvent.click(button);
    fireEvent.click(button);
    expect(await screen.findByText('Queued')).toBeVisible();
    expect(vi.mocked(api.triggerScan).mock.calls).toEqual([[audit.id]]);
    expect(screen.getByText('Re-run Security Scan')).toBeDisabled();
    expect(screen.queryByText(/\d+%/)).toBeNull();
  });
  test('no scanner selection or execution without inspection', async () => {
    vi.mocked(api.getInspection).mockResolvedValue(null);
    renderDetail();
    expect(await screen.findByText('Run Security Scan')).toBeDisabled();
    expect(document.querySelector('#scanning input[type="checkbox"]')).toBeNull();
    expect(api.triggerScan).not.toHaveBeenCalled();
  });
  test('uses server scan_status over legacy status and reports failure', async () => {
    const failed = { ...scan, status: 'completed', scan_status: 'failed' as const, coverage_status: 'scanner_execution_failure' as const, scanners_run: [], scanners_failed: ['gitleaks'], error_message: 'private-name' };
    vi.mocked(api.getScan).mockResolvedValue(failed);
    renderDetail();
    expect((await screen.findAllByText(/Scan failed · Coverage incomplete/))[0]).toBeVisible();
    expect(document.body.textContent).not.toContain('private-name');
  });
  test('preserves partial coverage and guarded rerun errors', async () => {
    const partial: AuditScan = { ...scan, coverage_status: 'partial_coverage', scanners_skipped: ['fixture'] };
    vi.mocked(api.getScan).mockResolvedValue(partial);
    vi.mocked(api.triggerScan).mockRejectedValue(new ApiClientError('private-name', 409));
    renderDetail();
    fireEvent.click(await screen.findByText('Re-run Security Scan'));
    expect(await screen.findByRole('alert')).toHaveTextContent('Scan blocked');
    expect(screen.getAllByText('Partial coverage').length).toBeGreaterThan(0);
    expect(screen.getByText('Re-run Security Scan')).toBeDisabled();
  });
});
describe('Findings', () => {
  beforeEach(prepare);
  test('separates earlier rows and excludes raw evidence from markup', async () => {
    vi.mocked(api.getScan).mockResolvedValue({ ...scan, high_count: 1, total_findings: 1 });
    vi.mocked(api.getFindings).mockResolvedValue([{
      ...scan, id: 'finding', scan_id: 'previous', scanner_id: 'gitleaks', rule_id: 'fixture',
      severity: 'high', category: 'secrets', title: '<img src=x>', description: 'Example',
      file_path: '/private-name/file', evidence: 'private-name', recommendation: 'Review configuration',
    }]);
    renderDetail();
    fireEvent.click(await screen.findByText('<img src=x>'));
    expect(screen.getByText('Other scan')).toBeVisible();
    expect(screen.getByText('Evidence redacted')).toBeVisible();
    expect(within(screen.getByRole('table')).getByText('Review configuration')).toBeVisible();
    const reports = within(document.getElementById('reports')!);
    fireEvent.click(reports.getByText(/HIGH ·/));
    expect(reports.getByText('Review configuration')).toBeVisible();
    expect(screen.getByLabelText('high findings')).toHaveAttribute('value', '1');
    expect(document.body.innerHTML).not.toContain('private-name');
    expect(screen.getByText(/Returned rows differ/)).toBeVisible();
  });
  test('failed retrieval cannot become a clean result', async () => {
    vi.mocked(api.getFindings).mockRejectedValue(new Error('private-name'));
    renderDetail();
    expect(await screen.findByText(/Findings unavailable/)).toBeVisible();
    expect(screen.queryByText(/No findings reported/)).toBeNull();
  });
  test('only describes zero within confirmed scope', async () => {
    const completed: AuditScan = { ...scan, coverage_status: 'complete' };
    vi.mocked(api.getScan).mockResolvedValue(completed);
    renderDetail();
    expect(await screen.findByText(/No findings reported in the completed scan scope/)).toBeVisible();
    expect(screen.getByText('Go to report downloads')).toHaveAttribute('href', '#reports');
  });
});
describe('Report requests', () => {
  beforeEach(prepare);
  test('waits for explicit action and prevents overlapping requests', async () => {
    vi.mocked(api.downloadReport).mockReturnValue(new Promise(() => {}));
    renderDetail();
    const json = await screen.findByText('Report (JSON)');
    expect(api.downloadReport).not.toHaveBeenCalled();
    fireEvent.click(json);
    const md = screen.getByText('Report (MD)');
    expect(md).toBeDisabled();
    fireEvent.click(md);
    expect(vi.mocked(api.downloadReport).mock.calls).toEqual([[audit.id, 'json']]);
    expect(screen.getByText(/AI remediation are unavailable/)).toBeVisible();
  });
  test('presents access errors without private response details or automatic retry', async () => {
    vi.mocked(api.downloadReport).mockRejectedValue(new ApiClientError('private-name', 403));
    renderDetail();
    fireEvent.click(await screen.findByText('Report (MD)'));
    expect(await screen.findByRole('alert')).toHaveTextContent('Audit access unavailable');
    expect(api.downloadReport).toHaveBeenCalledTimes(1);
    expect(document.body.innerHTML).not.toContain('private-name');
  });
});
test('conflicting coverage metadata cannot declare a clean scope', async () => {
  prepare();
  const conflict: AuditScan = { ...scan, coverage_status: 'complete', coverage_summary: {
    findingOutcome: 'unknown', applicableScanners: ['gitleaks', 'fixture'], completedScanners: ['gitleaks'],
    skippedScanners: [], scanners: [], limitations: ['partial_coverage'],
    coverageStatus: 'partial_coverage', partialCoverage: true, failedScanners: ['fixture'],
  } };
  vi.mocked(api.getScan).mockResolvedValue(conflict);
  renderDetail();
  expect(await screen.findByText(/Results may be incomplete/)).toBeVisible();
  expect(screen.queryByText(/No findings reported in the completed/)).toBeNull();
});
describe('UI-R2 audit lifecycle', () => {
  beforeEach(prepare);
  test.each([new ApiClientError('conflict', 409), new ApiClientError('server', 500), new TypeError('offline')])(
    'separates historical success from a rejected request %s', async error => {
      vi.mocked(api.getScan).mockResolvedValue(scan);
      vi.mocked(api.triggerScan).mockRejectedValue(error);
      renderDetail();
      fireEvent.click(await screen.findByText('Re-run Security Scan'));
      await screen.findByRole('alert');
      for (const selector of ['.flow-meta', '#scanning', '#findings', '#reports']) {
        expect(document.querySelector(selector)).toHaveTextContent('Coverage unavailable');
      }
      expect(screen.getByText('Coverage complete for the reported scope').closest('aside')).toHaveTextContent('Historical scan');
      expect(api.triggerScan).toHaveBeenCalledTimes(1);
      expect(api.getScan).toHaveBeenCalledTimes(error instanceof ApiClientError && error.status === 409 ? 2 : 1);
    });

  test.each(['new', 'offline'])('bounds conflict reconciliation with %s refresh', async result => {
    vi.mocked(api.getScan).mockResolvedValueOnce(scan);
    if (result === 'new') vi.mocked(api.getScan).mockResolvedValue({ ...scan, id: 'next', created_at: '2026-01-02T00:00:00Z',
      scan_status: 'scanning', coverage_status: undefined, finding_outcome: 'unknown', scanners_run: [] });
    else vi.mocked(api.getScan).mockRejectedValue(new TypeError());
    vi.mocked(api.triggerScan).mockRejectedValue(new ApiClientError('conflict', 409));
    renderDetail();
    fireEvent.click(await screen.findByText('Re-run Security Scan'));
    expect(await screen.findByText(result === 'new' ? 'Scanning' : 'Status unavailable')).toBeVisible();
    expect(api.getScan).toHaveBeenCalledTimes(2);
    expect(document.querySelector('#findings')).not.toHaveTextContent('Coverage complete');
  });

  test('queue receipt survives stale GET and keeps earlier findings separate', async () => {
    vi.mocked(api.getScan).mockResolvedValue(scan);
    vi.mocked(api.triggerScan).mockResolvedValue({ status: 'queued', jobId: 'job', scanId: 'next', message: 'Enqueued' });
    vi.mocked(api.getFindings).mockResolvedValue([{ id: 'old', scan_id: scan.id, audit_id: audit.id,
      title: 'Previous result', description: 'Fixture', severity: 'low', scanner_id: 'gitleaks',
      rule_id: 'sample', category: 'secret', recommendation: '', created_at: audit.created_at }]);
    renderDetail();
    fireEvent.click(await screen.findByText('Re-run Security Scan'));
    expect(await screen.findByText('Queued')).toBeVisible();
    expect(screen.getByText('Other scan')).toBeVisible();
    expect(screen.queryByText('Total findings')).toBeNull();
    expect(screen.getByRole('table')).toHaveAccessibleName(/Expand a title/);
  });

  test.each([undefined, null, 'invalid'])('keeps other panels usable for invalid technologies %s', async technologies => {
    const data = { ...inspection, detected_languages: null, detected_frameworks: {}, dependency_manifests: 'broken',
      detected_technologies: [{ name: 'Valid' }, null, {}],
      detected_components: [null, { name: 'Incomplete', technologies }, { name: 'Valid component', technologies: ['React'] }] };
    vi.mocked(api.getInspection).mockResolvedValue(JSON.parse(JSON.stringify(data)));
    renderDetail();
    expect(await screen.findByText('Valid component')).toBeVisible();
    expect(screen.getByText('React')).toBeVisible();
    expect(screen.getByText('Incomplete').parentElement).toHaveTextContent('Unavailable');
    expect(screen.getByText('Valid').parentElement).toHaveTextContent('Version unknown');
    expect(screen.getByText('Report (MD)')).toBeEnabled();
    expect(screen.getByText('Run Security Scan')).toBeEnabled();
    expect(screen.getByText('Security findings')).toBeVisible();
  });

  test.each(['viewer', 'unknown', ''])('role %s cannot mutate an audit', async role => {
    vi.mocked(api.getInspection).mockResolvedValue({ ...inspection, inspection_status: 'failed' });
    renderDetail(audit.id, role);
    expect(await screen.findByText(/Read-only access.*retry inspection/)).toBeVisible();
    expect(screen.queryByText('Retry Inspection')).toBeNull();
    fireEvent.click(screen.getByText('Run Security Scan'));
    expect(api.triggerInspection).not.toHaveBeenCalled();
    expect(api.triggerScan).not.toHaveBeenCalled();
    expect(screen.getByText('Report (JSON)')).toBeEnabled();
  });

  test.each(['admin', 'auditor', 'viewer'])('eligible archive respects %s', async role => {
    renderDetail(audit.id, role);
    const action = await screen.findByText('Run Security Scan');
    if (role === 'viewer') {
      expect(action).toBeDisabled();
      fireEvent.click(action);
      expect(api.triggerScan).not.toHaveBeenCalled();
    } else expect(action).toBeEnabled();
  });
});

describe('UI-R4 workflow integrity', () => {
  beforeEach(prepare);
  const row = { id: 'result', audit_id: audit.id, scan_id: scan.id, title: 'Review me', severity: 'critical' as const,
    scanner_id: 'gitleaks', rule_id: 'demo', category: 'secret', description: 'Example', recommendation: 'Check', created_at: scan.created_at };
  const previous = { ...scan, created_at: '2026-12-10T00:00:00Z' };
  test.each(['2026-12-01T00:00:00Z', previous.created_at, 'invalid'])('409 cannot promote %s', async created_at => {
    vi.mocked(api.getScan).mockResolvedValueOnce(previous).mockResolvedValue({ ...scan, id: 'other', created_at });
    vi.mocked(api.triggerScan).mockRejectedValue(new ApiClientError('conflict', 409));
    renderDetail();
    fireEvent.click(await screen.findByText('Re-run Security Scan'));
    await screen.findAllByRole('alert');
    for (const selector of ['.flow-meta', '#scanning', '#findings', '#reports'])
      expect(document.querySelector(selector)).toHaveTextContent('Coverage unavailable');
    expect(api.triggerScan).toHaveBeenCalledTimes(1);
  });
  test.each(['queued','scanning'] as const)('terminal initiation cannot regress to %s', async scan_status => {
    vi.mocked(api.triggerScan).mockResolvedValue(scan);
    vi.mocked(api.getScan).mockResolvedValueOnce(null).mockResolvedValue({ ...scan, scan_status });
    renderDetail();
    fireEvent.click(await screen.findByText('Run Security Scan'));
    expect(await screen.findByText('completed')).toBeVisible();
    expect(api.triggerScan).toHaveBeenCalledTimes(1);
  });
  test('equal total cannot hide a critical row', async () => {
    vi.mocked(api.getScan).mockResolvedValue({ ...scan, total_findings: 1, high_count: 1, finding_outcome: 'vulnerability_found' });
    vi.mocked(api.getFindings).mockResolvedValue([row]);
    renderDetail();
    expect(await screen.findByText('CRITICAL')).toBeVisible();
    expect(screen.getByText(/Severity counts differ/)).toBeVisible();
    for (const section of ['#scanning','#findings','#reports']) expect(document.querySelector(section)).toHaveTextContent('Coverage unconfirmed');
  });
  test.each([null,{severity:null},{recommendation:{}},{cwe_ids:'CWE-1'},{severity:'unknown'}])('isolates invalid row %j', async bad => {
    vi.mocked(api.getScan).mockResolvedValue(scan);
    vi.mocked(api.getFindings).mockResolvedValue(JSON.parse(JSON.stringify([row,bad && {...row,id:'bad',title:'Secondary',...bad}])));
    renderDetail();
    expect(await screen.findByText('Review me')).toBeVisible();
    expect(screen.getByText(/Finding data is incomplete/)).toBeVisible();
    expect(screen.getByText('Report (JSON)')).toBeEnabled();
    expect(screen.getByText('Re-run Security Scan')).toBeEnabled();
    expect(screen.getByText('Back to Audit History')).toBeVisible();
    expect(document.body.textContent).not.toContain('Coverage complete');
  });
  test.each([500, 0])('refresh failure %i keeps unassociated rows uncertain', async status => {
    vi.mocked(api.getFindings).mockResolvedValueOnce([row]).mockRejectedValue(status ? new ApiClientError('error', status) : new TypeError());
    vi.mocked(api.triggerScan).mockResolvedValue({ status:'queued',scanId:'next',jobId:'job',message:'queued' });
    renderDetail();
    await screen.findByText('Review me');
    fireEvent.click(screen.getByText('Run Security Scan'));
    expect(await screen.findByText(/Findings unavailable for the current request/)).toBeVisible();
    expect(screen.getByText('Uncertain scan association')).toBeVisible();
    expect(screen.getByText('Review me')).toBeVisible();
    expect(api.getFindings).toHaveBeenCalledTimes(2);
    expect(api.triggerScan).toHaveBeenCalledTimes(1);
  });
  test.each([500,0,403,401,404])('refresh failure %i scopes previous rows', async status => {
    // Historical rows need a verified scan association before the refresh fails.
    vi.mocked(api.getScan).mockResolvedValue({ ...scan, total_findings: 1, critical_count: 1, finding_outcome: 'vulnerability_found' });
    vi.mocked(api.getFindings).mockResolvedValueOnce([row]).mockRejectedValue(status ? new ApiClientError('error', status) : new TypeError());
    vi.mocked(api.triggerScan).mockResolvedValue({ status:'queued',scanId:'next',jobId:'job',message:'queued' });
    renderDetail();
    await screen.findByText('Review me');
    fireEvent.click(screen.getByText('Re-run Security Scan'));
    await waitFor(()=>expect(api.getFindings).toHaveBeenCalledTimes(2));
    if (status===500 || !status) {
      expect(await screen.findByText(/Historical · current scan unconfirmed/)).toBeVisible();
      expect(screen.getByText('Review me')).toBeVisible();
      expect(screen.getByText(/Findings unavailable/)).toBeVisible();
    } else expect(screen.queryByText('Review me')).toBeNull();
    expect(api.triggerScan).toHaveBeenCalledTimes(1);
  });
});

describe('private printable report', () => {
  beforeEach(prepare);

  function response() {
    const prior = { id: 'one', scan_id: 'prior', audit_id: audit.id, scanner_id: 'gitleaks', rule_id: 'demo',
      category: 'secrets', title: '<img src=x onerror=alert(1)>', description: 'Example', severity: 'high',
      recommendation: 'Review the historical record', evidence: 'PRIVATE_TOKEN' };
    return { data: { audit, scan, generatedAt: audit.created_at, findings: [prior],
      assessment: { selectedScanId: scan.id, total: 0, complete: true, coverage: 'complete',
        counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        outcome: 'no_vulnerabilities_found', warnings: [], limitations: [], advisoryWarnings: [],
        findingIndexes: { selected: [] as number[], historical: [0], uncertain: [] as number[] } } } };
  }

  function serve(payload: unknown) {
    const blob = new Blob([], { type: 'application/json' });
    Object.defineProperty(blob, 'text', { value: async () => JSON.stringify(payload) });
    vi.mocked(api.downloadReport).mockResolvedValueOnce({ blob, filename: 'report.json' });
    renderDetail();
  }

  test('retains explicit cancellation as incomplete without accepting another audit', async () => {
    const raw = { ...scan, scan_status: 'cancelled' };
    expect(() => validateScan(raw, 'another')).toThrow();
    vi.mocked(api.getScan).mockResolvedValue(validateScan(raw, audit.id));
    renderDetail();
    await screen.findByText('Preview report');
    expect(document.querySelector('#findings')).toHaveTextContent('Scan cancelled');
    expect(screen.queryByText(/No findings reported in the completed/)).toBeNull();
  });

  function advisoryScan(verified: boolean): AuditScan {
    return { ...scan, coverage_summary: {
      applicableScanners: ['gitleaks'], completedScanners: ['gitleaks'], failedScanners: [], skippedScanners: [],
      coverageStatus: 'complete', partialCoverage: false, limitations: [], findingOutcome: 'no_vulnerabilities_found',
      scanners: [{ scannerId: 'gitleaks', executionCompleted: true, coverageStatus: 'complete',
        findingOutcome: 'no_vulnerabilities_found', limitations: [], advisoryDb: { verified, isStale: false } }],
    } };
  }

  test.each(['abort', 'unverified', 'verified'])('compares interactive coverage on every surface · %s', async kind => {
    vi.mocked(api.getScan).mockResolvedValue(kind === 'abort'
      ? { ...scan, error_message: 'SCAN_ABORTED: Scan execution cancelled.' } : advisoryScan(kind === 'verified'));
    renderDetail();
    await screen.findByText('Preview report');
    const expected = kind === 'abort' ? 'Scan cancelled' :
      kind === 'verified' ? 'Coverage complete for the reported scope' : 'Coverage unconfirmed';
    for (const selector of ['#scanning', '#findings', '#reports']) {
      await waitFor(() => expect(document.querySelector(selector)).toHaveTextContent(expected));
    }
    if (kind !== 'verified') expect(screen.queryByText(/No findings reported in the completed/)).toBeNull();
  });

  test.each(['abort', 'advisory', 'total', 'outcome', 'duplicate-id'])(
    'rejects a complete projection contradicted by %s', async kind => {
      const payload = response();
      const data = payload.data;
      if (kind === 'abort') data.scan = { ...scan, error_message: 'SCAN_ABORTED: Scan execution cancelled.' };
      if (kind === 'advisory') data.scan = advisoryScan(false);
      if (kind === 'total') data.scan = { ...scan, total_findings: 1, low_count: 1 };
      if (kind === 'outcome') data.scan = { ...scan, finding_outcome: 'unknown' };
      if (kind === 'duplicate-id') {
        data.findings.push({ ...data.findings[0] });
        data.assessment.findingIndexes.historical.push(1);
      }
      serve(payload);
      fireEvent.click(await screen.findByText('Preview report'));
      expect(await screen.findByRole('alert')).toHaveTextContent('Report unavailable');
      expect(screen.queryByRole('dialog', { name: 'Printable security report' })).toBeNull();
    });

  test('allows a correctly downgraded advisory snapshot and masks legacy secret evidence', async () => {
    const payload = response();
    payload.data.scan = advisoryScan(false);
    payload.data.findings[0].category = 'legacy';
    Object.assign(payload.data.assessment, { complete: false, outcome: 'unknown', coverage: 'partial_coverage',
      advisoryWarnings: ['Advisory unverified'] });
    serve(payload);
    fireEvent.click(await screen.findByText('Preview report'));
    const preview = await screen.findByRole('dialog', { name: 'Printable security report' });
    expect(preview).toHaveTextContent('Advisory unverified');
    expect(preview).toHaveTextContent('Incomplete or unconfirmed');
    expect(preview).not.toHaveTextContent('PRIVATE_TOKEN');
    expect(preview).toHaveTextContent('[REDACTED_SECRET]');
  });

  test.each(['current', 'historical'])('preserves %s native provenance without private evidence', async kind => {
    const attempt = '00000000-0000-4000-8000-000000000001';
    const observation = '00000000-0000-4000-8000-000000000002';
    const run = '00000000-0000-4000-8000-000000000003';
    const docker = { run, audit: audit.id, attempt, started: scan.created_at, state: 'completed', version: 'SA-DF-1.0.0',
      policy: { rule: 'SA-DF-USER-01', coverage: 'incomplete', limitation: 'Text only', findings: [],
        counts: { eligible: 1, evaluated: 0, compliant: 0, noncompliant: 0, indeterminate: 0, unsupported: 1, otherNames: 2 },
        files: [{ path: 'PRIVATE_DIRECTORY/Dockerfile', stage: 1, outcome: 'unsupported', summary: 'Unsupported syntax' }] } };
    serve({ data: { ...response().data, inspection,
      fixture: { run, at: scan.created_at, state: 'completed', result: { header: 'PRIVATE_HEADER' },
        policy: { observation, version: 'SA-HEAD-1.0.0', counts: {}, findings: [], rules: [] } },
      dockerScope: { currentAttempt: kind === 'current' ? attempt : observation },
      [kind === 'current' ? 'dockerUser' : 'historicalDockerUser']: docker } });
    fireEvent.click(await screen.findByText('Preview report'));
    const dialog = await screen.findByRole('dialog', { name: 'Printable security report' });
    for (const value of [attempt, run, observation, 'SA-HEAD-1.0.0', 'SA-DF-1.0.0', 'SA-DF-USER-01',
      'excluded names 2', 'File 1 · unsupported', 'Files · 3', 'Coverage · incomplete',
      kind === 'current' ? 'current inspection' : 'historical only']) expect(dialog).toHaveTextContent(value);
    expect(dialog).not.toHaveTextContent('PRIVATE_');
  });

  test('withholds credentials in historical guidance and print metadata', async () => {
    const payload = response();
    payload.data.audit = { ...audit, project_name: 'Project token=R1_SAMPLE' };
    payload.data.findings[0].recommendation = 'Bearer R1_SAMPLE';
    Object.assign(payload.data.assessment, { complete: false, coverage: 'partial_coverage',
      outcome: 'unknown', warnings: ['password=R1_SAMPLE'] });
    serve(payload);
    fireEvent.click(await screen.findByText('Preview report'));
    const dialog = await screen.findByRole('dialog', { name: 'Printable security report' });
    expect(dialog).not.toHaveTextContent('R1_SAMPLE');
    expect(dialog).toHaveTextContent('Project');
  });

  test('prints only the requested JSON snapshot with safe historical guidance', async () => {
    const print = vi.spyOn(window, 'print').mockImplementation(() => {});
    try {
      serve(response());
      fireEvent.click(await screen.findByText('Preview report'));
      const dialog = await screen.findByRole('dialog', { name: 'Printable security report' });
      expect(api.downloadReport).toHaveBeenCalledWith(audit.id, 'json');
      expect(dialog).toHaveTextContent('0 selected findings');
      expect(dialog).toHaveTextContent('Historical observations · 1');
      expect(dialog).toHaveTextContent('Review the historical record');
      expect(dialog).toHaveTextContent('[REDACTED_SECRET]');
      expect(dialog).not.toHaveTextContent('PRIVATE_TOKEN');
      expect(dialog).not.toHaveTextContent('private-name');
      expect(dialog.querySelector('img,script,iframe')).toBeNull();
      expect(print).not.toHaveBeenCalled();
      fireEvent.click(within(dialog).getByText('Print / Save as PDF'));
      expect(print).toHaveBeenCalledTimes(1);
      fireEvent.click(within(dialog).getByText('Back to audit'));
      expect(dialog).not.toBeInTheDocument();
    } finally { print.mockRestore(); }
  });

  test('keeps failure and separate historical policy coverage visible', async () => {
    const payload = response();
    payload.data.scan = { ...scan, scan_status: 'failed', scanners_failed: ['gitleaks'], scanners_run: [] };
    Object.assign(payload.data.assessment, { complete: false, outcome: 'unknown', coverage: 'scanner_execution_failure',
      limitations: ['scanner_execution_failure'] });
    serve({ data: { ...payload.data, dockerScope: {}, historicalDockerUser: { state: 'completed' } } });
    fireEvent.click(await screen.findByText('Preview report'));
    const dialog = await screen.findByRole('dialog', { name: 'Printable security report' });
    expect(dialog).toHaveTextContent('Incomplete or unconfirmed');
    expect(dialog).toHaveTextContent('scanner execution failure');
    expect(dialog).toHaveTextContent('Historical observations are excluded from current coverage');
    expect(dialog).toHaveTextContent('Dockerfile USER · historical only');
    expect(dialog).not.toHaveTextContent('No vulnerabilities identified');
  });

  test.each(['foreign', 'total', 'duplicate', 'scan', 'coverage'])('refuses inconsistent preview data · %s', async issue => {
    const payload = response();
    const { data } = payload;
    if (issue === 'foreign') data.audit = { ...audit, id: 'another' };
    if (issue === 'total') data.assessment.counts.high = 1;
    if (issue === 'duplicate') data.assessment.findingIndexes.uncertain = [0];
    if (issue === 'scan') data.assessment.selectedScanId = 'wrong';
    if (issue === 'coverage') data.scan = { ...scan, scan_status: 'failed' };
    serve(payload);
    fireEvent.click(await screen.findByText('Preview report'));
    expect(await screen.findByRole('alert')).toHaveTextContent('Report unavailable');
    expect(screen.queryByRole('dialog', { name: 'Printable security report' })).toBeNull();
    expect(document.body.innerHTML).not.toContain('PRIVATE_TOKEN');
  });
});

describe('audit finding controls', () => {
  const current = {
    id: 'current', audit_id: audit.id, scan_id: scan.id, scanner_id: 'gitleaks', rule_id: 'example-rule',
    title: 'Review key', category: 'secrets', severity: 'high', created_at: scan.created_at,
    evidence: 'PRIVATE_EVIDENCE', file_path: '/PRIVATE_PATH/file', description: 'Synthetic record',
    recommendation: 'Replace sample credential',
  };
  const prior = { ...current, id: 'prior', scan_id: 'older', title: 'Prior observation', scanner_id: 'fixture',
    severity: 'low', file_path: 'src/demo.ts', line_number: 12, recommendation: '' };
  const result: AuditScan = { ...scan, total_findings: 1, high_count: 1, finding_outcome: 'vulnerability_found' };

  beforeEach(() => {
    prepare();
    vi.mocked(api.getScan).mockResolvedValue(result);
    vi.mocked(api.getFindings).mockResolvedValue([prior, current]);
  });

  async function openTable() {
    renderDetail();
    await screen.findByRole('searchbox', { name: 'Search findings' });
    return within(document.getElementById('findings')!);
  }

  test('combines source, severity, scanner, guidance and text without changing export scope', async () => {
    const panel = await openTable();
    const set = (name: string, value: string) =>
      fireEvent.change(panel.getByRole('combobox', { name }), { target: { value } });
    set('Severity', 'low');
    set('Scanner', 'fixture');
    set('Scan source', 'other');
    set('Remediation', 'without');
    fireEvent.change(panel.getByRole('searchbox'), { target: { value: ' DEMO.TS ' } });
    expect(panel.getByText(/Showing 1 of 2 findings/)).toBeVisible();
    expect(panel.queryByText(current.title)).toBeNull();
    expect(panel.getByText(prior.title)).toBeVisible();
    expect(panel.getByLabelText('high findings')).toHaveAttribute('value', '1');
    set('Scan source', 'latest');
    expect(panel.getByText(/No findings match these filters/)).toBeVisible();
    expect(panel.queryByText(/No findings reported/)).toBeNull();
    expect(api.downloadReport).not.toHaveBeenCalled();
    vi.mocked(api.downloadReport).mockReturnValueOnce(new Promise(() => {}));
    fireEvent.click(screen.getByText('Report (JSON)'));
    expect(vi.mocked(api.downloadReport).mock.calls).toEqual([[audit.id, 'json']]);
    fireEvent.click(panel.getByText('Clear filters'));
    expect(panel.getByText(/Showing 2 of 2 findings/)).toBeVisible();
    expect(panel.getByRole('searchbox')).toHaveValue('');
    expect(panel.getByText(current.title)).toBeVisible();
  });

  test('searches visible recommendations and reveals scan provenance without indexing hidden data', async () => {
    const panel = await openTable();
    const search = panel.getByRole('searchbox');
    for (const value of ['PRIVATE_PATH', 'PRIVATE_EVIDENCE']) {
      fireEvent.change(search, { target: { value } });
      expect(panel.getByText(/No findings match these filters/)).toBeVisible();
    }
    fireEvent.change(search, { target: { value: 'sample credential' } });
    fireEvent.click(panel.getByText(current.title));
    expect(panel.getByText('Scan ID · ' + scan.id)).toBeVisible();
    expect(panel.getByText('Recorded · ' + scan.created_at)).toBeVisible();
    expect(panel.getByText('Evidence redacted')).toBeVisible();
    expect(panel.queryByText(prior.title)).toBeNull();
    expect(document.body.innerHTML).not.toContain('PRIVATE_');
  });

  test('prior positives never populate latest severity counts or establish remediation', async () => {
    vi.mocked(api.getScan).mockResolvedValue(scan);
    vi.mocked(api.getFindings).mockResolvedValue([prior]);
    const panel = await openTable();
    expect(panel.getByText('Total findings').nextElementSibling).toHaveTextContent('0');
    expect(panel.getByText('Other scan')).toBeVisible();
    fireEvent.change(panel.getByRole('combobox', { name: 'Scan source' }), { target: { value: 'latest' } });
    expect(panel.getByText(/Showing 0 of 1 findings/)).toBeVisible();
    expect(panel.queryByText(/resolved|remediated/i)).toBeNull();
  });

  test('reconciles row severity while retaining disputed source counts separately', async () => {
    vi.mocked(api.getFindings).mockResolvedValue([{ ...current, severity: 'critical' }]);
    const panel = await openTable();
    expect(panel.getByText(/Severity counts differ/)).toBeVisible();
    expect(panel.getByLabelText('critical selected records')).toHaveAttribute('value', '1');
    expect(panel.getByLabelText('high selected records')).toHaveAttribute('value', '0');
    fireEvent.click(panel.getByText('Compare unverified server counts'));
    expect(panel.getByLabelText('high findings')).toHaveAttribute('value', '1');
    expect(document.getElementById('reports')).toHaveTextContent('Latest scan findings unavailable');
  });

  test('keeps incomplete-data warnings when filters hide every permitted row', async () => {
    vi.mocked(api.getFindings).mockResolvedValue([current, { ...prior, audit_id: 'different' }]);
    const panel = await openTable();
    fireEvent.change(panel.getByRole('searchbox'), { target: { value: 'unmatched' } });
    expect(panel.getByText(/Finding data is incomplete/)).toBeVisible();
    expect(panel.queryByText('Total findings')).toBeNull();
    expect(panel.queryByRole('option', { name: 'fixture' })).toBeNull();
    expect(panel.getByText(/Showing 0 of 1 findings/)).toBeVisible();
  });
});

describe('FINAL-FIX-02 assessment snapshot', () => {
  beforeEach(prepare);
  const positive = { id: 'found', audit_id: audit.id, scan_id: 'next', scanner_id: 'gitleaks',
    rule_id: 'demo', severity: 'high', category: 'secret', title: 'New observation',
    description: 'Synthetic', recommendation: 'Review the key', created_at: '2026-01-02T00:00:00Z' };

  test('uses only the coherent newer positive instead of an earlier negative', async () => {
    vi.mocked(api.getScan).mockResolvedValue(scan);
    const next = { ...scan, id: 'next', created_at: positive.created_at, total_findings: 1,
      high_count: 1, finding_outcome: 'vulnerability_found' };
    vi.mocked(api.getAssessment).mockResolvedValueOnce({ auditId: audit.id, scan: next, findings: [positive],
      assessment: { selectedScanId: next.id, complete: true, coverage: 'complete', total: 1,
        outcome: 'vulnerability_found', warnings: [], limitations: [], advisoryWarnings: [],
        counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
        findingIndexes: { selected: [0], historical: [], uncertain: [] } } });
    renderDetail();
    expect(await screen.findByText('New observation')).toBeVisible();
    expect(screen.getByLabelText('high findings')).toHaveAttribute('value', '1');
    expect(api.getScan).not.toHaveBeenCalled();
    expect(api.getFindings).not.toHaveBeenCalled();
    expect(api.getAssessment).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/No findings reported in the completed/)).toBeNull();
  });

  test.each(['identity', 'membership'])('rejects stale projected %s on refresh', async kind => {
    vi.mocked(api.getScan).mockResolvedValue(scan);
    const payload = await fixtureAssessment(audit.id);
    if (kind === 'identity') payload.assessment.selectedScanId = 'newer';
    else {
      payload.findings = [positive];
      payload.assessment.findingIndexes.selected = [0];
    }
    vi.mocked(api.getAssessment).mockResolvedValueOnce(payload);
    renderDetail();
    await screen.findByText('Preview report');
    expect(document.querySelector('#findings')).toHaveTextContent('Coverage unavailable');
    if (kind === 'membership') {
      expect(screen.getByText('New observation')).toBeVisible();
      expect(screen.getByText('Uncertain scan association')).toBeVisible();
    }
    expect(screen.queryByText(/No findings reported in the completed/)).toBeNull();
  });

  test('an unresolved positive stays visible without completing an older negative', async () => {
    vi.mocked(api.getScan).mockResolvedValue(scan);
    const payload = await fixtureAssessment(audit.id);
    payload.findings = [positive];
    payload.assessment.findingIndexes.uncertain = [0];
    vi.mocked(api.getAssessment).mockResolvedValueOnce(payload);
    renderDetail();
    expect(await screen.findByText('New observation')).toBeVisible();
    expect(screen.getByText('Uncertain scan association')).toBeVisible();
    expect(document.querySelector('#findings')).toHaveTextContent('Coverage unconfirmed');
    expect(screen.getByText('Total findings').nextElementSibling).toHaveTextContent('0');
  });

  test('retains the server downgrade even with plausible raw counters', async () => {
    vi.mocked(api.getScan).mockResolvedValue(scan);
    const payload = await fixtureAssessment(audit.id);
    Object.assign(payload.assessment, { complete: false, coverage: 'partial_coverage', outcome: 'unknown',
      warnings: ['Inconsistent stored assessment'] });
    vi.mocked(api.getAssessment).mockResolvedValueOnce(payload);
    renderDetail();
    await screen.findByText('Preview report');
    for (const selector of ['#findings', '#scanning', '#reports'])
      expect(document.querySelector(selector)).toHaveTextContent('Coverage unconfirmed');
  });
});


describe('Durable progress refresh', () => {
  beforeEach(prepare);
  test.each(['missing', 'different', 'terminal'])('binds queued receipts to a single scan (%s)', async mode => {
    vi.mocked(api.triggerScan).mockResolvedValue({ scanId: 'new', jobId: 'job', status: 'queued', message: 'Security scan job enqueued for isolated worker execution.' });
    renderDetail();
    const button = await screen.findByText('Run Security Scan');
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      await act(async () => { fireEvent.click(button); });
      expect(screen.getByText('Queued')).toBeVisible();
      vi.mocked(api.getScan).mockResolvedValue(mode === 'missing' ? null : {
        ...scan, id: mode === 'terminal' ? 'new' : 'old',
      });
      await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
      expect(api.triggerScan).toHaveBeenCalledTimes(1);
      if (mode === 'terminal') {
        expect(screen.queryByText('Queued')).toBeNull();
        expect(screen.queryByText(/Progress could not be confirmed/)).toBeNull();
      } else {
        expect(screen.getByText(/Progress could not be confirmed/)).toBeVisible();
      }
      const count = vi.mocked(api.getAssessment).mock.calls.length;
      await act(async () => { await vi.advanceTimersByTimeAsync(6000); });
      expect(api.getAssessment).toHaveBeenCalledTimes(count);
    } finally { vi.useRealTimers(); }
  });
});
