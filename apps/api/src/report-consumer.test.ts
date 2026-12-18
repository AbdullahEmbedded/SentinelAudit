import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Audit, AuditScan, NormalizedFinding } from '@sentinelaudit/contracts';
import { ReportService } from './services/report.js';

const doubles = vi.hoisted(() => ({
  dialect: 'sqlite', heads: vi.fn(), exec: vi.fn(), inspection: vi.fn(), selected: null as AuditScan | null,
  links: vi.fn(), tenant: vi.fn(), latest: vi.fn(), findings: vi.fn(), lookup: vi.fn(), read: vi.fn(),
}));
vi.mock('./services/audit.js', () => ({ getAuditByIdForTenant: doubles.tenant }));
vi.mock('./services/inspection.js', () => ({ getInspectionByAuditId: doubles.inspection }));
vi.mock('./services/scan.js', () => ({ getLatestScan: async (id: string, tx: unknown) => {
  const value = await doubles.latest(id, tx);
  doubles.selected = value;
  return value;
}, getAuditFindings: doubles.findings }));
vi.mock('./storage/index.js', () => ({ getStorage: () => ({ get: doubles.read }) }));
vi.mock('./db/index.js', () => ({ getDatabaseAdapter: () => ({
  type: doubles.dialect,
  get: doubles.lookup,
  transaction: async (read: (tx: unknown) => Promise<unknown>) => read({
    exec: doubles.exec,
    all: (sql: string, args: unknown[]) => sql.includes('FROM audit_scans')
      ? doubles.heads(sql, args) : doubles.links(sql, args),
  }),
}) }));

const reports = new ReportService();
const scope = { userId: 'owner', isAdmin: false };
const origin = 'https://same.example.invalid:8443';
const created_at = '2026-12-14T00:00:00Z';
const audit: Audit = {
  id: 'first', project_name: 'Example', user_id: scope.userId, input_mode: 'source_and_url',
  target_url: origin + '/PRIVATE_A?key=PRIVATE_QUERY#PRIVATE_HASH', original_filename: 'example.zip',
  stored_filename: null, uploaded_file_size: null, authorization_confirmed: true,
  scope_description: 'Example only', status: 'scan_complete', created_at, updated_at: created_at,
};
const scan: AuditScan = {
  id: 'static', audit_id: audit.id, scan_status: 'completed', total_findings: 0, critical_count: 0,
  high_count: 0, medium_count: 0, low_count: 0, info_count: 0, scanners_run: ['gitleaks'],
  scanners_failed: [], scanners_skipped: [], isolation_type: 'synthetic', created_at,
  coverage_status: 'complete', finding_outcome: 'no_vulnerabilities_found',
};
beforeEach(() => {
  vi.resetAllMocks();
  doubles.dialect = 'sqlite';
  doubles.selected = null;
  doubles.inspection.mockResolvedValue(null);
  doubles.heads.mockImplementation(() => doubles.selected ? [doubles.selected] : []);
  doubles.tenant.mockResolvedValue(audit);
  doubles.latest.mockResolvedValue(null);
  doubles.findings.mockResolvedValue([]);
});

describe('report consumer compatibility', () => {
  it('keeps two same-origin resources private and distinct by audit ID in both formats', async () => {
    for (const original of [audit, { ...audit, id: 'second', target_url: origin + '/PRIVATE_B' }]) {
      const before = structuredClone(original);
      doubles.tenant.mockResolvedValueOnce(original);
      const data = await reports.getReportDataForTenant(original.id, scope);
      expect(data).not.toBeNull();
      const json = JSON.stringify({ data });
      const md = reports.generateMarkdownReport(data!);
      expect(JSON.parse(json).data.audit).toEqual({ ...before, target_url: origin });
      expect(md).toContain('**Audit ID:** `' + original.id + '`');
      expect(md).toContain('**Target URL:** ' + origin + '  \n');
      expect(json + md).not.toContain('PRIVATE');
      expect(original).toEqual(before);
    }
  });

  it.each([null, 'PRIVATE malformed', 'https://user:PRIVATE@same.example.invalid'])(
    'preserves a nullable target and omits its Markdown line %#', async target_url => {
      doubles.tenant.mockResolvedValueOnce({ ...audit, target_url });
      const data = await reports.getReportDataForTenant(audit.id, scope);
      expect(data?.audit.target_url).toBeNull();
      expect(reports.generateMarkdownReport(data!)).not.toMatch(/Target URL|PRIVATE/);
      expect(JSON.stringify(data)).not.toContain('PRIVATE');
    });

  it.each([
    ['partial', { coverage_status: 'partial_coverage', scanners_skipped: ['other'] }, 'Assessment incomplete'],
    ['unknown outcome', { finding_outcome: 'unknown' }, 'absence of reported findings is inconclusive'],
    ['failed', { scan_status: 'failed', scanners_run: [], scanners_failed: ['gitleaks'] }, 'Assessment failed'],
    ['pending', { scan_status: 'queued', scanners_run: [] }, 'results are inconclusive'],
  ] as const)('does not turn zero findings into clean coverage when %s', async (_, change, wording) => {
    const current = { ...scan, ...change };
    const before = structuredClone(current);
    doubles.latest.mockResolvedValueOnce(current);
    const data = await reports.getReportDataForTenant(audit.id, scope);
    const md = reports.generateMarkdownReport(data!);
    expect(md).toContain(wording);
    expect(md).toContain('**Finding Outcome:** `unknown`');
    expect(md).not.toContain('No vulnerabilities identified');
    expect(data?.scan).toEqual(before);
    expect(current).toEqual(before);
  });

  it('retains the qualified static-only wording for a complete negative', async () => {
    doubles.latest.mockResolvedValueOnce(scan);
    const data = await reports.getReportDataForTenant(audit.id, scope);
    expect(reports.generateMarkdownReport(data!)).toContain('No vulnerabilities identified during static analysis.');
  });

  it('retains unverified advisory warnings and incomplete assessment wording', async () => {
    const partial: AuditScan = {
      ...scan, coverage_status: 'partial_coverage', finding_outcome: 'unknown',
      coverage_summary: {
        findingOutcome: 'unknown', coverageStatus: 'partial_coverage', partialCoverage: true,
        applicableScanners: ['fixture'], completedScanners: [], failedScanners: [], skippedScanners: ['fixture'],
        limitations: ['db_unavailable'],
        scanners: [{ scannerId: 'fixture', executionCompleted: false, findingOutcome: 'unknown',
          limitations: ['db_unavailable'], coverageStatus: 'db_unavailable', advisoryDb: { verified: false } }],
      },
      scanners_run: [], scanners_skipped: ['fixture'],
    };
    doubles.latest.mockResolvedValueOnce(partial);
    const data = await reports.getReportDataForTenant(audit.id, scope);
    const md = reports.generateMarkdownReport(data!);
    expect(md).toContain('`fixture`: unverified');
    expect(md).toContain('does not confirm a clean assessment');
    expect(md).not.toContain('No vulnerabilities identified');
  });

  it('preserves populated static counts and redacted evidence in JSON and Markdown', async () => {
    const finding: NormalizedFinding = {
      id: 'one', audit_id: audit.id, scan_id: scan.id, scanner_id: 'gitleaks', rule_id: 'fixture',
      category: 'secrets', severity: 'high', title: 'Example', description: 'Example', file_path: null,
      line_number: null, end_line_number: null, cve_id: null, cwe_ids: [], evidence: '[REDACTED_SECRET]',
      recommendation: 'Review', confidence: 'high', fingerprint: 'sample', correlated_findings: [], created_at,
    };
    const current = { ...scan, total_findings: 1, high_count: 1, finding_outcome: 'vulnerability_found' };
    const before = structuredClone({ scan: current, findings: [finding] });
    doubles.latest.mockResolvedValueOnce(current);
    doubles.findings.mockResolvedValueOnce([finding]);
    const data = await reports.getReportDataForTenant(audit.id, scope);
    const md = reports.generateMarkdownReport(data!);
    expect(JSON.parse(JSON.stringify(data))).toMatchObject(before);
    expect(md).toContain('[REDACTED_SECRET]');
    expect(md).toContain('| **Total** | **1** |');
    expect(md).toContain('gitleaks');
    expect(md).not.toContain('PRIVATE');
  });

  it('does not open saved content without a matching tenant record', async () => {
    doubles.lookup.mockResolvedValueOnce(null);
    expect(await reports.downloadSavedReportForTenant('saved', scope)).toBeNull();
    expect(doubles.lookup).toHaveBeenCalledWith(expect.stringContaining('a.user_id = ? AND r.user_id = ?'),
      ['saved', scope.userId, scope.userId]);
    expect(doubles.read).not.toHaveBeenCalled();
  });

  it('distinguishes previously saved synthetic bytes from regenerated output', async () => {
    const bytes = Buffer.from('historical fixture /PRIVATE_OLD');
    doubles.lookup.mockResolvedValueOnce({ id: 'saved', audit_id: audit.id, user_id: scope.userId,
      format: 'markdown', stored_key: 'synthetic', size_bytes: bytes.length, created_at });
    doubles.read.mockResolvedValueOnce(bytes);
    const result = await reports.downloadSavedReportForTenant('saved', scope);
    expect(result?.content.toString()).toBe('historical fixture /PRIVATE_OLD');
    expect(doubles.tenant).not.toHaveBeenCalled();
  });
});

describe('selected report snapshot', () => {
  const example: NormalizedFinding = {
    id: 'record', audit_id: audit.id, scan_id: 'earlier', scanner_id: 'gitleaks', category: 'secrets',
    rule_id: 'demo', severity: 'high', title: 'Prior observation', description: 'Synthetic',
    file_path: 'example.txt', line_number: 4, end_line_number: null, cve_id: null, cwe_ids: [],
    evidence: '[REDACTED_SECRET]', recommendation: 'Review the earlier record', confidence: 'high',
    fingerprint: 'synthetic', correlated_findings: [], created_at,
  };
  beforeEach(() => {
    doubles.latest.mockResolvedValue(scan);
    doubles.links.mockResolvedValue([{ scan_id: 'earlier', association: 'matched' }]);
    doubles.findings.mockResolvedValue([example]);
  });

  async function snapshot() {
    const data = await reports.getReportDataForTenant(audit.id, scope);
    if (!data?.assessment) throw new Error('Missing assessment');
    const json = JSON.parse(JSON.stringify(data));
    const md = reports.generateMarkdownReport(data);
    expect(md).toContain('**Finding Outcome:** `' + json.assessment.outcome + '`');
    expect(md).toContain('| **Total** | **' + json.assessment.total + '** |');
    expect(md + JSON.stringify(data)).not.toContain('PRIVATE');
    return { summary: data.assessment, md, json };
  }

  it.each(['earlier', scan.id])('protects nested and free text on scan %s without losing guidance', async scan_id => {
    const finding = { ...example, scan_id, title: 'Observation token=R1_SAMPLE',
      description: 'password=R1_SAMPLE', file_path: 'src/token=R1_SAMPLE',
      recommendation: 'Rotate affected credentials. api_key=R1_SAMPLE',
      correlated_findings: [{ scanner_id: 'fixture', token: 'R1_SAMPLE' }] };
    const original = structuredClone(finding);
    doubles.findings.mockResolvedValueOnce([finding]);
    const { summary, md, json } = await snapshot();
    const group = scan_id === scan.id ? 'selected' : 'historical';
    expect(summary.findingIndexes[group]).toEqual([0]);
    expect(summary.total).toBe(group === 'selected' ? 1 : 0);
    expect(md + JSON.stringify(json)).not.toContain('R1_SAMPLE');
    expect(md).toContain('Rotate affected credentials.');
    expect(finding).toEqual(original);
  });

  it('keeps earlier positives and remediation out of a selected negative', async () => {
    const { summary, md, json } = await snapshot();
    expect(summary).toMatchObject({ total: 0, outcome: 'no_vulnerabilities_found',
      findingIndexes: { selected: [], historical: [0], uncertain: [] } });
    expect(json.findings).toEqual([example]);
    const [current, history] = md.split('## Historical findings');
    expect(current).not.toContain(example.title);
    expect(history).toContain(example.recommendation);
    expect(history).toContain('does not establish remediation');
    expect(history).toContain('`earlier`');
  });

  it('reconciles mixed rows without silently rewriting conflicting source counts', async () => {
    doubles.findings.mockResolvedValue([example, { ...example, id: 'now', scan_id: scan.id, severity: 'low' }]);
    const { summary, md, json } = await snapshot();
    expect(summary).toMatchObject({ total: 1, outcome: 'vulnerability_found', complete: false,
      counts: { high: 0, low: 1 }, findingIndexes: { selected: [1], historical: [0] } });
    expect(json.scan).toEqual(scan);
    expect(md).toContain('Stored scan totals differ');
    expect(md).toContain('| 🔵 Low | 1 |');
  });

  it.each(['queued', 'scanning', 'failed', 'cancelled'])('keeps %s incomplete despite historical findings', async status => {
    doubles.latest.mockResolvedValue({ ...scan, scan_status: status });
    const { summary, md } = await snapshot();
    expect(summary).toMatchObject({ complete: false, total: 0, outcome: 'unknown' });
    expect(md).not.toContain('No vulnerabilities identified');
    expect(md).toContain('Incomplete or unconfirmed');
  });

  it('does not infer successful repair from unresolved links or missing rows', async () => {
    doubles.links.mockResolvedValue([{ scan_id: 'earlier', association: 'missing' }]);
    doubles.findings.mockResolvedValue([example, { ...example, id: 'empty', scan_id: ' ' }]);
    const { summary, md } = await snapshot();
    expect(summary.findingIndexes.uncertain).toEqual([0, 1]);
    expect(summary.outcome).toBe('unknown');
    expect(md).toContain('Uncertain scan association');
  });

  it('does not treat orphan observations as current without a scan', async () => {
    doubles.latest.mockResolvedValue(null);
    const data = await reports.getReportDataForTenant(audit.id, scope);
    expect(data?.assessment?.findingIndexes.uncertain).toEqual([0]);
    expect(reports.generateMarkdownReport(data!)).toContain('Uncertain scan association');
  });

  it('refuses a mismatched tenant before reading finding data', async () => {
    doubles.tenant.mockResolvedValue({ ...audit, user_id: 'other' });
    expect(await reports.getReportDataForTenant(audit.id, scope)).toBeNull();
    expect(doubles.findings).not.toHaveBeenCalled();
  });

  it('keeps a recorded abort visible even with a completed status', async () => {
    doubles.latest.mockResolvedValue({ ...scan, error_message: 'SCAN_ABORTED: Scan execution cancelled.' });
    const { summary, md } = await snapshot();
    expect(summary.complete).toBe(false);
    expect(md).toContain('Cancellation recorded');
    expect(md).not.toContain('No vulnerabilities identified');
  });

  it.each([{ audit_id: undefined }, { audit_id: 'foreign' }, { user_id: 'foreign' }])('rejects incompatible finding scope %#', async change => {
    doubles.findings.mockResolvedValue([{ ...example, ...change }]);
    await expect(reports.getReportDataForTenant(audit.id, scope)).rejects.toThrow('Invalid report association');
  });

  it('rejects foreign scan links even on a matching audit row', async () => {
    doubles.links.mockResolvedValue([{ scan_id: 'earlier', association: 'invalid' }]);
    await expect(reports.getReportDataForTenant(audit.id, scope)).rejects.toThrow('Invalid report association');
  });

  it('refuses a selected scan from another audit', async () => {
    doubles.latest.mockResolvedValue({ ...scan, audit_id: 'foreign' });
    await expect(reports.getReportDataForTenant(audit.id, scope)).rejects.toThrow('Invalid report scope');
  });
});

describe('report read boundary and complete coverage', () => {
  beforeEach(() => { doubles.latest.mockResolvedValue(scan); });

  it.each(['sqlite', 'postgres'])('binds ownership, inspection and publication reads to one %s client', async dialect => {
    doubles.dialect = dialect;
    const data = await reports.getReportDataForTenant(audit.id, scope);
    const client = doubles.tenant.mock.calls[0][2];
    expect(client).toBeDefined();
    for (const read of [doubles.inspection, doubles.latest, doubles.findings]) {
      expect(read.mock.calls[0][1]).toBe(client);
    }
    expect(doubles.heads).toHaveBeenCalledWith(expect.stringContaining('ORDER BY created_at DESC LIMIT 2'), [audit.id]);
    if (dialect === 'postgres') {
      expect(doubles.exec).toHaveBeenCalledWith('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY');
      expect(doubles.exec.mock.invocationCallOrder[0]).toBeLessThan(doubles.tenant.mock.invocationCallOrder[0]);
    } else expect(doubles.exec).not.toHaveBeenCalled();
    expect(data?.assessment?.complete).toBe(true);
  });

  it('refuses a changed head during reassessment before resolving later rows as historical', async () => {
    doubles.findings.mockImplementationOnce(async () => {
      doubles.heads.mockResolvedValueOnce([{ ...scan, id: 'replacement', created_at: '2026-12-15T00:00:00Z' }, scan]);
      return [{ id: 'new', audit_id: audit.id, scan_id: 'replacement', severity: 'high' }];
    });
    await expect(reports.getReportDataForTenant(audit.id, scope)).rejects.toThrow('Ambiguous report scan order');
    expect(doubles.links).not.toHaveBeenCalled();
  });

  it('refuses equal creation times instead of guessing which scan is current', async () => {
    doubles.heads.mockResolvedValueOnce([scan, { ...scan, id: 'tie' }]);
    await expect(reports.getReportDataForTenant(audit.id, scope)).rejects.toThrow('Ambiguous report scan order');
  });

  it('refuses an inspection from a different audit', async () => {
    doubles.inspection.mockResolvedValueOnce({ audit_id: 'other' });
    await expect(reports.getReportDataForTenant(audit.id, scope)).rejects.toThrow('Invalid report scope');
  });

  it('cannot fall back to unbound reads when isolation setup fails', async () => {
    doubles.dialect = 'postgres';
    doubles.exec.mockRejectedValueOnce(new Error('isolation unavailable'));
    await expect(reports.getReportDataForTenant(audit.id, scope)).rejects.toThrow('isolation unavailable');
    expect(doubles.tenant).not.toHaveBeenCalled();
  });

  it.each([false, true])('applies advisory verification independently of freshness · verified=%s', async verified => {
    doubles.latest.mockResolvedValueOnce({ ...scan, coverage_summary: {
      partialCoverage: false, coverageStatus: 'complete', findingOutcome: scan.finding_outcome,
      limitations: [], completedScanners: scan.scanners_run, applicableScanners: scan.scanners_run,
      failedScanners: [], skippedScanners: [], scanners: [{ scannerId: 'gitleaks', executionCompleted: true,
        coverageStatus: 'complete', findingOutcome: scan.finding_outcome, limitations: [],
        advisoryDb: { verified, isStale: false } }],
    } });
    const data = await reports.getReportDataForTenant(audit.id, scope);
    expect(data?.assessment?.complete).toBe(verified);
    expect(reports.generateMarkdownReport(data!).includes('No vulnerabilities identified')).toBe(verified);
  });
});

describe('FINAL-FIX-02 snapshot integrity', () => {
  it.each(['fixture', 'docker'])('awaits the %s reader on the ownership client', async kind => {
    const service = new ReportService();
    const check = (client: unknown) => expect(client).toBe(doubles.tenant.mock.calls[0][2]);
    const observed = vi.fn();
    if (kind === 'fixture') service.fixtureReader = async (id, tx) => {
      check(tx);
      await Promise.resolve();
      observed(id);
      return undefined;
    };
    else service.dockerReader = async (id, inspection, tx) => {
      check(tx);
      expect(inspection).toBeNull();
      observed(id);
      return { availability: 'unavailable' };
    };
    const data = await service.getReportDataForTenant(audit.id, scope);
    expect(observed).toHaveBeenCalledWith(audit.id);
    if (kind === 'docker') expect(data?.dockerScope?.availability).toBe('unavailable');
  });

  it.each(['2026-12-13T23:30:00-02:00', 'invalid'])('refuses a hidden conflicting timestamp %s', async time => {
    const older = { ...scan, id: 'other', created_at: '2026-12-13T23:45:00Z' };
    doubles.latest.mockResolvedValue(scan);
    doubles.heads.mockResolvedValueOnce([scan, older])
      .mockResolvedValueOnce([scan, older, { id: 'hidden', created_at: time }]);
    await expect(reports.getReportDataForTenant(audit.id, scope)).rejects.toThrow('Ambiguous report scan order');
  });

  it.each(['positive', 'membership', 'control'])('reads stored summary through the mapper: %s', async kind => {
    const { ScanOrchestrator } = await import('./modules/scanners/orchestrator.js');
    const summary = {
      coverageStatus: 'complete', partialCoverage: false, limitations: [], scanners: [],
      findingOutcome: kind === 'positive' ? 'vulnerability_found' : 'no_vulnerabilities_found',
      completedScanners: kind === 'membership' ? ['other'] : ['gitleaks'],
      applicableScanners: ['gitleaks'], failedScanners: [], skippedScanners: [],
    };
    const get = vi.fn().mockResolvedValue({ ...scan, error_message: 'SA_META_V1:' + JSON.stringify(summary) });
    const mapped = await new ScanOrchestrator().getLatestScanByAuditId(audit.id, {
      get, all: vi.fn(), query: vi.fn(), run: vi.fn(), exec: vi.fn(),
    });
    expect(get).toHaveBeenCalledOnce();
    doubles.latest.mockResolvedValueOnce(mapped);
    const data = await reports.getReportDataForTenant(audit.id, scope);
    expect(data?.assessment?.complete).toBe(kind === 'control');
    const md = reports.generateMarkdownReport(data!);
    expect(md.includes('No vulnerabilities identified')).toBe(kind === 'control');
    if (kind !== 'control') expect(md).toContain('Inconsistent stored assessment');
  });
});
