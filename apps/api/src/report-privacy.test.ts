import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Audit } from '@sentinelaudit/contracts';
import { ReportService } from './services/report.js';

const mocks = vi.hoisted(() => ({
  saved: vi.fn(), read: vi.fn(), lookup: vi.fn(), tenantLookup: vi.fn(), put: vi.fn(), run: vi.fn(), findings: vi.fn(),
}));
vi.mock('./services/audit.js', () => ({ getAuditById: mocks.lookup, getAuditByIdForTenant: (id: string, scope: unknown, tx: unknown) => {
  if (!tx) throw new Error('Expected bound tenant lookup');
  return mocks.tenantLookup(id, scope);
} }));
vi.mock('./services/inspection.js', () => ({ getInspectionByAuditId: async () => null }));
vi.mock('./services/scan.js', () => ({ getLatestScan: async () => null, getAuditFindings: mocks.findings }));
vi.mock('./storage/index.js', () => ({ getStorage: () => ({ get: mocks.read, put: mocks.put }) }));
vi.mock('./db/index.js', () => ({ getDatabaseAdapter: () => ({
  type: 'sqlite', run: mocks.run, get: mocks.saved,
  transaction: (read: (tx: unknown) => Promise<unknown>) => read({ all: async () => [] }),
}) }));

const service = new ReportService();
const scope = { userId: 'owner', isAdmin: false };
const fixture: Audit = {
  id: 'audit', user_id: 'owner', input_mode: 'source_and_url', project_name: 'Synthetic',
  target_url: 'https://site.example.invalid:8443/SECRET_PATH?key=SECRET_TOKEN#SECRET_FRAGMENT',
  original_filename: 'fixture.zip', stored_filename: null, uploaded_file_size: null,
  authorization_confirmed: true, scope_description: 'sample', status: 'created',
  created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z',
};
const origin = 'https://site.example.invalid:8443';
beforeEach(() => {
  vi.clearAllMocks();
  mocks.lookup.mockResolvedValue(fixture);
  mocks.tenantLookup.mockResolvedValue(fixture);
  mocks.findings.mockResolvedValue([]);
});

describe('report-only URL projection', () => {
  it('preserves the audit shape and tenant lookup without mutating the original', async () => {
    const data = await service.getReportDataForTenant(fixture.id, scope);
    expect(mocks.tenantLookup).toHaveBeenCalledWith(fixture.id, scope);
    expect(data?.audit).toEqual({ ...fixture, target_url: origin });
    expect(JSON.stringify(data)).not.toContain('SECRET');
    expect(fixture.target_url).toContain('SECRET_PATH');
    expect(data?.scan).toBeNull();
    expect(data?.findings).toEqual([]);
  });
  it('keeps tenant denial intact and avoids further reads', async () => {
    mocks.tenantLookup.mockResolvedValueOnce(null);
    expect(await service.getReportDataForTenant(fixture.id, scope)).toBeNull();
    expect(mocks.findings).not.toHaveBeenCalled();
  });
  it('protects direct Markdown input and preserves inconclusive status', async () => {
    const data = await service.getReportData(fixture.id);
    const md = service.generateMarkdownReport({ ...data, audit: fixture });
    expect(md).toContain(origin);
    expect(md).not.toContain('SECRET');
    expect(md).toContain('absence of findings is inconclusive');
  });
  it.each(['https://user:SECRET@site.invalid', 'SECRET malformed', 'https:///SECRET',
    'https://site.invalid:99999/SECRET', 'file:///SECRET', null])('omits unsupported targets %#', async target_url => {
    const raw = { ...fixture, target_url };
    mocks.lookup.mockResolvedValueOnce(raw);
    const data = await service.getReportData(fixture.id);
    expect(data.audit.target_url).toBeNull();
    expect(JSON.stringify(data)).not.toContain('SECRET');
    expect(service.generateMarkdownReport({ ...data, audit: raw })).not.toMatch(/Target URL|SECRET/);
  });
  it.each(['json', 'markdown'] as const)('saves private %s without raw URL data', async format => {
    const key = await service.saveReport(fixture.id, format, scope.userId);
    const [storedKey, bytes, options] = mocks.put.mock.calls[0];
    expect(storedKey).toBe(key);
    expect(key).toMatch(/^tenants\/owner\/reports\/audit\/.+\.(json|md)$/);
    expect(options).toEqual({ ownerId: 'owner', isPrivate: true,
      contentType: format === 'json' ? 'application/json' : 'text/markdown' });
    expect(bytes.toString()).toContain(origin);
    expect(bytes.toString()).not.toContain('SECRET');
    expect(mocks.run).toHaveBeenCalledOnce();
  });
  it('preserves owner checks on save', async () => {
    await expect(service.saveReport(fixture.id, 'json', 'other')).rejects.toThrow('FORBIDDEN');
    expect(mocks.put).not.toHaveBeenCalled();
    expect(mocks.run).not.toHaveBeenCalled();
  });
  it('preserves static-only report fields and already redacted evidence', async () => {
    const source = { ...fixture, input_mode: 'source_code', target_url: null };
    mocks.lookup.mockResolvedValueOnce(source);
    const finding = { scanner_id: 'gitleaks', category: 'secrets', severity: 'high',
      title: 'Synthetic', rule_id: 'fixture', description: 'Example',
      evidence: '[REDACTED_SECRET]', recommendation: 'Review' };
    mocks.findings.mockResolvedValueOnce([finding]);
    const data = await service.getReportData(source.id);
    expect(data.audit).toEqual(source);
    expect(data.findings).toEqual([finding]);
    const md = service.generateMarkdownReport(data);
    expect(md).toContain('[REDACTED_SECRET]');
    expect(md).toContain('gitleaks');
    expect(md).not.toContain('Target URL');
  });
});

describe('report-boundary evidence protection', () => {
  it.each([['secrets', 'fixture'], ['secret', 'fixture'], ['legacy', 'Gitleaks']])(
    'masks unexpected evidence for %s from %s without altering source records', async (category, scanner_id) => {
      const raw = { id: 'sample', audit_id: fixture.id, scanner_id, category, severity: 'low',
        title: 'Synthetic', rule_id: 'example', description: 'Observation',
        evidence: 'SYNTHETIC_PRIVATE_MARKER', recommendation: 'Review the sample' };
      mocks.findings.mockResolvedValue([raw]);
      const data = await service.getReportData(fixture.id);
      const md = service.generateMarkdownReport({ ...data, findings: [{ ...data.findings[0], evidence: raw.evidence }] });
      for (const content of [JSON.stringify(data), md]) {
        expect(content).not.toContain(raw.evidence);
        expect(content).toContain('[REDACTED_SECRET]');
        expect(content).toContain(raw.recommendation);
      }
      expect(raw.evidence).toBe('SYNTHETIC_PRIVATE_MARKER');
    });

  it('returns authorized archived bytes without reinterpretation', async () => {
    const previous = Buffer.from([0, 255, 128, 1]);
    mocks.saved.mockResolvedValueOnce({ id: 'old', user_id: scope.userId, audit_id: fixture.id, stored_key: 'test' });
    mocks.read.mockResolvedValueOnce(previous);
    const result = await service.downloadSavedReportForTenant('old', scope);
    expect(result?.content).toEqual(previous);
    expect(mocks.put).not.toHaveBeenCalled();
  });
});

describe('FINAL-FIX-02 fresh export privacy', () => {
  it.each(['token=R1_SAMPLE', 'Bearer R1_SAMPLE', 'password: "R1_SAMPLE"'])(
    'masks free text and nested values without mutating inputs (%s)', async marker => {
      const raw = {
        id: 'sample', audit_id: fixture.id, scan_id: 'missing', scanner_id: 'fixture', category: 'other',
        severity: 'low', rule_id: 'example', title: 'Check ' + marker, description: marker,
        file_path: 'src/' + marker, evidence: marker, recommendation: 'Rotate the key. ' + marker,
        correlated_findings: [{ scanner_id: 'fixture', detail: marker, access_token: 'R1_SAMPLE' }],
      };
      const original = structuredClone(raw);
      mocks.findings.mockResolvedValue([raw]);
      const data = await service.getReportData(fixture.id);
      for (const output of [JSON.stringify(data), service.generateMarkdownReport(data)]) {
        expect(output).not.toContain('R1_SAMPLE');
        expect(output).toContain('Rotate the key.');
        expect(output).toContain('REDACTED');
      }
      expect(raw).toEqual(original);
      expect(data.findings[0].correlated_findings).not.toBe(raw.correlated_findings);
    });

  it('excludes storage references and credentials from newly saved formats', async () => {
    mocks.lookup.mockResolvedValue({ ...fixture, stored_filename: 'private/R1_SAMPLE',
      project_name: 'Project token=R1_SAMPLE' });
    for (const format of ['json', 'markdown'] as const) await service.saveReport(fixture.id, format, scope.userId);
    expect(mocks.put).toHaveBeenCalledTimes(2);
    for (const [, bytes] of mocks.put.mock.calls) {
      expect(bytes.toString()).not.toContain('R1_SAMPLE');
      expect(bytes.toString()).toContain('Project');
    }
    expect(mocks.read).not.toHaveBeenCalled();
  });
});
