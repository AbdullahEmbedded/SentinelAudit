import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { AuditRole } from '../../components/AuditAccess';
import { api, type SavedReportMetadata } from '../../services/api';
import { beginIdentity } from '../../services/session';
import { AuditDetail } from '../AuditDetail';

const id = 'audit-1';
const date = '2026-01-01T00:00:00Z';
const record: SavedReportMetadata = {
  id: 'snapshot-1', audit_id: id, format: 'json', size_bytes: 512, created_at: date,
};

function mount(role = 'auditor') {
  render(<MemoryRouter initialEntries={['/audits/' + id]}>
    <AuditRole.Provider value={role}>
      <Routes><Route path="/audits/:id" element={<AuditDetail />} /></Routes>
    </AuditRole.Provider>
  </MemoryRouter>);
}

beforeEach(() => {
  beginIdentity();
  vi.spyOn(api, 'getAudit').mockResolvedValue({
    id, project_name: 'Fixture', input_mode: 'source_code', target_url: null,
    original_filename: 'fixture.zip', stored_filename: 'private-name', uploaded_file_size: 512,
    authorization_confirmed: true, scope_description: '', status: 'created', created_at: date, updated_at: date,
  });
  vi.spyOn(api, 'getInspection').mockResolvedValue(null);
  vi.spyOn(api, 'getAssessment').mockResolvedValue({
    auditId: id, scan: null, findings: [], assessment: {
      selectedScanId: null, complete: false, total: 0, coverage: null, outcome: 'unknown',
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      findingIndexes: { selected: [], historical: [], uncertain: [] },
      warnings: [], advisoryWarnings: [], limitations: [],
    },
  });
  vi.spyOn(api, 'listSavedReports').mockResolvedValue([]);
  vi.spyOn(api, 'saveReport').mockResolvedValue(record);
  vi.spyOn(api, 'downloadSavedReport').mockRejectedValue(new Error('unexpected download'));
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

test.each(['json', 'markdown'] as const)('saves and downloads a private %s snapshot', async format => {
  const blob = new Blob(['synthetic']);
  const filename = 'fixture.' + (format === 'json' ? 'json' : 'md');
  vi.mocked(api.saveReport).mockResolvedValue({ ...record, format });
  vi.mocked(api.downloadSavedReport).mockResolvedValue({ blob, filename });
  const create = vi.fn(() => 'blob:fixture');
  const revoke = vi.fn();
  vi.stubGlobal('URL', class extends URL {
    static createObjectURL = create;
    static revokeObjectURL = revoke;
  });
  const downloads: string[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    downloads.push(this.download);
  });
  mount();
  await screen.findByText('No saved report snapshots yet.');
  expect(api.listSavedReports).toHaveBeenCalledWith(id);
  fireEvent.click(screen.getByText(format === 'json' ? 'Save JSON snapshot' : 'Save Markdown snapshot'));
  const button = await screen.findByRole('button', { name: 'Download ' + format.toUpperCase() + ' snapshot snapshot' });
  expect(api.saveReport).toHaveBeenCalledWith(id, format);
  fireEvent.click(button);
  await waitFor(() => expect(revoke).toHaveBeenCalledWith('blob:fixture'));
  expect(api.downloadSavedReport).toHaveBeenCalledWith(id, record.id, format);
  expect(create).toHaveBeenCalledWith(blob);
  expect(downloads).toEqual([filename]);
});

test('a failed list keeps a later save visible with a partial history warning', async () => {
  vi.mocked(api.listSavedReports).mockRejectedValue(new Error('private-list-detail'));
  mount();
  await screen.findByText('Saved reports unavailable.');
  fireEvent.click(screen.getByText('Save JSON snapshot'));
  expect(await screen.findByText(/Earlier saved reports unavailable/)).toBeVisible();
  expect(screen.getByRole('button', { name: 'Download JSON snapshot snapshot' })).toBeEnabled();
  expect(document.body.textContent).not.toContain('private-list-detail');
});

test('viewers can see existing snapshots without save controls', async () => {
  vi.mocked(api.listSavedReports).mockResolvedValue([record]);
  mount('viewer');
  expect(await screen.findByRole('button', { name: 'Download JSON snapshot snapshot' })).toBeEnabled();
  expect(screen.queryByText(/Save (JSON|Markdown) snapshot/)).toBeNull();
  expect(api.saveReport).not.toHaveBeenCalled();
});

test('a download completing after identity change never creates a blob URL', async () => {
  vi.mocked(api.listSavedReports).mockResolvedValue([record]);
  let finish!: (value: { blob: Blob; filename: string }) => void;
  vi.mocked(api.downloadSavedReport).mockReturnValue(new Promise(resolve => { finish = resolve; }));
  const create = vi.fn(() => 'blob:unexpected');
  vi.stubGlobal('URL', class extends URL { static createObjectURL = create; });
  mount();
  fireEvent.click(await screen.findByRole('button', { name: 'Download JSON snapshot snapshot' }));
  expect(api.downloadSavedReport).toHaveBeenCalledWith(id, record.id, 'json');
  beginIdentity();
  await act(async () => { finish({ blob: new Blob(['synthetic']), filename: 'private.json' }); });
  expect(create).not.toHaveBeenCalled();
});
