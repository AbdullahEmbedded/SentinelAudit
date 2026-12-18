import { AuditRole } from '../../components/AuditAccess';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi, describe, beforeEach, test, expect } from 'vitest';
import { AuditHistory } from '../AuditHistory';
import { api, ApiClientError, type Audit } from '../../services/api';

vi.mock('../../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../services/api')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      getAudits: vi.fn(),
    },
  };
});

const mockAudits: Audit[] = [
  {
    id: 'audit-a1',
    project_name: 'Alpha Repo',
    input_mode: 'source_code',
    target_url: null,
    original_filename: 'alpha.zip',
    stored_filename: 'a.zip',
    uploaded_file_size: 2048,
    authorization_confirmed: true,
    scope_description: '',
    status: 'completed',
    created_at: '2026-11-01T10:00:00.000Z',
    updated_at: '2026-11-01T10:00:00.000Z',
  },
  {
    id: 'audit-b2',
    project_name: 'Beta Portal',
    input_mode: 'url_only',
    target_url: 'https://beta.example.com',
    original_filename: null,
    stored_filename: null,
    uploaded_file_size: null,
    authorization_confirmed: true,
    scope_description: '',
    status: 'failed',
    created_at: '2026-11-02T10:00:00.000Z',
    updated_at: '2026-11-02T10:00:00.000Z',
  },
];

describe('AuditHistory', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  test('renders backend audits and filters by status, mode, and search', async () => {
    vi.mocked(api.getAudits).mockResolvedValueOnce(mockAudits);

    render(
      <MemoryRouter>
        <AuditRole.Provider value="auditor"><AuditHistory /></AuditRole.Provider>
      </MemoryRouter>
    );

    expect(await screen.findByText('Alpha Repo')).toBeInTheDocument();
    expect(screen.getByText('Beta Portal')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: 'failed' } });
    expect(screen.queryByText('Alpha Repo')).not.toBeInTheDocument();
    expect(screen.getByText('Beta Portal')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: '' } });
    fireEvent.change(screen.getByPlaceholderText(/Search/i), { target: { value: 'alpha' } });
    expect(screen.getByText('Alpha Repo')).toBeInTheDocument();
    expect(screen.queryByText('Beta Portal')).not.toBeInTheDocument();
  });

  test('displays error state with retry when API fails', async () => {
    vi.mocked(api.getAudits).mockRejectedValueOnce(new Error('Server unavailable'));

    render(
      <MemoryRouter>
        <AuditRole.Provider value="auditor"><AuditHistory /></AuditRole.Provider>
      </MemoryRouter>
    );

    expect(await screen.findByRole('alert')).toHaveTextContent('Server unavailable');
  });
});

test('keeps newest first, mode filtering, URL search and exact routes', async () => {
  vi.mocked(api.getAudits).mockResolvedValueOnce(mockAudits);
  render(<MemoryRouter><AuditRole.Provider value="auditor"><AuditHistory /></AuditRole.Provider></MemoryRouter>);
  expect(await screen.findByText('Beta Portal')).toHaveAttribute('href', '/audits/audit-b2');
  expect(screen.getAllByRole('row')[1]).toHaveTextContent('Beta Portal');
  fireEvent.change(screen.getByLabelText('Filter by mode'), { target: { value: 'url_only' } });
  expect(screen.queryByText('Alpha Repo')).toBeNull();
  fireEvent.change(screen.getByRole('textbox'), { target: { value: 'example.com' } });
  expect(screen.getByText('Beta Portal')).toBeVisible();
  fireEvent.change(screen.getByRole('textbox'), { target: { value: 'absent' } });
  expect(screen.getByText(/No audits match/)).toBeVisible();
});

test('retry restores empty state and intake route', async () => {
  vi.mocked(api.getAudits).mockRejectedValueOnce(new Error('private')).mockResolvedValueOnce([]);
  render(<MemoryRouter><AuditRole.Provider value="auditor"><AuditHistory /></AuditRole.Provider></MemoryRouter>);
  fireEvent.click(await screen.findByText('Retry'));
  expect(await screen.findByText('Create First Audit')).toHaveAttribute('href', '/new-audit');
});
test.each(['created', 'scanning', 'scan_complete', 'reviewing', 'fixing', 'completed', 'failed'])(
  'filter matches authoritative status %s', async status => {
    vi.mocked(api.getAudits).mockResolvedValueOnce([{ ...mockAudits[0], status }, { ...mockAudits[1], status: 'legacy' }]);
    render(<MemoryRouter><AuditHistory /></MemoryRouter>);
    expect(await screen.findByText('Unknown status')).toBeVisible();
    expect(screen.getByRole('table')).toHaveAccessibleName(/Newest first/);
    fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: status } });
    expect(screen.getByText('Alpha Repo')).toBeVisible();
    expect(screen.queryByText('Beta Portal')).toBeNull();
    expect(screen.queryByText('Create First Audit')).toBeNull();
    expect(document.querySelector('a[href="/new-audit"]')).toBeNull();
  });

test.each([
  [401, 'session has expired'], [403, 'Access denied'], [404, 'not found'],
  [500, 'Server unavailable'], [0, 'Connection failed'],
] as const)('history sanitizes status %s', async (status, message) => {
  vi.mocked(api.getAudits).mockRejectedValueOnce(status ? new ApiClientError('private-data', status) : new TypeError('private-data'));
  render(<MemoryRouter><AuditHistory /></MemoryRouter>);
  expect(await screen.findByRole('alert')).toHaveTextContent(message);
  expect(document.body.textContent).not.toContain('private-data');
  expect(screen.queryByRole('table')).toBeNull();
  if (status === 401) expect(screen.getByRole('link', { name: 'Sign in again' })).toHaveAttribute('href', '/login');
  else expect(screen.getByText('Retry')).toBeVisible();
});