import { AuditRole } from '../../components/AuditAccess';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi, describe, beforeEach, test, expect } from 'vitest';
import { Dashboard } from '../Dashboard';
import { api, type Audit } from '../../services/api';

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
    id: '11111111-1111-1111-1111-111111111111',
    project_name: 'Shop API',
    input_mode: 'source_code',
    target_url: null,
    original_filename: 'shop.zip',
    stored_filename: 'abc.zip',
    uploaded_file_size: 1024,
    authorization_confirmed: true,
    scope_description: 'Backend',
    status: 'completed',
    created_at: '2026-11-01T10:00:00.000Z',
    updated_at: '2026-11-01T10:05:00.000Z',
  },
  {
    id: '22222222-2222-2222-2222-222222222222',
    project_name: 'Marketing Site',
    input_mode: 'url_only',
    target_url: 'https://example.com',
    original_filename: null,
    stored_filename: null,
    uploaded_file_size: null,
    authorization_confirmed: true,
    scope_description: 'Public site',
    status: 'created',
    created_at: '2026-11-02T10:00:00.000Z',
    updated_at: '2026-11-02T10:00:00.000Z',
  },
];

describe('Dashboard', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  test('renders real audit counts, links, and dynamic statuses from API', async () => {
    vi.mocked(api.getAudits).mockResolvedValueOnce(mockAudits);

    render(
      <MemoryRouter>
        <AuditRole.Provider value="auditor"><Dashboard /></AuditRole.Provider>
      </MemoryRouter>
    );

    expect(await screen.findByText('Shop API')).toBeInTheDocument();
    expect(screen.getByText('Marketing Site')).toBeInTheDocument();
    expect(screen.getByText('completed')).toBeInTheDocument();
    expect(screen.getByText('created')).toBeInTheDocument();

    const shopLink = screen.getByRole('link', { name: /Shop API/i });
    expect(shopLink).toHaveAttribute('href', `/audits/${mockAudits[0].id}`);
  });

  test('renders empty state when API returns no audits', async () => {
    vi.mocked(api.getAudits).mockResolvedValueOnce([]);

    render(
      <MemoryRouter>
        <AuditRole.Provider value="auditor"><Dashboard /></AuditRole.Provider>
      </MemoryRouter>
    );

    expect(await screen.findByText('No audits yet')).toBeInTheDocument();
  });

  test('renders error alert with retry when API fails instead of empty state', async () => {
    vi.mocked(api.getAudits)
      .mockRejectedValueOnce(new Error('Authentication required. Please sign in.'))
      .mockResolvedValueOnce(mockAudits);

    render(
      <MemoryRouter>
        <AuditRole.Provider value="auditor"><Dashboard /></AuditRole.Provider>
      </MemoryRouter>
    );

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Authentication required. Please sign in.');
    expect(screen.queryByText('No audits yet')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
    await waitFor(() => expect(screen.getByText('Shop API')).toBeInTheDocument());
  });
});

test('counts the full list by exact input mode and limits links to five in API order', async () => {
  const rows: Audit[] = Array.from({ length: 6 }, (_, i) => ({
    ...mockAudits[i % 2], id: 'sample00' + i, project_name: 'Project ' + i,
    input_mode: i === 5 ? 'source_and_url' : mockAudits[i % 2].input_mode,
  }));
  vi.mocked(api.getAudits).mockClear().mockResolvedValueOnce(rows);
  render(<MemoryRouter><AuditRole.Provider value="auditor"><Dashboard /></AuditRole.Provider></MemoryRouter>);
  expect(screen.getByRole('status')).toHaveTextContent('Loading audits');
  await screen.findByText('Project 0');
  expect(screen.getAllByRole('definition').map(node => node.textContent)).toEqual(['6', '3', '2', '1']);
  expect(screen.getAllByRole('link', { name: /Project/ }).map(a => a.getAttribute('href')))
    .toEqual(rows.slice(0, 5).map(a => '/audits/' + a.id));
  expect(screen.getByText('View all')).toHaveAttribute('href', '/audits');
  expect(screen.getByText('Start an audit')).toHaveAttribute('href', '/new-audit');
  expect(screen.getByText('Security Tools')).toHaveAttribute('href', '/tools');
  expect(api.getAudits).toHaveBeenCalledTimes(1);
});

test('missing list is unavailable and never shown as zero or clean', async () => {
  vi.mocked(api.getAudits).mockResolvedValueOnce(undefined as unknown as Audit[]);
  render(<MemoryRouter><AuditRole.Provider value="auditor"><Dashboard /></AuditRole.Provider></MemoryRouter>);
  await screen.findByRole('alert');
  expect(screen.getAllByLabelText('Unavailable')).toHaveLength(4);
  expect(screen.queryByText('No audits yet')).toBeNull();
});

test('combined mode, failure and landscape fallback remain accessible', async () => {
  vi.mocked(api.getAudits).mockResolvedValueOnce([{ ...mockAudits[0], input_mode: 'source_and_url', status: 'failed' }]);
  const { container } = render(<MemoryRouter><AuditRole.Provider value="auditor"><Dashboard /></AuditRole.Provider></MemoryRouter>);
  expect(await screen.findByText('Source + URL')).toBeInTheDocument();
  expect(screen.getByText('failed')).toBeInTheDocument();
  const video = container.querySelector('video')!;
  expect(video.poster).toContain('valley.webp');
  fireEvent.error(video.children[0]);
  expect(video).toBeInTheDocument();
  fireEvent.error(video.children[1]);
  expect(video).not.toBeInTheDocument();
  expect(screen.getByText('Shop API')).toBeVisible();
});

test('viewer sees historical links, proper loading and abbreviated identifiers without creation links', async () => {
  vi.mocked(api.getAudits).mockResolvedValueOnce(mockAudits);
  render(<MemoryRouter><AuditRole.Provider value="viewer"><Dashboard /></AuditRole.Provider></MemoryRouter>);
  expect(screen.getByRole('status')).toHaveTextContent('Loading audits…');
  expect(await screen.findByText('11111111…')).toBeVisible();
  expect(screen.getByText('Shop API').closest('a')).toHaveAttribute('href', '/audits/' + mockAudits[0].id);
  expect(document.querySelector('a[href="/new-audit"]')).toBeNull();
});