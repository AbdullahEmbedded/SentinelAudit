import { AuditRole } from '../../components/AuditAccess';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { vi, describe, beforeEach, test, expect } from 'vitest';
import { NewAudit } from '../NewAudit';
import { api, ApiClientError, type Audit } from '../../services/api';

vi.mock('../../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../services/api')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      getConfig: vi.fn(),
      createAuditUrlOnly: vi.fn(),
      createAuditWithUpload: vi.fn(),
      createUploadIntent: vi.fn(),
      uploadFileToPresignedUrl: vi.fn(),
      finalizeUploadIntent: vi.fn(),
      cancelUploadIntent: vi.fn(),
    },
  };
});

function makeAudit(overrides: Partial<Audit> = {}): Audit {
  return {
    id: 'audit-123',
    project_name: 'Test Project',
    input_mode: 'source_code',
    target_url: null,
    original_filename: 'app.zip',
    stored_filename: 'rand.zip',
    uploaded_file_size: 128,
    authorization_confirmed: true,
    scope_description: 'Test scope',
    status: 'created',
    created_at: '2026-11-01T00:00:00.000Z',
    updated_at: '2026-11-01T00:00:00.000Z',
    ...overrides,
  };
}

function renderNewAudit(role = 'auditor') {
  return render(
    <MemoryRouter initialEntries={['/new-audit']}>
      <Routes>
        <Route path="/new-audit" element={<AuditRole.Provider value={role}><NewAudit /></AuditRole.Provider>} />
        <Route path="/audits/:id" element={<div>Audit Detail Route</div>} />
      </Routes>
    </MemoryRouter>
  );
}

describe('NewAudit', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  test('loads runtime upload limit from api.getConfig() and rejects oversized ZIP files', async () => {
    const oneMb = 1024 * 1024;
    vi.mocked(api.getConfig).mockResolvedValueOnce({ maxUploadBytes: oneMb, uploadMode: 'local_multipart' });

    const { container } = renderNewAudit();

    expect(await screen.findByText(/Maximum file size: 1 MB/i)).toBeInTheDocument();

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const bigFile = new File([new Uint8Array(oneMb + 10)], 'huge.zip', { type: 'application/zip' });
    fireEvent.change(fileInput, { target: { files: [bigFile] } });

    expect(await screen.findByText(/exceeds the maximum allowed upload size of 1 MB/i)).toBeInTheDocument();
  });

  test('handles getConfig failure with retry and blocks ZIP submission until loaded', async () => {
    vi.mocked(api.getConfig)
      .mockRejectedValueOnce(new Error('Config endpoint unreachable'))
      .mockResolvedValueOnce({ maxUploadBytes: 5 * 1024 * 1024, uploadMode: 'local_multipart' });

    renderNewAudit();

    expect(await screen.findByRole('alert')).toHaveTextContent('Config endpoint unreachable');
    expect(screen.getByRole('button', { name: /Create Security Audit/i })).toBeDisabled();

    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));
    expect(await screen.findByText(/Maximum file size: 5 MB/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Create Security Audit/i })).not.toBeDisabled();
  });

  test('submits source_code (ZIP only) mode with FormData and authorization_confirmed', async () => {
    vi.mocked(api.getConfig).mockResolvedValueOnce({ maxUploadBytes: 10 * 1024 * 1024, uploadMode: 'local_multipart' });
    vi.mocked(api.createAuditWithUpload).mockResolvedValueOnce(makeAudit({ input_mode: 'source_code' }));

    const { container } = renderNewAudit();
    await screen.findByText(/Maximum file size: 10 MB/i);

    fireEvent.change(screen.getByLabelText(/Project \/ Application Name/i), {
      target: { value: 'Zip App' },
    });

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const zipFile = new File(['PK\x03\x04'], 'app.zip', { type: 'application/zip' });
    fireEvent.change(fileInput, { target: { files: [zipFile] } });

    fireEvent.click(screen.getByLabelText(/Authorization Confirmation/i));
    fireEvent.click(screen.getByRole('button', { name: /Create Security Audit/i }));

    await waitFor(() => expect(api.createAuditWithUpload).toHaveBeenCalledTimes(1));
    const formData = vi.mocked(api.createAuditWithUpload).mock.calls[0][0];
    expect(formData.get('project_name')).toBe('Zip App');
    expect(formData.get('input_mode')).toBe('source_code');
    expect(formData.get('authorization_confirmed')).toBe('true');
    expect(formData.get('file')).toBeInstanceOf(File);
    expect(formData.get('target_url')).toBeNull();
  });

  test('submits url_only mode with JSON payload and requires authorization confirmation', async () => {
    vi.mocked(api.getConfig).mockResolvedValueOnce({ maxUploadBytes: 10 * 1024 * 1024, uploadMode: 'local_multipart' });
    vi.mocked(api.createAuditUrlOnly).mockResolvedValueOnce(
      makeAudit({ input_mode: 'url_only', target_url: 'https://target.example.com' })
    );

    renderNewAudit();
    fireEvent.click(screen.getByRole('radio', { name: /Website \/ URL/i }));

    fireEvent.change(screen.getByLabelText(/Project \/ Application Name/i), {
      target: { value: 'URL App' },
    });
    fireEvent.change(screen.getByLabelText(/Target Website URL/i), {
      target: { value: 'https://target.example.com' },
    });

    // Submitting without authorization must fail client-side
    fireEvent.click(screen.getByRole('button', { name: /Create Security Audit/i }));
    expect(await screen.findByText(/must confirm authorization/i)).toBeInTheDocument();
    expect(api.createAuditUrlOnly).not.toHaveBeenCalled();

    fireEvent.click(screen.getByLabelText(/Authorization Confirmation/i));
    fireEvent.click(screen.getByRole('button', { name: /Create Security Audit/i }));

    await waitFor(() =>
      expect(api.createAuditUrlOnly).toHaveBeenCalledWith({
        project_name: 'URL App',
        input_mode: 'url_only',
        target_url: 'https://target.example.com',
        authorization_confirmed: true,
        scope_description: '',
      })
    );
  });

  test('submits source_and_url mode with both file and target_url', async () => {
    vi.mocked(api.getConfig).mockResolvedValueOnce({ maxUploadBytes: 10 * 1024 * 1024, uploadMode: 'local_multipart' });
    vi.mocked(api.createAuditWithUpload).mockResolvedValueOnce(
      makeAudit({ input_mode: 'source_and_url', target_url: 'https://hybrid.example.com' })
    );

    const { container } = renderNewAudit();
    await screen.findByText(/Maximum file size: 10 MB/i);

    fireEvent.click(screen.getByRole('radio', { name: /Combined Audit/i }));
    fireEvent.change(screen.getByLabelText(/Project \/ Application Name/i), {
      target: { value: 'Hybrid App' },
    });
    fireEvent.change(screen.getByLabelText(/Target Website URL/i), {
      target: { value: 'https://hybrid.example.com' },
    });

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const zipFile = new File(['PK\x03\x04'], 'hybrid.zip', { type: 'application/zip' });
    fireEvent.change(fileInput, { target: { files: [zipFile] } });

    fireEvent.click(screen.getByLabelText(/Authorization Confirmation/i));
    fireEvent.click(screen.getByRole('button', { name: /Create Security Audit/i }));

    await waitFor(() => expect(api.createAuditWithUpload).toHaveBeenCalledTimes(1));
    const formData = vi.mocked(api.createAuditWithUpload).mock.calls[0][0];
    expect(formData.get('input_mode')).toBe('source_and_url');
    expect(formData.get('target_url')).toBe('https://hybrid.example.com');
    expect(formData.get('file')).toBeInstanceOf(File);
  });

  test('rejects non-ZIP file and prevents duplicate submission while in flight', async () => {
    vi.mocked(api.getConfig).mockResolvedValueOnce({ maxUploadBytes: 10 * 1024 * 1024, uploadMode: 'local_multipart' });
    let resolveUpload!: (val: Audit) => void;
    vi.mocked(api.createAuditWithUpload).mockImplementationOnce(
      () => new Promise((resolve) => { resolveUpload = resolve; })
    );

    const { container } = renderNewAudit();
    await screen.findByText(/Maximum file size: 10 MB/i);

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const badFile = new File(['console.log(1)'], 'script.js', { type: 'text/javascript' });
    fireEvent.change(fileInput, { target: { files: [badFile] } });
    expect(await screen.findByText(/Only ZIP files are accepted/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Project \/ Application Name/i), {
      target: { value: 'Dup Test' },
    });
    const zipFile = new File(['PK\x03\x04'], 'app.zip', { type: 'application/zip' });
    fireEvent.change(fileInput, { target: { files: [zipFile] } });
    fireEvent.click(screen.getByLabelText(/Authorization Confirmation/i));

    const submitBtn = screen.getByRole('button', { name: /Create Security Audit/i });
    fireEvent.click(submitBtn);
    await waitFor(() => expect(submitBtn).toBeDisabled());
    expect(api.createAuditWithUpload).toHaveBeenCalledTimes(1);

    resolveUpload(makeAudit());
    expect(await screen.findByText(/Audit created successfully/i)).toBeInTheDocument();
  });

  test('C3 Test L — direct_blob mode runs intent -> presigned PUT with progress -> finalize and supports cancellation & failure recovery', async () => {
    // Part 1: Successful direct private Blob upload flow
    vi.mocked(api.getConfig).mockResolvedValueOnce({
      maxUploadBytes: 10 * 1024 * 1024,
      uploadMode: 'direct_blob',
    });
    vi.mocked(api.createUploadIntent).mockResolvedValueOnce({
      intentId: 'intent-1',
      auditId: 'audit-c3-1',
      uploadUrl: 'https://blob.vercel-storage.com/?pathname=tenants%2Fu1%2Fuploads%2Frand.zip&sig=ok',
      method: 'PUT',
      headers: { 'content-type': 'application/zip' },
      expiresAt: new Date(Date.now() + 900_000).toISOString(),
      maxBytes: 10 * 1024 * 1024,
      allowedContentTypes: ['application/zip'],
    });
    vi.mocked(api.uploadFileToPresignedUrl).mockImplementationOnce(async (_url, _file, opts) => {
      opts?.onProgress?.(50);
      opts?.onProgress?.(100);
    });
    vi.mocked(api.finalizeUploadIntent).mockResolvedValueOnce({
      audit: makeAudit({ id: 'audit-c3-1' }),
      inspection: {
        id: 'insp-1',
        audit_id: 'audit-c3-1',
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
      },
      job: { id: 'job-1', status: 'queued' },
      alreadyFinalized: false,
    });

    const { container, unmount } = renderNewAudit();
    await screen.findByText(/Maximum file size: 10 MB/i);

    fireEvent.change(screen.getByLabelText(/Project \/ Application Name/i), {
      target: { value: 'Cloud Direct App' },
    });
    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    const zipFile = new File(['PK\x03\x04'], 'cloud.zip', { type: 'application/zip' });
    fireEvent.change(fileInput, { target: { files: [zipFile] } });
    fireEvent.click(screen.getByLabelText(/Authorization Confirmation/i));
    fireEvent.click(screen.getByRole('button', { name: /Create Security Audit/i }));

    await waitFor(() => expect(api.createUploadIntent).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(api.uploadFileToPresignedUrl).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(api.finalizeUploadIntent).toHaveBeenCalledWith('intent-1'));
    expect(api.createAuditWithUpload).not.toHaveBeenCalled();

    // Must display pending inspection state rather than claiming inspection completed
    expect(await screen.findByText(/Upload verified\. Inspection status: pending/i)).toBeInTheDocument();
    unmount();

    // Part 2: User cancellation during direct upload calls cancelUploadIntent and resets form for retry
    vi.clearAllMocks();
    vi.mocked(api.getConfig).mockResolvedValueOnce({
      maxUploadBytes: 10 * 1024 * 1024,
      uploadMode: 'direct_blob',
    });
    vi.mocked(api.createUploadIntent).mockResolvedValueOnce({
      intentId: 'intent-cancel',
      auditId: 'audit-c3-2',
      uploadUrl: 'https://blob.vercel-storage.com/?pathname=tenants%2Fu1%2Fuploads%2Fcancel.zip',
      method: 'PUT',
      headers: { 'content-type': 'application/zip' },
      expiresAt: new Date(Date.now() + 900_000).toISOString(),
      maxBytes: 10 * 1024 * 1024,
      allowedContentTypes: ['application/zip'],
    });
    vi.mocked(api.uploadFileToPresignedUrl).mockImplementationOnce(
      (_url, _file, opts) =>
        new Promise((_resolve, reject) => {
          opts?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Upload cancelled by user.', 'AbortError'));
          });
        })
    );
    vi.mocked(api.cancelUploadIntent).mockResolvedValue({
      intentId: 'intent-cancel',
      status: 'failed',
      cleanupStatus: 'completed',
    });

    const rendered2 = renderNewAudit();
    await screen.findByText(/Maximum file size: 10 MB/i);
    fireEvent.change(screen.getByLabelText(/Project \/ Application Name/i), {
      target: { value: 'Cancel Test App' },
    });
    const fileInput2 = rendered2.container.querySelector('input[type="file"]') as HTMLInputElement;
    fireEvent.change(fileInput2, {
      target: { files: [new File(['PK\x03\x04'], 'cancel.zip', { type: 'application/zip' })] },
    });
    fireEvent.click(screen.getByLabelText(/Authorization Confirmation/i));
    fireEvent.click(screen.getByRole('button', { name: /Create Security Audit/i }));

    const cancelBtn = await screen.findByRole('button', { name: /Cancel Upload/i });
    fireEvent.click(cancelBtn);

    expect(await screen.findByText(/Upload cancelled locally and scheduled for cleanup\. You can retry whenever ready\./i)).toBeInTheDocument();
    expect(api.cancelUploadIntent).toHaveBeenCalledWith('intent-cancel');
    expect(api.cancelUploadIntent).toHaveBeenCalledTimes(1);
    expect(api.finalizeUploadIntent).not.toHaveBeenCalled();
  });
});

describe('UI-04 configuration', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.getConfig).mockResolvedValue({ maxUploadBytes: 1048576, uploadMode: 'local_multipart' });
  });

  async function setup() {
    const view = renderNewAudit();
    await screen.findByText(/Maximum file size: 1 MB/);
    return {
      summary: screen.getByRole('complementary'),
      picker: view.container.querySelector('input[type=file]')!,
      submit: screen.getByRole('button', { name: /Create security audit/i }),
      project: screen.getByLabelText(/Project \/ Application Name/),
    };
  }

  test('default mode, required project, scope limits and no authorization by default', async () => {
    const { project, summary, submit } = await setup();
    expect(screen.getByRole('radio', { name: /^Source Code/ })).toBeChecked();
    expect(project).toHaveAttribute('maxlength', '200');
    expect(screen.getByLabelText(/Scope Description/)).toHaveAttribute('maxlength', '2000');
    expect(document.querySelector('#authConfirm')).not.toBeChecked();
    expect(summary).toHaveTextContent('Confirmation required');
    fireEvent.click(submit);
    expect(project).toHaveFocus();
    expect(screen.getByText('Project name is required.')).toBeVisible();
    expect(api.createAuditWithUpload).not.toHaveBeenCalled();
  });

  test('single ZIP drop, replacement, removal and multiple or oversized drop rejection', async () => {
    const { summary, picker } = await setup();
    const drop = (files: File[]) => fireEvent.drop(document.querySelector('.intake-drop')!, { dataTransfer: { files } });
    const first = new File(['PK'], 'one.ZIP');
    drop([first, first]);
    expect(screen.getByRole('alert')).toHaveTextContent('only one ZIP');
    drop([new File(['bad'], 'file.txt')]);
    expect(screen.getByRole('alert')).toHaveTextContent('Only ZIP');
    drop([new File([new Uint8Array(1048577)], 'large.zip')]);
    expect(screen.getByRole('alert')).toHaveTextContent('exceeds');
    drop([first]);
    expect(summary).toHaveTextContent('one.ZIP · 2 bytes');
    const open = vi.spyOn(picker as HTMLInputElement, 'click');
    fireEvent.click(screen.getByText('Replace'));
    expect(open).toHaveBeenCalledOnce();
    fireEvent.change(picker, { target: { files: [new File(['PK'], 'second.zip')] } });
    expect(summary).toHaveTextContent('second.zip');
    drop([new File(['bad'], 'replacement.txt')]);
    expect(summary).toHaveTextContent('second.zip');
    fireEvent.click(screen.getByText('Keep previous archive'));
    expect(screen.queryByRole('alert')).toBeNull();
    fireEvent.click(screen.getByText('Remove'));
    expect(summary).toHaveTextContent('Not selected');
    expect(screen.getByText('Browse Files')).toBeVisible();
  });

  test('failed cancellation cleanup is reported without retrying or finalizing', async () => {
    vi.mocked(api.getConfig).mockResolvedValueOnce({ maxUploadBytes: 1048576, uploadMode: 'direct_blob' });
    vi.mocked(api.createUploadIntent).mockResolvedValueOnce({
      intentId: 'fixture', auditId: 'example', uploadUrl: '/fixture', method: 'PUT', headers: {},
      expiresAt: new Date().toISOString(), maxBytes: 1048576, allowedContentTypes: ['application/zip'],
    });
    vi.mocked(api.uploadFileToPresignedUrl).mockRejectedValueOnce(new DOMException('Cancelled', 'AbortError'));
    vi.mocked(api.cancelUploadIntent).mockRejectedValueOnce(new Error('private diagnostic'));
    const { picker, submit, project } = await setup();
    fireEvent.change(project, { target: { value: 'Example' } });
    fireEvent.change(picker, { target: { files: [new File(['PK'], 'fixture.zip')] } });
    fireEvent.click(document.querySelector('#authConfirm')!);
    fireEvent.click(submit);
    expect(await screen.findByRole('alert')).toHaveTextContent('cleanup could not be confirmed');
    expect(api.cancelUploadIntent).toHaveBeenCalledOnce();
    expect(api.finalizeUploadIntent).not.toHaveBeenCalled();
    expect(submit).toBeEnabled();
  });

  test('mode switching keeps shared fields, hides inactive values and clears the ZIP on URL only', async () => {
    const { project, summary, picker } = await setup();
    fireEvent.change(project, { target: { value: 'Example' } });
    fireEvent.change(picker, { target: { files: [new File(['PK'], 'one.zip')] } });
    fireEvent.click(document.querySelector('#authConfirm')!);
    fireEvent.click(screen.getByRole('radio', { name: /Combined/ }));
    fireEvent.change(screen.getByLabelText(/Target Website/), { target: { value: 'https://example.com/app?key=hidden#private' } });
    expect(summary).toHaveTextContent('Ready to submit');
    expect(summary).not.toHaveTextContent(/hidden|private/);
    fireEvent.click(screen.getByRole('radio', { name: /^Source Code/ }));
    expect(summary).not.toHaveTextContent('example.com');
    fireEvent.click(screen.getByRole('radio', { name: /Website \/ URL/ }));
    expect(summary).toHaveTextContent('https://example.com/app');
    expect(summary).not.toHaveTextContent('one.zip');
    fireEvent.click(screen.getByRole('radio', { name: /Combined/ }));
    expect(summary).toHaveTextContent('Not selected');
    expect(document.querySelector('#authConfirm')).toBeChecked();
    expect(api.getConfig).toHaveBeenCalledOnce();
  });

  test.each([
    ['', 'A target URL is required'],
    ['invalid', 'valid URL'],
    ['ftp://example.com', 'Only HTTP'],
    ['https://fixture@example.com', 'embedded credentials'],
  ])('blocks invalid target %s', async (value, message) => {
    const { project, submit, summary } = await setup();
    fireEvent.click(screen.getByRole('radio', { name: /Website \/ URL/ }));
    fireEvent.change(project, { target: { value: 'Example' } });
    fireEvent.change(screen.getByLabelText(/Target Website/), { target: { value } });
    fireEvent.click(document.querySelector('#authConfirm')!);
    fireEvent.click(submit);
    expect(screen.getByRole('alert')).toHaveTextContent(message);
    expect(summary).not.toHaveTextContent('fixture');
    expect(api.createAuditUrlOnly).not.toHaveBeenCalled();
  });

  test('network and backend failures keep input, avoid automatic retries and redirect once after success', async () => {
    const { project, submit } = await setup();
    vi.mocked(api.createAuditUrlOnly)
      .mockRejectedValueOnce(new TypeError('private diagnostic'))
      .mockRejectedValueOnce(new ApiClientError('private diagnostic', 400))
      .mockResolvedValueOnce(makeAudit());
    fireEvent.click(screen.getByRole('radio', { name: /Website \/ URL/ }));
    fireEvent.change(project, { target: { value: 'Example' } });
    fireEvent.change(screen.getByLabelText(/Target Website/), { target: { value: 'https://example.com' } });
    fireEvent.click(document.querySelector('#authConfirm')!);
    fireEvent.click(submit);
    expect(await screen.findByRole('alert')).toHaveTextContent('Connection failed');
    expect(api.createAuditUrlOnly).toHaveBeenCalledOnce();
    expect(project).toHaveValue('Example');
    fireEvent.click(submit);
    expect(await screen.findByRole('alert')).toHaveTextContent('server rejected');
    expect(screen.queryByText(/private diagnostic/)).toBeNull();
    fireEvent.click(submit);
    await screen.findByText(/Audit created successfully/);
    expect(submit).toBeDisabled();
    fireEvent.submit(submit.closest('form')!);
    expect(api.createAuditUrlOnly).toHaveBeenCalledTimes(3);
    expect(await screen.findByText('Audit Detail Route', {}, { timeout: 2500 })).toBeVisible();
  });
});

test.each(['viewer', 'unknown', ''])('role %s cannot start intake or submit data', role => {
  vi.clearAllMocks();
  renderNewAudit(role);
  expect(screen.getByText(/Read-only access/)).toBeVisible();
  expect(document.querySelector('form, input[type=file], button[type=submit]')).toBeNull();
  expect(api.getConfig).not.toHaveBeenCalled();
  expect(api.createAuditUrlOnly).not.toHaveBeenCalled();
  expect(api.createAuditWithUpload).not.toHaveBeenCalled();
  expect(api.createUploadIntent).not.toHaveBeenCalled();
});