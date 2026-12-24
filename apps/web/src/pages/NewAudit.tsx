import {Selection,initialPicks} from '../components/OfflineReview';
import { AutomatedAssessmentPanel } from '../components/AutomatedAssessmentPanel';
import { currentSession, sessionTicket } from '../services/session';
import { useCanAudit } from '../components/AuditAccess';
// ============================================================
// SentinelAudit — New Audit Page
// ============================================================

import { useCallback, useEffect, useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowLeft, ArrowRight, Info, ListChecks,
  FileCode2,
  Globe,
  Layers,
  Upload,
  FileArchive,
  X,
  ShieldAlert,
  CheckCircle2,
  RotateCw,
} from 'lucide-react';
import { Input } from '../components/ui/Input';
import { Button } from '../components/ui/Button';
import '../styles/intake.css';
import { api, ApiClientError, StorageTransferError, type Audit, type UploadMode } from '../services/api.ts';

const hosted = import.meta.env.VITE_UNIVERSITY === '1';
const examples=['Library','Admissions','Student portal'].map(n=>'DEMO - No real scan - '+n);
const modes = [
  { value: 'url_only', title: 'Website / URL', icon: Globe, description: 'Submit a website or web application URL.', note: 'URL intake and validation.' },
  { value: 'source_code', title: 'Source Code', icon: FileCode2, description: 'Submit a ZIP archive containing application source code.', note: 'Archive inspection and technology detection.' },
  { value: 'source_and_url', title: 'Combined Audit', icon: Layers, description: 'Submit both a website URL and a source-code archive.', note: 'Combined target intake.' },
] as const;
type InputMode = typeof modes[number]['value'];
type UploadStage = 'idle' | 'creating_intent' | 'uploading' | 'finalizing';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return bytes + ' bytes';
  const unit = bytes < 1048576 ? 1024 : 1048576;
  return Number((bytes / unit).toFixed(2)) + (unit === 1024 ? ' KB' : ' MB');
}

function checkUrl(value: string) {
  if (!value) return { error: 'A target URL is required for this mode.' };
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol)) return { error: 'Only HTTP and HTTPS URLs are allowed.' };
    if (url.username || url.password) return { error: 'URLs with embedded credentials are not allowed.' };
    if (!url.hostname) return { error: 'Please enter a valid URL.' };
    return { preview: url.origin + url.pathname + (url.search || url.hash ? ' …' : '') };
  } catch {
    return { error: 'Please enter a valid URL.' };
  }
}

function submissionError(err: unknown) {
  if (err instanceof ApiClientError) {
    switch (err.status) {
      case 401: return 'Authentication required. Please sign in.';
      case 403: return 'You do not have permission to submit this audit.';
      case 409: return 'This request conflicts with an existing upload. Check audit history before retrying.';
      case 413: return 'The archive exceeds the server upload limit.';
      case 415: return 'The server rejected the archive format. Choose a valid ZIP.';
      case 429: return 'Too many requests. Please wait before trying again.';
      case 400:
      case 422:
        if (/zip|archive/i.test(err.message)) return 'The server rejected the archive. Check the ZIP format and size.';
        if (/target|url/i.test(err.message)) return 'The server rejected the target. Check the URL and audit type.';
        return 'The server rejected the submission. Check the project details and authorization.';
    }
  }
  return err instanceof TypeError ? 'Connection failed. Check audit history before retrying.' :
    'Unable to confirm audit creation. Check audit history before retrying.';
}

export function NewAudit() {
  const canAudit = useCanAudit();
  const [showLegacy, setShowLegacy] = useState(false);

  if (!canAudit) {
    return (
      <div className="sa-brand workflow">
        <h1>New Security Assessment</h1>
        <p className="flow-note">Read-only access. Only administrators and auditors can create assessments or upload files.</p>
      </div>
    );
  }

  if (showLegacy) {
    return (
      <div className="sa-brand" style={{ width: '100%' }}>
        <div style={{ maxWidth: '1360px', marginInline: 'auto', marginBottom: '0.75rem' }}>
          <button type="button" className="sat-btn-secondary" onClick={() => setShowLegacy(false)}>
            ← Back to New Security Assessment
          </button>
        </div>
        <AuditForm />
      </div>
    );
  }

  return (
    <div className="sa-brand workflow">
      <AutomatedAssessmentPanel />
      <div className="sat-legacy-toggle">
        <button type="button" className="sat-btn-secondary" onClick={() => setShowLegacy(true)}>
          Open legacy project intake form
        </button>
      </div>
    </div>
  );
}

function AuditForm() {
  const allowed = useCanAudit();
  const ticket = sessionTicket();
  const pending = useRef(false);
  const [attempted, setAttempted] = useState(false);
  const [fileError, setFileError] = useState('');
  const navigate = useNavigate();
  const [picks,setPicks]=useState(()=>initialPicks([]));
  const fileInputRef = useRef<HTMLInputElement>(null);
  const redirectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [mode, setMode] = useState<InputMode>(hosted?'url_only':'source_code');
  const [projectName, setProjectName] = useState(hosted?examples[0]:'');
  const [targetUrl, setTargetUrl] = useState(hosted?'https://campus.example.invalid':'');
  const [scopeDescription, setScopeDescription] = useState(hosted?'Synthetic exercise only. No real scan.':'');
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const [maxUploadBytes, setMaxUploadBytes] = useState<number | null>(null);
  const [uploadMode, setUploadMode] = useState<UploadMode>('local_multipart');
  const [uploadStage, setUploadStage] = useState<UploadStage>('idle');
  const [uploadProgress, setUploadProgress] = useState<number | null>(null);
  const [configLoading, setConfigLoading] = useState(true);
  const [configError, setConfigError] = useState('');

  const uploadAbortRef = useRef<AbortController | null>(null);
  const mounted = useRef(false);

  const loadConfig = useCallback(() => {
    setConfigLoading(true);
    setConfigError('');
    api
      .getConfig()
      .then((cfg) => {
        setMaxUploadBytes(cfg.maxUploadBytes);
        setUploadMode(cfg.uploadMode);
      })
      .catch(() => {
        setMaxUploadBytes(null);
        setConfigError('Config endpoint unreachable. Upload limit unavailable.');
      })
      .finally(() => setConfigLoading(false));
  }, []);

  useEffect(() => {
    mounted.current = true;
    loadConfig();
    return () => {
      mounted.current = false;
      if (redirectTimerRef.current) {
        clearTimeout(redirectTimerRef.current);
      }
      uploadAbortRef.current?.abort();
    };
  }, [loadConfig]);

  const needsFile = mode === 'source_code' || mode === 'source_and_url';
  const needsUrl = mode === 'url_only' || mode === 'source_and_url';

  const locked = submitting || Boolean(success);
  const selectedMode = modes.find(item => item.value === mode)!;
  const url = checkUrl(targetUrl.trim());
  const projectError = !projectName.trim() ? 'Project name is required.' :
    projectName.trim().length > 200 ? 'Project name must be 200 characters or fewer.' : '';
  const targetError = needsUrl ? url.error : '';
  const fileIssue = needsFile ? fileError || (!file ? 'A ZIP file is required for this mode.' : archiveIssue(file)) : '';
  const blocked = needsFile && (configLoading || maxUploadBytes === null);
  const permissionError = !authConfirmed ? 'You must confirm authorization to assess this target.' : '';
  const ready = !blocked && !projectError && !targetError && !fileIssue && !permissionError;

  function archiveIssue(selected: File) {
    if (!/^.+\.zip$/i.test(selected.name)) return 'Only ZIP files are accepted.';
    if (!selected.size) return 'Select a non-empty ZIP archive.';
    if (uploadMode === 'direct_blob' && (selected.name.trim().length < 5 || selected.name.trim().length > 255)) {
      return 'The ZIP filename must be 5 to 255 characters long.';
    }
    if (maxUploadBytes !== null && selected.size > maxUploadBytes) {
      return 'File exceeds the maximum allowed upload size of ' + formatBytes(maxUploadBytes) + '.';
    }
    return '';
  }

  function selectArchive(files: FileList | null) {
    if (locked || !files?.length) return;
    const issue = files.length !== 1 ? 'Choose only one ZIP archive.' : archiveIssue(files[0]);
    setFileError(issue);
    if (!issue) setFile(files[0]);
    setError('');
  }

  function removeFile() {
    setFile(null);
    setFileError('');
    if (fileInputRef.current) fileInputRef.current.value = '';
  }

  function changeMode(next: InputMode) {
    if (next === 'url_only') removeFile();
    setMode(next);
    setError('');
    setAttempted(false);
    setDragging(false);
  }

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const authorized = () => mounted.current && allowed && currentSession(ticket);
    if (!authorized() || locked || pending.current) return;
    setAttempted(true);
    setError('');
    if (!ready) {
      const id = projectError ? 'projectName' : targetError ? 'targetUrl' : fileIssue ? 'browse' : 'authConfirm';
      document.getElementById(id)?.focus();
      return;
    }
    pending.current = true;
    setSubmitting(true);
    setUploadProgress(null);

    try {
      let audit: Audit;

      if (needsFile && file) {
        if (uploadMode === 'direct_blob') {
          setUploadStage('creating_intent');
          const controller = new AbortController();
          uploadAbortRef.current = controller;

          const intent = await api.createUploadIntent({
            project_name: projectName.trim(),
            input_mode: mode as 'source_code' | 'source_and_url',
            target_url: needsUrl ? targetUrl.trim() : null,
            original_filename: file.name,
            declared_size_bytes: file.size,
            authorization_confirmed: authConfirmed,
            scope_description: scopeDescription.trim(),
          });


          try {
            if (!authorized()) return;
            setUploadStage('uploading');
            setUploadProgress(null);
            await api.uploadFileToPresignedUrl(intent.uploadUrl, file, {
              headers: intent.headers,
              onProgress: (pct) => setUploadProgress(pct),
              signal: controller.signal,
            });
          } catch (uploadErr) {
            if (!authorized()) return;
            const cleanup = await api.cancelUploadIntent(intent.intentId).catch(() => null);
            if (uploadErr instanceof DOMException && uploadErr.name === 'AbortError') {
              setError(cleanup?.cleanupStatus === 'completed' || cleanup?.cleanupStatus === 'pending'
                ? 'Upload cancelled locally and scheduled for cleanup. You can retry whenever ready.'
                : 'Upload cancelled locally. Server cleanup could not be confirmed.');
              return;
            }
            if (!authorized()) return;
            setError(uploadErr instanceof StorageTransferError
              ? uploadErr.message : 'The file transfer failed. Please retry the upload.');
            return;
          }

          if (!authorized()) return;
          setUploadStage('finalizing');
          const finalized = await api.finalizeUploadIntent(intent.intentId);
          if (!authorized()) return;
          audit = finalized.audit;
          const inspectionState = finalized.inspection?.inspection_status || 'pending';
          setSuccess(
            `Upload verified. Inspection status: ${inspectionState} — redirecting to audit details...`
          );
          redirectTimerRef.current = setTimeout(() => navigate(`/audits/${audit.id}`,needsFile && picks.length ? {state:{audit:audit.id,offline:picks}} : undefined), 1200);
          return;
        }

        const formData = new FormData();
        formData.append('project_name', projectName.trim());
        formData.append('input_mode', mode);
        formData.append('authorization_confirmed', String(authConfirmed));
        formData.append('scope_description', scopeDescription.trim());
        if (needsUrl) {
          formData.append('target_url', targetUrl.trim());
        }
        formData.append('file', file);

        audit = await api.createAuditWithUpload(formData);
      } else {
        audit = await api.createAuditUrlOnly({
          project_name: projectName.trim(),
          input_mode: mode,
          target_url: targetUrl.trim(),
          authorization_confirmed: authConfirmed,
          scope_description: scopeDescription.trim(),
        });
      }

      if (!authorized()) return;
      setSuccess('Audit created successfully!');
      redirectTimerRef.current = setTimeout(() => navigate(`/audits/${audit.id}`,needsFile && picks.length ? {state:{audit:audit.id,offline:picks}} : undefined), 1200);
    } catch (err) {
      setError(submissionError(err));
    } finally {
      uploadAbortRef.current = null;
      setUploadStage('idle');
      if (!redirectTimerRef.current) pending.current = false;
      setSubmitting(false);
    }
  }

  function handleCancelUpload() {
    uploadAbortRef.current?.abort();
  }

  const progress = uploadStage === 'creating_intent' ? 'Authorizing private upload…' :
    uploadStage === 'uploading' ? 'Uploading archive' + (uploadProgress === null ? '…' : ' (' + uploadProgress + '%)') :
    uploadStage === 'finalizing' ? 'Verifying ZIP archive and queueing inspection…' : 'Creating audit…';
  const limit = configLoading ? 'Loading upload limit…' : maxUploadBytes === null ?
    'Upload limit unavailable' : 'Maximum file size: ' + formatBytes(maxUploadBytes);
  const readiness = success ? 'Audit created' : submitting ? progress : error ? 'Submission unsuccessful' :
    blocked ? limit : ready ? 'Ready to submit' : 'Configuration incomplete';

  return (
    <div className="sa-brand intake">
      <header>
        <div className="intake-caption">SECURITY ASSESSMENT</div>
        <h1>Create a new audit.</h1>
        <p>Configure your audit target, provide the required information and confirm your authorization to proceed.</p>
      </header>
      <form noValidate onSubmit={handleSubmit} onChange={() => setError('')}>
        <fieldset disabled={locked}>
          <legend><span>01</span>Choose audit type</legend>
          <div className="intake-modes">
            {modes.filter(m=>!hosted||m.value==='url_only').map(({ value, title, icon: Icon, description, note }) => (
              <label key={value}>
                <input type="radio" name="auditMode" value={value} checked={mode === value}
                  onChange={() => changeMode(value)} />
                <Icon aria-hidden="true" />
                <strong>{title}</strong>
                <span>{description}</span>
                <small>{note}</small>
              </label>
            ))}
          </div>
        </fieldset>
        <div className="intake-grid">
          <section className="intake-card intake-details">
            <h2><span>02</span>Project details</h2>
            {hosted && <label className="sa-label">Teaching example<select className="sa-input" value={projectName} disabled={locked} onChange={e=>setProjectName(e.target.value)}>{examples.map(x=><option key={x}>{x}</option>)}</select></label>}
            <Input readOnly={hosted} label="Project / Application Name *" id="projectName" required maxLength={200}
              placeholder="e.g. Customer portal" value={projectName} disabled={locked}
              onChange={e => setProjectName(e.target.value)} aria-invalid={attempted && !!projectError}
              aria-describedby={attempted && projectError ? 'project-error' : undefined} />
            {attempted && projectError && <p id="project-error" role="alert">{projectError}</p>}
            {needsUrl && <div>
              <Input label="Target Website URL *" type="url" id="targetUrl" readOnly={hosted} required placeholder="https://example.com"
                value={targetUrl} onChange={e => setTargetUrl(e.target.value)} disabled={locked}
                aria-invalid={attempted && !!targetError} aria-describedby="target-help" />
              <div id="target-help">
                {attempted && targetError && <p role="alert">{targetError}</p>}
                <small>HTTP or HTTPS without credentials. The URL is validated and saved without visiting the site.</small>
              </div>
            </div>}
            {needsFile && <div>
              <label className="sa-label" htmlFor="archive">Source Code Archive (ZIP) *</label>
              {configError && <div role="alert">{configError}
                <button className="brand-text" type="button" onClick={loadConfig}><RotateCw size={15} />Retry</button>
              </div>}
              <input ref={fileInputRef} id="archive" type="file" accept=".zip" hidden disabled={locked}
                onChange={e => { selectArchive(e.target.files); e.target.value = ''; }} />
              <div className="intake-drop" data-drag={dragging}
                onDragOver={e => { e.preventDefault(); if (!locked) setDragging(true); }}
                onDragLeave={() => setDragging(false)}
                onDrop={e => { e.preventDefault(); setDragging(false); selectArchive(e.dataTransfer.files); }}>
                {file ? <>
                  <FileArchive aria-hidden="true" />
                  <strong>{file.name}</strong>
                  <small>ZIP · {formatBytes(file.size)}</small>
                </> : <>
                  <Upload aria-hidden="true" />
                  <strong>Drag and drop your source-code archive here.</strong>
                </>}
                <div className="intake-file-actions">
                  <button type="button" id="browse" disabled={locked} aria-describedby="archive-help"
                    onClick={() => fileInputRef.current?.click()}>{file ? 'Replace' : 'Browse Files'}</button>
                  {file && <button type="button" onClick={removeFile} disabled={locked}><X size={15} />Remove</button>}
                </div>
                <small>{limit} · ZIP archives only</small>
              </div>
              <div id="archive-help">
                {fileError ? <p role="alert">{fileError} {file && <button type="button" className="brand-text"
                  onClick={() => setFileError('')}>Keep previous archive</button>}</p> :
                  (attempted || file) && fileIssue && <p role="alert">{fileIssue}</p>}
                <small>Uploaded application code is inspected without executing it.</small>
              </div>
            </div>}
            <div>
              <label className="sa-label" htmlFor="scopeDescription">Scope Description <span>(optional)</span></label>
              <textarea className="sa-input" id="scopeDescription" readOnly={hosted} rows={3} maxLength={2000} value={scopeDescription}
                placeholder="Describe what is in scope for this assessment…" disabled={locked}
                onChange={e => setScopeDescription(e.target.value)} />
            </div>
          </section>
          {needsFile && <section className="intake-card"><Selection picks={picks} change={setPicks} disabled={locked}/></section>}
          <section className="intake-card intake-permission">
            <h2><span>03</span>Authorization and permission</h2>
            <label>
              <input type="checkbox" id="authConfirm" required checked={authConfirmed} disabled={locked}
                aria-describedby={attempted && permissionError ? 'permission-error' : undefined}
                onChange={e => setAuthConfirmed(e.target.checked)} />
              <span><strong>Authorization Confirmation *</strong>
                I confirm that I have explicit authorization to perform a security assessment on this target.
                Unauthorized security testing is illegal and unethical.</span>
            </label>
            {attempted && permissionError && <p id="permission-error" role="alert">{permissionError}</p>}
          </section>
          <aside className="intake-card intake-summary" aria-label="Audit configuration">
            <h2><ListChecks aria-hidden="true" />Audit configuration</h2>
            <dl>
              <dt>Project name</dt><dd>{projectName.trim() || 'Not entered'}</dd>
              <dt>Audit type</dt><dd>{selectedMode.title}</dd>
              {needsUrl && <><dt>Target URL</dt><dd>{targetUrl.trim() ? url.preview || 'Invalid URL' : 'Not entered'}</dd></>}
              {needsFile && <><dt>Source archive</dt><dd>{file ? file.name + ' · ' + formatBytes(file.size) : 'Not selected'}</dd></>}
              <dt>Authorization</dt><dd>{authConfirmed ? 'Confirmed' : 'Confirmation required'}</dd>
            </dl>
            <div className="intake-readiness" role="status">
              {ready && !error && !submitting ? <CheckCircle2 size={18} /> : <Info size={18} />}{readiness}
            </div>
          </aside>
          <div className="intake-actions">
            {error && <div role="alert"><ShieldAlert size={18} />{error}</div>}
            {success && <div role="status">{success}</div>}
            {submitting && <div role="status">
              {progress}
              {uploadStage === 'uploading' && <>
                <progress aria-label="Archive upload" value={uploadProgress ?? undefined} max="100" />
                <button type="button" className="brand-text" onClick={handleCancelUpload}>Cancel Upload</button>
              </>}
            </div>}
            <div className="intake-buttons">
              <button type="button" className="brand-text" onClick={() => navigate(-1)}><ArrowLeft size={17} />Back</button>
              <Button type="submit" disabled={locked || blocked}>
                {success ? 'Audit created' : submitting ? 'Submitting…' : 'Create security audit'}
                <ArrowRight size={18} aria-hidden="true" />
              </Button>
            </div>
          </div>
        </div>
      </form>
    </div>
  );
}
