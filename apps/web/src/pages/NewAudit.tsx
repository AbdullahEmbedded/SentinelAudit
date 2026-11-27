// ============================================================
// SentinelAudit — New Audit Page
// ============================================================

import { useState, useRef, type DragEvent, type ChangeEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  FileCode2,
  Globe,
  Layers,
  Upload,
  FileArchive,
  X,
  ShieldAlert,
  CheckCircle2,
} from 'lucide-react';
import { api } from '../services/api.ts';

type InputMode = 'source_code' | 'url_only' | 'source_and_url';

export function NewAudit() {
  const navigate = useNavigate();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [mode, setMode] = useState<InputMode>('source_code');
  const [projectName, setProjectName] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [scopeDescription, setScopeDescription] = useState('');
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const needsFile = mode === 'source_code' || mode === 'source_and_url';
  const needsUrl = mode === 'url_only' || mode === 'source_and_url';

  function handleDragOver(e: DragEvent) {
    e.preventDefault();
    setDragging(true);
  }

  function handleDragLeave() {
    setDragging(false);
  }

  function handleDrop(e: DragEvent) {
    e.preventDefault();
    setDragging(false);
    const droppedFile = e.dataTransfer.files[0];
    if (droppedFile) {
      if (!droppedFile.name.toLowerCase().endsWith('.zip')) {
        setError('Only ZIP files are accepted.');
        return;
      }
      setFile(droppedFile);
      setError('');
    }
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const selected = e.target.files?.[0];
    if (selected) {
      if (!selected.name.toLowerCase().endsWith('.zip')) {
        setError('Only ZIP files are accepted.');
        return;
      }
      setFile(selected);
      setError('');
    }
  }

  function removeFile() {
    setFile(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setSuccess('');

    // Client-side validation
    if (!projectName.trim()) {
      setError('Project name is required.');
      return;
    }

    if (!authConfirmed) {
      setError('You must confirm authorization to assess this target.');
      return;
    }

    if (needsUrl && !targetUrl.trim()) {
      setError('A target URL is required for this mode.');
      return;
    }

    if (needsUrl && targetUrl.trim()) {
      try {
        const parsed = new URL(targetUrl.trim());
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          setError('Only HTTP and HTTPS URLs are allowed.');
          return;
        }
        if (parsed.username || parsed.password) {
          setError('URLs with embedded credentials are not allowed.');
          return;
        }
      } catch {
        setError('Please enter a valid URL.');
        return;
      }
    }

    if (needsFile && !file) {
      setError('A ZIP file is required for this mode.');
      return;
    }

    setSubmitting(true);

    try {
      let audit;

      if (needsFile && file) {
        const formData = new FormData();
        formData.append('project_name', projectName.trim());
        formData.append('input_mode', mode);
        formData.append('authorization_confirmed', 'true');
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
          authorization_confirmed: true,
          scope_description: scopeDescription.trim(),
        });
      }

      setSuccess('Audit created successfully!');
      setTimeout(() => navigate(`/audits/${audit.id}`), 1200);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create audit.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="sa-animate-in" style={{ maxWidth: 720 }}>
      <button onClick={() => navigate(-1)} className="sa-back-link" type="button">
        <ArrowLeft size={16} />
        Back
      </button>

      <h1 className="sa-page-title" style={{ marginBottom: '0.5rem' }}>
        New Security Audit
      </h1>
      <p
        style={{
          color: 'var(--sa-text-muted)',
          fontSize: '0.9rem',
          marginBottom: '1.5rem',
        }}
      >
        Choose your audit mode and provide the required information.
      </p>

      {/* Mode selector */}
      <div className="sa-section-title">Audit Mode</div>
      <div className="sa-mode-selector sa-animate-in-delay-1">
        <button
          className={`sa-mode-option ${mode === 'source_code' ? 'selected' : ''}`}
          onClick={() => { setMode('source_code'); setError(''); }}
          type="button"
        >
          <FileCode2 size={28} className="sa-mode-option-icon" />
          <div className="sa-mode-option-title">Source Code Only</div>
          <div className="sa-mode-option-desc">Upload a ZIP archive</div>
        </button>

        <button
          className={`sa-mode-option ${mode === 'url_only' ? 'selected' : ''}`}
          onClick={() => { setMode('url_only'); setFile(null); setError(''); }}
          type="button"
        >
          <Globe size={28} className="sa-mode-option-icon" />
          <div className="sa-mode-option-title">URL Only</div>
          <div className="sa-mode-option-desc">Enter a website URL</div>
        </button>

        <button
          className={`sa-mode-option ${mode === 'source_and_url' ? 'selected' : ''}`}
          onClick={() => { setMode('source_and_url'); setError(''); }}
          type="button"
        >
          <Layers size={28} className="sa-mode-option-icon" />
          <div className="sa-mode-option-title">Source + URL</div>
          <div className="sa-mode-option-desc">Upload ZIP and enter URL</div>
        </button>
      </div>

      {/* Form */}
      <form onSubmit={handleSubmit} className="sa-animate-in-delay-2">
        <div className="sa-card" style={{ marginBottom: '1rem' }}>
          <div className="sa-form-group">
            <label className="sa-label" htmlFor="projectName">
              Project / Application Name *
            </label>
            <input
              id="projectName"
              type="text"
              className="sa-input"
              placeholder="e.g. My E-Commerce Site"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              maxLength={200}
            />
          </div>

          {/* URL field */}
          {needsUrl && (
            <div className="sa-form-group">
              <label className="sa-label" htmlFor="targetUrl">
                Target Website URL *
              </label>
              <input
                id="targetUrl"
                type="url"
                className="sa-input"
                placeholder="https://example.com"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
              />
              <p style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', marginTop: '0.3rem' }}>
                Phase 1: The URL will be validated and saved. No requests will be sent to this address.
              </p>
            </div>
          )}

          {/* File upload */}
          {needsFile && (
            <div className="sa-form-group">
              <label className="sa-label">Source Code Archive (ZIP) *</label>
              {file ? (
                <div
                  className="sa-upload-zone has-file"
                  style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}
                >
                  <div className="sa-upload-file-info">
                    <FileArchive size={18} />
                    <span>{file.name}</span>
                    <span style={{ color: 'var(--sa-text-muted)', fontSize: '0.8rem' }}>
                      ({(file.size / 1024 / 1024).toFixed(2)} MB)
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={removeFile}
                    className="sa-btn sa-btn-ghost sa-btn-sm"
                    style={{ color: 'var(--sa-text-muted)' }}
                  >
                    <X size={16} />
                  </button>
                </div>
              ) : (
                <div
                  className={`sa-upload-zone ${dragging ? 'dragging' : ''}`}
                  onDragOver={handleDragOver}
                  onDragLeave={handleDragLeave}
                  onDrop={handleDrop}
                  onClick={() => fileInputRef.current?.click()}
                >
                  <Upload size={32} className="sa-upload-zone-icon" />
                  <div className="sa-upload-zone-text">
                    Drag & drop a ZIP file here, or click to browse
                  </div>
                  <div className="sa-upload-zone-subtext">
                    Maximum file size: 50 MB · ZIP archives only
                  </div>
                </div>
              )}
              <input
                ref={fileInputRef}
                type="file"
                accept=".zip"
                onChange={handleFileChange}
                style={{ display: 'none' }}
              />
            </div>
          )}

          <div className="sa-form-group">
            <label className="sa-label" htmlFor="scopeDescription">
              Scope Description
            </label>
            <textarea
              id="scopeDescription"
              className="sa-textarea"
              placeholder="Describe the scope of this security assessment..."
              value={scopeDescription}
              onChange={(e) => setScopeDescription(e.target.value)}
              maxLength={2000}
              rows={3}
            />
          </div>

          {/* Authorization checkbox */}
          <div className="sa-form-group">
            <div className="sa-checkbox-group">
              <input
                type="checkbox"
                id="authConfirm"
                className="sa-checkbox"
                checked={authConfirmed}
                onChange={(e) => setAuthConfirmed(e.target.checked)}
              />
              <label htmlFor="authConfirm" className="sa-checkbox-label">
                <strong>Authorization Confirmation</strong>
                <br />
                I confirm that I have explicit authorization to perform a security assessment on this
                target. Unauthorized security testing is illegal and unethical.
              </label>
            </div>
          </div>
        </div>

        {/* Error / Success messages */}
        {error && (
          <div className="sa-alert sa-alert-error" style={{ marginBottom: '1rem' }}>
            <ShieldAlert size={16} />
            {error}
          </div>
        )}

        {success && (
          <div className="sa-alert sa-alert-success" style={{ marginBottom: '1rem' }}>
            <CheckCircle2 size={16} />
            {success}
          </div>
        )}

        {/* Submit button */}
        <button
          type="submit"
          className="sa-btn sa-btn-primary sa-btn-lg"
          disabled={submitting}
          style={{ width: '100%' }}
        >
          {submitting ? (
            <>
              <div className="sa-spinner" style={{ width: 16, height: 16 }} />
              Creating Audit...
            </>
          ) : (
            <>
              <ShieldAlert size={18} />
              Create Security Audit
            </>
          )}
        </button>
      </form>
    </div>
  );
}
