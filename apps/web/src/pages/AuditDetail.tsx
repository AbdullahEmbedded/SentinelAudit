// ============================================================
// SentinelAudit — Audit Detail Page (Phase 2 Enhanced)
// ============================================================

import { useEffect, useState, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  ArrowLeft,
  FileCode2,
  Globe,
  Layers,
  ShieldCheck,
  Calendar,
  FileArchive,
  CheckCircle2,
  AlertTriangle,
  RotateCw,
  FolderTree,
  Cpu,
  Database,
  Server,
  Code2,
  FileText,
  Boxes,
} from 'lucide-react';
import { api, type Audit, type ProjectInspection, type DetectedTechnology } from '../services/api.ts';

export function AuditDetail() {
  const { id } = useParams<{ id: string }>();
  const [audit, setAudit] = useState<Audit | null>(null);
  const [inspection, setInspection] = useState<ProjectInspection | null>(null);
  const [loading, setLoading] = useState(true);
  const [inspecting, setInspecting] = useState(false);
  const [error, setError] = useState('');

  const loadInspection = useCallback(async (auditId: string) => {
    try {
      const insp = await api.getInspection(auditId);
      setInspection(insp);
      return insp;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    if (!id) return;
    setLoading(true);

    api
      .getAudit(id)
      .then(async (aud) => {
        setAudit(aud);
        if (aud.input_mode !== 'url_only') {
          await loadInspection(aud.id);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load audit.'))
      .finally(() => setLoading(false));
  }, [id, loadInspection]);

  // Polling while inspection is pending or inspecting
  useEffect(() => {
    if (!id || !audit || audit.input_mode === 'url_only') return;
    if (inspection?.inspection_status !== 'pending' && inspection?.inspection_status !== 'inspecting') return;

    const interval = setInterval(async () => {
      const updated = await loadInspection(id);
      if (updated && (updated.inspection_status === 'completed' || updated.inspection_status === 'failed')) {
        clearInterval(interval);
      }
    }, 2000);

    return () => clearInterval(interval);
  }, [id, audit, inspection?.inspection_status, loadInspection]);

  const handleRetryInspection = async () => {
    if (!audit) return;
    setInspecting(true);
    try {
      const result = await api.triggerInspection(audit.id);
      setInspection(result);
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to trigger inspection.');
    } finally {
      setInspecting(false);
    }
  };

  if (loading) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', padding: '4rem' }}>
        <div className="sa-spinner" />
      </div>
    );
  }

  if (error || !audit) {
    return (
      <div className="sa-animate-in">
        <Link to="/audits" className="sa-back-link">
          <ArrowLeft size={16} /> Back to Audit History
        </Link>
        <div className="sa-card">
          <div className="sa-empty-state">
            <AlertTriangle className="sa-empty-icon" style={{ color: '#ef4444' }} />
            <h3 className="sa-empty-title">{error || 'Audit not found'}</h3>
            <p className="sa-empty-text">
              The requested audit could not be found. It may have been removed or the ID is invalid.
            </p>
          </div>
        </div>
      </div>
    );
  }

  const modeLabel =
    audit.input_mode === 'source_code'
      ? 'Source Code Only'
      : audit.input_mode === 'url_only'
      ? 'URL Only'
      : 'Source Code + URL';

  const ModeIcon =
    audit.input_mode === 'source_code'
      ? FileCode2
      : audit.input_mode === 'url_only'
      ? Globe
      : Layers;

  // Group technologies by category
  const techCategories = [
    { title: 'Programming Languages', category: 'language', icon: Code2 },
    { title: 'Frontend Frameworks & UI', category: 'frontend_framework', icon: Cpu },
    { title: 'Backend Frameworks & Services', category: 'backend_framework', icon: Server },
    { title: 'Databases & ORM', category: 'database', icon: Database },
    { title: 'Content Management Systems (CMS)', category: 'cms', icon: Boxes },
    { title: 'Build, Containers & Deployment', category: 'deployment', icon: Layers },
    { title: 'Build Tools', category: 'build_tool', icon: Layers },
    { title: 'API Specifications', category: 'api_spec', icon: FileText },
  ];

  return (
    <div className="sa-animate-in">
      <Link to="/audits" className="sa-back-link">
        <ArrowLeft size={16} /> Back to Audit History
      </Link>

      {/* Header */}
      <div className="sa-page-header">
        <div>
          <h1 className="sa-page-title">{audit.project_name}</h1>
          <p style={{ color: 'var(--sa-text-muted)', fontSize: '0.85rem', marginTop: '0.3rem' }}>
            Audit ID: {audit.id}
          </p>
        </div>
        <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
          <span className="sa-badge sa-badge-created" style={{ fontSize: '0.85rem', padding: '0.4rem 0.9rem' }}>
            Not Scanned
          </span>
        </div>
      </div>

      {/* Detail cards */}
      <div className="sa-detail-grid sa-animate-in-delay-1">
        {/* Project Info */}
        <div className="sa-card">
          <h3 className="sa-card-title" style={{ marginBottom: '1rem' }}>
            Project Information
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div className="sa-detail-field">
              <span className="sa-detail-label">Project Name</span>
              <span className="sa-detail-value">{audit.project_name}</span>
            </div>
            <div className="sa-detail-field">
              <span className="sa-detail-label">Input Mode</span>
              <span className="sa-detail-value" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <ModeIcon size={16} style={{ color: 'var(--sa-violet-light)' }} />
                {modeLabel}
              </span>
            </div>
            <div className="sa-detail-field">
              <span className="sa-detail-label">Vulnerability Scan Status</span>
              <span className="sa-detail-value" style={{ color: 'var(--sa-text-muted)' }}>
                Not Scanned (Phase 3)
              </span>
            </div>
          </div>
        </div>

        {/* Timing & Auth */}
        <div className="sa-card">
          <h3 className="sa-card-title" style={{ marginBottom: '1rem' }}>
            Audit Details
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div className="sa-detail-field">
              <span className="sa-detail-label">
                <Calendar size={12} style={{ display: 'inline', verticalAlign: 'middle' }} /> Created At
              </span>
              <span className="sa-detail-value">
                {new Date(audit.created_at).toLocaleString('en-US', {
                  year: 'numeric',
                  month: 'long',
                  day: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit',
                })}
              </span>
            </div>
            <div className="sa-detail-field">
              <span className="sa-detail-label">Authorization</span>
              <span
                className="sa-detail-value"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.4rem',
                  color: audit.authorization_confirmed ? '#22c55e' : '#ef4444',
                }}
              >
                {audit.authorization_confirmed ? (
                  <>
                    <CheckCircle2 size={14} /> Confirmed
                  </>
                ) : (
                  <>
                    <AlertTriangle size={14} /> Not Confirmed
                  </>
                )}
              </span>
            </div>
            {audit.scope_description && (
              <div className="sa-detail-field">
                <span className="sa-detail-label">Scope Description</span>
                <span className="sa-detail-value">{audit.scope_description}</span>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Target URL notice if applicable */}
      {audit.target_url && (
        <div className="sa-card" style={{ marginTop: '1rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <Globe size={20} style={{ color: 'var(--sa-cyan)', flexShrink: 0 }} />
            <div>
              <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--sa-text-primary)' }}>
                Target URL: {audit.target_url}
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', marginTop: '0.2rem' }}>
                URL validated and saved. Zero requests or network scanning packets have been sent to this target.
              </div>
            </div>
          </div>
        </div>
      )}

      {/* URL-Only Notice */}
      {audit.input_mode === 'url_only' && (
        <div
          className="sa-card sa-animate-in-delay-2"
          style={{
            marginTop: '1rem',
            borderColor: 'rgba(8, 207, 254, 0.2)',
            background: 'rgba(8, 207, 254, 0.03)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.75rem' }}>
            <Globe size={22} style={{ color: 'var(--sa-cyan)', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <div style={{ fontWeight: 600, color: 'var(--sa-text-primary)', marginBottom: '0.3rem' }}>
                Source-Code Inspection Unavailable
              </div>
              <div style={{ fontSize: '0.85rem', color: 'var(--sa-text-muted)', lineHeight: 1.6 }}>
                Source-code technology inventory is unavailable because no source archive was uploaded. Dynamic
                assessment is planned for a later phase.
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Phase 2: Project Inspection & Technology Detection (For ZIP audits) */}
      {audit.input_mode !== 'url_only' && (
        <div className="sa-animate-in-delay-2" style={{ marginTop: '1.5rem' }}>
          <div className="sa-section-title" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span>Project Structure & Technology Detection</span>
            {inspection && (
              <span style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)', textTransform: 'none' }}>
                Status:{' '}
                <strong
                  style={{
                    color:
                      inspection.inspection_status === 'completed'
                        ? '#22c55e'
                        : inspection.inspection_status === 'failed'
                        ? '#ef4444'
                        : 'var(--sa-cyan)',
                  }}
                >
                  {inspection.inspection_status === 'completed'
                    ? 'Inspection Completed'
                    : inspection.inspection_status === 'failed'
                    ? 'Inspection Failed'
                    : inspection.inspection_status === 'inspecting'
                    ? 'Inspecting Archive...'
                    : 'Waiting for Inspection'}
                </strong>
              </span>
            )}
          </div>

          {/* Inspection In-Progress or Failed Box */}
          {(!inspection || inspection.inspection_status === 'pending' || inspection.inspection_status === 'inspecting') && (
            <div className="sa-card" style={{ textAlign: 'center', padding: '3rem 2rem', marginBottom: '1.5rem' }}>
              <div className="sa-spinner" style={{ margin: '0 auto 1rem auto', width: 32, height: 32 }} />
              <h3 style={{ fontSize: '1.1rem', marginBottom: '0.5rem' }}>
                {inspection?.inspection_status === 'inspecting'
                  ? 'Securely Inspecting Archive...'
                  : 'Preparing Archive Inspection...'}
              </h3>
              <p style={{ color: 'var(--sa-text-muted)', fontSize: '0.85rem', maxWidth: 480, margin: '0 auto' }}>
                Validating archive structure, streaming files into isolated private workspace, and detecting project
                manifests and frameworks...
              </p>
            </div>
          )}

          {inspection?.inspection_status === 'failed' && (
            <div
              className="sa-card"
              style={{
                marginBottom: '1.5rem',
                borderColor: 'rgba(239, 68, 68, 0.3)',
                background: 'rgba(239, 68, 68, 0.05)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '1rem' }}>
                <div style={{ display: 'flex', gap: '0.75rem' }}>
                  <AlertTriangle size={24} style={{ color: '#ef4444', flexShrink: 0, marginTop: '2px' }} />
                  <div>
                    <h3 style={{ fontSize: '1rem', color: '#fca5a5', marginBottom: '0.25rem' }}>
                      Inspection Failed ({inspection.error_code || 'ERROR'})
                    </h3>
                    <p style={{ fontSize: '0.85rem', color: 'var(--sa-text-secondary)', marginBottom: '0.5rem' }}>
                      {inspection.error_message || 'An error occurred while inspecting the archive.'}
                    </p>
                    <p style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)' }}>
                      Incomplete workspace was safely cleaned up. The original archive remains intact in private storage.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  className="sa-btn sa-btn-secondary sa-btn-sm"
                  onClick={handleRetryInspection}
                  disabled={inspecting}
                >
                  <RotateCw size={14} className={inspecting ? 'sa-spin' : ''} />
                  Retry Inspection
                </button>
              </div>
            </div>
          )}

          {/* Inspection Completed View */}
          {inspection?.inspection_status === 'completed' && (
            <>
              {/* Archive Metrics Banner */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                  gap: '1rem',
                  marginBottom: '1.5rem',
                }}
              >
                <div className="sa-card" style={{ padding: '1rem' }}>
                  <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>
                    Archive Size
                  </div>
                  <div style={{ fontSize: '1.25rem', fontWeight: 700, marginTop: '0.25rem' }}>
                    {audit.uploaded_file_size ? `${(audit.uploaded_file_size / 1024 / 1024).toFixed(2)} MB` : '—'}
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', marginTop: '0.2rem' }}>
                    Compressed ZIP
                  </div>
                </div>

                <div className="sa-card" style={{ padding: '1rem' }}>
                  <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>
                    Extracted Size
                  </div>
                  <div style={{ fontSize: '1.25rem', fontWeight: 700, marginTop: '0.25rem' }}>
                    {(inspection.total_extracted_bytes / 1024 / 1024).toFixed(2)} MB
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', marginTop: '0.2rem' }}>
                    Uncompressed in workspace
                  </div>
                </div>

                <div className="sa-card" style={{ padding: '1rem' }}>
                  <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>
                    Structure Count
                  </div>
                  <div style={{ fontSize: '1.25rem', fontWeight: 700, marginTop: '0.25rem' }}>
                    {inspection.total_files} files
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', marginTop: '0.2rem' }}>
                    in {inspection.total_directories} directories
                  </div>
                </div>

                <div className="sa-card" style={{ padding: '1rem' }}>
                  <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', textTransform: 'uppercase' }}>
                    Project Roots
                  </div>
                  <div style={{ fontSize: '1.25rem', fontWeight: 700, marginTop: '0.25rem' }}>
                    {inspection.project_root_count} detected
                  </div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', marginTop: '0.2rem' }}>
                    {inspection.project_root_count > 1 ? 'Multi-module / Monorepo' : 'Single Application'}
                  </div>
                </div>
              </div>

              {/* Detected Applications & Components Tree */}
              <div className="sa-card" style={{ marginBottom: '1.5rem' }}>
                <h3 className="sa-card-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem' }}>
                  <FolderTree size={18} style={{ color: 'var(--sa-violet-light)' }} />
                  Project Structure & Components ({inspection.detected_components.length})
                </h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                  {inspection.detected_components.map((comp) => (
                    <div
                      key={comp.path}
                      style={{
                        padding: '1rem',
                        background: 'rgba(10, 10, 18, 0.6)',
                        border: '1px solid var(--sa-border)',
                        borderRadius: 'var(--sa-radius-sm)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.5rem',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '0.5rem' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                          <span style={{ fontWeight: 600, color: 'var(--sa-text-primary)' }}>{comp.name}</span>
                          <span style={{ fontFamily: 'monospace', fontSize: '0.8rem', color: 'var(--sa-cyan)' }}>
                            {comp.path}
                          </span>
                        </div>
                        <div style={{ display: 'flex', gap: '0.5rem' }}>
                          <span
                            className="sa-badge"
                            style={{
                              background: 'rgba(139, 92, 246, 0.15)',
                              color: 'var(--sa-violet-light)',
                              border: '1px solid rgba(139, 92, 246, 0.3)',
                            }}
                          >
                            {comp.architecture}
                          </span>
                          <span
                            className="sa-badge"
                            style={{
                              background: 'rgba(34, 197, 94, 0.1)',
                              color: '#86efac',
                              border: '1px solid rgba(34, 197, 94, 0.2)',
                            }}
                          >
                            Confidence: {comp.confidence.toUpperCase()}
                          </span>
                        </div>
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)' }}>
                        <strong>Evidence:</strong> {comp.evidence}
                      </div>
                      {comp.technologies.length > 0 && (
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem', marginTop: '0.25rem' }}>
                          {comp.technologies.map((t) => (
                            <span
                              key={t}
                              style={{
                                fontSize: '0.75rem',
                                padding: '0.15rem 0.5rem',
                                borderRadius: 4,
                                background: 'rgba(148, 163, 184, 0.1)',
                                color: 'var(--sa-text-secondary)',
                              }}
                            >
                              {t}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Categorized Technology Inventory */}
              <div className="sa-card" style={{ marginBottom: '1.5rem' }}>
                <h3 className="sa-card-title" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1.25rem' }}>
                  <Cpu size={18} style={{ color: 'var(--sa-cyan)' }} />
                  Technology Inventory ({inspection.detected_technologies.length})
                </h3>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                  {techCategories.map((cat) => {
                    const techs = inspection.detected_technologies.filter((t) => t.category === cat.category);
                    if (techs.length === 0) return null;

                    return (
                      <div key={cat.category} style={{ borderBottom: '1px solid var(--sa-border)', paddingBottom: '1rem' }}>
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '0.5rem',
                            fontSize: '0.85rem',
                            fontWeight: 600,
                            color: 'var(--sa-text-secondary)',
                            marginBottom: '0.75rem',
                          }}
                        >
                          <cat.icon size={16} style={{ color: 'var(--sa-violet-light)' }} />
                          {cat.title} ({techs.length})
                        </div>

                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: '0.75rem' }}>
                          {techs.map((t: DetectedTechnology) => (
                            <div
                              key={t.name}
                              style={{
                                padding: '0.75rem 0.9rem',
                                background: 'rgba(16, 16, 24, 0.5)',
                                border: '1px solid var(--sa-border)',
                                borderRadius: 'var(--sa-radius-sm)',
                              }}
                            >
                              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.25rem' }}>
                                <span style={{ fontWeight: 600, color: 'var(--sa-text-primary)', fontSize: '0.9rem' }}>
                                  {t.name}
                                </span>
                                <span
                                  style={{
                                    fontSize: '0.7rem',
                                    padding: '0.1rem 0.4rem',
                                    borderRadius: 3,
                                    background: 'rgba(8, 207, 254, 0.1)',
                                    color: 'var(--sa-cyan)',
                                  }}
                                >
                                  {t.confidence}
                                </span>
                              </div>
                              <div style={{ fontSize: '0.75rem', color: 'var(--sa-text-muted)', lineHeight: 1.4 }}>
                                {t.evidence}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* Manifests & Artifacts Summary */}
                <div style={{ marginTop: '1rem', paddingTop: '1rem' }}>
                  <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--sa-text-secondary)', marginBottom: '0.5rem' }}>
                    Detected Manifests & Specifications
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                    {inspection.dependency_manifests.map((m) => (
                      <span key={m} className="sa-badge sa-badge-source">
                        <FileCode2 size={12} /> {m}
                      </span>
                    ))}
                    {inspection.lockfiles.map((l) => (
                      <span key={l} className="sa-badge sa-badge-both">
                        <FileArchive size={12} /> {l}
                      </span>
                    ))}
                    {inspection.api_specifications.map((a) => (
                      <span key={a} className="sa-badge sa-badge-url">
                        <FileText size={12} /> {a}
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              {/* Status Separation Notice */}
              <div
                className="sa-card"
                style={{
                  borderColor: 'rgba(34, 197, 94, 0.3)',
                  background: 'rgba(34, 197, 94, 0.04)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <CheckCircle2 size={24} style={{ color: '#22c55e', flexShrink: 0 }} />
                  <div>
                    <div style={{ fontWeight: 600, color: 'var(--sa-text-primary)', marginBottom: '0.2rem' }}>
                      Project structure inspection completed.
                    </div>
                    <div style={{ fontSize: '0.85rem', color: 'var(--sa-text-muted)' }}>
                      Source-code structure and technologies identified. Security vulnerability scanning has not started
                      (Audit Status: Not Scanned).
                    </div>
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
