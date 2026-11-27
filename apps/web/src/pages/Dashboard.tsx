// ============================================================
// SentinelAudit — Dashboard Page
// ============================================================

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  PlusCircle,
  ShieldCheck,
  ClipboardList,
  ArrowRight,
  FileCode2,
  Globe,
  Layers,
} from 'lucide-react';
import { api, type Audit } from '../services/api.ts';

export function Dashboard() {
  const [audits, setAudits] = useState<Audit[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .getAudits()
      .then(setAudits)
      .catch(() => setAudits([]))
      .finally(() => setLoading(false));
  }, []);

  const recentAudits = audits.slice(0, 5);

  return (
    <div className="sa-animate-in">
      {/* Page header */}
      <div className="sa-page-header">
        <div>
          <h1 className="sa-page-title">Dashboard</h1>
          <p style={{ color: 'var(--sa-text-muted)', marginTop: '0.3rem', fontSize: '0.9rem' }}>
            Automated Website Security Auditor
          </p>
        </div>
        <Link to="/new-audit" className="sa-btn sa-btn-primary sa-btn-lg">
          <PlusCircle size={18} />
          New Security Audit
        </Link>
      </div>

      {/* Stats summary cards */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
          gap: '1rem',
          marginBottom: '2rem',
        }}
        className="sa-animate-in-delay-1"
      >
        <div className="sa-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div
              style={{
                width: 40,
                height: 40,
                borderRadius: 'var(--sa-radius-sm)',
                background: 'rgba(139, 92, 246, 0.15)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--sa-violet-light)',
              }}
            >
              <ClipboardList size={20} />
            </div>
            <div>
              <div
                style={{
                  fontSize: '1.5rem',
                  fontWeight: 700,
                  fontFamily: 'var(--sa-font-heading)',
                  color: 'var(--sa-text-primary)',
                }}
              >
                {loading ? '—' : audits.length}
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)' }}>
                Total Audits
              </div>
            </div>
          </div>
        </div>

        <div className="sa-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div
              style={{
                width: 40,
                height: 40,
                borderRadius: 'var(--sa-radius-sm)',
                background: 'rgba(8, 207, 254, 0.1)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--sa-cyan)',
              }}
            >
              <FileCode2 size={20} />
            </div>
            <div>
              <div
                style={{
                  fontSize: '1.5rem',
                  fontWeight: 700,
                  fontFamily: 'var(--sa-font-heading)',
                  color: 'var(--sa-text-primary)',
                }}
              >
                {loading
                  ? '—'
                  : audits.filter((a) => a.input_mode === 'source_code').length}
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)' }}>
                Source Code Audits
              </div>
            </div>
          </div>
        </div>

        <div className="sa-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div
              style={{
                width: 40,
                height: 40,
                borderRadius: 'var(--sa-radius-sm)',
                background: 'rgba(217, 70, 239, 0.1)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: 'var(--sa-magenta-soft)',
              }}
            >
              <Globe size={20} />
            </div>
            <div>
              <div
                style={{
                  fontSize: '1.5rem',
                  fontWeight: 700,
                  fontFamily: 'var(--sa-font-heading)',
                  color: 'var(--sa-text-primary)',
                }}
              >
                {loading
                  ? '—'
                  : audits.filter((a) => a.input_mode === 'url_only').length}
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--sa-text-muted)' }}>
                URL-Only Audits
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Recent audits */}
      <div className="sa-animate-in-delay-2">
        <div className="sa-card">
          <div className="sa-card-header">
            <h2 className="sa-card-title">Recent Audits</h2>
            {audits.length > 0 && (
              <Link to="/audits" className="sa-btn sa-btn-ghost sa-btn-sm">
                View all <ArrowRight size={14} />
              </Link>
            )}
          </div>

          {loading ? (
            <div style={{ display: 'flex', justifyContent: 'center', padding: '2rem' }}>
              <div className="sa-spinner" />
            </div>
          ) : recentAudits.length === 0 ? (
            <div className="sa-empty-state">
              <ShieldCheck className="sa-empty-icon" />
              <h3 className="sa-empty-title">No audits yet</h3>
              <p className="sa-empty-text">
                Start your first security audit by clicking the "New Security Audit" button above.
                You can audit source code, a live website URL, or both.
              </p>
              <Link
                to="/new-audit"
                className="sa-btn sa-btn-primary"
                style={{ marginTop: '1.25rem' }}
              >
                <PlusCircle size={16} />
                Create First Audit
              </Link>
            </div>
          ) : (
            <div className="sa-audit-list">
              {recentAudits.map((audit) => (
                <Link
                  key={audit.id}
                  to={`/audits/${audit.id}`}
                  className="sa-audit-item"
                >
                  <div>
                    <div className="sa-audit-item-name">{audit.project_name}</div>
                    <div className="sa-audit-item-meta">
                      <span>
                        {new Date(audit.created_at).toLocaleDateString('en-US', {
                          month: 'short',
                          day: 'numeric',
                          year: 'numeric',
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </span>
                      <span className="sa-audit-item-id">
                        {audit.id.slice(0, 8)}…
                      </span>
                    </div>
                  </div>
                  <ModeBadge mode={audit.input_mode} />
                  <span className="sa-badge sa-badge-created">Created — Not Scanned</span>
                </Link>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function ModeBadge({ mode }: { mode: string }) {
  switch (mode) {
    case 'source_code':
      return (
        <span className="sa-badge sa-badge-source">
          <FileCode2 size={12} /> Source Code
        </span>
      );
    case 'url_only':
      return (
        <span className="sa-badge sa-badge-url">
          <Globe size={12} /> URL Only
        </span>
      );
    case 'source_and_url':
      return (
        <span className="sa-badge sa-badge-both">
          <Layers size={12} /> Source + URL
        </span>
      );
    default:
      return null;
  }
}
