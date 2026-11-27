// ============================================================
// SentinelAudit — Audit History Page
// ============================================================

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  PlusCircle,
  ShieldCheck,
  FileCode2,
  Globe,
  Layers,
} from 'lucide-react';
import { api, type Audit } from '../services/api.ts';

export function AuditHistory() {
  const [audits, setAudits] = useState<Audit[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .getAudits()
      .then(setAudits)
      .catch(() => setAudits([]))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="sa-animate-in">
      <div className="sa-page-header">
        <h1 className="sa-page-title">Audit History</h1>
        <Link to="/new-audit" className="sa-btn sa-btn-primary">
          <PlusCircle size={16} />
          New Audit
        </Link>
      </div>

      {loading ? (
        <div style={{ display: 'flex', justifyContent: 'center', padding: '3rem' }}>
          <div className="sa-spinner" />
        </div>
      ) : audits.length === 0 ? (
        <div className="sa-card">
          <div className="sa-empty-state">
            <ShieldCheck className="sa-empty-icon" />
            <h3 className="sa-empty-title">No audits found</h3>
            <p className="sa-empty-text">
              You haven't created any security audits yet. Create your first audit to get started.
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
        </div>
      ) : (
        <div className="sa-audit-list sa-animate-in-delay-1">
          {audits.map((audit) => (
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
                  <span className="sa-audit-item-id">{audit.id.slice(0, 8)}…</span>
                </div>
              </div>
              <ModeBadge mode={audit.input_mode} />
              <span className="sa-badge sa-badge-created">Created — Not Scanned</span>
            </Link>
          ))}
        </div>
      )}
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
