import type { AuditStatus } from '@sentinelaudit/contracts';
import { useCanAudit } from '../components/AuditAccess';
import { Overview } from '../components/AuditWorkflow';
import '../styles/workflow.css';
import { useCallback, useEffect, useState, useMemo } from 'react';
import { Link } from 'react-router-dom';
import {
  PlusCircle,
  ShieldCheck,
  ShieldAlert,
  FileCode2,
  Globe,
  Layers,
  RotateCw,
} from 'lucide-react';
import { IS_FRONTEND_DEMO, DEMO_UNAVAILABLE_MESSAGE } from '../config/demo';
import { api, ApiClientError, type Audit } from '../services/api.ts';

const statuses: Record<AuditStatus, string> = {
  created: 'Created', scanning: 'Scanning', scan_complete: 'Scan complete', reviewing: 'Reviewing',
  fixing: 'Fixing', completed: 'Completed', failed: 'Failed',
};

function historyError(error: unknown) {
  if (error instanceof ApiClientError) {
    if (error.status === 401) return 'Your session has expired. Sign in again to view audits.';
    if (error.status === 403) return 'Access denied. You do not have permission to view these audits.';
    if (error.status === 404) return 'Audit history was not found.';
  }
  return error instanceof TypeError ? 'Connection failed. Check your network and retry.' :
    'Server unavailable. Unable to load audits.';
}

export function AuditHistory() {
  const canAudit = useCanAudit();
  const [expired, setExpired] = useState(false);
  const [audits, setAudits] = useState<Audit[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // Filters
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [modeFilter, setModeFilter] = useState<string>('');
  const [searchTerm, setSearchTerm] = useState<string>('');

  const loadAudits = useCallback(() => {
    if (IS_FRONTEND_DEMO) {
      setAudits([]);
      setExpired(false);
      setLoading(false);
      setError(DEMO_UNAVAILABLE_MESSAGE);
      return;
    }
    setLoading(true);
    setExpired(false);
    setError('');
    api
      .getAudits()
      .then(setAudits)
      .catch((err: unknown) => {
        setAudits([]);
        setExpired(err instanceof ApiClientError && err.status === 401);
        setError(historyError(err));
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    loadAudits();
  }, [loadAudits]);

  const filteredAudits = useMemo(() => {
    return audits
      .filter((a) => (statusFilter ? a.status === statusFilter : true))
      .filter((a) => (modeFilter ? a.input_mode === modeFilter : true))
      .filter((a) => {
        const lower = searchTerm.toLowerCase();
        return (
          a.project_name.toLowerCase().includes(lower) ||
          (a.target_url && a.target_url.toLowerCase().includes(lower))
        );
      })
      .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
  }, [audits, statusFilter, modeFilter, searchTerm]);

  return (
    <div className="sa-brand workflow">
      <section className="flow-section">
        <Overview page eyebrow="Audit management" title="Audit History"
          status={loading ? 'Loading audits' : error ? 'Unavailable' : filteredAudits.length + ' of ' + audits.length + ' audits'}>
          Review saved projects and open an audit to inspect its results or download a report.
        </Overview>
        <div className="flow-card history-controls">
          <label>Status
            <select
              aria-label="Filter by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All Statuses</option>
              {Object.entries(statuses).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
          <label>Input mode
            <select
              aria-label="Filter by mode"
              value={modeFilter}
              onChange={(e) => setModeFilter(e.target.value)}
            >
              <option value="">All Modes</option>
              <option value="source_code">Source Code</option>
              <option value="url_only">URL Only</option>
              <option value="source_and_url">Source + URL</option>
            </select>
          </label>
          <label>Project or URL
            <input
              type="text"
              placeholder="Search…"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </label>
          {canAudit && !expired && <Link to="/new-audit"><PlusCircle size={18} />New Audit</Link>}
        </div>

        {loading ? <div className="sa-spinner" aria-hidden="true" /> :
          error ? <div className="flow-note failure" role="alert">
            <ShieldAlert size={18} /> {error} {expired ? <a href="/login">Sign in again</a> : !IS_FRONTEND_DEMO && <button onClick={loadAudits}><RotateCw size={16} />Retry</button>}
          </div> : !filteredAudits.length ? <div className="flow-card">
            <h2><ShieldCheck /> No audits found</h2>
            {audits.length ? <p>No audits match the current filters. Try clearing your search or filter criteria.</p> :
              <><p>You haven't created any security audits yet.</p>{canAudit && !expired && <Link to="/new-audit">Create First Audit</Link>}</>}
          </div> :
          <div className="flow-card">
            <table className="history-table">
              <caption>Newest first · Select a project to open its audit</caption>
              <thead><tr><th>Project</th><th>Created</th><th>Input</th><th>Status</th></tr></thead>
              <tbody>{filteredAudits.map(audit =>
                <tr key={audit.id}>
                  <td><Link to={`/audits/${audit.id}`}>{audit.project_name}</Link><code>{audit.id.slice(0, 8)}…</code>
                    {canAudit && !expired && audit.input_mode!=='url_only' && audit.authorization_confirmed &&
                      <Link to={'/audits/'+audit.id+'#offline-review'}>Review plan · no saved supplemental results</Link>}</td>
                  <td>{new Date(audit.created_at).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' })}</td>
                  <td><ModeBadge mode={audit.input_mode} /></td>
                  <td><strong className={'history-state ' + audit.status}>{Object.entries(statuses).find(([value]) => value === audit.status)?.[1] ?? 'Unknown status'}</strong></td>
                </tr>)}</tbody>
            </table>
          </div>}
      </section>
    </div>
  );
}

function ModeBadge({ mode }: { mode: string }) {
  switch (mode) {
    case 'source_code':
      return (
        <span className="history-mode">
          <FileCode2 size={12} /> Source Code
        </span>
      );
    case 'url_only':
      return (
        <span className="history-mode">
          <Globe size={12} /> URL Only
        </span>
      );
    case 'source_and_url':
      return (
        <span className="history-mode">
          <Layers size={12} /> Source + URL
        </span>
      );
    default:
      return null;
  }
}
