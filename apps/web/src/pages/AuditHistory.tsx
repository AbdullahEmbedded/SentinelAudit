import { validatedAudits } from '../../validated-audits';
import type { AuditStatus } from '@sentinelaudit/contracts';
import { useCanAudit } from '../components/AuditAccess';
import { Overview } from '../components/AuditWorkflow';
import { UnifiedScanHistory } from '../components/UnifiedScanHistory';
import '../styles/workflow.css';
import { useCallback, useEffect, useRef, useState, useMemo } from 'react';
import { Link } from 'react-router-dom';
import {
  PlusCircle,
  ShieldCheck,
  ShieldAlert,
  FileCode2,
  Globe,
  Layers,
  RotateCw,
  Trash2,
} from 'lucide-react';
import { api, ApiClientError, type Audit } from '../services/api.ts';
import { currentSession, sessionTicket } from '../services/session';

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

const PAGE_SIZE = 25;
const SERVER_PAGE_LIMIT = 100;

export function AuditHistory() {
  const canAudit = useCanAudit();
  const [expired, setExpired] = useState(false);
  const [audits, setAudits] = useState<Audit[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [serverMayHaveMore, setServerMayHaveMore] = useState(false);
  const [error, setError] = useState('');
  const [actionError, setActionError] = useState('');
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  // Filters & pagination
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [modeFilter, setModeFilter] = useState<string>('');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [page, setPage] = useState(1);

  const mounted = useRef(true);
  const requestSeq = useRef(0);

  const loadAudits = useCallback(() => {
    const ticket = sessionTicket();
    const seq = ++requestSeq.current;
    setLoading(true);
    setLoadingMore(false);
    setServerMayHaveMore(false);
    setExpired(false);
    setError('');
    setActionError('');
    setConfirmDeleteId(null);
    setPage(1);
    api
      .getAudits()
      .then(rows => {
        if (!mounted.current || seq !== requestSeq.current || !currentSession(ticket)) return;
        const validated = validatedAudits(rows);
        setAudits(validated);
        setServerMayHaveMore(validated.length > 0 && validated.length % SERVER_PAGE_LIMIT === 0);
      })
      .catch((err: unknown) => {
        if (!mounted.current || seq !== requestSeq.current || !currentSession(ticket)) return;
        setAudits([]);
        setServerMayHaveMore(false);
        setExpired(err instanceof ApiClientError && err.status === 401);
        setError(historyError(err));
      })
      .finally(() => {
        if (mounted.current && seq === requestSeq.current && currentSession(ticket)) {
          setLoading(false);
        }
      });
  }, []);

  const handleLoadMore = useCallback(() => {
    const ticket = sessionTicket();
    if (loading || loadingMore || !serverMayHaveMore || !currentSession(ticket)) return;
    const seq = ++requestSeq.current;
    const offset = audits.length;
    setLoadingMore(true);
    setActionError('');
    api
      .getAudits({ limit: SERVER_PAGE_LIMIT, offset })
      .then(rows => {
        if (!mounted.current || seq !== requestSeq.current || !currentSession(ticket)) return;
        const nextBatch = validatedAudits(rows);
        setAudits(prev => {
          const seen = new Set(prev.map(a => a.id));
          return [...prev, ...nextBatch.filter(a => !seen.has(a.id))];
        });
        setServerMayHaveMore(nextBatch.length === SERVER_PAGE_LIMIT);
      })
      .catch((err: unknown) => {
        if (!mounted.current || seq !== requestSeq.current || !currentSession(ticket)) return;
        if (err instanceof ApiClientError && err.status === 401) {
          setAudits([]);
          setServerMayHaveMore(false);
          setExpired(true);
          setError('Your session has expired. Sign in again to view audits.');
          return;
        }
        setActionError('Unable to load additional audits. Please try again.');
      })
      .finally(() => {
        if (mounted.current && seq === requestSeq.current && currentSession(ticket)) {
          setLoadingMore(false);
        }
      });
  }, [audits.length, loading, loadingMore, serverMayHaveMore]);

  const handleDeleteAudit = async (auditId: string) => {
    const ticket = sessionTicket();
    if (!canAudit || expired || deletingId || !currentSession(ticket)) return;
    setDeletingId(auditId);
    setActionError('');
    try {
      await api.deleteAudit(auditId);
      if (!mounted.current || !currentSession(ticket)) return;
      setAudits(prev => prev.filter(a => a.id !== auditId));
      setConfirmDeleteId(null);
    } catch (err: unknown) {
      if (!mounted.current || !currentSession(ticket)) return;
      if (err instanceof ApiClientError && err.status === 401) {
        setAudits([]);
        setExpired(true);
        setConfirmDeleteId(null);
        setError('Your session has expired. Sign in again to view audits.');
        return;
      }
      if (err instanceof ApiClientError && err.status === 409) {
        setActionError('Cannot delete audit while an inspection or security scan is active.');
        setConfirmDeleteId(null);
        return;
      }
      setActionError('Unable to delete audit. Please try again.');
    } finally {
      if (mounted.current && currentSession(ticket)) setDeletingId(null);
    }
  };

  useEffect(() => {
    mounted.current = true;
    loadAudits();
    return () => {
      mounted.current = false;
      requestSeq.current++;
    };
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

  useEffect(() => {
    setPage(1);
  }, [statusFilter, modeFilter, searchTerm]);

  const totalPages = Math.max(1, Math.ceil(filteredAudits.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages);
  const paginatedAudits = useMemo(() => {
    const start = (currentPage - 1) * PAGE_SIZE;
    return filteredAudits.slice(start, start + PAGE_SIZE);
  }, [filteredAudits, currentPage]);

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
            <ShieldAlert size={18} /> {error} {expired ? <a href="/login">Sign in again</a> : <button onClick={loadAudits}><RotateCw size={16} />Retry</button>}
          </div> : !filteredAudits.length ? <div className="flow-card">
            <h2><ShieldCheck /> No audits found</h2>
            {audits.length ? <p>No audits match the current filters. Try clearing your search or filter criteria.</p> :
              <><p>You haven't created any security audits yet.</p>{canAudit && !expired && <Link to="/new-audit">Create First Audit</Link>}</>}
          </div> :
          <div className="flow-card">
            {actionError && <p className="flow-note failure" role="alert">{actionError}</p>}
            <table className="history-table">
              <caption>Newest first · Select a project to open its audit</caption>
              <thead><tr><th>Project</th><th>Created</th><th>Input</th><th>Status</th>{canAudit && !expired && <th>Actions</th>}</tr></thead>
              <tbody>{paginatedAudits.map(audit => {
                const blocked = audit.status === 'scanning' || deletingId !== null;
                return (
                <tr key={audit.id}>
                  <td><Link to={`/audits/${audit.id}`}>{audit.project_name}</Link><code>{audit.id.slice(0, 8)}…</code>
                    {canAudit && !expired && audit.input_mode!=='url_only' && audit.authorization_confirmed &&
                      <Link className="history-review-link" to={'/audits/'+audit.id+'#offline-review'}>Review plan · no saved supplemental results</Link>}</td>
                  <td>{new Date(audit.created_at).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' })}</td>
                  <td><ModeBadge mode={audit.input_mode} /></td>
                  <td><strong className={'history-state ' + (Object.hasOwn(statuses,audit.status) ? audit.status : 'unknown')}>{Object.entries(statuses).find(([value]) => value === audit.status)?.[1] ?? 'Unknown status'}</strong></td>
                  {canAudit && !expired && <td className="history-actions">
                    {confirmDeleteId === audit.id ? (
                      <>
                        <button type="button" className="flow-danger" disabled={blocked}
                          aria-label={`Confirm delete ${audit.project_name}`}
                          onClick={() => void handleDeleteAudit(audit.id)}>
                          {deletingId === audit.id ? 'Deleting…' : 'Confirm'}
                        </button>
                        <button type="button" disabled={deletingId === audit.id}
                          aria-label={`Cancel delete ${audit.project_name}`}
                          onClick={() => setConfirmDeleteId(null)}>
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button type="button" className="flow-danger" disabled={blocked}
                        aria-label={`Delete audit ${audit.project_name}`}
                        onClick={() => { setActionError(''); setConfirmDeleteId(audit.id); }}>
                        <Trash2 size={14} aria-hidden="true" />Delete
                      </button>
                    )}
                  </td>}
                </tr>);
              })}</tbody>
            </table>
            {(filteredAudits.length > PAGE_SIZE || serverMayHaveMore) && (
              <nav className="history-pagination" aria-label="Audit history pagination">
                {filteredAudits.length > PAGE_SIZE && (
                  <div className="history-page-controls">
                    <button type="button" disabled={currentPage <= 1} onClick={() => setPage(p => Math.max(1, p - 1))}>
                      Previous
                    </button>
                    <span role="status">Page {currentPage} of {totalPages}</span>
                    <button type="button" disabled={currentPage >= totalPages} onClick={() => setPage(p => Math.min(totalPages, p + 1))}>
                      Next
                    </button>
                  </div>
                )}
                {serverMayHaveMore && (
                  <button type="button" disabled={loadingMore} onClick={handleLoadMore}>
                    {loadingMore ? 'Loading more…' : 'Load more audits'}
                  </button>
                )}
              </nav>
            )}
          </div>}
        <UnifiedScanHistory />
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
