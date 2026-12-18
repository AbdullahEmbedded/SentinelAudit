import { useCanAudit } from '../components/AuditAccess';
import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, ChevronRight, ClipboardList, FileCode2, Globe, Layers, RotateCw } from 'lucide-react';
import { Sky } from '../components/Brand';
import webm from '../assets/dashboard/valley.webm';
import mp4 from '../assets/dashboard/valley.mp4';
import poster from '../assets/dashboard/valley.webp';
import '../styles/dashboard.css';
import { IS_FRONTEND_DEMO, DEMO_UNAVAILABLE_MESSAGE } from '../config/demo';
import { api, type Audit } from '../services/api.ts';

export function Dashboard() {
  const canAudit = useCanAudit();
  const [audits, setAudits] = useState<Audit[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadAudits = useCallback(() => {
    if (IS_FRONTEND_DEMO) {
      setAudits([]);
      setLoading(false);
      setError(DEMO_UNAVAILABLE_MESSAGE);
      return;
    }
    setLoading(true);
    setError('');
    api
      .getAudits()
      .then(rows => {
        if (!Array.isArray(rows) || rows.some(row => !row || !row.id || !Object.hasOwn(modes, row.input_mode) || !row.status)) {
          throw new Error('Audit data unavailable.');
        }
        setAudits(rows);
      })
      .catch((err) => {
        setAudits([]);
        setError(err instanceof Error && err.message === 'Authentication required. Please sign in.' ? err.message : 'Failed to load audits.');
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    loadAudits();
  }, [loadAudits]);

  const recentAudits = audits.slice(0, 5);
  const ready = !loading && !error;
  const stats = [
    { label: 'Total Audits', icon: ClipboardList, count: audits.length },
    { label: 'Source Code Audits', icon: FileCode2, count: audits.filter(a => a.input_mode === 'source_code').length },
    { label: 'URL-Only Audits', icon: Globe, count: audits.filter(a => a.input_mode === 'url_only').length },
    { label: 'Combined Audits', icon: Layers, count: audits.filter(a => a.input_mode === 'source_and_url').length },
  ];
  const statuses = new Map<string, number>();
  for (const { status } of audits) statuses.set(status, (statuses.get(status) ?? 0) + 1);

  return (
    <div className="sa-brand overview">
      <section className="overview-hero">
        <Sky media={{ webm, mp4, poster, label: 'landscape' }} />
        <div>
          <span>YOUR SECURITY WORKSPACE</span>
          <h1>Welcome to SentinelAudit.</h1>
          <p>Inspect. Understand. Protect.</p>
          {canAudit && <Link to="/new-audit">Start an audit <ArrowRight size={17} aria-hidden="true" /></Link>}
        </div>
      </section>
      <dl className="overview-stats" aria-label="Audit totals">
        {stats.map(({ label, icon: Icon, count }) => (
          <div key={label}>
            <dt><Icon size={21} aria-hidden="true" />{label}</dt>
            <dd>{ready ? count : <span aria-label={loading ? 'Loading' : 'Unavailable'}>{loading ? '…' : 'Unavailable'}</span>}</dd>
          </div>
        ))}
      </dl>
      <div className="overview-columns">
        <section className="overview-panel">
          <header>
            <h2>Recent Audits</h2>
            {audits.length > 0 && <Link to="/audits">View all <ArrowRight size={16} aria-hidden="true" /></Link>}
          </header>
          {loading ? <div className="overview-message" role="status">Loading audits…</div> :
            error ? <div className="overview-message" role="alert">{error}
              {!IS_FRONTEND_DEMO && <button onClick={loadAudits}><RotateCw size={16} aria-hidden="true" />Retry</button>}
            </div> :
            !recentAudits.length ? <div className="overview-message">
              <h3>No audits yet</h3><p>Submit source code, a website URL or both.</p>
              {canAudit && <Link to="/new-audit">Create First Audit <ArrowRight size={16} aria-hidden="true" /></Link>}
            </div> :
            recentAudits.map(audit => {
              const [Icon, mode] = modes[audit.input_mode];
              return (
                <Link key={audit.id} to={'/audits/' + audit.id} className="overview-row">
                  <div>
                    <strong>{audit.project_name}</strong>
                    <small>
                      <time dateTime={audit.created_at}>{new Date(audit.created_at).toLocaleDateString('en-US', {
                        month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit',
                      })}</time>
                      <code title={audit.id}>{audit.id.slice(0, 8)}{audit.id.length > 8 ? '…' : ''}</code>
                    </small>
                  </div>
                  <span className="overview-mode"><Icon size={16} aria-hidden="true" />{mode}</span>
                  <span className="overview-status" data-state={audit.status}>{audit.status}</span>
                  <ChevronRight size={17} aria-hidden="true" />
                </Link>
              );
            })}
        </section>
        <section className="overview-panel overview-summary">
          <header><h2>Audit status</h2></header>
          {ready && audits.length > 0 ? Array.from(statuses, ([status, count]) => (
            <div key={status} data-state={status}>
              <span>{status.charAt(0).toUpperCase() + status.slice(1).replace(/_/g, ' ')}</span><strong>{count}</strong>
              <div aria-hidden="true"><i style={{ width: (100 * count / audits.length) + '%' }} /></div>
            </div>
          )) : <p>{loading ? 'Loading…' : error ? 'Status unavailable.' : 'No activity to display.'}</p>}
          <p>Review each audit for scan coverage and findings.</p>
          <Link to="/tools">Security Tools <ArrowRight size={16} aria-hidden="true" /></Link>
        </section>
      </div>
    </div>
  );
}

const modes = {
  source_code: [FileCode2, 'Source Code'],
  url_only: [Globe, 'URL Only'],
  source_and_url: [Layers, 'Source + URL'],
} as const;
