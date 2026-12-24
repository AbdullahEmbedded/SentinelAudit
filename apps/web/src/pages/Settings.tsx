import { useCallback, useEffect, useRef, useState } from 'react';
import { ReviewAvailability } from '../components/OfflineReview';
import { Overview } from '../components/AuditWorkflow';
import { api, type TenantQuota, type UploadMode } from '../services/api.ts';
import { currentSession, sessionTicket } from '../services/session';
import '../styles/workflow.css';
import { Monitor, Database, Brain, Wrench, Activity } from 'lucide-react';

import { AccessControl } from '../components/Access';
const hosted = import.meta.env.VITE_UNIVERSITY === '1';
const groups = [
  [Monitor, 'Environment', [
    ['Application', 'SentinelAudit'], ['Version', '1.0.0'], ['Mode', 'Local Development'],
    ['Frontend', 'http://127.0.0.1:5173'], ['Backend API', 'http://127.0.0.1:4170'],
  ]],
  [Database, 'Data Storage', [
    ['Database', 'SQLite (local)'], ['Database Location', 'data/sentinelaudit.db'],
    ['Upload Storage', 'data/uploads/'], ['Quarantine Storage', 'data/quarantine/'],
  ]],
  [Brain, 'AI Integration', [['Status', 'Not configured'], ['Provider', 'Local AI · Suspended / preserved inactive']]],
  [Wrench, 'Scanner Integrations', [['Status', 'Server controlled'], ['Available Scanners', 'Gitleaks · Limited integration']]],
] as const;

function formatBytes(bytes: number) {
  if (!Number.isFinite(bytes) || bytes < 0) return 'Unavailable';
  if (bytes < 1024) return `${bytes} B`;
  const mb = bytes / (1024 * 1024);
  return mb >= 1 ? `${mb.toFixed(2)} MB` : `${(bytes / 1024).toFixed(1)} KB`;
}

type LiveStatus = {
  health: { status: string; version: string; timestamp: string } | null;
  config: { maxUploadBytes: number; uploadMode: UploadMode } | null;
  quota: TenantQuota | null;
};

export function Settings() {
  const [live, setLive] = useState<LiveStatus>({ health: null, config: null, quota: null });
  const [loading, setLoading] = useState(true);
  const mounted = useRef(true);
  const seq = useRef(0);

  const refresh = useCallback(async () => {
    const ticket = sessionTicket();
    const requestId = ++seq.current;
    setLoading(true);
    const [healthRes, configRes, quotaRes] = await Promise.allSettled([
      api.getHealth(),
      api.getConfig(),
      api.getQuota(),
    ]);
    if (!mounted.current || requestId !== seq.current || !currentSession(ticket)) return;
    setLive({
      health: healthRes.status === 'fulfilled' ? healthRes.value : null,
      config: configRes.status === 'fulfilled' ? configRes.value : null,
      quota: quotaRes.status === 'fulfilled' ? quotaRes.value : null,
    });
    setLoading(false);
  }, []);

  useEffect(() => {
    mounted.current = true;
    void refresh();
    return () => {
      mounted.current = false;
      seq.current++;
    };
  }, [refresh]);

  const statusLabel = loading
    ? 'Checking server'
    : live.health
    ? 'API reachable'
    : 'Live telemetry unavailable';

  return <div className="sa-brand workflow">
    <section className="flow-section settings-panel">
      <Overview page eyebrow="Application reference" title="Settings" status={statusLabel}>
        {hosted ? 'Account access and private workspace limits.' : 'Live read-only server status and tenant quota alongside local development defaults.'}
      </Overview>
      <section className="flow-card" aria-label="Live environment telemetry">
        <div className="flow-top">
          <h2><Activity size={22} aria-hidden="true" /> Live Status &amp; Tenant Quota</h2>
        </div>
        <div className="settings-grid">
          <dl>
            <div><dt>API Health</dt><dd>{loading ? 'Checking…' : live.health ? `${live.health.status} · v${live.health.version}` : 'Unavailable'}</dd></div>
            <div><dt>Last Check</dt><dd>{loading ? 'Checking…' : live.health ? new Date(live.health.timestamp).toLocaleString('en-US') : 'Unavailable'}</dd></div>
            <div><dt>Upload Mode</dt><dd>{hosted ? 'Disabled' : loading ? 'Checking…' : live.config ? live.config.uploadMode : 'Unavailable'}</dd></div>
            <div><dt>Max Upload Size</dt><dd>{hosted ? 'Disabled' : loading ? 'Checking…' : live.config ? formatBytes(live.config.maxUploadBytes) : 'Unavailable'}</dd></div>
          </dl>
          <dl>
            <div><dt>Daily Scans</dt><dd>{hosted ? 'Disabled' : loading ? 'Checking…' : live.quota ? `${live.quota.dailyScansUsed} / ${live.quota.dailyScansLimit}` : 'Unavailable'}</dd></div>
            <div><dt>Active Scans</dt><dd>{hosted ? 'Disabled' : loading ? 'Checking…' : live.quota ? `${live.quota.activeScansCount} / ${live.quota.concurrentScansLimit}` : 'Unavailable'}</dd></div>
            <div><dt>Storage Used</dt><dd>{loading ? 'Checking…' : live.quota ? `${formatBytes(live.quota.storageBytesUsed)} / ${formatBytes(live.quota.maxStorageBytes)}` : 'Unavailable'}</dd></div>
          </dl>
        </div>
        <p className="flow-note">Read-only telemetry. Unavailable values indicate the API is unreachable or running in static demo mode.</p>
      </section>
      {hosted ? <AccessControl/> : <ReviewAvailability/>}
      <div className="settings-grid">
        {hosted ? <section className="flow-card"><h2>University workspace</h2><p>Private PostgreSQL storage · Google owner authentication · Operational &amp; synthetic verification assessments</p></section> : groups.map(([Icon, title, values]) => <section className="flow-card" key={title}>
          <h2><Icon size={22} /> {title}</h2>
          <dl>{values.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
        </section>)}
      </div>
      <p className="flow-note">{hosted ? 'Unrestricted file uploads remain disabled; authorized native analyzers and isolated Docker worker scans are server-gated.' : 'SentinelAudit uses local storage in local development. No external API keys are required.'} All dataset preparation, model training, and AI integration are suspended.</p>
    </section>
  </div>;
}
