import { useCallback, useEffect, useRef, useState } from 'react';
import { ReviewAvailability } from '../components/OfflineReview';
import { OperationalToolsPanel } from '../components/OperationalToolsPanel';
import { Overview } from '../components/AuditWorkflow';
import { api, type UploadMode } from '../services/api.ts';
import { currentSession, sessionTicket } from '../services/session';
import '../styles/workflow.css';
// ============================================================
// SentinelAudit — Security Tools Page
// ============================================================

import {
  Search,
  Bug,
  Key,
  PackageCheck,
  Radar,
  Network,
  Brain,
  FileCode2,
  Shield,
  FileJson,
  Settings2,
  UploadCloud,
} from 'lucide-react';

const tools = [
  {
    name: 'Gitleaks',
    category: 'Secrets Detection',
    icon: Key,
    status: 'Integrated with limitations',
    active: true,
  },
  {
    name: 'Dockerfile Security',
    category: 'IaC & Container Policy',
    icon: FileCode2,
    status: 'Source-integrated · Gated pending qualification',
    active: false,
  },
  {
    name: 'HTTP/TLS Observation',
    category: 'Local Fixture Policy',
    icon: Shield,
    status: 'Source-integrated · Gated pending qualification',
    active: false,
  },
  {
    name: 'Dependency Manifests',
    category: 'Offline SCA Declarations',
    icon: PackageCheck,
    status: 'Source-integrated · Gated pending qualification',
    active: false,
  },
  {
    name: 'OpenAPI JSON',
    category: 'Offline API Specification',
    icon: FileJson,
    status: 'Source-integrated · Gated pending qualification',
    active: false,
  },
  {
    name: 'Application Configuration',
    category: 'Offline Config Projection',
    icon: Settings2,
    status: 'Source-integrated · Gated pending qualification',
    active: false,
  },
  {
    name: 'External Report Imports',
    category: 'SARIF / Trivy / Opengrep / ZAP / Gitleaks / CycloneDX',
    icon: UploadCloud,
    status: 'Source-integrated · Gated pending qualification',
    active: false,
  },
  {
    name: 'Semgrep',
    category: 'SAST — Static Analysis',
    icon: Search,
    status: 'Blocked pending qualification',
    active: false,
  },
  {
    name: 'Trivy',
    category: 'Software Composition Analysis',
    icon: PackageCheck,
    status: 'Not integrated',
    active: false,
  },
  {
    name: 'OSV-Scanner',
    category: 'Software Composition Analysis',
    icon: Bug,
    status: 'Not integrated',
    active: false,
  },
  {
    name: 'npm audit',
    category: 'Software Composition Analysis',
    icon: PackageCheck,
    status: 'Not started',
    active: false,
  },
  {
    name: 'OWASP ZAP',
    category: 'DAST — Dynamic Testing',
    icon: Radar,
    status: 'Not integrated',
    active: false,
  },
  {
    name: 'Nmap',
    category: 'Network & Service Discovery',
    icon: Network,
    status: 'Not started',
    active: false,
  },
  {
    name: 'Ollama (Local AI)',
    category: 'AI-Assisted Analysis',
    icon: Brain,
    status: 'Suspended · Not operational',
    active: false,
  },
];

type ServerStatus = {
  health: { status: string; version: string; timestamp: string } | null;
  config: { maxUploadBytes: number; uploadMode: UploadMode } | null;
};

export function SecurityTools() {
  const hosted = import.meta.env.VITE_UNIVERSITY === '1';
  const [server, setServer] = useState<ServerStatus>({ health: null, config: null });
  const [loading, setLoading] = useState(true);
  const mounted = useRef(true);
  const seq = useRef(0);

  const refresh = useCallback(async () => {
    const ticket = sessionTicket();
    const requestId = ++seq.current;
    setLoading(true);
    const [healthRes, configRes] = await Promise.allSettled([
      api.getHealth(),
      api.getConfig(),
    ]);
    if (!mounted.current || requestId !== seq.current || !currentSession(ticket)) return;
    setServer({
      health: healthRes.status === 'fulfilled' ? healthRes.value : null,
      config: configRes.status === 'fulfilled' ? configRes.value : null,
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
    : server.health
    ? 'API reachable'
    : 'Reference only';

  return <div className="sa-brand workflow">
    <section className="flow-section">
      <Overview page eyebrow="Capability directory" title="Security Tools" status={statusLabel}>
        Integration status describes project support. Actual availability depends on server checks, qualification gates, and per-audit authorization.
      </Overview>
      <section className="flow-card" aria-label="Server status">
        <div className="flow-top">
          <h2>Server Runtime Status</h2>
        </div>
        <dl className="flow-meta">
          <div><dt>API Health</dt><dd>{loading ? 'Checking…' : server.health ? `${server.health.status} · v${server.health.version}` : 'Unavailable'}</dd></div>
          <div><dt>Upload Mode</dt><dd>{loading ? 'Checking…' : hosted ? 'Disabled' : server.config ? server.config.uploadMode : 'Unavailable'}</dd></div>
          <div><dt>Scanner Registry</dt><dd>{hosted ? 'Disabled · synthetic findings only' : 'Gitleaks only (server-gated)'}</dd></div>
        </dl>
        <p className="flow-note">Source presence does not establish operational availability. All supplemental offline modules remain gated pending qualification.</p>
      </section>
      <OperationalToolsPanel />
      {!hosted && <ReviewAvailability/>}
      <div className="flow-grid tools-grid">
        {tools.map(({ name, icon: Icon, category, status, active }) =>
          <article key={name} className={!hosted && active ? '' : 'flow-blocked'}>
            <Icon size={26} />
            <h2>{name}</h2>
            <p>{category}</p>
            <strong>{hosted ? 'Unavailable in university mode' : status}</strong>
          </article>)}
      </div>
      <div className="flow-evidence">
        <h2>Extensible Scanner Architecture</h2>
        <p>Scanner adapters share a common interface. Execution requires server authorization and an eligible isolation environment. A listed tool does not establish scan coverage.</p>
      </div>
    </section>
  </div>;
}
