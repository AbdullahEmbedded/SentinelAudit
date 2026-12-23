import { useCallback, useEffect, useRef, useState } from 'react';
import { ReviewAvailability } from '../components/OfflineReview';
import { OperationalToolsPanel } from '../components/OperationalToolsPanel';
import { WorkerJobsPanel } from '../components/WorkerJobsPanel';
import { Overview } from '../components/AuditWorkflow';
import { api, type UploadMode } from '../services/api.ts';
import { fetchCapabilities, type CapabilityMap } from '../services/operational-api';
import { type WorkerStatus } from '../services/worker-api';
import { resolveToolStatus, type OperationalTabId } from '../services/tool-status';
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

type ToolCard = {
  name: string;
  category: string;
  icon: typeof Key;
  capId?: OperationalTabId;
  importFormat?: boolean;
  importFmtValue?: 'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx';
  suspended?: boolean;
};

const tools: ToolCard[] = [
  { name: 'Gitleaks', category: 'Secrets Detection', icon: Key, importFormat: true, importFmtValue: 'gitleaks' },
  { name: 'Dockerfile Security', category: 'IaC & Container Policy', icon: FileCode2, capId: 'static_dockerfile' },
  { name: 'HTTP/TLS Observation', category: 'Passive Header & TLS Policy', icon: Shield, capId: 'live_http_tls' },
  { name: 'Dependency Manifests', category: 'Offline SCA Declarations', icon: PackageCheck, capId: 'static_deps' },
  { name: 'OpenAPI JSON', category: 'Offline API Specification', icon: FileJson, capId: 'static_openapi' },
  { name: 'Application Configuration', category: 'Offline Config Projection', icon: Settings2, capId: 'static_config' },
  { name: 'External Report Imports', category: 'SARIF / Trivy / Opengrep / ZAP / Gitleaks / CycloneDX', icon: UploadCloud, capId: 'import_reports' },
  { name: 'Semgrep', category: 'SAST — Static Analysis', icon: Search, importFormat: true, importFmtValue: 'opengrep' },
  { name: 'Trivy', category: 'Software Composition Analysis', icon: PackageCheck, importFormat: true, importFmtValue: 'trivy' },
  { name: 'OSV-Scanner', category: 'Software Composition Analysis', icon: Bug },
  { name: 'npm audit', category: 'Software Composition Analysis', icon: PackageCheck },
  { name: 'OWASP ZAP', category: 'DAST — Dynamic Testing', icon: Radar, importFormat: true, importFmtValue: 'zap' },
  { name: 'Nmap', category: 'Network & Service Discovery', icon: Network },
  { name: 'Ollama (Local AI)', category: 'AI-Assisted Analysis', icon: Brain, suspended: true },
];

type ServerStatus = {
  health: { status: string; version: string; timestamp: string } | null;
  config: { maxUploadBytes: number; uploadMode: UploadMode } | null;
};

export function SecurityTools() {
  const hosted = import.meta.env.VITE_UNIVERSITY === '1';
  const [server, setServer] = useState<ServerStatus>({ health: null, config: null });
  const [caps, setCaps] = useState<CapabilityMap | null>(null);
  const [capsLoaded, setCapsLoaded] = useState(false);
  const [workerStatus, setWorkerStatus] = useState<WorkerStatus | null>(null);
  const [workerScanner, setWorkerScanner] = useState<'gitleaks' | 'trivy'>('gitleaks');
  const [selectedTab, setSelectedTab] = useState<OperationalTabId>('static_dockerfile');
  const [reportFormat, setReportFormat] = useState<'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx'>('sarif');
  const [loading, setLoading] = useState(true);
  const mounted = useRef(true);
  const seq = useRef(0);
  const panelRef = useRef<HTMLElement | null>(null);
  const workerRef = useRef<HTMLElement | null>(null);

  const refresh = useCallback(async () => {
    const ticket = sessionTicket();
    const requestId = ++seq.current;
    setLoading(true);
    const [healthRes, configRes, capsRes] = await Promise.allSettled([
      api.getHealth(),
      api.getConfig(),
      fetchCapabilities(),
    ]);
    if (!mounted.current || requestId !== seq.current || !currentSession(ticket)) return;
    setServer({
      health: healthRes.status === 'fulfilled' ? healthRes.value : null,
      config: configRes.status === 'fulfilled' ? configRes.value : null,
    });
    if (capsRes.status === 'fulfilled') {
      setCaps(capsRes.value);
      setCapsLoaded(true);
    } else {
      setCaps(null);
      setCapsLoaded(false);
    }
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

  const enabledCount = caps
    ? Object.values(caps).filter((c) => c.enabled === true).length
    : 0;

  const statusLabel = loading
    ? 'Checking server'
    : server.health
    ? 'API reachable'
    : 'Reference only';

  function handleCardSelect(tool: ToolCard) {
    if (tool.capId) {
      setSelectedTab(tool.capId);
    } else if (tool.importFormat && tool.importFmtValue) {
      setSelectedTab('import_reports');
      setReportFormat(tool.importFmtValue);
    }
    panelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  return <div className="sa-brand workflow">
    <section className="flow-section">
      <Overview page eyebrow="Capability directory" title="Security Tools" status={statusLabel}>
        Integration status reflects server-verified capability flags, qualification gates, and per-audit authorization.
      </Overview>
      <section className="flow-card" aria-label="Server status">
        <div className="flow-top">
          <h2>Server Runtime Status</h2>
        </div>
        <dl className="flow-meta">
          <div><dt>API Health</dt><dd>{loading ? 'Checking…' : server.health ? `${server.health.status} · v${server.health.version}` : 'Unavailable'}</dd></div>
          <div><dt>Upload Mode</dt><dd>{loading ? 'Checking…' : hosted ? 'Text / JSON only' : server.config ? server.config.uploadMode : 'Unavailable'}</dd></div>
          <div><dt>Scanner Registry</dt><dd>{capsLoaded ? `${enabledCount} capability enabled (owner-only)` : 'Owner authorization required'}</dd></div>
        </dl>
        <p className="flow-note">Status badges below reflect live server capability flags. Disabled or unqualified tools cannot execute.</p>
      </section>
      {caps && (
        <>
          <OperationalToolsPanel
            caps={caps}
            tab={selectedTab}
            onSelectTab={setSelectedTab}
            reportFormat={reportFormat}
            onReportFormatChange={setReportFormat}
            panelRef={panelRef}
          />
          <WorkerJobsPanel
            selectedScanner={workerScanner}
            onScannerChange={setWorkerScanner}
            onStatusUpdate={setWorkerStatus}
            panelRef={workerRef}
          />
        </>
      )}
      {!hosted && <ReviewAvailability/>}
      <div className="flow-grid tools-grid">
        {tools.map((tool) => {
          const { name, icon: Icon, category } = tool;
          const workerId: 'gitleaks' | 'trivy' | null =
            name === 'Gitleaks' ? 'gitleaks' : name === 'Trivy' ? 'trivy' : null;
          const workerReady = Boolean(
            workerId && workerStatus?.online && workerStatus?.dockerReady && workerStatus.scanners.includes(workerId)
          );
          const resolved = workerReady
            ? {
                kind: 'available' as const,
                label: workerId === 'trivy' ? 'Available · Docker (IaC config)' : 'Available · Docker Worker',
                selectable: true,
              }
            : resolveToolStatus({
                name,
                capId: tool.capId,
                importFormat: tool.importFormat,
                suspended: tool.suspended,
                caps,
                capsLoaded,
                hosted,
              });
          const isSelected = Boolean(caps) && !workerReady && (
            (tool.capId && selectedTab === tool.capId) ||
            (!tool.capId && tool.importFormat && selectedTab === 'import_reports' && reportFormat === tool.importFmtValue)
          );
          const onSelect = () => {
            if (workerReady && workerId) {
              setWorkerScanner(workerId);
              workerRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
            } else {
              handleCardSelect(tool);
            }
          };
          return (
            <article
              key={name}
              className={resolved.selectable ? '' : 'flow-blocked'}
              aria-pressed={resolved.selectable ? isSelected : undefined}
              style={resolved.selectable ? { cursor: 'pointer', outline: isSelected ? '2px solid currentColor' : undefined } : undefined}
              onClick={resolved.selectable ? onSelect : undefined}
            >
              <Icon size={26} />
              <h2>{name}</h2>
              <p>{workerId === 'trivy' ? 'IaC & Config Policy (Docker)' : category}</p>
              <strong>{resolved.label}</strong>
              {resolved.selectable && (
                <button
                  type="button"
                  style={{ marginTop: '0.5rem' }}
                  onClick={(e) => { e.stopPropagation(); onSelect(); }}
                >
                  {workerReady ? 'Open Scanner' : isSelected ? 'Selected' : 'Open Analyzer'}
                </button>
              )}
            </article>
          );
        })}
      </div>
      <div className="flow-evidence">
        <h2>Extensible Scanner Architecture</h2>
        <p>Scanner adapters share a common interface. Execution requires server authorization and an eligible isolation environment. A listed tool does not establish scan coverage.</p>
      </div>
    </section>
  </div>;
}
