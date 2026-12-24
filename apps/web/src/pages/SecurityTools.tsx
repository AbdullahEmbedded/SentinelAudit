// SecurityTools.tsx — Complete 8-Screen SentinelAudit Security Tools Experience.
// 1. Capabilities  2. Workspace  3. Progress  4. Summary  5. Findings  6. Export  7. History (/audits)  8. Reports (/reports)
// Strictly 8 unique tool cards, zero duplicate controls, zero hardcoded fake findings or percentages.
import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle2,
  Download,
  FileCode2,
  FileJson,
  Key,
  PackageCheck,
  Save,
  Settings2,
  Shield,
  UploadCloud,
} from 'lucide-react';
import { Overview } from '../components/AuditWorkflow';
import { ReviewAvailability } from '../components/OfflineReview';
import { OperationalToolsPanel } from '../components/OperationalToolsPanel';
import { WorkerJobsPanel } from '../components/WorkerJobsPanel';
import { api, type UploadMode } from '../services/api.ts';
import {
  fetchCapabilities,
  formatReportMarkdown,
  type CapabilityMap,
  type UnifiedReport,
} from '../services/operational-api';
import { downloadPdfReport } from '../services/pdf-report';
import { createReportSnapshot, friendlyToolLabel } from '../services/report-store';
import { currentSession, sessionTicket } from '../services/session';
import { resolveToolStatus, type OperationalTabId } from '../services/tool-status';
import { type WorkerStatus } from '../services/worker-api';
import '../styles/workflow.css';
import '../styles/tools-redesign.css';

type ScreenId = 'directory' | 'workspace' | 'progress' | 'summary' | 'findings' | 'export';

type ToolCard = {
  id: string;
  name: string;
  category: string;
  icon: typeof Key;
  capId?: OperationalTabId;
  workerId?: 'gitleaks' | 'trivy';
  importFormat?: boolean;
  importFmtValue?: 'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx';
};

// Strictly 8 unique integrated security tool cards.
const TOOLS: ToolCard[] = [
  { id: 'df', name: 'Dockerfile Security', category: 'Container & IaC static policy', icon: FileCode2, capId: 'static_dockerfile' },
  { id: 'deps', name: 'Dependency Manifests', category: 'npm & Composer manifest checks', icon: PackageCheck, capId: 'static_deps' },
  { id: 'openapi', name: 'OpenAPI JSON', category: 'API transport & auth spec review', icon: FileJson, capId: 'static_openapi' },
  { id: 'config', name: 'Application Configuration', category: 'Django & Spring Boot JSON checks', icon: Settings2, capId: 'static_config' },
  { id: 'gitleaks', name: 'Gitleaks', category: 'Isolated Docker secret scanning', icon: Key, workerId: 'gitleaks', importFormat: true, importFmtValue: 'gitleaks' },
  { id: 'trivy', name: 'Trivy', category: 'Isolated Docker IaC config scanning', icon: PackageCheck, workerId: 'trivy', importFormat: true, importFmtValue: 'trivy' },
  { id: 'http', name: 'HTTP/TLS Observation', category: 'Passive allowlisted header & TLS check', icon: Shield, capId: 'live_http_tls' },
  { id: 'import', name: 'External Report Imports', category: 'SARIF, Trivy, Opengrep, ZAP, Gitleaks, CycloneDX', icon: UploadCloud, capId: 'import_reports' },
];

type ServerStatus = {
  health: { status: string; version: string; timestamp: string } | null;
  config: { maxUploadBytes: number; uploadMode: UploadMode } | null;
};

function downloadText(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function SecurityTools() {
  const hosted = import.meta.env.VITE_UNIVERSITY === '1';
  const [screen, setScreen] = useState<ScreenId>('directory');
  const [server, setServer] = useState<ServerStatus>({ health: null, config: null });
  const [caps, setCaps] = useState<CapabilityMap | null>(null);
  const [capsLoaded, setCapsLoaded] = useState(false);
  const [workerStatus, setWorkerStatus] = useState<WorkerStatus | null>(null);
  const [mode, setMode] = useState<'native' | 'worker'>('native');
  const [workerScanner, setWorkerScanner] = useState<'gitleaks' | 'trivy'>('gitleaks');
  const [selectedTab, setSelectedTab] = useState<OperationalTabId>('static_dockerfile');
  const [reportFormat, setReportFormat] = useState<'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx'>('sarif');
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [runningLabel, setRunningLabel] = useState('');
  const [activeReport, setActiveReport] = useState<UnifiedReport | null>(null);
  const [activeTargetLabel, setActiveTargetLabel] = useState('');
  const [snapshotNotice, setSnapshotNotice] = useState('');

  const mounted = useRef(true);
  const seq = useRef(0);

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

  const handleRunningChange = useCallback((isRunning: boolean, label: string) => {
    setRunning(isRunning);
    setRunningLabel(label);
    if (isRunning) {
      setSnapshotNotice('');
      setScreen('progress');
    }
  }, []);

  const handleReportReady = useCallback((report: UnifiedReport, targetLabel: string) => {
    setActiveReport(report);
    setActiveTargetLabel(targetLabel);
    setSnapshotNotice('');
    setScreen('summary');
  }, []);

  function openTool(tool: ToolCard) {
    const workerReady = Boolean(
      tool.workerId && workerStatus?.online && workerStatus?.dockerReady && workerStatus.scanners.includes(tool.workerId)
    );
    setSnapshotNotice('');
    if (workerReady && tool.workerId) {
      setMode('worker');
      setWorkerScanner(tool.workerId);
    } else if (tool.capId) {
      setMode('native');
      setSelectedTab(tool.capId);
    } else if (tool.importFormat && tool.importFmtValue) {
      setMode('native');
      setSelectedTab('import_reports');
      setReportFormat(tool.importFmtValue);
    }
    setScreen('workspace');
  }

  function handleSaveSnapshot() {
    if (!activeReport) return;
    const snap = createReportSnapshot({
      title: `${friendlyToolLabel(activeReport.capability)} Report`,
      targetName: activeTargetLabel || friendlyToolLabel(activeReport.capability),
      includedScanIds: [`${activeReport.capability}-${activeReport.integritySha256.slice(0, 10)}`],
      reports: [activeReport],
    });
    setSnapshotNotice(`Saved report snapshot ${snap.reportId} to Reports.`);
  }

  const enabledCount = caps ? Object.values(caps).filter((c) => c.enabled === true).length : 0;
  const statusLabel = loading ? 'Checking server' : server.health ? 'API reachable' : 'Reference only';

  return (
    <div className="sa-brand workflow sat-shell">
      <section className="flow-section">
        <Overview page eyebrow="Security tools" title="Security Tools" status={statusLabel}>
          Live capability directory, dedicated execution workspace, detailed findings, and verified report exports.
        </Overview>

        {/* 8-Screen Navigation Stepper */}
        <nav className="sat-stepper" aria-label="Security Tools screens">
          <button type="button" className={`sat-step-btn ${screen === 'directory' ? 'is-active' : ''}`} onClick={() => setScreen('directory')}>
            <span className="sat-step-num">1</span>Capabilities
          </button>
          <button type="button" className={`sat-step-btn ${screen === 'workspace' ? 'is-active' : ''}`} onClick={() => setScreen('workspace')} disabled={!caps}>
            <span className="sat-step-num">2</span>Workspace
          </button>
          <button type="button" className={`sat-step-btn ${screen === 'progress' ? 'is-active' : ''}`} onClick={() => setScreen('progress')} disabled={!running}>
            <span className="sat-step-num">3</span>Progress
          </button>
          <button type="button" className={`sat-step-btn ${screen === 'summary' ? 'is-active' : ''}`} onClick={() => setScreen('summary')} disabled={!activeReport}>
            <span className="sat-step-num">4</span>Summary
          </button>
          <button type="button" className={`sat-step-btn ${screen === 'findings' ? 'is-active' : ''}`} onClick={() => setScreen('findings')} disabled={!activeReport}>
            <span className="sat-step-num">5</span>Findings
          </button>
          <button type="button" className={`sat-step-btn ${screen === 'export' ? 'is-active' : ''}`} onClick={() => setScreen('export')} disabled={!activeReport}>
            <span className="sat-step-num">6</span>Export
          </button>
          <Link className="sat-step-btn" to="/audits">
            <span className="sat-step-num">7</span>History
          </Link>
          <Link className="sat-step-btn" to="/reports">
            <span className="sat-step-num">8</span>Reports
          </Link>
        </nav>

        {/* Screen 1: Capability Directory (8 unique cards) */}
        {screen === 'directory' && (
          <>
            <section className="sat-card" aria-label="Runtime status">
              <dl className="sat-meta-grid" style={{ margin: 0 }}>
                <div className="sat-meta-item">
                  <dt>API Health</dt>
                  <dd>{loading ? 'Checking…' : server.health ? `${server.health.status} · v${server.health.version}` : 'Unavailable'}</dd>
                </div>
                <div className="sat-meta-item">
                  <dt>Input Mode</dt>
                  <dd>{loading ? 'Checking…' : hosted ? 'Text / JSON only' : server.config ? server.config.uploadMode : 'Unavailable'}</dd>
                </div>
                <div className="sat-meta-item">
                  <dt>Native Registry</dt>
                  <dd>{capsLoaded ? `${enabledCount} enabled (owner-only)` : 'Owner authorization required'}</dd>
                </div>
                <div className="sat-meta-item">
                  <dt>Docker Worker</dt>
                  <dd>
                    {workerStatus
                      ? (workerStatus.online && workerStatus.dockerReady ? 'Online · Docker Ready' : workerStatus.online ? 'Online · Docker Unavailable' : 'Offline')
                      : !loading && !caps
                      ? 'Owner authorization required'
                      : 'Checking…'}
                  </dd>
                </div>
              </dl>
            </section>

            <div className="sat-tool-grid" aria-label="Security tool catalog">
              {TOOLS.map((tool) => {
                const Icon = tool.icon;
                const workerReady = Boolean(
                  tool.workerId && workerStatus?.online && workerStatus?.dockerReady && workerStatus.scanners.includes(tool.workerId)
                );
                const resolved = workerReady
                  ? {
                      kind: 'available' as const,
                      label: tool.workerId === 'trivy' ? 'Available · Docker IaC' : 'Available · Docker',
                      selectable: true,
                    }
                  : resolveToolStatus({
                      name: tool.name,
                      capId: tool.capId,
                      importFormat: tool.importFormat,
                      caps,
                      capsLoaded,
                      hosted,
                    });
                const badgeClass =
                  resolved.kind === 'available' ? 'sat-badge sat-badge-ok' :
                  resolved.kind === 'import_only' ? 'sat-badge sat-badge-info' :
                  resolved.kind === 'qualification_pending' ? 'sat-badge sat-badge-warn' :
                  'sat-badge sat-badge-off';
                return (
                  <article
                    key={tool.id}
                    className={`sat-tool-card ${resolved.selectable ? 'is-selectable' : 'is-blocked'}`}
                    onClick={resolved.selectable ? () => openTool(tool) : undefined}
                  >
                    <div className="sat-tool-top">
                      <span className="sat-tool-icon" aria-hidden="true"><Icon size={18} /></span>
                      <span className={badgeClass}>{resolved.label}</span>
                    </div>
                    <h3>{tool.name}</h3>
                    <p className="sat-tool-cat">{tool.category}</p>
                    {resolved.selectable && (
                      <button
                        type="button"
                        className="sat-btn-primary"
                        onClick={(e) => { e.stopPropagation(); openTool(tool); }}
                      >
                        Open Tool
                      </button>
                    )}
                  </article>
                );
              })}
            </div>
            {!hosted && <ReviewAvailability />}
          </>
        )}

        {/* Screen 2: Dedicated Execution Workspace */}
        {screen === 'workspace' && caps && (
          mode === 'worker' ? (
            <WorkerJobsPanel
              selectedScanner={workerScanner}
              onScannerChange={setWorkerScanner}
              onStatusUpdate={setWorkerStatus}
            />
          ) : (
            <OperationalToolsPanel
              caps={caps}
              tab={selectedTab}
              onSelectTab={setSelectedTab}
              reportFormat={reportFormat}
              onReportFormatChange={setReportFormat}
              onRunningChange={handleRunningChange}
              onReportReady={handleReportReady}
            />
          )
        )}

        {/* Hidden worker status poller while on directory so badges stay live without duplicate panels */}
        {screen === 'directory' && caps && (
          <div style={{ display: 'none' }} aria-hidden="true">
            <WorkerJobsPanel
              selectedScanner={workerScanner}
              onScannerChange={setWorkerScanner}
              onStatusUpdate={setWorkerStatus}
            />
          </div>
        )}

        {/* Screen 3: Scan Execution Progress */}
        {screen === 'progress' && (
          <section className="sat-progress-box" aria-live="polite">
            <h2 style={{ margin: 0, color: '#0b1f3a' }}>Executing {runningLabel || 'Security Assessment'}</h2>
            <p className="sat-sub">Analyzing input under strict server-side authorization, size limits, and secret redaction.</p>
            <div className="sat-progress-bar" aria-hidden="true"><div className="sat-progress-fill" /></div>
            <p className="sat-note">Results will open automatically once complete.</p>
          </section>
        )}

        {/* Screen 4: Completed Results Summary */}
        {screen === 'summary' && activeReport && (
          <section className="sat-card" aria-label="Completed results summary">
            <div className="sat-card-head">
              <div>
                <h2><CheckCircle2 size={18} style={{ verticalAlign: 'middle', marginRight: '0.35rem', color: '#065f46' }} />{friendlyToolLabel(activeReport.capability)} — Summary</h2>
                <p className="sat-sub">
                  {activeReport.originLabel} {activeReport.unverified ? '· Unverified External Report' : ''}
                </p>
              </div>
              <div className="sat-btn-row">
                <button type="button" className="sat-btn-primary" onClick={() => setScreen('findings')}>View Findings ({activeReport.findings.length})</button>
                <button type="button" className="sat-btn-secondary" onClick={() => setScreen('export')}>Export Report</button>
              </div>
            </div>

            <div className="sat-kpi-grid">
              <div className="sat-kpi"><span>Total</span><strong>{activeReport.summary.total}</strong></div>
              <div className="sat-kpi"><span>Critical</span><strong>{activeReport.summary.critical}</strong></div>
              <div className="sat-kpi"><span>High</span><strong>{activeReport.summary.high}</strong></div>
              <div className="sat-kpi"><span>Medium</span><strong>{activeReport.summary.medium}</strong></div>
              <div className="sat-kpi"><span>Low / Info</span><strong>{activeReport.summary.low + activeReport.summary.info}</strong></div>
            </div>

            <dl className="sat-meta-grid">
              <div className="sat-meta-item"><dt>Target / Scope</dt><dd>{activeTargetLabel || friendlyToolLabel(activeReport.capability)}</dd></div>
              <div className="sat-meta-item"><dt>Generated At</dt><dd>{new Date(activeReport.generatedAt).toLocaleString()}</dd></div>
              <div className="sat-meta-item"><dt>Input Size</dt><dd>{activeReport.inputBytes} bytes</dd></div>
              <div className="sat-meta-item"><dt>Integrity SHA-256</dt><dd><code>{activeReport.integritySha256.slice(0, 16)}…</code></dd></div>
            </dl>

            {activeReport.target && (
              <div style={{ marginTop: '0.9rem' }}>
                <h3 style={{ margin: '0 0 0.5rem', color: '#0b1f3a', fontSize: '0.96rem' }}>HTTP/TLS Runtime Observations</h3>
                <dl className="sat-meta-grid">
                  <div className="sat-meta-item"><dt>Origin</dt><dd>{activeReport.target.origin ?? '—'}</dd></div>
                  <div className="sat-meta-item"><dt>HTTP Status</dt><dd>{activeReport.target.statusCode ?? '—'}</dd></div>
                  <div className="sat-meta-item"><dt>Duration</dt><dd>{typeof activeReport.target.durationMs === 'number' ? `${activeReport.target.durationMs} ms` : '—'}</dd></div>
                  <div className="sat-meta-item"><dt>TLS Protocol</dt><dd>{activeReport.target.tls?.protocol ?? 'Unavailable'}</dd></div>
                  <div className="sat-meta-item"><dt>Cert Issuer</dt><dd>{activeReport.target.tls?.issuerCN ?? 'Unavailable'}</dd></div>
                  <div className="sat-meta-item"><dt>Cert Valid</dt><dd>{activeReport.target.tls ? (activeReport.target.tls.authorized ? `Yes (${activeReport.target.tls.daysRemaining ?? '?'}d left)` : 'No') : 'Unavailable'}</dd></div>
                </dl>
                {activeReport.target.observedHeaders && (
                  <div className="sat-table-wrap" style={{ marginTop: '0.5rem' }}>
                    <table className="sat-table">
                      <thead><tr><th>Security Header</th><th>Observed Value</th></tr></thead>
                      <tbody>
                        {Object.entries(activeReport.target.observedHeaders).map(([k, v]) => (
                          <tr key={k}><td><code>{k}</code></td><td>{v ?? 'Not present'}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                {activeReport.target.limitations?.length ? (
                  <p className="sat-note"><strong>Limitations:</strong> {activeReport.target.limitations.join(' ')}</p>
                ) : null}
              </div>
            )}
          </section>
        )}

        {/* Screen 5: Detailed Findings & Remediation */}
        {screen === 'findings' && activeReport && (
          <section className="sat-card" aria-label="Detailed findings and remediation">
            <div className="sat-card-head">
              <div>
                <h2>Detailed Findings ({activeReport.findings.length})</h2>
                <p className="sat-sub">{friendlyToolLabel(activeReport.capability)} · {activeReport.originLabel}</p>
              </div>
              <div className="sat-btn-row">
                <button type="button" className="sat-btn-secondary" onClick={() => setScreen('summary')}>Back to Summary</button>
                <button type="button" className="sat-btn-primary" onClick={() => setScreen('export')}>Export Report</button>
              </div>
            </div>
            {activeReport.findings.length === 0 ? (
              <p className="sat-note">
                {activeReport.unverified
                  ? 'No findings were present in the imported external report. Zero findings does not establish that no vulnerabilities exist.'
                  : 'No findings reported within the evaluated scope of this scan.'}
              </p>
            ) : (
              <div className="sat-finding-list">
                {activeReport.findings.map((f) => (
                  <article key={`${f.ruleId}-${f.index}`} className={`sat-finding-card sev-${f.severity}`}>
                    <div className="sat-finding-head">
                      <span className={`sat-badge sat-sev-${f.severity}`}>{f.severity.toUpperCase()}</span>
                      <code>{f.ruleId}</code>
                      <strong>{f.title}</strong>
                      {f.unverified && <span className="sat-badge sat-badge-info">Unverified Import</span>}
                    </div>
                    <div className="sat-finding-body">
                      {f.location && <p><strong>Location:</strong> {f.location}</p>}
                      {f.evidence && <p><strong>Evidence:</strong> {f.evidence}</p>}
                      {f.impact && <p><strong>Impact:</strong> {f.impact}</p>}
                      {f.remediation && <p><strong>Remediation:</strong> {f.remediation}</p>}
                      {f.codeExample && <pre className="sat-code">{f.codeExample}</pre>}
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Screen 6: Report Export & Download */}
        {screen === 'export' && activeReport && (
          <section className="sat-card" aria-label="Report export and download">
            <div className="sat-card-head">
              <div>
                <h2>Export &amp; Download Report</h2>
                <p className="sat-sub">
                  Exports strictly this {friendlyToolLabel(activeReport.capability)} report ({activeReport.summary.total} finding{activeReport.summary.total === 1 ? '' : 's'}).
                </p>
              </div>
              <button type="button" className="sat-btn-secondary" onClick={() => setScreen('workspace')}>Run Another Scan</button>
            </div>

            {snapshotNotice && <p className="sat-badge sat-badge-ok" style={{ marginBottom: '0.75rem' }}>{snapshotNotice}</p>}

            <div className="sat-export-grid">
              <div className="sat-export-card">
                <strong>PDF Assessment Report</strong>
                <p className="sat-note">Formatted executive summary, severity chart, detailed findings, remediation, and canonical SHA-256.</p>
                <button
                  type="button"
                  className="sat-btn-primary"
                  onClick={() => downloadPdfReport(`sentinelaudit-${activeReport.capability}.pdf`, activeReport, { targetName: activeTargetLabel || friendlyToolLabel(activeReport.capability) })}
                >
                  <Download size={14} /> Download PDF
                </button>
              </div>
              <div className="sat-export-card">
                <strong>Structured JSON</strong>
                <p className="sat-note">Machine-readable normalized findings, target metadata, and integrity hash.</p>
                <button
                  type="button"
                  className="sat-btn-secondary"
                  onClick={() => downloadText(`sentinelaudit-${activeReport.capability}.json`, JSON.stringify(activeReport, null, 2), 'application/json')}
                >
                  <Download size={14} /> Export JSON
                </button>
              </div>
              <div className="sat-export-card">
                <strong>Markdown Summary</strong>
                <p className="sat-note">Clean documentation-ready report for pull requests or audit tickets.</p>
                <button
                  type="button"
                  className="sat-btn-secondary"
                  onClick={() => downloadText(`sentinelaudit-${activeReport.capability}.md`, formatReportMarkdown(activeReport), 'text/markdown')}
                >
                  <Download size={14} /> Export Markdown
                </button>
              </div>
              <div className="sat-export-card">
                <strong>Save to Reports Archive</strong>
                <p className="sat-note">Create an immutable snapshot in Reports to revisit or combine with other scans.</p>
                <button type="button" className="sat-btn-secondary" onClick={handleSaveSnapshot}>
                  <Save size={14} /> Save Snapshot
                </button>
              </div>
            </div>
          </section>
        )}
      </section>
    </div>
  );
}
