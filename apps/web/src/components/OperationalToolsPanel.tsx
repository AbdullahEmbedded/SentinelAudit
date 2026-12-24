// OperationalToolsPanel.tsx — Real owner-only Option C Security Tools workbench.
// Synchronized with SecurityTools cards via lifted `caps`, `selectedTab`, and `onSelectTab`.
// Clears stale findings/errors on tab change or new submit and guards async responses with requestSeq.
import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  formatReportMarkdown,
  importExternalReportApi,
  OperationalApiError,
  runPassiveHttpTlsApi,
  runStaticAnalysisApi,
  type CapabilityMap,
  type UnifiedReport,
} from '../services/operational-api';
import { validateFileForTab, type OperationalTabId } from '../services/tool-status';
import { downloadPdfReport } from '../services/pdf-report';

export const TAB_META: Record<OperationalTabId, { label: string; capId: string; maxBytes: number; accept: string; placeholder: string }> = {
  static_dockerfile: {
    label: 'Dockerfile Security',
    capId: 'static_dockerfile',
    maxBytes: 256 * 1024,
    accept: '.dockerfile,.txt',
    placeholder: 'FROM node:22-alpine\nUSER node\nCMD ["node","server.js"]',
  },
  static_deps: {
    label: 'Dependency Manifests',
    capId: 'static_deps',
    maxBytes: 64 * 1024,
    accept: '.json',
    placeholder: '{"name":"app","dependencies":{}}',
  },
  static_openapi: {
    label: 'OpenAPI JSON',
    capId: 'static_openapi',
    maxBytes: 128 * 1024,
    accept: '.json',
    placeholder: '{"openapi":"3.0.3","info":{"title":"API","version":"1.0"},"paths":{}}',
  },
  static_config: {
    label: 'Application Config',
    capId: 'static_config',
    maxBytes: 64 * 1024,
    accept: '.json',
    placeholder: '{"DEBUG":true,"SESSION_COOKIE_SECURE":false}',
  },
  import_reports: {
    label: 'Import Report',
    capId: 'import_reports',
    maxBytes: 128 * 1024,
    accept: '.json,.sarif',
    placeholder: '{"version":"2.1.0","runs":[]}',
  },
  live_http_tls: {
    label: 'Passive HTTP/TLS',
    capId: 'live_http_tls',
    maxBytes: 512,
    accept: '',
    placeholder: 'https://sentinelaudit.pages.dev',
  },
};

function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

type Props = {
  caps: CapabilityMap;
  tab: OperationalTabId;
  onSelectTab: (next: OperationalTabId) => void;
  reportFormat: 'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx';
  onReportFormatChange: (fmt: 'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx') => void;
  panelRef?: React.RefObject<HTMLElement | null>;
};

export function OperationalToolsPanel({
  caps,
  tab,
  onSelectTab,
  reportFormat,
  onReportFormatChange,
  panelRef,
}: Props) {
  const [inputText, setInputText] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [depsFormat, setDepsFormat] = useState<'npm' | 'composer'>('npm');
  const [configProfile, setConfigProfile] = useState<'django' | 'spring'>('django');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeReport, setActiveReport] = useState<UnifiedReport | null>(null);
  const [history, setHistory] = useState<UnifiedReport[]>([]);
  const requestSeq = useRef(0);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const lastTabRef = useRef<OperationalTabId>(tab);

  // Reset stale findings/inputs cleanly whenever the active tab changes (even from card click)
  useEffect(() => {
    if (lastTabRef.current !== tab) {
      lastTabRef.current = tab;
      requestSeq.current += 1;
      setActiveReport(null);
      setError(null);
      setInputText('');
      setRunning(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  }, [tab]);

  const meta = TAB_META[tab];
  const isTabEnabled = caps[meta.capId]?.enabled === true;

  function switchTab(next: OperationalTabId) {
    requestSeq.current += 1;
    setActiveReport(null);
    setError(null);
    setInputText('');
    setRunning(false);
    if (fileInputRef.current) fileInputRef.current.value = '';
    onSelectTab(next);
  }

  async function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    setError(null);
    setActiveReport(null);
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > meta.maxBytes) {
      setError(`File exceeds ${meta.maxBytes} byte limit (${file.size} bytes).`);
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      const validationError = validateFileForTab(tab, file.name, text);
      if (validationError) {
        setError(validationError);
        e.target.value = '';
        return;
      }
      setInputText(text);
    } catch {
      setError('Could not read selected file as UTF-8 text.');
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const submittedTab = tab;
    const reqId = ++requestSeq.current;
    setError(null);
    setActiveReport(null); // Always clear previous findings before running a new analysis

    if (!isTabEnabled) {
      setError(`Capability "${meta.capId}" is disabled by server policy.`);
      return;
    }
    if (submittedTab === 'static_dockerfile' && inputText.trimStart().startsWith('{')) {
      setError('Input looks like JSON, not a Dockerfile. Switch to Dependency Manifests, OpenAPI JSON, Application Config, or Import Report.');
      return;
    }

    setRunning(true);
    try {
      let res;
      if (submittedTab === 'live_http_tls') {
        res = await runPassiveHttpTlsApi(targetUrl.trim());
      } else if (submittedTab === 'import_reports') {
        res = await importExternalReportApi({ format: reportFormat, text: inputText });
      } else {
        res = await runStaticAnalysisApi({
          capability: submittedTab,
          text: inputText,
          ...(submittedTab === 'static_deps' ? { format: depsFormat } : {}),
          ...(submittedTab === 'static_config' ? { profile: configProfile } : {}),
        });
      }
      // Guard against stale async responses after tab switch or newer request
      if (reqId !== requestSeq.current) return;
      setActiveReport(res.report);
      setHistory((prev) => [res.report, ...prev].slice(0, 20));
    } catch (err) {
      if (reqId !== requestSeq.current) return;
      if (err instanceof OperationalApiError) {
        setError(`${err.status}: ${err.message}`);
      } else {
        setError('Analysis request failed.');
      }
    } finally {
      if (reqId === requestSeq.current) setRunning(false);
    }
  }

  return (
    <section ref={panelRef as React.RefObject<HTMLElement>} className="flow-card" aria-label="Operational Analyzers (Owner)">
      <div className="flow-top">
        <h2>Operational Analyzers (Owner) — {meta.label}</h2>
        <strong>{isTabEnabled ? 'Available' : 'Disabled by policy'}</strong>
      </div>
      <p className="flow-note">
        Do not paste real credentials, private keys, or production secrets. Findings are strictly tagged by provenance:
        Native Static Analysis, Passive HTTP/TLS Observation, or Unverified External Report Import.
      </p>

      <div role="tablist" aria-label="Operational tool selector" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '1rem' }}>
        {(Object.keys(TAB_META) as OperationalTabId[]).map((id) => {
          const enabled = caps[TAB_META[id].capId]?.enabled === true;
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => switchTab(id)}
            >
              {TAB_META[id].label} {enabled ? '•' : '(Off)'}
            </button>
          );
        })}
      </div>

      <form onSubmit={handleSubmit}>
        {tab === 'static_deps' && (
          <label>
            Manifest Format{' '}
            <select value={depsFormat} onChange={(e) => setDepsFormat(e.target.value as 'npm' | 'composer')}>
              <option value="npm">npm (package.json)</option>
              <option value="composer">Composer (composer.json)</option>
            </select>
          </label>
        )}
        {tab === 'static_config' && (
          <label>
            Configuration Profile{' '}
            <select value={configProfile} onChange={(e) => setConfigProfile(e.target.value as 'django' | 'spring')}>
              <option value="django">Django JSON</option>
              <option value="spring">Spring Boot JSON</option>
            </select>
          </label>
        )}
        {tab === 'import_reports' && (
          <label>
            Report Format (Unverified){' '}
            <select value={reportFormat} onChange={(e) => onReportFormatChange(e.target.value as typeof reportFormat)}>
              <option value="sarif">SARIF</option>
              <option value="trivy">Trivy JSON</option>
              <option value="opengrep">Opengrep JSON</option>
              <option value="zap">OWASP ZAP JSON</option>
              <option value="gitleaks">Gitleaks JSON</option>
              <option value="cyclonedx">CycloneDX JSON</option>
            </select>
          </label>
        )}

        {tab === 'live_http_tls' ? (
          <label style={{ display: 'block', marginTop: '0.75rem' }}>
            Allowlisted HTTPS Target URL
            <input
              type="url"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder={meta.placeholder}
              maxLength={512}
              style={{ width: '100%', marginTop: '0.25rem' }}
            />
          </label>
        ) : (
          <div style={{ marginTop: '0.75rem' }}>
            <label style={{ display: 'block', marginBottom: '0.5rem' }}>
              Load local text file for <strong>{meta.label}</strong> (max {Math.round(meta.maxBytes / 1024)} KiB, no archives):{' '}
              <input ref={fileInputRef} type="file" accept={meta.accept} onChange={handleFileSelect} />
            </label>
            <textarea
              rows={8}
              value={inputText}
              onChange={(e) => { setInputText(e.target.value); setActiveReport(null); setError(null); }}
              placeholder={meta.placeholder}
              style={{ width: '100%', fontFamily: 'monospace' }}
            />
          </div>
        )}

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginTop: '0.75rem' }}>
          <button type="submit" disabled={running || !isTabEnabled}>
            {running ? 'Running…' : tab === 'import_reports' ? 'Import Report' : `Run ${meta.label}`}
          </button>
          {activeReport && (
            <>
              <button
                type="button"
                onClick={() => downloadPdfReport(`sentinelaudit-${activeReport.capability}.pdf`, activeReport, { targetName: meta.label })}
              >
                Download PDF
              </button>
              <button
                type="button"
                onClick={() => triggerDownload(`sentinelaudit-${activeReport.capability}.json`, JSON.stringify(activeReport, null, 2), 'application/json')}
              >
                Export JSON
              </button>
              <button
                type="button"
                onClick={() => triggerDownload(`sentinelaudit-${activeReport.capability}.md`, formatReportMarkdown(activeReport), 'text/markdown')}
              >
                Export Markdown
              </button>
              <button type="button" onClick={() => { setActiveReport(null); setError(null); }}>
                Clear Results
              </button>
            </>
          )}
        </div>
      </form>

      {error && <p role="alert" className="flow-note">{error}</p>}

      {activeReport && (
        <div style={{ marginTop: '1rem' }}>
          <h3>
            {activeReport.capability} · {activeReport.originLabel}{' '}
            {activeReport.unverified && <span>[Unverified Import]</span>}
          </h3>
          <dl className="flow-meta">
            <div><dt>Total</dt><dd>{activeReport.summary.total}</dd></div>
            <div><dt>Critical / High</dt><dd>{activeReport.summary.critical} / {activeReport.summary.high}</dd></div>
            <div><dt>Medium / Low / Info</dt><dd>{activeReport.summary.medium} / {activeReport.summary.low} / {activeReport.summary.info}</dd></div>
            <div><dt>Integrity SHA-256</dt><dd>{activeReport.integritySha256.slice(0, 16)}…</dd></div>
          </dl>
          {activeReport.findings.length === 0 ? (
            <p className="flow-note">No findings reported for this analysis.</p>
          ) : (
            <ul>
              {activeReport.findings.map((f) => (
                <li key={`${f.ruleId}-${f.index}`} style={{ marginBottom: '0.5rem' }}>
                  <strong>[{f.severity.toUpperCase()}] {f.ruleId}</strong> — {f.title}
                  {f.evidence && <div>Evidence: {f.evidence}</div>}
                  {f.remediation && <div>Remediation: {f.remediation}</div>}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {history.length > 0 && (
        <div style={{ marginTop: '1rem' }}>
          <h3>Session Analysis History ({history.length})</h3>
          <ul>
            {history.map((h) => (
              <li key={h.integritySha256 + h.generatedAt}>
                <button type="button" onClick={() => setActiveReport(h)}>
                  {h.capability} · {h.originLabel} · {h.summary.total} findings · {h.generatedAt}
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
