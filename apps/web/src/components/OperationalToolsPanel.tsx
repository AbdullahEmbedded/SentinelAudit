// OperationalToolsPanel.tsx — Real owner-only Option C Security Tools workbench.
// Connects directly to /api/capabilities, /api/static/analyze, /api/reports/import, and /api/passive-check.
// Reuses existing SentinelAudit `flow-*` CSS classes and renders all untrusted text strictly as React text nodes.
import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  fetchCapabilities,
  formatReportMarkdown,
  importExternalReportApi,
  OperationalApiError,
  runPassiveHttpTlsApi,
  runStaticAnalysisApi,
  type CapabilityMap,
  type UnifiedReport,
} from '../services/operational-api';

type ToolTab =
  | 'static_dockerfile'
  | 'static_deps'
  | 'static_openapi'
  | 'static_config'
  | 'import_reports'
  | 'live_http_tls';

const TAB_META: Record<ToolTab, { label: string; capId: string; maxBytes: number; accept: string; placeholder: string }> = {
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

const BLOCKED_ARCHIVE_RE = /\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar|jar|war|exe|dll|so|dylib|bin|pdf|docx?|xlsx?)$/i;

function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function OperationalToolsPanel() {
  const [caps, setCaps] = useState<CapabilityMap | null>(null);
  const [capsDenied, setCapsDenied] = useState(false);
  const [tab, setTab] = useState<ToolTab>('static_dockerfile');
  const [inputText, setInputText] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [depsFormat, setDepsFormat] = useState<'npm' | 'composer'>('npm');
  const [configProfile, setConfigProfile] = useState<'django' | 'spring'>('django');
  const [reportFormat, setReportFormat] = useState<'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx'>('sarif');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeReport, setActiveReport] = useState<UnifiedReport | null>(null);
  const [history, setHistory] = useState<UnifiedReport[]>([]);

  useEffect(() => {
    let alive = true;
    fetchCapabilities()
      .then((data) => { if (alive) setCaps(data); })
      .catch(() => { if (alive) setCapsDenied(true); });
    return () => { alive = false; };
  }, []);

  // Hide operational panel entirely for non-owners or unauthenticated viewers
  if (capsDenied) return null;
  if (!caps) return null;

  const meta = TAB_META[tab];
  const isTabEnabled = caps[meta.capId]?.enabled === true;

  async function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    setError(null);
    const file = e.target.files?.[0];
    if (!file) return;
    if (BLOCKED_ARCHIVE_RE.test(file.name)) {
      setError('Archive, binary, and executable uploads are prohibited.');
      e.target.value = '';
      return;
    }
    if (file.size > meta.maxBytes) {
      setError(`File exceeds ${meta.maxBytes} byte limit (${file.size} bytes).`);
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      if (text.includes('\0')) {
        setError('File contains prohibited null bytes.');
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
    setError(null);
    if (!isTabEnabled) {
      setError(`Capability "${meta.capId}" is disabled by server policy.`);
      return;
    }
    setRunning(true);
    try {
      let res;
      if (tab === 'live_http_tls') {
        res = await runPassiveHttpTlsApi(targetUrl.trim());
      } else if (tab === 'import_reports') {
        res = await importExternalReportApi({ format: reportFormat, text: inputText });
      } else {
        res = await runStaticAnalysisApi({
          capability: tab,
          text: inputText,
          ...(tab === 'static_deps' ? { format: depsFormat } : {}),
          ...(tab === 'static_config' ? { profile: configProfile } : {}),
        });
      }
      setActiveReport(res.report);
      setHistory((prev) => [res.report, ...prev].slice(0, 20));
    } catch (err) {
      if (err instanceof OperationalApiError) {
        setError(`${err.status}: ${err.message}`);
      } else {
        setError('Analysis request failed.');
      }
    } finally {
      setRunning(false);
    }
  }

  return (
    <section className="flow-card" aria-label="Operational Analyzers (Owner)">
      <div className="flow-top">
        <h2>Operational Analyzers (Owner)</h2>
        <strong>{isTabEnabled ? 'Enabled' : 'Disabled by policy'}</strong>
      </div>
      <p className="flow-note">
        Do not paste real credentials, private keys, or production secrets. Findings are strictly tagged by provenance:
        Native Static Analysis, Passive HTTP/TLS Observation, or Unverified External Report Import.
      </p>

      <div role="tablist" aria-label="Operational tool selector" style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '1rem' }}>
        {(Object.keys(TAB_META) as ToolTab[]).map((id) => {
          const enabled = caps[TAB_META[id].capId]?.enabled === true;
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => { setTab(id); setError(null); }}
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
            <select value={reportFormat} onChange={(e) => setReportFormat(e.target.value as typeof reportFormat)}>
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
              Load local text file (max {Math.round(meta.maxBytes / 1024)} KiB, no archives):{' '}
              <input type="file" accept={meta.accept} onChange={handleFileSelect} />
            </label>
            <textarea
              rows={8}
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              placeholder={meta.placeholder}
              style={{ width: '100%', fontFamily: 'monospace' }}
            />
          </div>
        )}

        <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.75rem' }}>
          <button type="submit" disabled={running || !isTabEnabled}>
            {running ? 'Running…' : tab === 'import_reports' ? 'Import Report' : 'Run Analysis'}
          </button>
          {activeReport && (
            <>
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
            </>
          )}
        </div>
      </form>

      {error && <p role="alert" className="flow-note">{error}</p>}

      {activeReport && (
        <div style={{ marginTop: '1rem' }}>
          <h3>
            {activeReport.originLabel}{' '}
            {activeReport.unverified && <span>[Unverified Import]</span>}
          </h3>
          <dl className="flow-meta">
            <div><dt>Total</dt><dd>{activeReport.summary.total}</dd></div>
            <div><dt>Critical / High</dt><dd>{activeReport.summary.critical} / {activeReport.summary.high}</dd></div>
            <div><dt>Medium / Low / Info</dt><dd>{activeReport.summary.medium} / {activeReport.summary.low} / {activeReport.summary.info}</dd></div>
            <div><dt>Integrity SHA-256</dt><dd>{activeReport.integritySha256.slice(0, 16)}…</dd></div>
          </dl>
          {activeReport.findings.length === 0 ? (
            <p className="flow-note">No findings reported.</p>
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
              <li key={h.integritySha256}>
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
