// OperationalToolsPanel.tsx — Dedicated Scanner Execution Workspace (Screen 2) + Findings/Export callbacks.
// Synchronized with SecurityTools cards via lifted `caps`, `tab`, and `onSelectTab`.
// Persists every completed scan into report-store.ts (no 20-record cap). Guards async state with requestSeq.
import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  importExternalReportApi,
  OperationalApiError,
  runPassiveHttpTlsApi,
  runStaticAnalysisApi,
  type CapabilityMap,
  type UnifiedReport,
} from '../services/operational-api';
import { saveScanRecord } from '../services/report-store';
import { validateFileForTab, type OperationalTabId } from '../services/tool-status';
import '../styles/tools-redesign.css';

export const TAB_META: Record<OperationalTabId, { label: string; capId: string; maxBytes: number; accept: string; placeholder: string; hint: string }> = {
  static_dockerfile: {
    label: 'Dockerfile Security',
    capId: 'static_dockerfile',
    maxBytes: 256 * 1024,
    accept: '.dockerfile,.txt',
    placeholder: 'FROM node:22-alpine\nUSER node\nCMD ["node","server.js"]',
    hint: 'Paste Dockerfile instructions or load a text file (max 256 KiB).',
  },
  static_deps: {
    label: 'Dependency Manifests',
    capId: 'static_deps',
    maxBytes: 64 * 1024,
    accept: '.json',
    placeholder: '{"name":"app","dependencies":{"express":"4.19.2"}}',
    hint: 'Evaluates wildcard/mutable versions, remote URLs, and lifecycle hooks (max 64 KiB JSON).',
  },
  static_openapi: {
    label: 'OpenAPI JSON',
    capId: 'static_openapi',
    maxBytes: 128 * 1024,
    accept: '.json',
    placeholder: '{"openapi":"3.0.3","info":{"title":"API","version":"1.0"},"paths":{}}',
    hint: 'Checks server transport schemes and operation authentication declarations (max 128 KiB JSON).',
  },
  static_config: {
    label: 'Application Config',
    capId: 'static_config',
    maxBytes: 64 * 1024,
    accept: '.json',
    placeholder: '{"DEBUG":true,"SESSION_COOKIE_SECURE":false}',
    hint: 'Framework-aware Django or Spring Boot JSON configuration projection (max 64 KiB).',
  },
  import_reports: {
    label: 'Import Report',
    capId: 'import_reports',
    maxBytes: 128 * 1024,
    accept: '.json,.sarif',
    placeholder: '{"version":"2.1.0","runs":[]}',
    hint: 'External reports are tagged unverified and secret-redacted (max 128 KiB).',
  },
  live_http_tls: {
    label: 'Passive HTTP/TLS',
    capId: 'live_http_tls',
    maxBytes: 512,
    accept: '',
    placeholder: 'https://sentinelaudit.pages.dev',
    hint: 'Owner-allowlisted HTTPS HEAD check with pinned DNS and strict TLS validation.',
  },
};

type Props = {
  caps: CapabilityMap;
  tab: OperationalTabId;
  onSelectTab: (next: OperationalTabId) => void;
  reportFormat: 'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx';
  onReportFormatChange: (fmt: 'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx') => void;
  onRunningChange?: (running: boolean, label: string) => void;
  onReportReady?: (report: UnifiedReport, targetLabel: string) => void;
  panelRef?: React.RefObject<HTMLElement | null>;
};

export function OperationalToolsPanel({
  caps,
  tab,
  reportFormat,
  onReportFormatChange,
  onRunningChange,
  onReportReady,
  panelRef,
}: Props) {
  const [inputText, setInputText] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [depsFormat, setDepsFormat] = useState<'npm' | 'composer'>('npm');
  const [configProfile, setConfigProfile] = useState<'django' | 'spring'>('django');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestSeq = useRef(0);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const lastTabRef = useRef<OperationalTabId>(tab);

  useEffect(() => {
    if (lastTabRef.current !== tab) {
      lastTabRef.current = tab;
      requestSeq.current += 1;
      setError(null);
      setInputText('');
      setRunning(false);
      onRunningChange?.(false, TAB_META[tab].label);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  }, [tab, onRunningChange]);

  const meta = TAB_META[tab];
  const isTabEnabled = caps[meta.capId]?.enabled === true;

  async function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    setError(null);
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

    if (!isTabEnabled) {
      setError(`Capability "${meta.capId}" is disabled by server policy.`);
      return;
    }
    if (submittedTab === 'static_dockerfile' && inputText.trimStart().startsWith('{')) {
      setError('Input looks like JSON, not a Dockerfile. Switch to Dependency Manifests, OpenAPI JSON, Application Config, or Import Report.');
      return;
    }

    const detailLabel =
      submittedTab === 'static_deps' ? `${meta.label} (${depsFormat})` :
      submittedTab === 'static_config' ? `${meta.label} (${configProfile})` :
      submittedTab === 'import_reports' ? `${meta.label} (${reportFormat.toUpperCase()})` :
      submittedTab === 'live_http_tls' ? targetUrl.trim() || meta.label :
      meta.label;

    setRunning(true);
    onRunningChange?.(true, detailLabel);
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
      if (reqId !== requestSeq.current) return;
      saveScanRecord({
        label: detailLabel,
        profileOrFormat:
          submittedTab === 'static_deps' ? depsFormat :
          submittedTab === 'static_config' ? configProfile :
          submittedTab === 'import_reports' ? reportFormat : undefined,
        target: submittedTab === 'live_http_tls' ? targetUrl.trim() : undefined,
        report: res.report,
      });
      onReportReady?.(res.report, detailLabel);
    } catch (err) {
      if (reqId !== requestSeq.current) return;
      if (err instanceof OperationalApiError) {
        setError(`${err.status}: ${err.message}`);
      } else {
        setError('Analysis request failed. Check your connection and try again.');
      }
    } finally {
      if (reqId === requestSeq.current) {
        setRunning(false);
        onRunningChange?.(false, detailLabel);
      }
    }
  }

  return (
    <section ref={panelRef as React.RefObject<HTMLElement>} className="sat-card" aria-label="Scanner execution workspace">
      <div className="sat-card-head">
        <div>
          <h2>{meta.label} Workspace</h2>
          <p className="sat-sub">{meta.hint}</p>
        </div>
        <span className={isTabEnabled ? 'sat-badge sat-badge-ok' : 'sat-badge sat-badge-off'}>
          {isTabEnabled ? 'Available' : 'Disabled by policy'}
        </span>
      </div>

      <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        <div className="sat-filters">
          {tab === 'static_deps' && (
            <label>
              Manifest Format
              <select value={depsFormat} onChange={(e) => setDepsFormat(e.target.value as 'npm' | 'composer')}>
                <option value="npm">npm (package.json)</option>
                <option value="composer">Composer (composer.json)</option>
              </select>
            </label>
          )}
          {tab === 'static_config' && (
            <label>
              Configuration Profile
              <select value={configProfile} onChange={(e) => setConfigProfile(e.target.value as 'django' | 'spring')}>
                <option value="django">Django JSON</option>
                <option value="spring">Spring Boot JSON</option>
              </select>
            </label>
          )}
          {tab === 'import_reports' && (
            <label>
              Report Format (Unverified)
              <select value={reportFormat} onChange={(e) => onReportFormatChange(e.target.value as typeof reportFormat)}>
                <option value="sarif">SARIF 2.1.0</option>
                <option value="trivy">Trivy JSON</option>
                <option value="opengrep">Opengrep JSON</option>
                <option value="zap">OWASP ZAP JSON</option>
                <option value="gitleaks">Gitleaks JSON</option>
                <option value="cyclonedx">CycloneDX JSON</option>
              </select>
            </label>
          )}
        </div>

        {tab === 'live_http_tls' ? (
          <label style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem', fontSize: '0.82rem', fontWeight: 600 }}>
            Allowlisted HTTPS Target URL
            <input
              className="sat-input"
              type="url"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder={meta.placeholder}
              maxLength={512}
              required
            />
          </label>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <label style={{ fontSize: '0.82rem', fontWeight: 600, color: '#334155' }}>
              Load local file (max {Math.round(meta.maxBytes / 1024)} KiB, no archives):{' '}
              <input ref={fileInputRef} type="file" accept={meta.accept} onChange={handleFileSelect} />
            </label>
            <textarea
              className="sat-textarea"
              rows={9}
              value={inputText}
              onChange={(e) => { setInputText(e.target.value); setError(null); }}
              placeholder={meta.placeholder}
              required
            />
          </div>
        )}

        <p className="sat-note">
          Do not paste real credentials, private keys, or production secrets. Findings are strictly tagged by provenance.
        </p>

        {error && <p role="alert" className="sat-alert">{error}</p>}

        <div className="sat-btn-row">
          <button type="submit" className="sat-btn-primary" disabled={running || !isTabEnabled}>
            {running ? 'Running…' : tab === 'import_reports' ? 'Import Report' : `Run ${meta.label}`}
          </button>
        </div>
      </form>
    </section>
  );
}
