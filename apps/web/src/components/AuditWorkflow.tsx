import { createPortal } from 'react-dom';
import type { AuditScan } from '@sentinelaudit/contracts';
import type { Assessment } from '../services/findings';
import { useState, type ChangeEvent, type ReactNode } from 'react';
import { Boxes, Download, FileCode2, FolderTree, Layers, RotateCw } from 'lucide-react';
import type { Audit, ProjectInspection, SavedReportMetadata } from '../services/api';
import { useCanAudit } from './AuditAccess';
import { presentScan, validateScan, type ScanView } from '../services/scanPresentation';
import { ShieldCheck } from 'lucide-react';
import type { NormalizedFinding as ApiFinding } from '../services/api';
type NormalizedFinding = ApiFinding & { uncertain?: boolean };

// Fresh private exports only. Discard the remainder of a credential-bearing line,
// including quoted or whitespace-separated values. Keep unrelated guidance.
function privateText(value: string): string {
  return value
    .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*/gi, '[REDACTED_SECRET]')
    .replace(/(?:["']?(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key)["']?\s*[:=]|(?:basic|bearer)\s+)[^\r\n]*/gi, '[REDACTED_SECRET]')
    .replace(/\b(?:gh[pousr]_[\w-]{12,}|github_pat_[\w-]+|AKIA[A-Z0-9]{16}|sk-[\w-]{12,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)\b/g, '[REDACTED_SECRET]')
    .replace(/\b[a-z][\w+.-]*:\/\/[^\s/]*@[^\s]*/gi, '[REDACTED_URL]')
    .replace(/(?:\b[a-z]:[\\/]|\\\\|(?:^|[\s("'=])\/(?!\/))[^\r\n]*/gi, ' [PRIVATE_PATH]');
}



export function technicalText(value?: string | null) {
  if (typeof value !== 'string' || !value.trim()) return 'Unavailable';
  if (/(?:[a-z]:[\\/]|\\\\|(?:^|[\s:("'=])\/|\.\.[\\/]|:\/\/|(?:password|secret|token|api[_-]?key)\s*[:=])/i.test(value)) {
    return 'Withheld';
  }
  return privateText(value);
}

export function Overview({ eyebrow, title, status, children, page = false }: {
  eyebrow: string; title: string; status: string; children: ReactNode; page?: boolean;
}) {
  return <header className="flow-banner">
    <div><small>{eyebrow}</small>{page ? <h1>{title}</h1> : <h2>{title}</h2>}<p>{children}</p></div>
    <strong role="status">{status}</strong>
  </header>;
}

function list(value: unknown, separator = ' · ') {
  if (!Array.isArray(value)) return 'Unavailable';
  return value.length ? value.map(technicalText).join(separator) : 'None reported';
}

function count(n: number) {
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

function confidence(value: string) {
  return ['high', 'medium', 'low'].includes(value) ? value : 'Unknown';
}

function size(bytes: number | null) {
  return bytes == null || count(bytes) == null ? 'Unavailable' : (bytes / 1048576).toFixed(2) + ' MB';
}

function snapshotSize(bytes: number | null) {
  if (bytes == null || count(bytes) == null) return 'Unavailable';
  if (bytes < 1024) return `${bytes} B`;
  const mb = bytes / 1048576;
  return mb >= 1 ? `${mb.toFixed(2)} MB` : `${(bytes / 1024).toFixed(1)} KB`;
}

const categories = {
  language: 'Programming Languages', frontend_framework: 'Frontend Frameworks & UI',
  backend_framework: 'Backend Frameworks & Services', database: 'Databases & ORM',
  cms: 'Content Management Systems (CMS)', deployment: 'Build, Containers & Deployment',
  build_tool: 'Build Tools', api_spec: 'API Specifications',
};

export function InspectionPanel({ audit, data, unavailable, busy, retry }: {
  audit: Audit; data: ProjectInspection | null; unavailable: boolean; busy: boolean; retry: () => void;
}) {
  const urlOnly = audit.input_mode === 'url_only';
  const canAudit = useCanAudit();
  const components = Array.isArray(data?.detected_components) ? data.detected_components : null;
  const technologies = Array.isArray(data?.detected_technologies) ? data.detected_technologies : null;
  const roots = data && count(data.project_root_count);
  const state = data?.inspection_status;
  const label = urlOnly || unavailable ? 'Unavailable' : state === 'pending' ? 'Waiting for Inspection' :
    state === 'inspecting' ? 'Inspecting archive' : state === 'failed' ? 'Inspection failed' :
    state === 'completed' ? 'Inspection completed' : 'No inspection record';
  const completed = !urlOnly && !unavailable && state === 'completed';
  return <section className="flow-section" id="inspection">
    <Overview eyebrow="Application intelligence" title="Technology inspection" status={label}>
      {audit.project_name} · Technology detection describes project structure, not vulnerability coverage.
    </Overview>
    {urlOnly ? <p className="flow-note">Source-Code Inspection Unavailable. No archive was submitted. Dynamic assessment is planned.</p> :
      unavailable ? <p className="flow-note warning">Inspection data unavailable. Reload to check again.</p> :
      !data ? <p className="flow-note">No inspection record is available for this archive.</p> :
      state === 'failed' ? <div className="flow-note failure">
        <p>Archive inspection failed. {typeof data.error_code === 'string' && /^[A-Z][A-Z0-9_]{1,48}$/.test(data.error_code) && <code>{data.error_code}</code>}</p>
        {canAudit ? <button disabled={busy} onClick={retry}><RotateCw size={16} />{busy ? 'Retrying…' : 'Retry Inspection'}</button> : <p>Read-only access. An auditor or administrator can retry inspection.</p>}
      </div> :
      !completed ? <p className="flow-note">Waiting for archive results. Detection results are not yet available.</p> :
      <>
        <dl className="flow-stats">
          <div><dt>Archive size</dt><dd>{size(audit.uploaded_file_size)}</dd></div>
          <div><dt>Extracted size</dt><dd>{size(data.total_extracted_bytes)}</dd></div>
          <div><dt>Structure</dt><dd>{count(data.total_files) ?? '—'} files</dd>{count(data.total_directories) ?? '—'} directories</div>
          <div><dt>Project roots</dt><dd>{roots ?? '—'}</dd>
            {roots != null && roots > 1 ? 'Multi-module / Monorepo' : roots === 1 ? 'Single application' : ''}</div>
        </dl>
        {Array.isArray(data.skipped_entries) && !!data.skipped_entries.length && <p className="flow-note warning">{data.skipped_entries.length} archive entries skipped. Inspection scope is limited.</p>}
        <div className="flow-card">
          <h3><Boxes />Technology inventory ({technologies?.length ?? '—'})</h3>
          <p>Languages · {list(data.detected_languages, ', ')}</p>
          <p>Frameworks · {list(data.detected_frameworks, ', ')}</p>
          {!technologies ? <p>Technology data unavailable.</p> :
            !technologies.length ? <p>No technologies detected.</p> :
            <div className="flow-grid">{technologies.map((tech, i) =>
              !tech || typeof tech !== 'object' ? <p key={i}>Technology unavailable.</p> : <article key={i}>
                <small>{typeof tech.category === 'string' && Object.hasOwn(categories, tech.category) ? categories[tech.category] : 'Other'}</small>
                <h4>{technicalText(tech.name)}</h4>
                <p>Version {typeof tech.version === 'string' && tech.version.trim() ? technicalText(tech.version) : 'unknown'} · {confidence(tech.confidence)} confidence</p>
                <code>{technicalText(tech.evidence)}</code>
              </article>)}</div>}
        </div>
        <div className="flow-card">
          <h3><FolderTree />Project structure &amp; components ({components?.length ?? '—'})</h3>
          <div className="flow-grid">{components?.map((item, i) =>
            !item || typeof item !== 'object' ? <p key={i}>Component unavailable.</p> : <article key={i}>
              <small>{technicalText(item.architecture)} · {confidence(item.confidence)} confidence</small>
              <h4>{technicalText(item.name)}</h4>
              <code>{technicalText(item.path)}</code>
              <p>{list(item.technologies)}</p>
              <p>Evidence · {technicalText(item.evidence)}</p>
            </article>)}</div>
          {!components ? <p>Component data unavailable.</p> : !components.length && <p>No components reported.</p>}
        </div>
        <div className="flow-evidence">
          <h3><FileCode2 />Detected manifests &amp; specifications</h3>
          {([['Dependency manifests', data.dependency_manifests], ['Lockfiles', data.lockfiles],
            ['Configuration files', data.configuration_files], ['API specifications', data.api_specifications]] as const)
            .map(([name, paths]) => <div key={name}><strong>{name}</strong>
              <code>{list(paths)}</code></div>)}
        </div>
        <a href="#scanning"><Layers size={16} />Review security scanning</a>
      </>}
  </section>;
}


export function ScanPanel({ audit, view, previous, busy, inspected, unavailable, run, error }: {
  audit: Audit; view: ScanView; previous: string | null; busy: boolean; inspected: boolean; unavailable: boolean; run: () => void; error: string;
}) {
  const canAudit = useCanAudit();
  const scan = view.record;
  const urlOnly = audit.input_mode === 'url_only';
  const active = view.active || ['scanning', 'queued'].includes(audit.status);
  const reason = !canAudit ? 'Read-only access. Scanning requires an auditor or administrator.' : urlOnly ? 'URL-only audits have no archive to scan.' :
    !audit.authorization_confirmed ? 'Authorization is required.' :
    !inspected ? 'A completed archive inspection is required.' :
    unavailable ? 'Scan status unavailable. Reload to verify before retrying.' :
    active ? 'Scan in progress. Reload to check the latest results.' : '';
  return <section className="flow-section" id="scanning">
    <Overview eyebrow="Scanner command center" title="Security scanning"
      status={view.status}>
      {audit.project_name} · {audit.input_mode.replaceAll('_', ' ')} · Scanner selection and execution policy are managed by the server.
    </Overview>
    <div className="flow-card">
      <h3><ShieldCheck />Scan configuration</h3>
      <div className="flow-grid">
        <article className={reason ? 'flow-blocked' : ''}>
          <small>Secret detection · Source archives</small>
          <h4>Gitleaks</h4>
          <p>Integrated with limitations. Runtime availability depends on server checks. No dynamic URL testing.</p>
        </article>
        <article>
          <small>{reason ? 'Start unavailable' : 'Scan request'}</small>
          <p id="scan-reason">{reason || 'Archive inspected. The server checks scanner eligibility at execution.'}</p>
          {!urlOnly && <button disabled={busy || !!reason} aria-describedby="scan-reason" onClick={run}>
            <RotateCw size={16} />{busy ? 'Submitting…' : view.id || previous ? 'Re-run Security Scan' : 'Run Security Scan'}
          </button>}
        </article>
      </div>
      {error && <p role="alert" className="flow-note failure">{error}</p>}
    </div>
    <p className="flow-note">{view.label}</p>
    {previous && <aside className="flow-card"><h3>Historical scan</h3><p>{previous}</p></aside>}
    {scan && <div className="flow-evidence">
      <h3>Execution summary</h3>
      {([['Run', scan.scanners_run], ['Failed', scan.scanners_failed], ['Skipped', scan.scanners_skipped]] as const)
        .map(([label, ids]) => <div key={label}>{label}<code>{ids ? ids.map(technicalText).join(', ') || 'None' : 'Not reported'}</code></div>)}
      {scan.started_at && <p>Started · {new Date(scan.started_at).toLocaleString()}</p>}
      {scan.completed_at && <p>Ended · {new Date(scan.completed_at).toLocaleString()}</p>}
    </div>}
    <a href="#findings">Review findings</a>
  </section>;
}

const levels = ['critical', 'high', 'medium', 'low', 'info'] as const;

type FindingSource = 'latest' | 'other' | 'unconfirmed';

function findingSource(row: NormalizedFinding, current?: string): FindingSource {
  if (row.uncertain) return 'unconfirmed';
  if (!current || !row.scan_id) return 'unconfirmed';
  return row.scan_id === current ? 'latest' : 'other';
}

function matchesText(row: NormalizedFinding, query: string) {
  // Search only what the disclosure panel can show, never raw paths or evidence.
  const fields = [row.title, row.description, row.category, row.scanner_id, row.rule_id,
    row.scan_id, row.file_path, row.cve_id, ...(row.cwe_ids ?? []), row.recommendation];
  return fields.some(field => field && technicalText(field).toLowerCase().includes(query));
}

const clearFilters = { query: '', severity: '', scanner: '', source: '', guidance: '' };

function FindingTable({ rows, current }: { rows: NormalizedFinding[]; current?: string }) {
  const [filters, setFilters] = useState(clearFilters);
  const scanners = Array.from(new Set(rows.map(row => technicalText(row.scanner_id)))).sort();
  const query = filters.query.trim().toLowerCase();
  const visible = rows.filter(row =>
    (!filters.severity || row.severity === filters.severity) &&
    (!filters.scanner || technicalText(row.scanner_id) === filters.scanner) &&
    (!filters.source || findingSource(row, current) === filters.source) &&
    (!filters.guidance || Boolean(row.recommendation.trim()) === (filters.guidance === 'with')) &&
    (!query || matchesText(row, query)));
  const control = (field: keyof typeof clearFilters) => ({
    value: filters[field],
    onChange: (event: ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
      const value = event.currentTarget.value;
      setFilters(previous => ({ ...previous, [field]: value }));
    },
  });
  return <div className="flow-card">
    <h3><Layers />Audit findings ({rows.length})</h3>
    <div className="history-controls finding-controls" role="group" aria-label="Finding filters">
      <label>Search findings
        <input type="search" autoComplete="off" maxLength={200}
          placeholder="Title, rule, file or guidance" {...control('query')} />
      </label>
      <label>Severity
        <select {...control('severity')}>
          <option value="">All severities</option>
          {levels.map(level => <option key={level} value={level}>{level[0].toUpperCase() + level.slice(1)}</option>)}
        </select>
      </label>
      <label>Scanner
        <select {...control('scanner')}>
          <option value="">All scanners</option>
          {scanners.map(scanner => <option key={scanner} value={scanner}>{scanner}</option>)}
        </select>
      </label>
      <label>Scan source
        <select {...control('source')}>
          <option value="">All sources</option>
          {current ? <>
            <option value="latest">Latest scan only</option>
            <option value="other">Other scans only</option>
      </> : null}
      {(!current || rows.some(row => row.uncertain)) && <option value="unconfirmed">Unconfirmed only</option>}
        </select>
      </label>
      <label>Remediation
        <select {...control('guidance')}>
          <option value="">All records</option>
          <option value="with">With guidance</option>
          <option value="without">Without guidance</option>
        </select>
      </label>
      <button type="button" disabled={!Object.values(filters).some(Boolean)}
        onClick={() => setFilters(clearFilters)}>Clear filters</button>
    </div>
    <p role="status" aria-live="polite" aria-atomic="true">
      Showing {visible.length} of {rows.length} findings. Filters do not change assessment totals or exports.
    </p>
    {!visible.length ? <p className="flow-note">No findings match these filters. Clear filters to see all records.</p> :
      <table>
        <caption>Expand a title for details and available guidance.</caption>
        <thead><tr><th>Severity</th><th>Finding · Scanner, rule &amp; location</th><th>Source</th></tr></thead>
        <tbody>{visible.map(row => <Finding key={row.id} row={row} current={current} />)}</tbody>
      </table>}
  </div>;
}

function Finding({ row, current }: { row: NormalizedFinding; current?: string }) {
  const source = findingSource(row, current);
  const line = row.line_number == null ? '' : ':' + row.line_number;
  return <tr>
    <td><strong className={'flow-severity ' + row.severity}>{row.severity.toUpperCase()}</strong></td>
    <td>
      <details>
        <summary>{technicalText(row.title)}</summary>
        <p>{technicalText(row.description)}</p>
        <div className="flow-evidence">
          <strong>{technicalText(row.category)}</strong>
          <code>Scan ID · {technicalText(row.scan_id)}</code>
          <code>Recorded · {row.created_at}</code>
          <code>{row.evidence ? 'Evidence redacted' : 'Evidence unavailable'}</code>
          {row.cve_id && <code>{technicalText(row.cve_id)}</code>}
          {row.cwe_ids?.map((id, i) => <code key={i}>{technicalText(id)}</code>)}
        </div>
        {row.recommendation && <><h4>Remediation guidance</h4><p>{technicalText(row.recommendation)}</p></>}
      </details>
      <code>{technicalText(row.scanner_id)} · {technicalText(row.rule_id)} · {technicalText(row.file_path)}{line}</code>
    </td>
    <td>{row.uncertain ? 'Uncertain scan association' : source === 'unconfirmed' ? 'Historical · current scan unconfirmed' : source === 'latest' ? 'Latest scan' : 'Other scan'}</td>
  </tr>;
}

export function FindingsPanel({ view, rows, project }: {
  view: Assessment; rows: NormalizedFinding[] | null; project: string;
}) {
  const latest = view.active || view.historical ? null : view.record;
  const current = view.historical ? undefined : view.id ?? undefined;
  // The assessment is audit-scoped. Never calculate metrics from the filtered table.
  const selected = latest && rows && view.findingsState === 'ready' &&
    !view.provenanceMismatch && !view.outcomeMismatch
    ? rows.filter(row => !row.uncertain && row.scan_id === latest.id) : null;
  const complete = view.complete;
  return <section className="flow-section" id="findings">
    <Overview eyebrow="Vulnerability analysis" title="Security findings" status={view.label}>
      {project} · Severity counts use rows linked to the latest scan. The table keeps other observations separate.
    </Overview>
    {rows?.some(row => row.uncertain) && <p className="flow-note warning">Uncertain observations are excluded from selected totals.</p>}
    {view.outcomeMismatch && <p role="alert" className="flow-note warning">
      A finding names a scanner that reported no vulnerabilities for this scan. Current counts are unverified.
    </p>}
    {view.provenanceMismatch && <p role="alert" className="flow-note warning">
      A finding names a scanner without a recorded successful run for this scan. Current counts are unverified.
    </p>}
    {view.mismatch && <p role="alert" className="flow-note warning">
      {view.mismatch === 'severity' ? 'Severity counts differ from the latest scan rows.' : 'Returned rows differ from the latest scan count.'}
      {' '}Reported metrics are unverified. Review individual findings.
    </p>}
    {(view.findingsState === 'incomplete' || view.findingsState === 'malformed') &&
      <p className="flow-note warning">Finding data is incomplete. Some records or fields could not be verified.</p>}
    {view.historical && rows && <p className="flow-note warning">Findings unavailable for the current request. Showing historical results only. Reload to retry.</p>}
    {selected && <dl className="flow-stats flow-levels" aria-label="Latest scan records">
      <div><dt>Total findings</dt><dd>{selected.length}</dd></div>
      {levels.map(level => {
        const count = selected.filter(row => row.severity === level).length;
        return <div className={level} key={level}>
          <dt>{level}</dt><dd>{count}</dd>
          {selected.length > 0 && <meter aria-label={level + (view.mismatch ? ' selected records' : ' findings')}
            min={0} value={count} max={selected.length} />}
        </div>;
      })}
    </dl>}
    {selected && latest && view.mismatch && <details className="finding-discrepancy">
      <summary>Compare unverified server counts</summary>
      <p>Stored total · {latest.total_findings}. The summary above counts only returned rows linked to this scan.</p>
      {levels.map(level => {
        const count = latest[`${level}_count`];
        return <div key={level}>{level} · {count}
          {latest.total_findings > 0 && count <= latest.total_findings &&
            <meter aria-label={level + ' findings'} min={0} value={count} max={latest.total_findings} />}
        </div>;
      })}
    </details>}
    {!complete && <p className="flow-note warning">Results may be incomplete. Missing findings do not establish security.</p>}
    {rows == null ? <p className="flow-note failure">Findings unavailable. Reload to try again.</p> :
      <>
        {!rows.length ? <p className="flow-note">{complete && selected?.length === 0 ?
          'No findings reported in the completed scan scope.' : 'No finding records returned.'}</p> :
          <FindingTable key={JSON.stringify([current, view.findingsState])} rows={rows} current={current} />}
      </>}
    <a href="#reports">Go to report downloads</a>
  </section>;
}
export function ReportPanel({
  audit,
  view,
  rows,
  busy,
  error,
  download,
  canManageReports = false,
  deletingAudit = false,
  savedReports = null,
  savedReportsLoading = false,
  savedReportsError = '',
  savingReport = null,
  downloadingSavedId = null,
  onSaveReport,
  onDownloadSavedReport,
}: {
  audit: Audit;
  view: Assessment;
  rows: NormalizedFinding[] | null;
  busy: boolean;
  error: string;
  download: (format: 'markdown' | 'json' | 'print') => void;
  canManageReports?: boolean;
  deletingAudit?: boolean;
  savedReports?: SavedReportMetadata[] | null;
  savedReportsLoading?: boolean;
  savedReportsError?: string;
  savingReport?: 'json' | 'markdown' | null;
  downloadingSavedId?: string | null;
  onSaveReport?: (format: 'markdown' | 'json') => void;
  onDownloadSavedReport?: (record: SavedReportMetadata) => void;
}) {
  const guidance = rows?.filter(row => row.recommendation?.trim());
  return <section className="flow-section" id="reports">
    <Overview eyebrow="Audit documentation" title="Reports & remediation"
      status={busy ? 'Requesting report' : error || 'On demand'}>
      {audit.project_name} · {audit.id} · {new Date(audit.created_at).toLocaleDateString()}
    </Overview>
    <div className="flow-card">
      <h3><Download />Export report</h3>
      <p>Access and availability are checked on download. Keep exported audit data private.</p>
      <p className="flow-note">{view.label} · Latest scan findings {(view.active || view.historical || view.outcomeMismatch || view.provenanceMismatch || view.mismatch || view.findingsState !== 'ready' ? null : view.record?.total_findings) ?? 'unavailable'}</p>
      <div className="flow-grid">
        {(['markdown', 'json'] as const).map(format => <article key={format}>
          <small>{format === 'markdown' ? 'Markdown' : 'JSON'}</small>
          <p>{format === 'markdown' ? 'Readable documentation for technical review.' : 'Structured audit data for further analysis.'}</p>
          <button disabled={busy} onClick={() => download(format)}>
            <Download size={16} />Report ({format === 'markdown' ? 'MD' : 'JSON'})
          </button>
        </article>)}
        <article>
          <small>Printable HTML</small>
          <p>Preview a private report, then print or save as PDF using your browser.</p>
          <button id="report-preview" disabled={busy} onClick={() => download('print')}>Preview report</button>
        </article>
      </div>
      {error && <p className="flow-note failure" role="alert">{error}. Check your access and try again.</p>}
    </div>
    {(onSaveReport || onDownloadSavedReport || savedReportsLoading || savedReports !== null || savedReportsError) && (
      <div className="flow-card">
        <h3><Download />Saved private reports</h3>
        <p>Persisted snapshots stored privately under your tenant. Supplemental review previews are excluded.</p>
        {canManageReports && onSaveReport && (
          <div className="saved-report-actions">
            <button type="button" disabled={busy || deletingAudit || !!savingReport || !!downloadingSavedId} onClick={() => onSaveReport('markdown')}>
              {savingReport === 'markdown' ? 'Saving Markdown…' : 'Save Markdown snapshot'}
            </button>
            <button type="button" disabled={busy || deletingAudit || !!savingReport || !!downloadingSavedId} onClick={() => onSaveReport('json')}>
              {savingReport === 'json' ? 'Saving JSON…' : 'Save JSON snapshot'}
            </button>
          </div>
        )}
        {savedReportsLoading ? (
          <p className="flow-note" role="status">Loading saved reports…</p>
        ) : (
          <>
            {savedReportsError && (
              <p className="flow-note warning" role="alert">
                {savedReports && savedReports.length > 0
                  ? 'Earlier saved reports unavailable. Newly saved snapshots are listed below.'
                  : savedReportsError}
              </p>
            )}
            {savedReports && savedReports.length > 0 ? (
              <ul className="saved-reports-list">
                {savedReports.map(record => (
                  <li key={record.id}>
                    <div>
                      <strong>{record.format.toUpperCase()}</strong>
                      {' · '}
                      <span>{snapshotSize(record.size_bytes)}</span>
                      {' · '}
                      <time dateTime={record.created_at}>{new Date(record.created_at).toLocaleString('en-US')}</time>
                      <code>{record.id.slice(0, 8)}…</code>
                    </div>
                    {onDownloadSavedReport && (
                      <button type="button"
                        disabled={busy || deletingAudit || !!savingReport || !!downloadingSavedId}
                        aria-label={`Download ${record.format.toUpperCase()} snapshot ${record.id.slice(0, 8)}`}
                        onClick={() => onDownloadSavedReport(record)}>
                        <Download size={15} aria-hidden="true" />
                        {downloadingSavedId === record.id ? 'Downloading…' : 'Download'}
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            ) : !savedReportsError ? (
              <p className="flow-note">{savedReports === null ? 'Saved reports unavailable.' : 'No saved report snapshots yet.'}</p>
            ) : null}
          </>
        )}
      </div>
    )}
    <div className="flow-card">
      <h3><FileCode2 />Remediation guidance</h3>
      <p>{view.historical ? 'Historical recommendations only.' : 'Recommendations from recorded findings across this audit.'} Automated fixes and AI remediation are unavailable.</p>
      {!guidance ? <p>Guidance unavailable.</p> : !guidance.length ? <p>No recommendations returned.</p> :
        guidance.map(row => <details key={row.id}>
          <summary>{row.severity.toUpperCase()} · {technicalText(row.title)} · {technicalText(row.scanner_id)}</summary>
          <p>{row.uncertain ? 'Uncertain scan association' : !row.scan_id ? 'Scan association unavailable' :
            row.scan_id === view.id && !view.historical ? 'Selected scan' : 'Recorded scan'} · {technicalText(row.scan_id)}</p>
          <p>{technicalText(row.recommendation)}</p>
        </details>)}
      <a href="#findings">Review affected locations</a>
    </div>
  </section>;
}

const severityOrder = ['critical', 'high', 'medium', 'low', 'info'] as const;
type Group = 'selected' | 'historical' | 'uncertain';
type PolicySnapshot = {
  heading: string;
  state: string;
  details: string[];
};
type PrintReport = {
  audit: Pick<Audit, 'id' | 'project_name' | 'input_mode'>;
  generatedAt: string;
  scan: AuditScan | null;
  assessment: {
    selectedScanId: string | null;
    total: number;
    counts: Record<NormalizedFinding['severity'], number>;
    outcome: string;
    complete: boolean;
    coverage: string | null;
    limitations: string[];
    warnings: string[];
    advisoryWarnings: string[];
    findingIndexes: Record<Group, number[]>;
  };
  findings: NormalizedFinding[];
  policies: PolicySnapshot[];
};

function objectValue(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Report unavailable');
  return value as Record<string, unknown>;
}

function stringList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(item => typeof item === 'string');
}

// Explicit allowlist. Never stringify arbitrary payloads, paths, HTTP responses or scanner errors.
function policySnapshots(data: Record<string, unknown>): PolicySnapshot[] {
  const snapshots: PolicySnapshot[] = [];
  const uuid = (value: unknown) => typeof value === 'string' &&
    /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value) ? value : 'unavailable';
  const amount = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? String(value) : 'unavailable';
  const attempt = data.dockerScope ? uuid(objectValue(data.dockerScope).currentAttempt) : 'unavailable';
  if (data.inspection) {
    const inventory = objectValue(data.inspection);
    if (inventory.audit_id !== objectValue(data.audit).id) throw new Error('Report unavailable');
    const technologies = (items: unknown) => stringList(items) ? items.map(technicalText).join(', ') || 'None recorded' : 'Unavailable';
    snapshots.push({ heading: 'Technology inspection', state: technicalText(String(inventory.inspection_status ?? 'Unavailable')),
      details: [`Files · ${amount(inventory.total_files)} · Directories · ${amount(inventory.total_directories)}`,
        'Languages · ' + technologies(inventory.detected_languages),
        'Frameworks · ' + technologies(inventory.detected_frameworks)] });
  }
  for (const [key, heading] of [
    ['fixture', 'Controlled HTTP/TLS · local fixture only'],
    ['dockerUser', 'Dockerfile USER · current inspection'],
    ['historicalDockerUser', 'Dockerfile USER · historical only'],
  ] as const) {
    if (!data[key]) continue;
    const run = objectValue(data[key]);
    const details: string[] = [];
    const safe = (value: unknown) => technicalText(typeof value === 'string' ? value : null);
    const version = (v: unknown) => typeof v === 'string' && /^SA-(?:DF|HEAD)-[0-9.]+$/.test(v) ? v : 'unavailable';
    const date = key === 'fixture' ? run.at : run.started;
    details.push('Run · ' + uuid(run.run));
    if (typeof date === 'string' && /^\d{4}-\d{2}-\d{2}T[0-9:.]+Z$/.test(date)) details.push('Recorded · ' + date);
    if (key === 'fixture') {
      details.push('Local HEAD observation only. No general website assessment.');
    } else {
      if (run.audit != null && run.audit !== objectValue(data.audit).id) throw new Error('Report unavailable');
      details.push('Policy version · ' + version(run.version), 'Inspection attempt · ' + uuid(run.attempt),
        'Current authoritative attempt · ' + attempt);
      if (key === 'dockerUser' && (attempt === 'unavailable' || uuid(run.attempt) !== attempt)) throw new Error('Report unavailable');
    }
    if (run.policy) {
      const policy = objectValue(run.policy);
      const counts = objectValue(policy.counts);
      const labels = key === 'fixture'
        ? ['compliant', 'noncompliant', 'unavailable', 'not_applicable']
        : ['eligible', 'evaluated', 'compliant', 'noncompliant', 'indeterminate', 'unsupported', 'otherNames'];
      details.push(labels.map(label => {
        const count = counts[label];
        return (label === 'otherNames' ? 'excluded names' : label.replace(/_/g, ' ')) + ' ' + amount(count);
      }).join(' · '));
      if (key === 'fixture') {
        details.push('Policy version · ' + version(policy.version), 'Observation · ' + uuid(policy.observation));
      } else {
        details.push('Rule · ' + safe(policy.rule), 'Coverage · ' + safe(policy.coverage));
        if (Array.isArray(policy.files)) policy.files.forEach((entry, i) => {
          const file = objectValue(entry);
          details.push(`File ${i + 1} · ${safe(file.outcome)} · ${safe(file.summary)} · Stage ${amount(file.stage)}`);
        });
      }
      if (policy.limitation) details.push(safe(policy.limitation));
      if (Array.isArray(policy.rules)) {
        for (const rule of policy.rules) {
          const item = objectValue(rule);
          details.push([item.id, item.title, item.outcome, item.limitation].map(safe).join(' · '));
        }
      }
      if (!Array.isArray(policy.findings)) throw new Error('Report unavailable');
      for (const raw of policy.findings) {
        const f = objectValue(raw);
        details.push([safe(f.rule ?? policy.rule), safe(f.remediation)].join(' · '));
      }
    } else details.push('No policy decision available.');
    snapshots.push({ heading, state: safe(run.state), details });
  }
  if (data.dockerScope && !data.dockerUser) {
    snapshots.unshift({ heading: 'Dockerfile USER · current inspection', state: 'Unavailable',
      details: ['Current authoritative attempt · ' + attempt, 'No current policy decision. Historical observations are excluded from current coverage.'] });
  }
  return snapshots;
}

export function readPrintReport(payload: unknown, auditId: string): PrintReport {
  const data = objectValue(objectValue(payload).data);
  const report = data as unknown as Omit<PrintReport, 'policies'>;
  const { audit, scan, assessment: a, findings, generatedAt } = report;
  const invalid = () => { throw new Error('Report unavailable'); };
  if (audit?.id !== auditId || typeof audit.project_name !== 'string' || typeof audit.input_mode !== 'string' ||
      typeof generatedAt !== 'string' || !Number.isFinite(Date.parse(generatedAt)) ||
      !a || !Array.isArray(findings) || a.selectedScanId !== (scan?.id ?? null) ||
      typeof a.complete !== 'boolean' || a.complete !== (a.coverage === 'complete') || typeof a.outcome !== 'string' ||
      (a.coverage !== null && typeof a.coverage !== 'string') ||
      ![a.warnings, a.limitations, a.advisoryWarnings].every(stringList)) invalid();
  if (scan !== null && (!scan || scan.audit_id !== auditId || !scan.id ||
      typeof scan.id !== 'string' || typeof scan.scan_status !== 'string' ||
      typeof (scan.completed_at ?? scan.started_at ?? scan.created_at) !== 'string' ||
      ![scan.scanners_run, scan.scanners_failed, scan.scanners_skipped].every(stringList))) invalid();
  // Check any complete claim against the original scan, using the same rules as Audit Detail.
  // A valid incomplete projection may intentionally disagree with stale stored counts.
  if (a.complete) {
    const record = validateScan(scan, auditId);
    if (!presentScan(record, false, false).complete || record.total_findings !== a.total ||
        severityOrder.some(level => record[`${level}_count`] !== a.counts[level])) invalid();
  }
  const ids = new Set<string>();
  const seen = new Set<number>();
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const group of ['selected', 'historical', 'uncertain'] as const) {
    const indexes = a.findingIndexes[group];
    if (!Array.isArray(indexes)) invalid();
    for (const i of indexes) {
      const f = findings[i];
      if (!Number.isSafeInteger(i) || seen.has(i) || !f || !severityOrder.includes(f.severity) ||
          f.audit_id !== auditId ||
          ![f.scanner_id, f.rule_id, f.category, f.title, f.description, f.recommendation].every(v => typeof v === 'string')) invalid();
      if (typeof f.id !== 'string' || !f.id.trim() || ids.has(f.id)) invalid();
      ids.add(f.id);
      if (a.complete && group === 'selected' && (!scan || !scan.scanners_run.includes(f.scanner_id) ||
          scan.coverage_summary?.scanners.some(item => item.scannerId === f.scanner_id &&
            item.findingOutcome !== 'vulnerability_found'))) invalid();
      const selected = !!scan && f.audit_id === auditId && f.scan_id === scan.id;
      if ((group === 'selected') !== selected ||
          (group === 'historical' && (!scan || f.audit_id !== auditId || !f.scan_id))) invalid();
      if (selected) counts[f.severity]++;
      seen.add(i);
    }
  }
  if (seen.size !== findings.length || a.total !== a.findingIndexes.selected.length ||
      severityOrder.some(level => counts[level] !== a.counts[level]) ||
      a.outcome !== (a.total ? 'vulnerability_found' : a.complete ? 'no_vulnerabilities_found' : 'unknown') ||
      (a.complete && (!scan || scan.scan_status !== 'completed' || a.coverage !== 'complete' || (scan.coverage_status && scan.coverage_status !== 'complete') ||
        !scan.scanners_run.length || scan.scanners_failed.length || scan.scanners_skipped.length ||
        a.limitations.length || a.warnings.length || a.advisoryWarnings.length || a.findingIndexes.uncertain.length))) invalid();
  return { audit: { id: audit.id, project_name: audit.project_name, input_mode: audit.input_mode },
    generatedAt, scan, assessment: a, findings, policies: policySnapshots(data) };
}

function ReportFindings({ report, group, title }: { report: PrintReport; group: Group; title: string }) {
  const indexes = report.assessment.findingIndexes[group];
  if (group !== 'selected' && !indexes.length) return null;
  return <section>
    <h2>{title} · {indexes.length}</h2>
    {group === 'historical' && <p>Excluded from selected totals. Later results do not establish remediation.</p>}
    {group === 'uncertain' && <p>Scan association could not be verified. Excluded from selected totals.</p>}
    {!indexes.length && <p>{report.assessment.complete
      ? 'No vulnerabilities identified during static analysis within the reported scope.'
      : 'No selected findings available. The result is inconclusive.'}</p>}
    {indexes.map(index => {
      const f = report.findings[index];
      return <article key={index}>
        <h3><span data-level={f.severity}>{f.severity}</span> {technicalText(f.title)}</h3>
        <p>{technicalText(f.scanner_id)} · {technicalText(f.rule_id)}
          {group === 'historical' && <> · Scan {technicalText(f.scan_id)}</>}</p>
        {f.file_path && <p>Location · <code>{technicalText(f.file_path)}{Number.isInteger(f.line_number) && ':' + f.line_number}</code></p>}
        {f.cve_id && <p>Advisory · {technicalText(f.cve_id)}</p>}
        <p>{technicalText(f.description)}</p>
        {f.evidence && <p>Evidence · <code>{/^secrets?$/i.test(f.category?.trim()) || /^gitleaks$/i.test(f.scanner_id.trim()) ? '[REDACTED_SECRET]' : technicalText(f.evidence)}</code></p>}
        <p><strong>Recommendation</strong> · {technicalText(f.recommendation)}</p>
      </article>;
    })}
  </section>;
}

export function PrintableReport({ report, close, print }: {
  report: PrintReport; close: () => void; print: () => void;
}) {
  const { audit, generatedAt, scan, assessment: a } = report;
  const label = (value: string) => value.replace(/_/g, ' ');
  const list = (ids: string[]) => ids.map(technicalText).join(', ') || 'None recorded';
  return createPortal(<div className="sa-brand sa-paper" role="dialog" aria-modal="true" aria-label="Printable security report"
    onKeyDown={e => { if (e.key === 'Escape') close(); }}>
    <div className="paper-actions">
      <button autoFocus onClick={close}>Back to audit</button>
      <button onClick={print}>Print / Save as PDF</button>
    </div>
    <main>
      <header><strong>SentinelAudit</strong> · Private security assessment
        <h1>{privateText(audit.project_name)}</h1>
        <p>Audit {privateText(audit.id)} · {privateText(label(audit.input_mode))}</p>
        <p>Generated {privateText(generatedAt)}</p>
      </header>
      <h2>Executive summary</h2>
      <p><strong>{a.complete ? 'Complete for the reported scope' : 'Incomplete or unconfirmed'}</strong>
        {' · '}{a.total} selected findings · {label(a.outcome)}</p>
      {scan ? <>
        <p>Selected scan {privateText(scan.id)} · {privateText(scan.scan_status)} · {privateText(scan.completed_at ?? scan.started_at ?? scan.created_at)}</p>
        <table><caption>Selected findings by severity</caption>
          <thead><tr>{severityOrder.map(level => <th key={level} scope="col" data-level={level}>{level}</th>)}</tr></thead>
          <tbody><tr>{severityOrder.map(level => <td key={level}>{a.counts[level]}</td>)}</tr></tbody>
        </table>
        <h2>Scanner coverage · {privateText(label(a.coverage ?? 'pending'))}</h2>
        <p>Completed · {list(scan.scanners_run)}</p>
        <p>Failed · {list(scan.scanners_failed)}</p>
        <p>Skipped · {list(scan.scanners_skipped)}</p>
      </> : <p>No scanner assessment available.</p>}
      <h2>Assessment limitations</h2>
      {[...a.limitations.map(label), ...a.warnings, ...a.advisoryWarnings].map((warning, i) =>
        <p className="paper-warning" key={i}>{privateText(warning)}</p>)}
      <p>Results cover only the recorded checks. A zero count does not establish overall security or confirm prior fixes.</p>
      <ReportFindings report={report} group="selected" title="Selected findings and remediation" />
      {report.policies.map(policy => <section key={policy.heading}>
        <h2>{policy.heading}</h2><p>{policy.heading === 'Technology inspection' ? 'Inspection' : 'Separate policy assessment'} · {policy.state}</p>
        {policy.details.map((line, i) => <p key={i}>{line}</p>)}
      </section>)}
      <ReportFindings report={report} group="historical" title="Historical observations" />
      <ReportFindings report={report} group="uncertain" title="Uncertain scan association" />
      <h2>Methodology</h2>
      <p>This report uses a private JSON snapshot. Severity totals count records attributed to the selected scan.
        Native policy observations are reported separately. No new assessment was run to produce this report.</p>
      <footer>SentinelAudit · Confidential · {audit.id}</footer>
    </main>
  </div>, document.body);
}
