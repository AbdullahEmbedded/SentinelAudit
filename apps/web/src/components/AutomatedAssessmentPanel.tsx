// AutomatedAssessmentPanel.tsx — 7-Stage Docker-Independent Automated Security Assessment UI.
// Stages: 1. Mode  2. Input  3. Tech Detection  4. Scanner Plan  5. Execution  6. Results  7. Report
// Honest synchronous execution (no fabricated progress percentages). No unsupported ZIP advertised.
import { useRef, useState, type ChangeEvent } from 'react';
import { Download, FileCode2, Globe, Layers, Save, Trash2 } from 'lucide-react';
import {
  AssessmentApiError,
  formatAssessmentMarkdown,
  runAutomatedAssessmentApi,
  type AssessmentMode,
  type AutomatedAssessmentResult,
  type DetectionEntry,
} from '../services/assessment-api';
import { downloadPdfReport } from '../services/pdf-report';
import { createReportSnapshot, saveScanRecord } from '../services/report-store';
import '../styles/tools-redesign.css';

const MAX_FILES = 100;
const MAX_FILE_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 2 * 1024 * 1024;

type StageId = 'mode' | 'input' | 'tech' | 'plan' | 'progress' | 'results' | 'report';

function downloadText(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function TechList({ title, items }: { title: string; items: DetectionEntry[] }) {
  if (!items.length) return null;
  return (
    <div className="sat-meta-item">
      <dt>{title}</dt>
      <dd>
        {items.map((it) => `${it.name} (${it.confidence})`).join(', ')}
      </dd>
    </div>
  );
}

export function AutomatedAssessmentPanel() {
  const [stage, setStage] = useState<StageId>('mode');
  const [mode, setMode] = useState<AssessmentMode>('source_code');
  const [projectName, setProjectName] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [files, setFiles] = useState<Array<{ path: string; content: string; bytes: number }>>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AutomatedAssessmentResult | null>(null);
  const [savedMsg, setSavedMsg] = useState('');
  const fileRef = useRef<HTMLInputElement | null>(null);

  const hasSource = mode === 'source_code' || mode === 'combined';
  const hasUrl = mode === 'url_only' || mode === 'combined';
  const totalBytes = files.reduce((sum, f) => sum + f.bytes, 0);

  async function handleFilesChange(e: ChangeEvent<HTMLInputElement>) {
    setError(null);
    const chosen = Array.from(e.target.files ?? []);
    if (!chosen.length) return;
    const next = [...files];
    let bytesSoFar = totalBytes;
    const rejected: string[] = [];

    for (const file of chosen) {
      if (next.length >= MAX_FILES) {
        rejected.push(`${file.name}: max ${MAX_FILES} files exceeded`);
        continue;
      }
      if (/\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar|exe|dll|so|dylib|bin|pdf|docx?|xlsx?)$/i.test(file.name)) {
        rejected.push(`${file.name}: archive/binary files are not enabled`);
        continue;
      }
      if (file.size > MAX_FILE_BYTES) {
        rejected.push(`${file.name}: exceeds 256 KiB per-file limit`);
        continue;
      }
      if (bytesSoFar + file.size > MAX_TOTAL_BYTES) {
        rejected.push(`${file.name}: exceeds 2 MiB total limit`);
        continue;
      }
      const rel = ((file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name).replace(/\\/g, '/');
      if (next.some((x) => x.path === rel)) {
        rejected.push(`${rel}: duplicate path ignored`);
        continue;
      }
      try {
        const content = await file.text();
        if (content.includes('\0')) {
          rejected.push(`${rel}: contains prohibited null byte`);
          continue;
        }
        next.push({ path: rel, content, bytes: file.size });
        bytesSoFar += file.size;
      } catch {
        rejected.push(`${rel}: unreadable as UTF-8 text`);
      }
    }
    setFiles(next);
    if (rejected.length) setError(`Some files were skipped: ${rejected.slice(0, 4).join('; ')}`);
    if (fileRef.current) fileRef.current.value = '';
  }

  function removeFile(path: string) {
    setFiles((prev) => prev.filter((f) => f.path !== path));
  }

  async function handleRun() {
    setError(null);
    setSavedMsg('');
    if (hasSource && files.length === 0) {
      setError('Select at least one supported source/config text file before running.');
      return;
    }
    if (hasUrl && !targetUrl.trim()) {
      setError('Enter an authorized allowlisted HTTPS target URL.');
      return;
    }

    setRunning(true);
    setStage('progress');
    try {
      const assessment = await runAutomatedAssessmentApi({
        mode,
        projectName: projectName.trim() || 'Automated Assessment',
        files: hasSource ? files.map((f) => ({ path: f.path, content: f.content })) : [],
        targetUrl: hasUrl ? targetUrl.trim() : '',
      });
      setResult(assessment);
      // Save individual sub-reports into per-account browser-local history
      for (const rep of assessment.subReports || []) {
        saveScanRecord({
          id: `${assessment.assessmentId}-${rep.capability}-${rep.integritySha256.slice(0, 6)}`,
          label: `${assessment.projectName} · ${rep.capability}`,
          target: assessment.targetUrl || assessment.projectName,
          report: rep,
        });
      }
      setStage('results');
    } catch (err) {
      setError(err instanceof AssessmentApiError ? `${err.status}: ${err.message}` : 'Automated assessment failed.');
      setStage('input');
    } finally {
      setRunning(false);
    }
  }

  function handleSaveSnapshot() {
    if (!result || !result.subReports?.length) return;
    const snap = createReportSnapshot({
      title: `${result.projectName} (${result.assessmentId})`,
      targetName: result.targetUrl || result.projectName,
      includedScanIds: [result.assessmentId],
      reports: result.subReports,
    });
    setSavedMsg(`Saved snapshot ${snap.reportId} to Reports (browser-local per-account archive).`);
  }

  return (
    <section className="sat-shell" aria-label="Automated Security Assessment (Docker-Independent)">
      <nav className="sat-stepper" aria-label="Automated assessment stages">
        {([
          ['mode', '1', 'Mode', true],
          ['input', '2', 'Input', true],
          ['tech', '3', 'Tech Stack', Boolean(result)],
          ['plan', '4', 'Scanner Plan', Boolean(result)],
          ['progress', '5', 'Run', running],
          ['results', '6', 'Results', Boolean(result)],
          ['report', '7', 'Report', Boolean(result)],
        ] as Array<[StageId, string, string, boolean]>).map(([id, num, lbl, enabled]) => (
          <button
            key={id}
            type="button"
            className={`sat-step-btn ${stage === id ? 'is-active' : ''}`}
            disabled={!enabled}
            onClick={() => setStage(id)}
          >
            <span className="sat-step-num">{num}</span>{lbl}
          </button>
        ))}
      </nav>

      {/* Stage 1: Mode */}
      {stage === 'mode' && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>Automated Security Assessment (No Docker Required)</h2>
              <p className="sat-sub">
                Runs native static analyzers, heuristic secret checks, and authorized passive HTTP/TLS checks directly on the hosted backend.
                Optional Docker scanners remain separate and never block completion.
              </p>
            </div>
            <span className="sat-badge sat-badge-info">Owner-Only · CAP_AUTOMATED_ASSESSMENT</span>
          </div>
          <div className="sat-tool-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
            {([
              ['source_code', 'Source Code Assessment', 'Multi-file upload for technology detection, Dockerfile, dependencies, OpenAPI, config, and heuristic secret checks.', FileCode2],
              ['url_only', 'Website URL Assessment', 'Passive allowlisted HTTPS HEAD check for TLS, security headers, and header-based technology hints.', Globe],
              ['combined', 'Complete Security Assessment', 'Combines source code analysis and authorized website URL observation in one unified report.', Layers],
            ] as Array<[AssessmentMode, string, string, typeof FileCode2]>).map(([id, title, desc, Icon]) => (
              <article
                key={id}
                className={`sat-tool-card is-selectable ${mode === id ? 'is-selected' : ''}`}
                onClick={() => setMode(id)}
              >
                <div className="sat-tool-top">
                  <span className="sat-tool-icon" aria-hidden="true"><Icon size={18} /></span>
                  <span className={mode === id ? 'sat-badge sat-badge-ok' : 'sat-badge sat-badge-off'}>{mode === id ? 'Selected' : 'Choose'}</span>
                </div>
                <h3>{title}</h3>
                <p className="sat-tool-cat">{desc}</p>
              </article>
            ))}
          </div>
          <div className="sat-btn-row" style={{ marginTop: '0.9rem' }}>
            <button type="button" className="sat-btn-primary" onClick={() => setStage('input')}>Continue to Input</button>
          </div>
        </section>
      )}

      {/* Stage 2: Input */}
      {stage === 'input' && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>Assessment Input — {mode.replace('_', ' ')}</h2>
              <p className="sat-sub">
                Multi-file text uploads only (max {MAX_FILES} files, 256 KiB/file, 2 MiB total). ZIP archive extraction is not enabled yet.
              </p>
            </div>
            <button type="button" className="sat-btn-secondary" onClick={() => setStage('mode')}>Change Mode</button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
            <label style={{ fontSize: '0.82rem', fontWeight: 600 }}>
              Project / Assessment Name
              <input className="sat-input" type="text" value={projectName} onChange={(e) => setProjectName(e.target.value)} placeholder="e.g. Demo Full-Stack App" maxLength={120} />
            </label>

            {hasUrl && (
              <label style={{ fontSize: '0.82rem', fontWeight: 600 }}>
                Authorized Allowlisted HTTPS URL
                <input className="sat-input" type="url" value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} placeholder="https://sentinelaudit.pages.dev" maxLength={256} />
              </label>
            )}

            {hasSource && (
              <div>
                <label style={{ display: 'block', fontSize: '0.82rem', fontWeight: 600, marginBottom: '0.35rem' }}>
                  Select Text / Source / Config Files ({files.length}/{MAX_FILES} · {Math.round(totalBytes / 1024)} KiB / 2048 KiB)
                </label>
                <input ref={fileRef} type="file" multiple onChange={handleFilesChange} />
                {files.length > 0 && (
                  <div className="sat-table-wrap" style={{ marginTop: '0.5rem' }}>
                    <table className="sat-table">
                      <thead><tr><th>Path</th><th>Size</th><th>Action</th></tr></thead>
                      <tbody>
                        {files.map((f) => (
                          <tr key={f.path}>
                            <td><code>{f.path}</code></td>
                            <td>{f.bytes} B</td>
                            <td>
                              <button type="button" className="sat-btn-danger" aria-label={`Remove ${f.path}`} onClick={() => removeFile(f.path)}>
                                <Trash2 size={14} />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {error && <p role="alert" className="sat-alert">{error}</p>}

            <div className="sat-btn-row">
              <button type="button" className="sat-btn-primary" disabled={running} onClick={() => void handleRun()}>
                Run Automated Assessment
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Stage 3: Technology Detection */}
      {stage === 'tech' && result && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>Detected Technology Stack</h2>
              <p className="sat-sub">Rule-based static and passive detection — zero code execution, zero invented technologies.</p>
            </div>
            <button type="button" className="sat-btn-primary" onClick={() => setStage('plan')}>View Scanner Plan</button>
          </div>
          {result.technologyDetection.source && (
            <>
              <h3 style={{ margin: '0 0 0.4rem', fontSize: '0.94rem', color: '#0b1f3a' }}>Source Code ({result.technologyDetection.source.appType})</h3>
              <dl className="sat-meta-grid">
                <TechList title="Languages" items={result.technologyDetection.source.languages} />
                <TechList title="Frontend" items={result.technologyDetection.source.frontendFrameworks} />
                <TechList title="Backend" items={result.technologyDetection.source.backendFrameworks} />
                <TechList title="CMS" items={result.technologyDetection.source.cms} />
                <TechList title="Ecosystems" items={result.technologyDetection.source.dependencyEcosystems} />
                <TechList title="Infrastructure" items={result.technologyDetection.source.infrastructureIndicators} />
                <TechList title="APIs" items={result.technologyDetection.source.apiIndicators} />
              </dl>
              {result.technologyDetection.source.unknownTechnologies.length > 0 && (
                <p className="sat-note"><strong>Unknown:</strong> {result.technologyDetection.source.unknownTechnologies.join(' ')}</p>
              )}
            </>
          )}
          {result.technologyDetection.website && (
            <div style={{ marginTop: '0.85rem' }}>
              <h3 style={{ margin: '0 0 0.4rem', fontSize: '0.94rem', color: '#0b1f3a' }}>Website Headers ({result.technologyDetection.website.appType})</h3>
              <p className="sat-note">{result.technologyDetection.website.limitations.join(' ')}</p>
            </div>
          )}
        </section>
      )}

      {/* Stage 4: Automatic Scanner Plan */}
      {stage === 'plan' && result && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>Automatic Scanner Execution Plan</h2>
              <p className="sat-sub">Native pure-JS scanners run directly; optional Docker scanners remain separate.</p>
            </div>
            <button type="button" className="sat-btn-primary" onClick={() => setStage('results')}>View Results</button>
          </div>
          <div className="sat-table-wrap">
            <table className="sat-table">
              <thead><tr><th>Scanner</th><th>Method</th><th>State</th><th>Reason</th></tr></thead>
              <tbody>
                {result.scannerPlan.map((p) => (
                  <tr key={p.scannerId}>
                    <td><strong>{p.scannerName}</strong></td>
                    <td><code>{p.executionMethod}</code></td>
                    <td><span className={p.state === 'selected' ? 'sat-badge sat-badge-ok' : p.state === 'restricted' ? 'sat-badge sat-badge-warn' : 'sat-badge sat-badge-off'}>{p.state}</span></td>
                    <td>{p.selectionReason || p.skipReason || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Stage 5: Honest Synchronous Execution State */}
      {stage === 'progress' && (
        <section className="sat-progress-box" aria-live="polite">
          <h2 style={{ margin: 0, color: '#0b1f3a' }}>Running Automated Assessment…</h2>
          <p className="sat-sub">
            Waiting for synchronous hosted backend response (no simulated progress percentage). Native analyzers run without Docker or a local worker.
          </p>
        </section>
      )}

      {/* Stage 6: Unified Results */}
      {stage === 'results' && result && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>{result.projectName} — Unified Results</h2>
              <p className="sat-sub"><code>{result.assessmentId}</code> · Docker dependency: <strong>No</strong> · {result.executionStatus.completed.length} completed, {result.executionStatus.failed.length} failed, {result.executionStatus.restricted.length} restricted</p>
            </div>
            <div className="sat-btn-row">
              <button type="button" className="sat-btn-secondary" onClick={() => setStage('tech')}>Tech Stack</button>
              <button type="button" className="sat-btn-secondary" onClick={() => setStage('plan')}>Scanner Plan</button>
              <button type="button" className="sat-btn-primary" onClick={() => setStage('report')}>Final Report</button>
            </div>
          </div>

          <div className="sat-kpi-grid">
            <div className="sat-kpi"><span>Total</span><strong>{result.summary.total}</strong></div>
            <div className="sat-kpi"><span>Critical</span><strong>{result.summary.critical}</strong></div>
            <div className="sat-kpi"><span>High</span><strong>{result.summary.high}</strong></div>
            <div className="sat-kpi"><span>Medium</span><strong>{result.summary.medium}</strong></div>
            <div className="sat-kpi"><span>Low / Info</span><strong>{result.summary.low + result.summary.info}</strong></div>
          </div>

          {result.findings.length === 0 ? (
            <p className="sat-note">No findings reported within the evaluated scope. Zero findings does not establish that an application is free of vulnerabilities.</p>
          ) : (
            <div className="sat-finding-list">
              {result.findings.map((f, idx) => (
                <article key={`${f.ruleId}-${idx}`} className={`sat-finding-card sev-${f.severity}`}>
                  <div className="sat-finding-head">
                    <span className={`sat-badge sat-sev-${f.severity}`}>{f.severity.toUpperCase()}</span>
                    <code>{f.ruleId}</code>
                    <strong>{f.title}</strong>
                    <span className="sat-badge sat-badge-info">{f.sourceChannel === 'live_website' ? 'Live Website' : 'Source Code'}</span>
                  </div>
                  <div className="sat-finding-body">
                    {f.location && <p><strong>Location:</strong> {f.location}</p>}
                    {f.evidence && <p><strong>Evidence:</strong> {f.evidence}</p>}
                    {f.impact && <p><strong>Impact:</strong> {f.impact}</p>}
                    {f.remediation && <p><strong>Remediation:</strong> {f.remediation}</p>}
                  </div>
                </article>
              ))}
            </div>
          )}

          {result.limitations.length > 0 && (
            <p className="sat-note" style={{ marginTop: '0.8rem' }}><strong>Limitations:</strong> {result.limitations.join(' ')}</p>
          )}
        </section>
      )}

      {/* Stage 7: Final Report */}
      {stage === 'report' && result && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>Final Assessment Report — <code>{result.assessmentId}</code></h2>
              <p className="sat-sub">Key-sorted canonical payload SHA-256: <code>{result.integritySha256}</code> (not a digital signature)</p>
            </div>
            <button type="button" className="sat-btn-secondary" onClick={() => setStage('mode')}>New Assessment</button>
          </div>
          {savedMsg && <p role="status" className="sat-badge sat-badge-ok" style={{ marginBottom: '0.7rem' }}>{savedMsg}</p>}
          <div className="sat-export-grid">
            <div className="sat-export-card">
              <strong>Comprehensive PDF</strong>
              <button
                type="button"
                className="sat-btn-primary"
                disabled={!result.subReports.length}
                onClick={() => downloadPdfReport(`sentinelaudit-${result.assessmentId.toLowerCase()}.pdf`, result.subReports, {
                  title: `${result.projectName} (${result.assessmentId})`,
                  targetName: result.targetUrl || result.projectName,
                })}
              >
                <Download size={14} /> Download PDF
              </button>
            </div>
            <div className="sat-export-card">
              <strong>Structured JSON</strong>
              <button type="button" className="sat-btn-secondary" onClick={() => downloadText(`sentinelaudit-${result.assessmentId.toLowerCase()}.json`, JSON.stringify(result, null, 2), 'application/json')}>
                <Download size={14} /> Export JSON
              </button>
            </div>
            <div className="sat-export-card">
              <strong>Markdown Summary</strong>
              <button type="button" className="sat-btn-secondary" onClick={() => downloadText(`sentinelaudit-${result.assessmentId.toLowerCase()}.md`, formatAssessmentMarkdown(result), 'text/markdown')}>
                <Download size={14} /> Export Markdown
              </button>
            </div>
            <div className="sat-export-card">
              <strong>Save to Reports Archive</strong>
              <button type="button" className="sat-btn-secondary" disabled={!result.subReports.length} onClick={handleSaveSnapshot}>
                <Save size={14} /> Save Snapshot
              </button>
            </div>
          </div>
        </section>
      )}
    </section>
  );
}
