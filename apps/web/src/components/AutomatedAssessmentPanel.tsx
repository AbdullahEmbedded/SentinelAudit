// AutomatedAssessmentPanel.tsx — 7-Stage Unified New Security Assessment Workflow.
// Stages: 1. Mode  2. Input  3. Tech Detection  4. Scanner Plan  5. Execution  6. Results  7. Report
// Honest synchronous execution (no fabricated progress percentages). No unsupported ZIP advertised.
import { useEffect, useRef, useState, type ChangeEvent } from 'react';
import { Download, FileCode2, Globe, Layers, Save, Trash2 } from 'lucide-react';
import {
  AssessmentApiError,
  formatAssessmentMarkdown,
  runAutomatedAssessmentApi,
  type AssessmentMode,
  type AutomatedAssessmentResult,
  type DetectionEntry,
  type OptionalDockerJobRef,
} from '../services/assessment-api';
import { downloadPdfReport } from '../services/pdf-report';
import { createReportSnapshot, saveScanRecord } from '../services/report-store';
import { fetchWorkerJob } from '../services/worker-api';
import '../styles/tools-redesign.css';

const MAX_FILES = 100;
const MAX_FILE_BYTES = 256 * 1024;
const MAX_TOTAL_BYTES = 2 * 1024 * 1024;

type StageId = 'mode' | 'input' | 'tech' | 'plan' | 'progress' | 'results' | 'report';
const STAGE_ORDER: StageId[] = ['mode', 'input', 'tech', 'plan', 'progress', 'results', 'report'];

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
  const [scopeDescription, setScopeDescription] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [targetUrl, setTargetUrl] = useState('');
  const [files, setFiles] = useState<Array<{ path: string; content: string; bytes: number }>>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AutomatedAssessmentResult | null>(null);
  const [savedMsg, setSavedMsg] = useState('');
  const [optionalJobNote, setOptionalJobNote] = useState('');
  const fileRef = useRef<HTMLInputElement | null>(null);
  const mergedJobIdsRef = useRef<Set<string>>(new Set());
  const pollCountRef = useRef<number>(0);

  // Poll any enqueued optional Docker scanner jobs and merge completed findings into the single unified report.
  // Keyed strictly on assessmentId so status transitions (queued -> running) never reset the bounded poll budget.
  useEffect(() => {
    const assessmentId = result?.assessmentId;
    const initialJobs = result?.optionalJobs ?? [];
    if (!assessmentId || !initialJobs.some((j) => j.status === 'queued' || j.status === 'running')) return;

    const trackedJobIds = initialJobs.map((j) => ({ jobId: j.jobId, scannerId: j.scannerId }));
    const knownStatus = new Map<string, OptionalDockerJobRef['status']>(
      initialJobs.map((j) => [j.jobId, j.status])
    );
    const projectNameSnap = result.projectName;
    const targetSnap = result.targetUrl || result.projectName;

    let cancelled = false;
    const MAX_POLLS = 30; // ~3 min at 6s intervals (covers 2 sequential Docker jobs at 30s worker poll + scan time)
    let timer: number | undefined;
    const VALID_SEVS = new Set(['critical', 'high', 'medium', 'low', 'info']);

    const tick = async () => {
      if (cancelled) return;
      pollCountRef.current += 1;
      const attempt = pollCountRef.current;
      const updates = new Map<string, { status: OptionalDockerJobRef['status']; summary?: string | null; report?: AutomatedAssessmentResult['subReports'][number] | null }>();

      for (const job of trackedJobIds) {
        if (cancelled) return;
        const cur = knownStatus.get(job.jobId);
        if (cur !== 'queued' && cur !== 'running') continue;
        try {
          const { job: latest } = await fetchWorkerJob(job.jobId);
          updates.set(job.jobId, {
            status: latest.status,
            summary: latest.result?.summary ?? null,
            report: latest.result?.report ?? null,
          });
        } catch {
          // Keep current state on transient network failure; finalized below if MAX_POLLS reached.
        }
      }

      if (cancelled) return;
      const timedOut = attempt >= MAX_POLLS;

      // Determine transitions & run side effects (mergedJobIdsRef + localStorage saveScanRecord) OUTSIDE setResult.
      const completedToMerge: Array<{ jobId: string; scannerId: OptionalDockerJobRef['scannerId']; scannerTag: string; summary: string | null; report: AutomatedAssessmentResult['subReports'][number] | null }> = [];
      const failedToMerge: Array<{ jobId: string; scannerTag: string; status: 'failed' | 'expired'; reason: string }> = [];
      const statusOnlyUpdates = new Map<string, { status: OptionalDockerJobRef['status']; summary: string | null }>();

      for (const job of trackedJobIds) {
        const prevStatus = knownStatus.get(job.jobId);
        if (prevStatus !== 'queued' && prevStatus !== 'running') continue;
        const u = updates.get(job.jobId);
        const scannerTag = job.scannerId === 'gitleaks' ? 'docker_gitleaks' : 'docker_trivy_config';
        if (u) {
          knownStatus.set(job.jobId, u.status);
          statusOnlyUpdates.set(job.jobId, { status: u.status, summary: u.summary ?? null });
          if (u.status === 'completed' && !mergedJobIdsRef.current.has(job.jobId)) {
            mergedJobIdsRef.current.add(job.jobId);
            if (u.report) {
              saveScanRecord({
                id: `${assessmentId}-${scannerTag}-${u.report.integritySha256.slice(0, 6)}`,
                label: `${projectNameSnap} · ${scannerTag}`,
                target: targetSnap,
                report: u.report,
              });
            }
            completedToMerge.push({
              jobId: job.jobId,
              scannerId: job.scannerId,
              scannerTag,
              summary: u.summary ?? null,
              report: u.report ?? null,
            });
          } else if ((u.status === 'failed' || u.status === 'expired') && !mergedJobIdsRef.current.has(job.jobId)) {
            mergedJobIdsRef.current.add(job.jobId);
            const reason = u.summary || `Optional worker job ${u.status}.`;
            failedToMerge.push({ jobId: job.jobId, scannerTag, status: u.status, reason });
          } else if (timedOut && (u.status === 'queued' || u.status === 'running') && !mergedJobIdsRef.current.has(job.jobId)) {
            mergedJobIdsRef.current.add(job.jobId);
            knownStatus.set(job.jobId, 'expired');
            const reason = 'Local Docker worker did not finish before polling timeout; native results preserved.';
            statusOnlyUpdates.set(job.jobId, { status: 'expired', summary: reason });
            failedToMerge.push({ jobId: job.jobId, scannerTag, status: 'expired', reason });
          }
        } else if (timedOut && !mergedJobIdsRef.current.has(job.jobId)) {
          mergedJobIdsRef.current.add(job.jobId);
          knownStatus.set(job.jobId, 'expired');
          const reason = 'Local Docker worker did not finish before polling timeout; native results preserved.';
          statusOnlyUpdates.set(job.jobId, { status: 'expired', summary: reason });
          failedToMerge.push({ jobId: job.jobId, scannerTag, status: 'expired', reason });
        }
      }

      if (statusOnlyUpdates.size > 0 || completedToMerge.length > 0 || failedToMerge.length > 0) {
        setResult((prev) => {
          if (!prev || prev.assessmentId !== assessmentId || !prev.optionalJobs?.length) return prev;
          let findings = prev.findings;
          let subReports = prev.subReports;
          let completed = prev.executionStatus.completed;
          let failed = prev.executionStatus.failed;
          let limitations = prev.limitations;

          for (const cm of completedToMerge) {
            if (cm.report) {
              const newFindings = (cm.report.findings || []).map((f, idx) => ({
                ...f,
                index: findings.length + idx + 1,
                sourceChannel: 'source_code' as const,
              }));
              findings = [...findings, ...newFindings];
              subReports = [...subReports, cm.report];
            }
            completed = [...completed, { scannerId: cm.scannerTag, executionMethod: `local_worker_${cm.scannerId}` }];
          }

          for (const fm of failedToMerge) {
            failed = [...failed, { scannerId: fm.scannerTag, error: fm.reason }];
            limitations = [...limitations, `${fm.scannerTag}: ${fm.reason}`];
          }

          if (completedToMerge.length > 0) {
            const friendlyLabel = (id: string) =>
              id === 'docker_gitleaks' ? 'Gitleaks Secret Detection (Docker)'
                : id === 'docker_trivy_config' ? 'Trivy Configuration (Docker)'
                : prev.scannerPlan.find((p) => p.scannerId === id)?.scannerName || id;
            const allDoneDocker = Array.from(
              new Set(completed.filter((c) => c.scannerId.startsWith('docker_')).map((c) => c.scannerId))
            );
            limitations = limitations.filter(
              (line) =>
                !line.startsWith('Optional Docker scanners (Gitleaks/Trivy) were NOT executed on custom input') &&
                !line.startsWith('Optional Docker scanner(s) selected for asynchronous custom-input execution:') &&
                !line.startsWith('Optional Docker scanner(s) NOT executed on custom input:') &&
                !line.startsWith('Optional Docker scanner(s) executed on submitted source files:')
            );
            limitations = [
              ...limitations,
              `Optional Docker scanner(s) executed on submitted source files: ${allDoneDocker.map(friendlyLabel).join(', ')}.`,
            ];
            const notRunDocker = prev.scannerPlan
              .filter((p) => p.scannerId.startsWith('docker_') && !allDoneDocker.includes(p.scannerId) && p.state !== 'not_applicable')
              .map((p) => friendlyLabel(p.scannerId));
            if (notRunDocker.length > 0) {
              limitations.push(
                `Optional Docker scanner(s) NOT executed on custom input: ${notRunDocker.join(', ')}.`
              );
            }
          }

          const nextJobs = prev.optionalJobs.map((job) => {
            const st = statusOnlyUpdates.get(job.jobId);
            return st ? { ...job, status: st.status, summary: st.summary ?? job.summary ?? null } : job;
          });

          const summary = findings.reduce(
            (acc, f) => {
              acc.total += 1;
              if (VALID_SEVS.has(f.severity)) {
                acc[f.severity as 'critical' | 'high' | 'medium' | 'low' | 'info'] += 1;
              }
              return acc;
            },
            { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }
          );

          return {
            ...prev,
            optionalJobs: nextJobs,
            findings,
            subReports,
            summary,
            executionStatus: { ...prev.executionStatus, completed, failed },
            limitations,
          };
        });
      }

      const stillPending = trackedJobIds.some((j) => {
        const st = knownStatus.get(j.jobId);
        return st === 'queued' || st === 'running';
      });
      if (!timedOut && stillPending && !cancelled) {
        setOptionalJobNote(`Waiting for optional Docker scanner jobs (${attempt}/${MAX_POLLS})…`);
        timer = window.setTimeout(() => void tick(), 6000);
      } else {
        setOptionalJobNote('');
      }
    };

    setOptionalJobNote('Waiting for optional Docker scanner jobs…');
    timer = window.setTimeout(() => void tick(), 4000);
    return () => {
      cancelled = true;
      if (timer) window.clearTimeout(timer);
    };
  }, [result?.assessmentId]);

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
    if (!authorized) {
      setError('Confirm authorization before running this assessment.');
      return;
    }
    if (hasSource && files.length === 0) {
      setError('Select at least one supported source or configuration text file before running.');
      return;
    }
    if (hasUrl && !targetUrl.trim()) {
      setError('Enter an authorized HTTPS target URL.');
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
      mergedJobIdsRef.current.clear();
      pollCountRef.current = 0;
      setOptionalJobNote('');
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

  const activeIdx = STAGE_ORDER.indexOf(stage);

  return (
    <section className="sat-shell" aria-label="New Security Assessment">
      <nav className="sat-stepper" aria-label="Assessment workflow stages">
        {([
          ['mode', '1', 'Assessment Mode', true],
          ['input', '2', 'Input', true],
          ['tech', '3', 'Technology Detection', Boolean(result)],
          ['plan', '4', 'Scanner Plan', Boolean(result)],
          ['progress', '5', 'Execution', running],
          ['results', '6', 'Results', Boolean(result)],
          ['report', '7', 'Final Report', Boolean(result)],
        ] as Array<[StageId, string, string, boolean]>).map(([id, num, lbl, enabled]) => {
          const idx = STAGE_ORDER.indexOf(id);
          const isCurrent = stage === id;
          const isDone = !isCurrent && id !== 'progress' && (idx < activeIdx || Boolean(result));
          return (
            <button
              key={id}
              type="button"
              aria-current={isCurrent ? 'step' : undefined}
              className={`sat-step-btn ${isCurrent ? 'is-active' : isDone ? 'is-done' : ''}`}
              disabled={!enabled}
              onClick={() => setStage(id)}
            >
              <span className="sat-step-num">{num}</span>{lbl}
            </button>
          );
        })}
      </nav>

      {/* Stage 1: Mode */}
      {stage === 'mode' && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>New Security Assessment</h2>
              <p className="sat-sub">
                Automatically identify your application's technology stack, run applicable security scanners and generate a comprehensive security report.
              </p>
            </div>
          </div>
          <div className="sat-mode-grid" role="radiogroup" aria-label="Assessment mode">
            {([
              ['source_code', 'Source Code Assessment', 'Analyze uploaded source and configuration files for technology stack, policy risks, and suspected secrets.', FileCode2],
              ['url_only', 'Website URL Assessment', 'Passively inspect an authorized HTTPS URL for TLS configuration, security headers, and response indicators.', Globe],
              ['combined', 'Complete Security Assessment', 'Combine source code analysis and authorized website URL inspection into one unified report.', Layers],
            ] as Array<[AssessmentMode, string, string, typeof FileCode2]>).map(([id, title, desc, Icon]) => {
              const selected = mode === id;
              return (
                <button
                  key={id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  className={`sat-tool-card is-selectable ${selected ? 'is-selected' : ''}`}
                  onClick={() => setMode(id)}
                >
                  <div className="sat-tool-top" style={{ width: '100%' }}>
                    <span className="sat-tool-icon" aria-hidden="true"><Icon size={18} /></span>
                    <span className={selected ? 'sat-badge sat-badge-ok' : 'sat-badge sat-badge-off'}>{selected ? 'Selected' : 'Select'}</span>
                  </div>
                  <h3>{title}</h3>
                  <p className="sat-tool-cat">{desc}</p>
                </button>
              );
            })}
          </div>
          <div className="sat-btn-row" style={{ marginTop: '1rem' }}>
            <button type="button" className="sat-btn-primary" onClick={() => setStage('input')}>Continue to Input</button>
          </div>
        </section>
      )}

      {/* Stage 2: Input */}
      {stage === 'input' && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>Assessment Input — {mode === 'source_code' ? 'Source Code' : mode === 'url_only' ? 'Website URL' : 'Complete Assessment'}</h2>
              <p className="sat-sub">
                {mode === 'url_only'
                  ? 'Provide an authorized HTTPS website URL for passive security inspection.'
                  : `Multi-file text uploads supported (max ${MAX_FILES} files, 256 KiB/file, 2 MiB total). ZIP archive extraction is not enabled yet.`}
              </p>
            </div>
            <button type="button" className="sat-btn-secondary" onClick={() => setStage('mode')}>Change Mode</button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
            <label style={{ fontSize: '0.84rem', fontWeight: 600 }}>
              Project / Application Name
              <input className="sat-input" type="text" value={projectName} onChange={(e) => setProjectName(e.target.value)} placeholder="e.g. Demo Full-Stack App" maxLength={120} />
            </label>

            <label style={{ fontSize: '0.84rem', fontWeight: 600 }}>
              Scope Description (Optional)
              <input className="sat-input" type="text" value={scopeDescription} onChange={(e) => setScopeDescription(e.target.value)} placeholder="Describe the application components or target scope" maxLength={240} />
            </label>

            {hasUrl && (
              <label style={{ fontSize: '0.84rem', fontWeight: 600 }}>
                Authorized HTTPS URL
                <input className="sat-input" type="url" value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} placeholder="https://sentinelaudit.pages.dev" maxLength={256} />
              </label>
            )}

            {hasSource && (
              <div>
                <label style={{ display: 'block', fontSize: '0.84rem', fontWeight: 600, marginBottom: '0.35rem' }}>
                  Select Source / Configuration Files ({files.length}/{MAX_FILES} · {Math.round(totalBytes / 1024)} KiB / 2048 KiB)
                </label>
                <input ref={fileRef} className="sat-file-input" type="file" multiple onChange={handleFilesChange} />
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

            <label style={{ display: 'flex', alignItems: 'flex-start', gap: '0.55rem', fontSize: '0.84rem', color: '#1e293b', cursor: 'pointer', padding: '0.65rem 0.8rem', background: '#f8fafc', border: '1px solid #cbd5e1', borderRadius: '8px' }}>
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} style={{ marginTop: '2px' }} />
              <span>I confirm I am authorized to assess the submitted source files and/or target URL.</span>
            </label>

            {error && <p role="alert" className="sat-alert">{error}</p>}

            <div className="sat-btn-row">
              <button type="button" className="sat-btn-primary" disabled={running || !authorized} onClick={() => void handleRun()}>
                Run Security Assessment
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
              <p className="sat-sub">Applicable scanners are selected automatically based on detected technologies and current availability.</p>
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
            Running applicable security checks on the server. Results will open automatically when complete.
          </p>
        </section>
      )}

      {/* Stage 6: Unified Results */}
      {stage === 'results' && result && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>{result.projectName} — Unified Results</h2>
              <p className="sat-sub"><code>{result.assessmentId}</code> · {result.executionStatus.completed.length} completed, {result.executionStatus.failed.length} failed, {result.executionStatus.restricted.length} restricted</p>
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

          {optionalJobNote && (
            <p role="status" className="sat-note" style={{ marginBottom: '0.8rem' }}>{optionalJobNote}</p>
          )}
          {result.optionalJobs && result.optionalJobs.length > 0 && (
            <div className="sat-table-wrap" style={{ marginBottom: '0.8rem' }}>
              <table className="sat-table">
                <thead><tr><th>Optional Docker Scanner</th><th>Job ID</th><th>Status</th><th>Detail</th></tr></thead>
                <tbody>
                  {result.optionalJobs.map((j) => (
                    <tr key={j.jobId}>
                      <td><strong>{j.scannerId}</strong></td>
                      <td><code>{j.jobId.slice(0, 8)}</code></td>
                      <td><span className={j.status === 'completed' ? 'sat-badge sat-badge-ok' : j.status === 'failed' || j.status === 'expired' ? 'sat-badge sat-badge-warn' : 'sat-badge sat-badge-info'}>{j.status}</span></td>
                      <td>{j.summary || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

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
                  extraLimitations: result.limitations,
                  coverageRows: result.scannerPlan.map((p) => {
                    const opt = result.optionalJobs?.find((j) =>
                      (j.scannerId === 'gitleaks' && p.scannerId === 'docker_gitleaks') ||
                      (j.scannerId === 'trivy' && p.scannerId === 'docker_trivy_config')
                    );
                    const fail = result.executionStatus.failed.find((f) => f.scannerId === p.scannerId);
                    const done = result.executionStatus.completed.find((c) => c.scannerId === p.scannerId);
                    const status = opt?.status || (done ? 'completed' : fail ? 'failed' : p.state);
                    const detail = opt?.summary || fail?.error || p.skipReason || p.selectionReason || '—';
                    return { scanner: p.scannerName, status, detail };
                  }),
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
