// WorkerJobsPanel.tsx — Professional owner-only Docker Worker scanner panel.
// Fixes stale selectedJob state via live selectedJobId lookup against Neon history.
// Renders detailed normalized findings, severity summary cards, structured scan history table,
// and exact selected-job JSON/Markdown exports. Pure React text nodes (no XSS).
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { formatReportMarkdown, OperationalApiError } from '../services/operational-api';
import { downloadPdfReport } from '../services/pdf-report';
import {
  enqueueWorkerJob,
  fetchWorkerJobs,
  fetchWorkerStatus,
  formatWorkerError,
  type WorkerJobRecord,
  type WorkerStatus,
} from '../services/worker-api';
import '../styles/worker-panel.css';

function download(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function formatTime(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'medium' });
}

function scannerLabel(id: string): string {
  if (id === 'gitleaks') return 'Gitleaks (Secrets)';
  if (id === 'trivy') return 'Trivy Config (IaC)';
  return id;
}

function statusPillClass(status: string): string {
  if (status === 'completed') return 'sa-pill sa-pill-ok';
  if (status === 'failed' || status === 'expired') return 'sa-pill sa-pill-off';
  return 'sa-pill sa-pill-warn';
}

type Props = {
  selectedScanner?: 'gitleaks' | 'trivy';
  onScannerChange?: (id: 'gitleaks' | 'trivy') => void;
  onStatusUpdate?: (st: WorkerStatus | null) => void;
  panelRef?: React.RefObject<HTMLElement | null>;
};

export function WorkerJobsPanel({ selectedScanner, onScannerChange, onStatusUpdate, panelRef }: Props) {
  const [status, setStatus] = useState<WorkerStatus | null>(null);
  const [jobs, setJobs] = useState<WorkerJobRecord[]>([]);
  const [denied, setDenied] = useState(false);
  const [localScanner, setLocalScanner] = useState<'gitleaks' | 'trivy'>('gitleaks');
  const [fixtureId, setFixtureId] = useState<'synth-pos' | 'synth-neg'>('synth-pos');
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reqSeq = useRef(0);

  const scannerId = selectedScanner ?? localScanner;
  const setScannerId = (next: 'gitleaks' | 'trivy') => {
    setLocalScanner(next);
    onScannerChange?.(next);
    setError(null);
  };

  const refresh = useCallback(async () => {
    const id = ++reqSeq.current;
    try {
      const [st, hist] = await Promise.all([fetchWorkerStatus(), fetchWorkerJobs()]);
      if (id !== reqSeq.current) return;
      const list = hist.jobs ?? [];
      setStatus(st);
      setJobs(list);
      setDenied(false);
      onStatusUpdate?.(st);
      // Auto-select latest job only when nothing is selected yet
      setSelectedJobId((curr) => (curr && list.some((j) => j.jobId === curr) ? curr : (list[0]?.jobId ?? null)));
    } catch (err) {
      if (id !== reqSeq.current) return;
      if (err instanceof OperationalApiError && (err.status === 401 || err.status === 403 || err.status === 404)) {
        setDenied(true);
        onStatusUpdate?.(null);
      }
    }
  }, [onStatusUpdate]);

  const hasActiveJob = jobs.some((j) => j.status === 'queued' || j.status === 'running');

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    // Adaptive rate-limit-safe polling: 8s while a job is actively queued/running, 45s when idle, paused when tab hidden
    const intervalMs = hasActiveJob ? 8_000 : 45_000;
    const timer = window.setInterval(() => {
      if (!document.hidden) void refresh();
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [refresh, hasActiveJob]);

  if (denied || !status) return null;

  const scannerReady = status.online && status.dockerReady && status.scanners.includes(scannerId);
  const selectedJob = jobs.find((j) => j.jobId === selectedJobId) ?? null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!scannerReady) {
      setError(`Local Docker worker does not currently report "${scannerLabel(scannerId)}" ready.`);
      return;
    }
    setSubmitting(true);
    try {
      const { job } = await enqueueWorkerJob(scannerId, fixtureId);
      // Immediately prepend and select the newly submitted job
      setJobs((prev) => [job, ...prev.filter((j) => j.jobId !== job.jobId)]);
      setSelectedJobId(job.jobId);
      void refresh();
    } catch (err) {
      setError(formatWorkerError(err));
      // Refresh history in case the request completed server-side before a client network drop
      void refresh();
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section ref={panelRef as React.RefObject<HTMLElement>} className="flow-card sa-worker-panel" aria-label="Docker Security Scanners (Owner)">
      <div className="sa-worker-header">
        <div>
          <h2>Docker Security Scanners</h2>
          <p className="flow-note" style={{ margin: '0.2rem 0 0' }}>
            Isolated container execution (--network=none, --read-only, non-root, pinned @sha256 digest). Trivy runs IaC/config policy only.
          </p>
        </div>
        <div className="sa-worker-badges">
          <span className={status.online ? 'sa-pill sa-pill-ok' : 'sa-pill sa-pill-off'}>
            {status.online ? 'Worker Online' : 'Worker Offline'}
          </span>
          <span className={status.dockerReady ? 'sa-pill sa-pill-ok' : 'sa-pill sa-pill-warn'}>
            {status.dockerReady ? 'Docker Ready' : 'Docker Unavailable'}
          </span>
          <span className="sa-pill">
            {status.queuedJobs} queued · {status.runningJobs} running
          </span>
        </div>
      </div>

      <form className="sa-worker-form" onSubmit={handleSubmit}>
        <label className="sa-worker-field">
          <span>Scanner</span>
          <select value={scannerId} onChange={(e) => setScannerId(e.target.value as 'gitleaks' | 'trivy')}>
            <option value="gitleaks">Gitleaks — Secrets Detection</option>
            <option value="trivy">Trivy Config — Dockerfile / IaC Policy</option>
          </select>
        </label>
        <label className="sa-worker-field">
          <span>Controlled Fixture</span>
          <select value={fixtureId} onChange={(e) => setFixtureId(e.target.value as 'synth-pos' | 'synth-neg')}>
            <option value="synth-pos">Synthetic Positive (Expected Findings)</option>
            <option value="synth-neg">Synthetic Negative (Clean Baseline)</option>
          </select>
        </label>
        <div className="sa-worker-actions">
          <button type="submit" className="sa-btn-primary" disabled={submitting || !scannerReady}>
            {submitting ? 'Queueing…' : 'Run Security Scan'}
          </button>
          <button type="button" className="sa-btn-secondary" onClick={() => { void refresh(); }}>
            Refresh
          </button>
        </div>
      </form>

      {error && <p role="alert" className="sa-pill sa-pill-off">{error}</p>}

      {selectedJob && (
        <div className="sa-results-box">
          <div className="sa-results-header">
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', alignItems: 'center' }}>
              <strong>{scannerLabel(selectedJob.scannerId)}</strong>
              <span className={statusPillClass(selectedJob.status)}>{selectedJob.status}</span>
              <span className="sa-pill">Job {selectedJob.jobId.slice(0, 8)}</span>
              <span className="sa-pill">{selectedJob.fixtureId ?? 'default'}</span>
            </div>
            {selectedJob.result?.report && (
              <div className="sa-worker-actions">
                <button
                  type="button"
                  className="sa-btn-primary"
                  onClick={() => downloadPdfReport(
                    `sentinelaudit-${selectedJob.scannerId}-${selectedJob.jobId.slice(0, 8)}.pdf`,
                    selectedJob.result!.report!,
                    { targetName: `${scannerLabel(selectedJob.scannerId)} (${selectedJob.fixtureId ?? 'default'})` }
                  )}
                >
                  Download PDF
                </button>
                <button
                  type="button"
                  className="sa-btn-secondary"
                  onClick={() => download(`sentinelaudit-${selectedJob.scannerId}-${selectedJob.jobId.slice(0, 8)}.json`, JSON.stringify(selectedJob.result!.report, null, 2), 'application/json')}
                >
                  Export JSON
                </button>
                <button
                  type="button"
                  className="sa-btn-secondary"
                  onClick={() => download(`sentinelaudit-${selectedJob.scannerId}-${selectedJob.jobId.slice(0, 8)}.md`, formatReportMarkdown(selectedJob.result!.report!), 'text/markdown')}
                >
                  Export Markdown
                </button>
              </div>
            )}
          </div>

          {selectedJob.status === 'queued' || selectedJob.status === 'running' ? (
            <p className="sa-empty">Waiting for isolated Docker container execution… (auto-refreshing every 8s while active)</p>
          ) : selectedJob.result?.report ? (
            <>
              <div className="sa-sev-grid">
                <div className="sa-sev-tile"><span>Total</span><strong>{selectedJob.result.report.summary.total}</strong></div>
                <div className="sa-sev-tile"><span>Critical</span><strong>{selectedJob.result.report.summary.critical}</strong></div>
                <div className="sa-sev-tile"><span>High</span><strong>{selectedJob.result.report.summary.high}</strong></div>
                <div className="sa-sev-tile"><span>Medium</span><strong>{selectedJob.result.report.summary.medium}</strong></div>
                <div className="sa-sev-tile"><span>Low / Info</span><strong>{selectedJob.result.report.summary.low + selectedJob.result.report.summary.info}</strong></div>
              </div>
              <div className="sa-finding-meta">
                Provenance: <strong>{selectedJob.result.report.originLabel}</strong> · Integrity SHA-256: <code>{selectedJob.result.report.integritySha256.slice(0, 16)}…</code>
              </div>
              {selectedJob.result.report.findings.length === 0 ? (
                <p className="sa-empty">No findings detected for this scan.</p>
              ) : (
                <div className="sa-findings-list">
                  {selectedJob.result.report.findings.map((f) => (
                    <article key={`${f.ruleId}-${f.index}`} className="sa-finding-card">
                      <div className="sa-finding-head">
                        <span className={`sa-sev-badge sa-sev-${f.severity}`}>{f.severity}</span>
                        <code>{f.ruleId}</code>
                        <strong>{f.title}</strong>
                      </div>
                      {f.evidence && <div className="sa-finding-meta"><strong>Evidence:</strong> {f.evidence}</div>}
                      {f.remediation && <div className="sa-finding-meta"><strong>Remediation:</strong> {f.remediation}</div>}
                    </article>
                  ))}
                </div>
              )}
            </>
          ) : (
            <p className="sa-empty">{selectedJob.result?.summary || 'No report data recorded for this job.'}</p>
          )}
        </div>
      )}

      <div>
        <div className="sa-results-header" style={{ marginBottom: '0.5rem' }}>
          <h3 style={{ margin: 0, fontSize: '0.95rem' }}>Persistent Scan History ({jobs.length})</h3>
          {jobs.some((j) => Boolean(j.result?.report)) && (
            <button
              type="button"
              className="sa-btn-secondary"
              onClick={() => {
                const completed = jobs.filter((j) => j.result?.report).map((j) => j.result!.report!);
                downloadPdfReport('sentinelaudit-combined-assessment.pdf', completed, {
                  title: 'Combined Security Assessment Report',
                  targetName: `${completed.length} completed Docker worker scan(s)`,
                });
              }}
            >
              Download Combined PDF
            </button>
          )}
        </div>
        {jobs.length === 0 ? (
          <p className="sa-empty">No Docker worker scans recorded yet.</p>
        ) : (
          <div className="sa-table-wrap">
            <table className="sa-history-table">
              <thead>
                <tr>
                  <th>Job</th>
                  <th>Scanner</th>
                  <th>Fixture</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((j) => (
                  <tr
                    key={j.jobId}
                    className={j.jobId === selectedJobId ? 'sa-row-selected' : undefined}
                    onClick={() => setSelectedJobId(j.jobId)}
                  >
                    <td><code>{j.jobId.slice(0, 8)}</code></td>
                    <td>{scannerLabel(j.scannerId)}</td>
                    <td>{j.fixtureId ?? 'default'}</td>
                    <td><span className={statusPillClass(j.status)}>{j.status}</span></td>
                    <td>{j.result?.report ? j.result.report.summary.total : '—'}</td>
                    <td>{formatTime(j.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
