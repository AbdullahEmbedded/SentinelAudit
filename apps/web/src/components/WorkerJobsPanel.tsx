// WorkerJobsPanel.tsx â€” Real owner-only UI for SentinelAudit isolated Docker worker scanners.
// Shows live worker online/offline status, Docker readiness, qualified scanner selection
// (Gitleaks + Trivy config only), bounded synthetic job submission, status tracking,
// normalized findings, remediation, persistent Neon history, and JSON/Markdown exports.
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { formatReportMarkdown, OperationalApiError } from '../services/operational-api';
import {
  enqueueWorkerJob,
  fetchWorkerJobs,
  fetchWorkerStatus,
  type WorkerJobRecord,
  type WorkerStatus,
} from '../services/worker-api';

function download(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function WorkerJobsPanel() {
  const [status, setStatus] = useState<WorkerStatus | null>(null);
  const [jobs, setJobs] = useState<WorkerJobRecord[]>([]);
  const [denied, setDenied] = useState(false);
  const [scannerId, setScannerId] = useState<'gitleaks' | 'trivy'>('gitleaks');
  const [fixtureId, setFixtureId] = useState<'synth-pos' | 'synth-neg'>('synth-pos');
  const [selectedJob, setSelectedJob] = useState<WorkerJobRecord | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [st, hist] = await Promise.all([fetchWorkerStatus(), fetchWorkerJobs()]);
      setStatus(st);
      setJobs(hist.jobs ?? []);
      setDenied(false);
    } catch (err) {
      if (err instanceof OperationalApiError && (err.status === 401 || err.status === 403 || err.status === 404)) {
        setDenied(true);
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => { void refresh(); }, 10_000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  if (denied || !status) return null;

  const scannerReady = status.online && status.dockerReady && status.scanners.includes(scannerId);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSelectedJob(null);
    if (!scannerReady) {
      setError(`Local Docker worker does not currently report "${scannerId}" ready.`);
      return;
    }
    setSubmitting(true);
    try {
      const { job } = await enqueueWorkerJob(scannerId, fixtureId);
      setSelectedJob(job);
      await refresh();
    } catch (err) {
      setError(err instanceof OperationalApiError ? `${err.status}: ${err.message}` : 'Failed to enqueue worker job.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="flow-card" aria-label="Isolated Docker Worker Scanners (Owner)">
      <div className="flow-top">
        <h2>Isolated Docker Worker (Owner)</h2>
        <strong>{status.online ? (status.dockerReady ? 'Online Â· Docker Ready' : 'Online Â· Docker Not Ready') : 'Worker Offline'}</strong>
      </div>
      <dl className="flow-meta">
        <div><dt>Active Scanners</dt><dd>{status.scanners.length ? status.scanners.join(', ') : 'None'}</dd></div>
        <div><dt>Queue</dt><dd>{status.queuedJobs} queued Â· {status.runningJobs} running</dd></div>
        <div><dt>Last Heartbeat</dt><dd>{status.lastSeenAt ?? 'Never'}</dd></div>
      </dl>
      <p className="flow-note">
        Containers run strictly inside --network=none --read-only --cap-drop=ALL with immutable @sha256 digests.
        Trivy executes IaC/config rules only (CVE scanning requires a separately synced offline DB volume).
      </p>

      <form onSubmit={handleSubmit} style={{ display: 'flex', flexWrap: 'wrap', gap: '0.75rem', alignItems: 'center' }}>
        <label>
          Qualified Scanner{' '}
          <select value={scannerId} onChange={(e) => { setScannerId(e.target.value as 'gitleaks' | 'trivy'); setError(null); }}>
            <option value="gitleaks">Gitleaks (Secrets)</option>
            <option value="trivy">Trivy config (IaC / Dockerfile)</option>
          </select>
        </label>
        <label>
          Controlled Fixture{' '}
          <select value={fixtureId} onChange={(e) => setFixtureId(e.target.value as 'synth-pos' | 'synth-neg')}>
            <option value="synth-pos">Synthetic Positive (Expected Findings)</option>
            <option value="synth-neg">Synthetic Negative (Clean Baseline)</option>
          </select>
        </label>
        <button type="submit" disabled={submitting || !scannerReady}>
          {submitting ? 'Queueingâ€¦' : 'Queue Docker Scan'}
        </button>
        <button type="button" onClick={() => { void refresh(); }}>Refresh</button>
      </form>

      {error && <p role="alert" className="flow-note">{error}</p>}

      {selectedJob && (
        <div style={{ marginTop: '1rem' }}>
          <h3>Job {selectedJob.jobId.slice(0, 8)} Â· {selectedJob.scannerId} Â· {selectedJob.status}</h3>
          {selectedJob.result?.summary && <p>{selectedJob.result.summary}</p>}
          {selectedJob.result?.report && (
            <>
              <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.5rem' }}>
                <button type="button" onClick={() => download(`sentinelaudit-worker-${selectedJob.scannerId}.json`, JSON.stringify(selectedJob.result!.report, null, 2), 'application/json')}>
                  Export JSON
                </button>
                <button type="button" onClick={() => download(`sentinelaudit-worker-${selectedJob.scannerId}.md`, formatReportMarkdown(selectedJob.result!.report!), 'text/markdown')}>
                  Export Markdown
                </button>
              </div>
              <ul>
                {selectedJob.result.report.findings.map((f) => (
                  <li key={`${f.ruleId}-${f.index}`}>
                    <strong>[{f.severity.toUpperCase()}] {f.ruleId}</strong> â€” {f.title}
                    {f.evidence && <div>Evidence: {f.evidence}</div>}
                    {f.remediation && <div>Remediation: {f.remediation}</div>}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}

      {jobs.length > 0 && (
        <div style={{ marginTop: '1rem' }}>
          <h3>Persistent Worker History ({jobs.length})</h3>
          <ul>
            {jobs.map((j) => (
              <li key={j.jobId}>
                <button type="button" onClick={() => setSelectedJob(j)}>
                  {j.scannerId} Â· {j.fixtureId ?? 'default'} Â· {j.status} Â· {j.result?.report ? `${j.result.report.summary.total} findings` : 'pending'} Â· {j.createdAt}
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
