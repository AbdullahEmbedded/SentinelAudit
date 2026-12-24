// UnifiedScanHistory.tsx — Persistent searchable, filterable, paginated scanner history.
// Combines Neon-backed Docker worker jobs (Gitleaks + Trivy) with saved native static,
// passive HTTP/TLS, and external report import scans (up to 200 records, no 20-record cap).
import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Save } from 'lucide-react';
import { downloadPdfReport } from '../services/pdf-report';
import { fetchWorkerJobs } from '../services/worker-api';
import {
  createReportSnapshot,
  friendlyToolLabel,
  loadSavedScans,
  type SavedScanRecord,
} from '../services/report-store';
import '../styles/tools-redesign.css';

const SCAN_PAGE_SIZE = 15;

export function UnifiedScanHistory() {
  const [localScans, setLocalScans] = useState<SavedScanRecord[]>(() => loadSavedScans());
  const [workerScans, setWorkerScans] = useState<SavedScanRecord[]>([]);
  const [toolFilter, setToolFilter] = useState('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [notice, setNotice] = useState('');

  useEffect(() => {
    setLocalScans(loadSavedScans());
    let active = true;
    fetchWorkerJobs()
      .then((res) => {
        if (!active) return;
        const rows = (res.jobs ?? [])
          .filter((j) => Boolean(j.result?.report))
          .map((j) => ({
            id: `worker-${j.jobId}`,
            label: `${friendlyToolLabel(j.scannerId)} · ${j.fixtureId ?? 'default'}`,
            profileOrFormat: j.fixtureId ?? 'default',
            target: `Job ${j.jobId.slice(0, 8)}`,
            savedAt: j.updatedAt ?? j.createdAt ?? new Date().toISOString(),
            report: j.result!.report!,
          }));
        setWorkerScans(rows);
      })
      .catch(() => {
        // Non-owner or worker unavailable — still display local saved scans
      });
    return () => { active = false; };
  }, []);

  const allScans = useMemo(() => {
    const map = new Map<string, SavedScanRecord>();
    for (const s of [...workerScans, ...localScans]) {
      if (!map.has(s.id)) map.set(s.id, s);
    }
    return Array.from(map.values()).sort((a, b) => new Date(b.savedAt).getTime() - new Date(a.savedAt).getTime());
  }, [workerScans, localScans]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allScans
      .filter((s) => (toolFilter ? s.report.capability === toolFilter : true))
      .filter((s) => {
        if (!q) return true;
        return (
          s.label.toLowerCase().includes(q) ||
          s.report.originLabel.toLowerCase().includes(q) ||
          (s.target ?? '').toLowerCase().includes(q) ||
          s.report.integritySha256.toLowerCase().includes(q)
        );
      });
  }, [allScans, toolFilter, search]);

  useEffect(() => { setPage(1); }, [toolFilter, search]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / SCAN_PAGE_SIZE));
  const curPage = Math.min(page, totalPages);
  const pageRows = filtered.slice((curPage - 1) * SCAN_PAGE_SIZE, curPage * SCAN_PAGE_SIZE);

  function saveSnapshot(rec: SavedScanRecord) {
    const snap = createReportSnapshot({
      title: `${rec.label} Report`,
      targetName: rec.target || rec.label,
      includedScanIds: [rec.id],
      reports: [rec.report],
    });
    setNotice(`Saved ${snap.reportId} to Reports.`);
  }

  return (
    <section className="sat-card" aria-label="Security scanner run history" style={{ marginTop: '1rem' }}>
      <div className="sat-card-head">
        <div>
          <h2>Security Scanner History ({filtered.length})</h2>
          <p className="sat-sub">
            Unified view of Docker worker jobs (Neon) and native, passive HTTP/TLS, and imported report runs.
          </p>
        </div>
        <div className="sat-btn-row">
          <Link className="sat-btn-secondary" to="/reports">Open Reports</Link>
          <Link className="sat-btn-primary" to="/tools">Open Security Tools</Link>
        </div>
      </div>

      {notice && <p role="status" className="sat-badge sat-badge-ok" style={{ marginBottom: '0.6rem' }}>{notice}</p>}

      <div className="sat-filters" style={{ marginBottom: '0.75rem' }}>
        <label>
          Scanner
          <select value={toolFilter} onChange={(e) => setToolFilter(e.target.value)}>
            <option value="">All Scanners</option>
            <option value="static_dockerfile">Dockerfile Security</option>
            <option value="static_deps">Dependency Manifests</option>
            <option value="static_openapi">OpenAPI JSON</option>
            <option value="static_config">Application Config</option>
            <option value="live_http_tls">Passive HTTP/TLS</option>
            <option value="import_reports">External Report Imports</option>
            <option value="docker_gitleaks">Gitleaks (Docker)</option>
            <option value="docker_trivy_config">Trivy Config (Docker)</option>
          </select>
        </label>
        <label>
          Search
          <input type="text" placeholder="Tool, target, SHA-256…" value={search} onChange={(e) => setSearch(e.target.value)} />
        </label>
      </div>

      {pageRows.length === 0 ? (
        <p className="sat-note">No security scanner runs match the current filter.</p>
      ) : (
        <>
          <div className="sat-table-wrap">
            <table className="sat-table">
              <thead>
                <tr>
                  <th>Scanner</th>
                  <th>Provenance</th>
                  <th>Findings</th>
                  <th>Payload SHA-256</th>
                  <th>Timestamp</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {pageRows.map((rec) => (
                  <tr key={rec.id}>
                    <td>
                      <strong>{rec.label}</strong>
                      {rec.target && <div className="sat-note" style={{ margin: 0 }}>{rec.target}</div>}
                    </td>
                    <td>{rec.report.originLabel}</td>
                    <td>{rec.report.summary.total}</td>
                    <td><code>{rec.report.integritySha256.slice(0, 14)}…</code></td>
                    <td>{new Date(rec.savedAt).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' })}</td>
                    <td>
                      <div className="sat-btn-row">
                        <button
                          type="button"
                          className="sat-btn-primary"
                          onClick={() => downloadPdfReport(`sentinelaudit-${rec.report.capability}-${rec.id.slice(0, 8)}.pdf`, rec.report, { targetName: rec.target || rec.label })}
                        >
                          <Download size={14} /> PDF
                        </button>
                        <button type="button" className="sat-btn-secondary" onClick={() => saveSnapshot(rec)}>
                          <Save size={14} /> Save
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {totalPages > 1 && (
            <div className="sat-btn-row" style={{ marginTop: '0.7rem', justifyContent: 'flex-end' }}>
              <button type="button" className="sat-btn-secondary" disabled={curPage <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</button>
              <span className="sat-note" style={{ margin: 0 }}>Page {curPage} of {totalPages}</span>
              <button type="button" className="sat-btn-secondary" disabled={curPage >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>Next</button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
