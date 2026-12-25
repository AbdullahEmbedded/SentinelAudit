// Reports.tsx — Screen 8: Persistent Individual & Combined Reports Workspace.
// Computes independent SA-RPT- / SA-CMB- report IDs and canonical payload SHA-256 hashes.
// Guarantees every download exports strictly the selected report snapshot (never an unrelated scan).
import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, FileText, Layers, Trash2 } from 'lucide-react';
import { Overview } from '../components/AuditWorkflow';
import { formatReportMarkdown } from '../services/operational-api';
import { downloadPdfReport } from '../services/pdf-report';
import { fetchWorkerJobs } from '../services/worker-api';
import {
  createReportSnapshot,
  friendlyToolLabel,
  loadSavedReports,
  loadSavedScans,
  removeSavedReport,
  type SavedReportSnapshot,
  type SavedScanRecord,
} from '../services/report-store';
import '../styles/workflow.css';
import '../styles/tools-redesign.css';

function downloadText(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function fmtDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' });
}

export function Reports() {
  const [snapshots, setSnapshots] = useState<SavedReportSnapshot[]>(() => loadSavedReports());
  const [localScans, setLocalScans] = useState<SavedScanRecord[]>(() => loadSavedScans());
  const [workerScans, setWorkerScans] = useState<SavedScanRecord[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [activeReportId, setActiveReportId] = useState<string | null>(null);
  const [kindFilter, setKindFilter] = useState<'all' | 'individual' | 'combined'>('all');
  const [search, setSearch] = useState('');
  const [combinedTitle, setCombinedTitle] = useState('Combined Security Assessment Report');
  const [statusMsg, setStatusMsg] = useState('');

  useEffect(() => {
    setSnapshots(loadSavedReports());
    setLocalScans(loadSavedScans());
    let active = true;
    fetchWorkerJobs()
      .then((res) => {
        if (!active) return;
        const completed = (res.jobs ?? [])
          .filter((j) => Boolean(j.result?.report))
          .map((j) => ({
            id: `worker-${j.jobId}`,
            label: `${friendlyToolLabel(j.scannerId)} · ${j.fixtureId ?? 'default'}`,
            profileOrFormat: j.fixtureId ?? 'default',
            target: `Job ${j.jobId.slice(0, 8)}`,
            savedAt: j.updatedAt ?? j.createdAt ?? new Date().toISOString(),
            report: j.result!.report!,
          }));
        setWorkerScans(completed);
      })
      .catch(() => {
        // Non-owner or worker disabled — keep local scans silently
      });
    return () => {
      active = false;
    };
  }, []);

  const allAvailableScans = useMemo(() => {
    const map = new Map<string, SavedScanRecord>();
    for (const s of [...workerScans, ...localScans]) {
      if (!map.has(s.id)) map.set(s.id, s);
    }
    return Array.from(map.values()).sort((a, b) => new Date(b.savedAt).getTime() - new Date(a.savedAt).getTime());
  }, [workerScans, localScans]);

  const filteredSnapshots = useMemo(() => {
    const q = search.trim().toLowerCase();
    return snapshots
      .filter((s) => (kindFilter === 'all' ? true : s.kind === kindFilter))
      .filter((s) => {
        if (!q) return true;
        return (
          s.reportId.toLowerCase().includes(q) ||
          s.title.toLowerCase().includes(q) ||
          s.targetName.toLowerCase().includes(q) ||
          s.integritySha256.toLowerCase().includes(q)
        );
      });
  }, [snapshots, kindFilter, search]);

  const activeSnapshot = snapshots.find((s) => s.reportId === activeReportId) ?? filteredSnapshots[0] ?? null;

  function toggleScan(id: string) {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  function handleBuildSnapshot() {
    const chosen = allAvailableScans.filter((s) => selectedIds.includes(s.id));
    if (chosen.length === 0) return;
    const isCombined = chosen.length > 1;
    const snap = createReportSnapshot({
      title: isCombined ? combinedTitle.trim() || 'Combined Security Assessment Report' : `${chosen[0].label} Report`,
      targetName: isCombined ? `${chosen.length} selected assessment(s)` : (chosen[0].target || chosen[0].label),
      includedScanIds: chosen.map((c) => c.id),
      reports: chosen.map((c) => c.report),
    });
    setSnapshots(loadSavedReports());
    setActiveReportId(snap.reportId);
    setSelectedIds([]);
    setStatusMsg(`Saved immutable ${snap.kind} report ${snap.reportId}.`);
  }

  function handleDeleteSnapshot(reportId: string) {
    const next = removeSavedReport(reportId);
    setSnapshots(next);
    if (activeReportId === reportId) setActiveReportId(next[0]?.reportId ?? null);
  }

  function downloadSnapshotPdf(snap: SavedReportSnapshot) {
    downloadPdfReport(
      `sentinelaudit-${snap.reportId.toLowerCase()}.pdf`,
      snap.kind === 'combined' ? snap.reports : snap.reports[0],
      { title: snap.title, targetName: snap.targetName }
    );
  }

  function downloadSnapshotJson(snap: SavedReportSnapshot) {
    downloadText(
      `sentinelaudit-${snap.reportId.toLowerCase()}.json`,
      JSON.stringify(snap, null, 2),
      'application/json'
    );
  }

  function downloadSnapshotMd(snap: SavedReportSnapshot) {
    const body = snap.reports.map((r) => formatReportMarkdown(r)).join('\n\n---\n\n');
    const header = `# ${snap.title}\n\n- **Report ID:** \`${snap.reportId}\`\n- **Kind:** ${snap.kind}\n- **Canonical Payload SHA-256:** \`${snap.integritySha256}\`\n- **Included Scans:** ${snap.includedScanIds.join(', ')}\n\n`;
    downloadText(`sentinelaudit-${snap.reportId.toLowerCase()}.md`, header + body, 'text/markdown');
  }

  return (
    <div className="sa-brand workflow sat-shell">
      <section className="flow-section">
        <Overview page eyebrow="Report archive" title="Reports" status={`${snapshots.length} saved snapshot${snapshots.length === 1 ? '' : 's'}`}>
          View, verify, and download immutable individual (`SA-RPT-`) and combined (`SA-CMB-`) assessment reports.
          Every report calculates an independent SHA-256 over its canonical JSON assessment payload.
        </Overview>

        {statusMsg && <div className="sat-card" role="status"><strong>{statusMsg}</strong></div>}

        <section className="sat-card" aria-label="Build immutable report snapshot">
          <div className="sat-card-head">
            <div>
              <h2><Layers size={18} style={{ verticalAlign: 'middle', marginRight: '0.35rem' }} />Create Individual or Combined Snapshot</h2>
              <p className="sat-sub">Select one scan for an individual report or multiple scans for an immutable combined snapshot.</p>
            </div>
            <Link className="sat-btn-secondary" to="/tools">Run New Scan</Link>
          </div>
          {allAvailableScans.length === 0 ? (
            <p className="sat-note">No completed scans available yet. Run a scan in <Link to="/tools">Security Tools</Link> first.</p>
          ) : (
            <>
              <div className="sat-filters" style={{ marginBottom: '0.7rem' }}>
                <label style={{ flex: 1, minWidth: '220px' }}>
                  Combined Report Title
                  <input
                    className="sat-input"
                    type="text"
                    value={combinedTitle}
                    onChange={(e) => setCombinedTitle(e.target.value)}
                    maxLength={120}
                  />
                </label>
                <button
                  type="button"
                  className="sat-btn-primary"
                  disabled={selectedIds.length === 0}
                  onClick={handleBuildSnapshot}
                >
                  Save Snapshot ({selectedIds.length} selected)
                </button>
              </div>
              <div className="sat-table-wrap">
                <table className="sat-table sat-table-snapshots">
                  <thead>
                    <tr>
                      <th className="sat-col-pick">Pick</th>
                      <th className="sat-col-title">Assessment</th>
                      <th>Provenance</th>
                      <th className="sat-col-num">Findings</th>
                      <th className="sat-col-date">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {allAvailableScans.slice(0, 50).map((s) => (
                      <tr key={s.id} className={selectedIds.includes(s.id) ? 'is-selected' : undefined}>
                        <td className="sat-col-pick">
                          <input
                            type="checkbox"
                            aria-label={`Select ${s.label}`}
                            checked={selectedIds.includes(s.id)}
                            onChange={() => toggleScan(s.id)}
                          />
                        </td>
                        <td className="sat-col-title"><strong>{s.label}</strong></td>
                        <td>{s.report.originLabel}</td>
                        <td className="sat-col-num">{s.report.summary.total}</td>
                        <td className="sat-col-date">{fmtDate(s.savedAt)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </section>

        <section className="sat-card" aria-label="Saved reports list">
          <div className="sat-card-head">
            <div>
              <h2>Saved Reports ({filteredSnapshots.length})</h2>
              <p className="sat-sub">Downloads always export the selected snapshot verbatim.</p>
            </div>
            <div className="sat-filters">
              <label>
                Type
                <select value={kindFilter} onChange={(e) => setKindFilter(e.target.value as typeof kindFilter)}>
                  <option value="all">All Reports</option>
                  <option value="individual">Individual (SA-RPT-)</option>
                  <option value="combined">Combined (SA-CMB-)</option>
                </select>
              </label>
              <label>
                Search
                <input type="text" placeholder="ID, title, SHA-256…" value={search} onChange={(e) => setSearch(e.target.value)} />
              </label>
            </div>
          </div>

          {filteredSnapshots.length === 0 ? (
            <p className="sat-note">No saved report snapshots match the current filter.</p>
          ) : (
            <div className="sat-table-wrap">
              <table className="sat-table sat-table-reports">
                <thead>
                  <tr>
                    <th className="sat-col-id">Report ID</th>
                    <th className="sat-col-type">Type</th>
                    <th className="sat-col-title">Title</th>
                    <th className="sat-col-num">Findings</th>
                    <th className="sat-col-hash">Payload SHA-256</th>
                    <th className="sat-col-date">Created</th>
                    <th className="sat-col-actions">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredSnapshots.map((snap) => (
                    <tr
                      key={snap.reportId}
                      className={activeSnapshot?.reportId === snap.reportId ? 'is-selected' : undefined}
                      onClick={() => setActiveReportId(snap.reportId)}
                      style={{ cursor: 'pointer' }}
                    >
                      <td className="sat-col-id"><code>{snap.reportId}</code></td>
                      <td className="sat-col-type">
                        <span className={snap.kind === 'combined' ? 'sat-badge sat-badge-info' : 'sat-badge sat-badge-ok'}>
                          {snap.kind}
                        </span>
                      </td>
                      <td className="sat-col-title"><strong>{snap.title}</strong></td>
                      <td className="sat-col-num">{snap.summary.total}</td>
                      <td className="sat-col-hash"><code>{snap.integritySha256.slice(0, 14)}…</code></td>
                      <td className="sat-col-date">{fmtDate(snap.createdAt)}</td>
                      <td className="sat-col-actions">
                        <div className="sat-btn-row" onClick={(e) => e.stopPropagation()}>
                          <button type="button" className="sat-btn-primary" onClick={() => downloadSnapshotPdf(snap)}>
                            <Download size={14} /> PDF
                          </button>
                          <button type="button" className="sat-btn-secondary" onClick={() => downloadSnapshotJson(snap)}>
                            JSON
                          </button>
                          <button type="button" className="sat-btn-danger" aria-label={`Delete ${snap.reportId}`} onClick={() => handleDeleteSnapshot(snap.reportId)}>
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {activeSnapshot && (
          <section className="sat-card" aria-label="Selected report detail">
            <div className="sat-card-head">
              <div>
                <h2><FileText size={18} style={{ verticalAlign: 'middle', marginRight: '0.35rem' }} />{activeSnapshot.title}</h2>
                <p className="sat-sub">
                  <code>{activeSnapshot.reportId}</code> · {activeSnapshot.includedScanIds.length} included scan(s) · Generated {fmtDate(activeSnapshot.createdAt)}
                </p>
              </div>
              <div className="sat-btn-row">
                <button type="button" className="sat-btn-primary" onClick={() => downloadSnapshotPdf(activeSnapshot)}>
                  <Download size={14} /> Download PDF
                </button>
                <button type="button" className="sat-btn-secondary" onClick={() => downloadSnapshotJson(activeSnapshot)}>
                  Export JSON
                </button>
                <button type="button" className="sat-btn-secondary" onClick={() => downloadSnapshotMd(activeSnapshot)}>
                  Export Markdown
                </button>
              </div>
            </div>
            <dl className="sat-meta-grid">
              <div className="sat-meta-item"><dt>Target</dt><dd>{activeSnapshot.targetName}</dd></div>
              <div className="sat-meta-item"><dt>Payload SHA-256</dt><dd><code>{activeSnapshot.integritySha256}</code></dd></div>
              <div className="sat-meta-item"><dt>Included Scans</dt><dd>{activeSnapshot.includedScanIds.join(', ') || '—'}</dd></div>
            </dl>
            <div className="sat-kpi-grid">
              <div className="sat-kpi"><span>Total</span><strong>{activeSnapshot.summary.total}</strong></div>
              <div className="sat-kpi"><span>Critical</span><strong>{activeSnapshot.summary.critical}</strong></div>
              <div className="sat-kpi"><span>High</span><strong>{activeSnapshot.summary.high}</strong></div>
              <div className="sat-kpi"><span>Medium</span><strong>{activeSnapshot.summary.medium}</strong></div>
              <div className="sat-kpi"><span>Low / Info</span><strong>{activeSnapshot.summary.low + activeSnapshot.summary.info}</strong></div>
            </div>
            <p className="sat-note">
              Payload SHA-256 covers the canonical JSON assessment data (not a cryptographic signature or hash of the rendered PDF binary).
            </p>
          </section>
        )}
      </section>
    </div>
  );
}
