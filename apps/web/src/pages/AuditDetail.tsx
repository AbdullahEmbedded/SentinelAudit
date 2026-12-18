import {OfflineReview,initialPicks} from '../components/OfflineReview';
import {useLocation} from 'react-router-dom';
import { currentSession, sessionTicket } from '../services/session';
import { assessFindings, normalizeFindings, readAssessment, retainSnapshot, type Findings } from '../services/findings';
import { InvalidScan, newer, reconcileSnapshot, presentScan, type ScanResponse } from '../services/scanPresentation';
import { useCanAudit } from '../components/AuditAccess';
import { useRef, useEffect, useState, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import { ArrowLeft, AlertTriangle } from 'lucide-react';
import { PrintableReport, readPrintReport, ReportPanel, InspectionPanel, ScanPanel, FindingsPanel } from '../components/AuditWorkflow';
import '../styles/workflow.css';
import { AuthorityPanel } from '../components/AuthorityPanel';
import { FixturePanel } from '../components/FixturePanel';
import { DockerPanel } from '../components/DockerPanel';
import {
  api,
  type Audit,
  type ProjectInspection,
  ApiClientError,
} from '../services/api.ts';

export function AuditDetail() {
  const { id } = useParams<{ id: string }>();
  return <AuditWorkspace key={id} id={id} />;
}

function AuditWorkspace({ id }: { id?: string }) {
  const canAudit = useCanAudit();
  const intent=useLocation().state;
  const [picks,setPicks]=useState(()=>initialPicks(id && intent?.audit===id?intent.offline:undefined));
  const [inspectionError, setInspectionError] = useState(false);
  const [audit, setAudit] = useState<Audit | null>(null);
  const [inspection, setInspection] = useState<ProjectInspection | null>(null);
  const [scan, setScan] = useState<ScanResponse | null>(null);
  // Keep just the last reconciled confidence in this keyed audit workspace.
  const [prior, setPrior] = useState<{ id: string; label: string } | null>(null);
  const [findings, setFindings] = useState<Findings>({ state: 'ready', rows: null });
  const identity = sessionTicket();
  const [loading, setLoading] = useState(true);
  const [inspecting, setInspecting] = useState(false);
  const locked = useRef(false);
  const [scanError, setScanError] = useState('');
  const [issue, setIssue] = useState<'uncertain' | 'malformed' | 'failed' | null>(null);
  const scanUnavailable = !!issue || (audit?.status === 'scanning' && !!scan && 'scan_status' in scan &&
    (scan.scan_status === 'completed' || scan.scan_status === 'failed'));
  const generation = useRef(0);
  const mounted = useRef(false);
  const inspectionGeneration = useRef(0);
  const [scanning, setScanning] = useState(false);
  const view = assessFindings(presentScan(scan, scanUnavailable, scanning), findings);
  const historicalLabel = prior && (scanUnavailable || (view.id && prior.id !== view.id))
    ? prior.label
    : scanUnavailable && !issue && scan && 'scan_status' in scan
    ? assessFindings(presentScan(scan, false, false), findings).label : null;
  const [preview, setPreview] = useState<ReturnType<typeof readPrintReport> | null>(null);
  const [reportError, setReportError] = useState('');
  const [downloading, setDownloading] = useState(false);
  const [actionError, setActionError] = useState('');
  const [error, setError] = useState('');

  const lostAccess = useCallback((err: unknown, includeMissing = false) => {
    if (!(err instanceof ApiClientError) || !(err.status === 401 || err.status === 403 ||
        (includeMissing && err.status === 404))) return false;
    generation.current++;
    inspectionGeneration.current++;
    setFindings({ state: 'denied', rows: null });
    setPreview(null);
    setAudit(null);
    setInspection(null);
    setScan(null);
    setPrior(null);
    setLoading(false);
    setError(err.status === 404 ? 'Audit not found.' : 'Audit access unavailable.');
    return true;
  }, []);


  const loadInspection = useCallback(async (auditId: string) => {
    const ticket = ++inspectionGeneration.current;
    try {
      const insp = await api.getInspection(auditId);
      if (ticket !== inspectionGeneration.current) return null;
      setInspectionError(false);
      setInspection(insp);
      return insp;
    } catch (err) {
      if (ticket === inspectionGeneration.current && !lostAccess(err)) setInspectionError(true);
      return null;
    }
  }, [lostAccess]);

  const loadScanAndFindings = useCallback(async (auditId: string, ticket: number,
    started?: ScanResponse, previous: typeof view.record = null, conflict = false) => {
    let payload: unknown;
    try {
      payload = await api.getAssessment(auditId);
      if (ticket !== generation.current || !currentSession(identity)) return;
      const { scan: record, findings: next } = readAssessment(payload, auditId);
      if (conflict && !newer(previous, record)) return;
      const result = started ? reconcileSnapshot(started, record, previous) : record;
      if (started && !result) {
        setScanError('Scan responses disagree. Reload to verify the assessment.');
        setIssue('uncertain');
      } else {
        setIssue(null);
      }
      if (result && 'scan_status' in result && result.scan_status !== record?.scan_status && next.snapshot) {
        next.snapshot.disputed = true;
      }
      setFindings(old => retainSnapshot(old, next));
      setScan(result ?? record);
    } catch (err) {
      if (ticket !== generation.current || lostAccess(err, true) || !currentSession(identity)) return;
      setIssue(err instanceof InvalidScan ? 'malformed' : 'failed');
      // Preserve valid same-audit observations even when their selection cannot be trusted.
      if (payload && typeof payload === 'object' && 'auditId' in payload && payload.auditId === auditId &&
          'findings' in payload) {
        const { rows } = normalizeFindings(payload.findings, auditId);
        if (rows?.length) {
          setFindings({ state: 'incomplete', rows: rows.map(row => ({ ...row, uncertain: true })) });
          return;
        }
      }
      setFindings(old => retainSnapshot(old, { state: 'failed', rows: null }));
    }
  }, [lostAccess, identity]);

  useEffect(() => {
    if (!id) return;
    mounted.current = true;
    const ticket = ++generation.current;
    setLoading(true);
    setError('');
    setActionError('');

    api
      .getAudit(id)
      .then(async (aud) => {
        if (ticket !== generation.current) return;
        if (aud.id !== id) throw new Error('Invalid audit');
        setAudit(aud);
        await loadScanAndFindings(aud.id, ticket);
        if (ticket !== generation.current) return;
        if (aud.input_mode !== 'url_only') {
          await loadInspection(aud.id);
        }
      })
      .catch((err) => ticket === generation.current && setError(err instanceof ApiClientError && err.status === 404 ? 'Audit not found.' : 'Failed to load audit.'))
      .finally(() => { if (ticket === generation.current) setLoading(false); });
    return () => { mounted.current = false; generation.current++; inspectionGeneration.current++; };
  }, [id, loadInspection, loadScanAndFindings]);

  // Polling while inspection is pending or inspecting
  useEffect(() => {
    if (!id || !audit || audit.input_mode === 'url_only') return;
    if (inspection?.inspection_status !== 'pending' && inspection?.inspection_status !== 'inspecting') return;

    let pending = false;
    const interval = setInterval(async () => {
      if (pending) return;
      pending = true;
      const updated = await loadInspection(id);
      pending = false;
      if (updated && (updated.inspection_status === 'completed' || updated.inspection_status === 'failed')) {
        clearInterval(interval);
      }
    }, 2000);

    return () => clearInterval(interval);
  }, [id, audit, inspection?.inspection_status, loadInspection]);

  const handleRetryInspection = async () => {
    if (!currentSession(identity) || !audit || !canAudit || inspection?.inspection_status !== 'failed' || inspecting) return;
    setPreview(null);
    const ticket = ++inspectionGeneration.current;
    setInspecting(true);
    setActionError('');
    try {
      const result = await api.triggerInspection(audit.id);
      if (ticket === inspectionGeneration.current) setInspection(result);
    } catch (err) {
      if (ticket === inspectionGeneration.current && !lostAccess(err)) setActionError('Unable to retry inspection.');
    } finally {
      setInspecting(false);
    }
  };

  const handleRunScan = async () => {
    if (!currentSession(identity) || !audit || !canAudit || !audit.authorization_confirmed ||
        audit.input_mode === 'url_only' || inspectionError || inspection?.inspection_status !== 'completed' ||
        audit.status === 'scanning' || locked.current || scanUnavailable || view.active) return;
    const ticket = ++generation.current;
    setPreview(null);
    locked.current = true;
    setPrior(view.record ? { id: view.record.id, label: view.label } : null);
    setScanError('');
    setScanning(true);
    setActionError('');
    try {
      const updatedScan = await api.triggerScan(audit.id);
      if (ticket !== generation.current) return;
      if (scan && 'scan_status' in scan && ('scan_status' in updatedScan
          ? !newer(scan, updatedScan) : scan.id === updatedScan.scanId)) {
        setIssue('uncertain');
        return;
      }
      await loadScanAndFindings(audit.id, ticket, updatedScan, view.record);
    } catch (err) {
      if (ticket !== generation.current) return;
      if (lostAccess(err, true)) return;
      const conflict = err instanceof ApiClientError && err.status === 409;
      setScanError(conflict ? 'Scan blocked. Check the current state before retrying.' :
        'Scan request failed. Reload to verify the current state.');
      setIssue(err instanceof InvalidScan ? 'malformed' : 'uncertain');
      // A conflict alone does not confirm execution. Reconcile once, never retry the POST.
      if (conflict) {
        await loadScanAndFindings(audit.id, ticket, undefined, view.record, true);
      }
    } finally {
      locked.current = false;
      setScanning(false);
    }
  };

  const handleDownloadReport = async (format: 'markdown' | 'json' | 'print') => {
    if (!currentSession(identity) || !audit || downloading) return;
    const ticket = generation.current;
    const inspectionTicket = inspectionGeneration.current;
    const active = () => mounted.current && ticket === generation.current && currentSession(identity) &&
      (format !== 'print' || inspectionTicket === inspectionGeneration.current);
    setPreview(null);
    setDownloading(true);
    setReportError('');
    try {
      const { blob, filename } = await api.downloadReport(audit.id, format === 'print' ? 'json' : format);
      if (!active()) return;
      if (format === 'print') {
        const payload: unknown = JSON.parse(await blob.text());
        if (active()) setPreview(readPrintReport(payload, audit.id));
        return;
      }
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      if (active()) setReportError('Report unavailable');
    } finally {
      if (mounted.current && currentSession(identity)) setDownloading(false);
    }
  };

  if (loading) {
    return <div className="sa-brand workflow"><p className="flow-note" role="status" aria-label="Loading audit">Loading audit…</p></div>;
  }

  if (error || !audit) {
    return <div className="sa-brand workflow">
      <Link to="/audits"><ArrowLeft size={16} />Back to Audit History</Link>
      <div className="flow-note failure" role="alert">
        <AlertTriangle aria-hidden="true" />
        <h1>{error || 'Audit not found'}</h1>
        <p>Check the audit identifier and your access before trying again.</p>
      </div>
    </div>;
  }

  const modeLabel =
    audit.input_mode === 'source_code'
      ? 'Source Code Only'
      : audit.input_mode === 'url_only'
      ? 'URL Only'
      : 'Source Code + URL';

  return (
    <div className="sa-brand workflow">
      <Link to="/audits"><ArrowLeft size={16} />Back to Audit History</Link>
      <div className="flow-top" id="overview">
        <div><h1>{audit.project_name}</h1><code>Audit ID: {audit.id}</code></div>
        <a href="#reports">Export reports</a>
      </div>
      <div className="flow-card">
        <dl className="flow-meta">
          <div><dt>Input mode</dt><dd>{modeLabel}</dd></div>
          <div><dt>Vulnerability scan status</dt><dd>Scan · {view.status}</dd></div>
          <div><dt>Coverage</dt><dd>{view.label}</dd></div>
          <div><dt>Audit status</dt><dd>{audit.status}</dd></div>
          <div><dt>Created at</dt><dd>{new Date(audit.created_at).toLocaleString('en-US')}</dd></div>
          <div><dt>Intake acknowledgement</dt><dd>{audit.authorization_confirmed ? 'Confirmed' : 'Not Confirmed'}</dd></div>
        </dl>
        {audit.scope_description && <p>Scope · {audit.scope_description}</p>}
        {audit.target_url && <p>Target URL · {audit.target_url.split(/[?#]/)[0]} · Saved without network scanning.</p>}
      </div>
      {canAudit && import.meta.env.VITE_FIXTURE_AUDIT === audit.id && <FixturePanel key={audit.id} id={audit.id} />}
      {import.meta.env.VITE_AUTHORITY_REGISTER === true && canAudit && audit.input_mode !== 'source_code' &&
        <AuthorityPanel auditId={audit.id} />}
      <nav aria-label="Audit sections">
        <a href="#inspection">Technology inspection</a>
        <a href="#scanning">Security scanning</a>
        <a href="#findings">Findings</a>
        <a href="#reports">Reports</a>
      </nav>
      {actionError && <p role="alert" className="flow-note failure">{actionError}</p>}
      <InspectionPanel audit={audit} data={inspection} unavailable={inspectionError}
        busy={inspecting} retry={handleRetryInspection} />
      {issue === 'malformed' && <p role="alert" className="flow-note warning">Scan data is incomplete or invalid. Reload to verify.</p>}
      <ScanPanel audit={audit} view={view} previous={historicalLabel} unavailable={scanUnavailable} busy={scanning}
        inspected={!inspectionError && inspection?.inspection_status === 'completed'} run={handleRunScan} error={scanError} />
      <FindingsPanel project={audit.project_name} view={view} rows={findings.rows} />
      {import.meta.env.VITE_DOCKER_POLICY === 'synthetic' && canAudit && audit.input_mode !== 'url_only' &&
        <DockerPanel key={JSON.stringify([audit.id,inspection?.authoritative_attempt_id,inspectionError,inspection?.inspection_status])}
          id={audit.id} inspected={!inspectionError && inspection?.inspection_status === 'completed'} />}
      {preview && currentSession(identity) && <PrintableReport report={preview}
        close={() => {
          setPreview(null);
          requestAnimationFrame(() => document.getElementById('report-preview')?.focus());
        }}
        print={() => { if (currentSession(identity)) window.print(); }} />}
      {canAudit && audit.authorization_confirmed && audit.input_mode!=='url_only' && !preview && currentSession(identity) &&
        <OfflineReview key={JSON.stringify([audit.id,inspection?.id,inspection?.authoritative_attempt_id,inspectionError])}
          id={audit.id} inspection={inspectionError?null:inspection}
          picks={picks} setPicks={setPicks} busy={inspecting||scanning||downloading||scanUnavailable} />}
      <ReportPanel audit={audit} view={view} rows={findings.rows}
        error={reportError} busy={downloading} download={handleDownloadReport} />
    </div>
  );
}
