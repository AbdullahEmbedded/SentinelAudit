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
import { downloadPdfReport, sha256Hex } from '../services/pdf-report';
import { createReportSnapshot, saveScanRecord } from '../services/report-store';
import { enqueueWorkerJob, fetchWorkerJob, formatWorkerError } from '../services/worker-api';
import { OperationalApiError } from '../services/operational-api';
import {
  extractSecureZipArchive,
  ingestBrowserFiles,
  SOURCE_LIMITS,
  type SourceIngestionSummary,
  type UploadKind,
} from '../services/source-archive';
import {
  inspectSourcePrivacy,
  type PrivacyInspectionReport,
} from '../services/privacy-inspector';
import {
  fetchPublicGitHubSnapshot,
  type GitHubSnapshotResult,
} from '../services/github-source';
import {
  buildScannerCoverageModel,
  type CoverageStatus,
} from '../services/scanner-coverage';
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
  const [urlHostType, setUrlHostType] = useState<'cloud' | 'local'>('cloud');
  const [uploadKind, setUploadKind] = useState<UploadKind>('files');
  const [ingestSummary, setIngestSummary] = useState<SourceIngestionSummary | null>(null);
  const [files, setFiles] = useState<Array<{ path: string; content: string; bytes: number }>>([]);
  const [manualExcluded, setManualExcluded] = useState<Set<string>>(new Set());
  const [privacyReport, setPrivacyReport] = useState<PrivacyInspectionReport | null>(null);
  const [privacyConfirmed, setPrivacyConfirmed] = useState(false);
  const [githubUrl, setGithubUrl] = useState('');
  const [githubBranch, setGithubBranch] = useState('');
  const [githubMeta, setGithubMeta] = useState<GitHubSnapshotResult | null>(null);
  const [githubLoading, setGithubLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AutomatedAssessmentResult | null>(null);
  const [savedMsg, setSavedMsg] = useState('');
  const [optionalJobNote, setOptionalJobNote] = useState('');
  const [progressNote, setProgressNote] = useState('');
  const fileRef = useRef<HTMLInputElement | null>(null);
  const zipRef = useRef<HTMLInputElement | null>(null);
  const folderRef = useRef<HTMLInputElement | null>(null);
  const cancelRef = useRef<boolean>(false);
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
        const scannerTag =
          job.scannerId === 'gitleaks' ? 'docker_gitleaks'
            : job.scannerId === 'trivy' ? 'docker_trivy_config'
            : 'local_website_passive';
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
                : id === 'local_website_passive' ? 'Local Website Passive Assessment (Loopback)'
                : prev.scannerPlan.find((p) => p.scannerId === id)?.scannerName || id;
            const allDoneDocker = Array.from(
              new Set(completed.filter((c) => c.scannerId.startsWith('docker_') || c.scannerId === 'local_website_passive').map((c) => c.scannerId))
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

  function refreshPrivacy(
    nextFiles: Array<{ path: string; content: string; bytes: number }>,
    nextManual = manualExcluded,
    fromGh = Boolean(githubMeta),
    preExcluded = ingestSummary?.sensitiveExcluded ?? []
  ) {
    const rep = (nextFiles.length > 0 || preExcluded.length > 0)
      ? inspectSourcePrivacy(nextFiles, { manualExcludePaths: nextManual, fromGitHub: fromGh, preExcludedSensitive: preExcluded })
      : null;
    setPrivacyReport(rep);
    setPrivacyConfirmed(false);
    return rep;
  }

  async function applyIngestion(summary: SourceIngestionSummary) {
    setIngestSummary(summary);
    setUploadKind(summary.uploadKind);
    setFiles(summary.accepted);
    const emptyManual = new Set<string>();
    setManualExcluded(emptyManual);
    refreshPrivacy(summary.accepted, emptyManual, Boolean(githubMeta), summary.sensitiveExcluded);
    if (!projectName.trim() && summary.projectNameGuess && summary.projectNameGuess !== 'Source Project') {
      setProjectName(summary.projectNameGuess);
    }
    if (summary.errors.length > 0) {
      setError(summary.errors.join(' '));
    } else if (summary.truncatedForApi) {
      setError(`Large project detected (${summary.accepted.length} file(s), ${Math.round(summary.extractedBytes / 1024)} KiB extracted). It will be analyzed automatically in bounded authenticated batches (<= 90 files / 1.6 MiB per batch) to stay within Vercel Hobby limits.`);
    } else {
      setError(null);
    }
  }

  async function handleFetchGitHub() {
    setError(null);
    setGithubLoading(true);
    cancelRef.current = false;
    try {
      const snap = await fetchPublicGitHubSnapshot(githubUrl, {
        branch: githubBranch,
        isCancelled: () => cancelRef.current,
        onProgress: (msg) => setProgressNote(msg),
      });
      setGithubMeta(snap);
      if (!projectName.trim()) setProjectName(`${snap.owner}/${snap.repo}`);
      const merged = [...files.filter((f) => !f.path.startsWith('github/')), ...snap.files];
      setFiles(merged);
      refreshPrivacy(merged, manualExcluded, true);
      setProgressNote('');
    } catch (err) {
      setProgressNote('');
      setError(err instanceof Error ? err.message : 'GitHub repository retrieval failed.');
    } finally {
      setGithubLoading(false);
    }
  }

  function toggleManualExclude(path: string) {
    const next = new Set(manualExcluded);
    if (next.has(path)) next.delete(path);
    else next.add(path);
    setManualExcluded(next);
    refreshPrivacy(files, next, Boolean(githubMeta));
  }

  async function handleFilesChange(e: ChangeEvent<HTMLInputElement>) {
    const chosen = Array.from(e.target.files ?? []);
    if (!chosen.length) return;
    if (chosen.length === 1 && /\.zip$/i.test(chosen[0].name)) {
      await applyIngestion(await extractSecureZipArchive(chosen[0]));
    } else {
      await applyIngestion(await ingestBrowserFiles(chosen, 'files'));
    }
    if (fileRef.current) fileRef.current.value = '';
  }

  async function handleZipChange(e: ChangeEvent<HTMLInputElement>) {
    const chosen = e.target.files?.[0];
    if (!chosen) return;
    cancelRef.current = false;
    setProgressNote(`Inspecting ${chosen.name} (${Math.round(chosen.size / (1024 * 1024) * 10) / 10} MiB)…`);
    const summary = await extractSecureZipArchive(chosen, {
      isCancelled: () => cancelRef.current,
      onProgress: (p) => setProgressNote(`Extracting ${p.processed}/${p.total} entries (${p.accepted} accepted, ${p.excluded} skipped)…`),
    });
    setProgressNote('');
    await applyIngestion(summary);
    if (zipRef.current) zipRef.current.value = '';
  }

  async function handleFolderChange(e: ChangeEvent<HTMLInputElement>) {
    const chosen = Array.from(e.target.files ?? []);
    if (!chosen.length) return;
    await applyIngestion(await ingestBrowserFiles(chosen, 'folder'));
    if (folderRef.current) folderRef.current.value = '';
  }

  function clearFiles() {
    setFiles([]);
    setIngestSummary(null);
    setPrivacyReport(null);
    setManualExcluded(new Set());
    setGithubMeta(null);
    setPrivacyConfirmed(false);
    setError(null);
  }

  function removeFile(path: string) {
    const next = files.filter((f) => f.path !== path);
    setFiles(next);
    refreshPrivacy(next, manualExcluded, Boolean(githubMeta));
  }

  async function handleRun() {
    setError(null);
    setSavedMsg('');
    if (!authorized) {
      setError('Confirm authorization before running this assessment.');
      return;
    }
    if (hasSource && privacyReport && !privacyConfirmed) {
      setError('Review and confirm the Source Privacy Inspection summary before uploading eligible files.');
      return;
    }
    if (hasSource && files.length === 0) {
      setError('Select at least one supported source or configuration text file before running.');
      return;
    }
    if (hasUrl && !targetUrl.trim()) {
      setError(urlHostType === 'local' ? 'Enter an approved loopback URL (e.g. http://127.0.0.1:5000).' : 'Enter an authorized HTTPS target URL.');
      return;
    }

    const trimmedUrl = targetUrl.trim();
    const isLocalUrl = hasUrl && urlHostType === 'local';
    if (isLocalUrl) {
      try {
        const u = new URL(trimmedUrl);
        if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.username || u.password || !['127.0.0.1', 'localhost'].includes(u.hostname.toLowerCase()) || trimmedUrl.length > 64) {
          setError('Local website URL must be http(s)://127.0.0.1:<port> or http(s)://localhost:<port> (max 64 chars, no credentials).');
          return;
        }
      } catch {
        setError('Invalid local loopback URL.');
        return;
      }
    }

    setRunning(true);
    cancelRef.current = false;
    setStage('progress');
    setProgressNote('Preparing assessment batches…');
    try {
      const BATCH_MAX_FILES = 90;
      const BATCH_MAX_BYTES = 1600 * 1024;
      // MANDATORY PRE-UPLOAD PRIVACY GATE: strictly transmit ONLY privacy-cleared eligible files.
      // Excluded sensitive files & raw secret values NEVER enter any cloud request, batch, or worker relay.
      const activePrivacy = hasSource
        ? (privacyReport ?? inspectSourcePrivacy(files, { manualExcludePaths: manualExcluded, fromGitHub: Boolean(githubMeta) }))
        : null;
      const eligibleOnly = hasSource ? (activePrivacy?.eligibleFiles ?? []) : [];
      const sendableFiles = eligibleOnly.filter((f) => f.bytes <= MAX_FILE_BYTES);
      const oversizedFiles = eligibleOnly.filter((f) => f.bytes > MAX_FILE_BYTES);

      const batches: Array<Array<{ path: string; content: string }>> = [];
      if (sendableFiles.length > 0) {
        let cur: Array<{ path: string; content: string }> = [];
        let curBytes = 0;
        for (const f of sendableFiles) {
          if (cur.length >= BATCH_MAX_FILES || (cur.length > 0 && curBytes + f.bytes > BATCH_MAX_BYTES)) {
            batches.push(cur);
            cur = [];
            curBytes = 0;
          }
          cur.push({ path: f.path, content: f.content });
          curBytes += f.bytes;
        }
        if (cur.length > 0) batches.push(cur);
      } else {
        batches.push([]);
      }

      const apiMode: AssessmentMode = isLocalUrl
        ? (hasSource ? 'source_code' : 'source_code')
        : mode;

      let primary: AutomatedAssessmentResult | null = null;
      if (hasSource || !isLocalUrl) {
        for (let b = 0; b < batches.length; b++) {
          if (cancelRef.current) {
            setError('Assessment cancelled by user.');
            setStage('input');
            setRunning(false);
            setProgressNote('');
            return;
          }
          if (batches.length > 1) {
            setProgressNote(`Scanning batch ${b + 1} of ${batches.length} (${batches[b].length} file(s))…`);
          }
          const batchResult = await runAutomatedAssessmentApi({
            mode: b === 0 ? apiMode : 'source_code',
            projectName: projectName.trim() || 'Automated Assessment',
            files: batches[b],
            targetUrl: b === 0 && hasUrl && !isLocalUrl ? trimmedUrl : '',
          });
          if (!primary) {
            primary = batchResult;
          } else {
            const base: AutomatedAssessmentResult = primary;
            const offset = base.findings.length;
            const extraFindings = batchResult.findings.map((f, idx) => ({ ...f, index: offset + idx + 1 }));
            const mergedFindings: AutomatedAssessmentResult['findings'] = [...base.findings, ...extraFindings];
            const mergedSummary = mergedFindings.reduce(
              (acc, f) => {
                acc.total += 1;
                if (f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium' || f.severity === 'low' || f.severity === 'info') {
                  acc[f.severity] += 1;
                }
                return acc;
              },
              { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }
            );
            primary = {
              ...base,
              findings: mergedFindings,
              subReports: [...base.subReports, ...batchResult.subReports],
              summary: mergedSummary,
              optionalJobs: [...(base.optionalJobs ?? []), ...(batchResult.optionalJobs ?? [])],
              limitations: Array.from(new Set([...base.limitations, ...batchResult.limitations])),
            };
          }
        }
      }

      if (!primary) {
        primary = {
          assessmentId: `SA-LOCAL-${Date.now().toString(36).toUpperCase()}`,
          integritySha256: 'pending-local-agent',
          integrityScope: 'local-website-only',
          schema: 'sentinelaudit.automated-assessment.v1',
          mode: 'url_only',
          projectName: projectName.trim() || 'Local Website Assessment',
          targetUrl: trimmedUrl,
          generatedAt: new Date().toISOString(),
          dockerDependency: false,
          technologyDetection: { source: null, website: null },
          scannerPlan: [{
            scannerId: 'local_website_passive',
            scannerName: 'Local Website Passive Assessment (Loopback)',
            applicability: 'local_loopback',
            availability: 'agent_required',
            requiredInputs: ['loopback_url'],
            executionMethod: 'local_agent_passive',
            state: 'selected',
            selectionReason: 'Approved loopback target queued for Docker-independent local assessment agent.',
            skipReason: null,
            requiredAuthorization: 'owner_loopback_approval',
            expectedCoverage: 'HTTP security headers, cookie flags, TLS applicability',
          }],
          executionStatus: { completed: [], failed: [], skipped: [], restricted: [] },
          summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          findings: [],
          subReports: [],
          limitations: ['Local website passive assessment runs through the Docker-independent local agent.'],
        };
      }

      if (oversizedFiles.length > 0) {
        primary = {
          ...primary,
          limitations: [
            ...primary.limitations,
            `${oversizedFiles.length} file(s) exceeded the 256 KiB per-file inline analyzer limit and were excluded from native batching.`,
          ],
        };
      }
      if (batches.length > 1) {
        primary = {
          ...primary,
          limitations: [
            ...primary.limitations,
            `Large project analyzed across ${batches.length} bounded authenticated batches (${sendableFiles.length} file(s) total, zero silent truncation).`,
          ],
        };
      }

      if (activePrivacy && (activePrivacy.findings.length > 0 || activePrivacy.excludedFiles.length > 0)) {
        const privFindings: AutomatedAssessmentResult['findings'] = activePrivacy.findings.map((pf, idx) => ({
          ...pf,
          index: idx + 1,
          state: 'potential_exposure',
          originLabel: 'Local Privacy Inspection (Pre-Upload)',
          unverified: true,
        }));
        const allFindings: AutomatedAssessmentResult['findings'] = [...privFindings, ...primary.findings].map((f, idx) => ({ ...f, index: idx + 1 }));
        const mergedSummary = allFindings.reduce(
          (acc, f) => {
            acc.total += 1;
            if (f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium' || f.severity === 'low' || f.severity === 'info') {
              acc[f.severity] += 1;
            }
            return acc;
          },
          { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }
        );
        const privSummary = privFindings.reduce(
          (acc, f) => {
            acc.total += 1;
            if (f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium' || f.severity === 'low' || f.severity === 'info') {
              acc[f.severity] += 1;
            }
            return acc;
          },
          { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }
        );
        const privSubReport: AutomatedAssessmentResult['subReports'][number] = {
          schema: 'sentinelaudit.unified-report.v1',
          inputBytes: 0,
          capability: 'local_privacy_inspection',
          origin: 'local_privacy_inspection',
          originLabel: 'Local Privacy Inspection (Pre-Upload)',
          syntheticDemo: false,
          unverified: true,
          generatedAt: activePrivacy.inspectedAt,
          integritySha256: sha256Hex(JSON.stringify(privFindings)),
          summary: privSummary,
          findings: privFindings,
        };
        primary = {
          ...primary,
          findings: allFindings,
          subReports: [privSubReport, ...primary.subReports],
          summary: mergedSummary,
          limitations: [
            `SOURCE PRIVACY AND SENSITIVE DATA EXPOSURE: ${activePrivacy.excludedFiles.length} file(s) excluded from cloud upload (${activePrivacy.operationalFindingCount} operational, ${activePrivacy.testOrDocFindingCount} test/doc finding(s)); original sensitive contents were NEVER transmitted.`,
            'Automated secret detection cannot guarantee identification of every credential.',
            ...primary.limitations,
          ],
        };
      }
      if (githubMeta) {
        primary = {
          ...primary,
          limitations: [
            `GitHub repository provenance: ${githubMeta.canonicalUrl} (branch: ${githubMeta.branch}, commit: ${githubMeta.commitSha.slice(0, 12)}, retrieved: ${githubMeta.retrievedAt}). Snapshot covers only the selected commit tree, not full Git history.`,
            ...primary.limitations,
          ],
        };
      }

      if (isLocalUrl) {
        primary = {
          ...primary,
          mode: hasSource ? 'combined' : 'url_only',
          targetUrl: trimmedUrl,
        };
        try {
          const { job } = await enqueueWorkerJob('local-http', trimmedUrl);
          primary = {
            ...primary,
            targetUrl: trimmedUrl,
            optionalJobs: [
              ...(primary.optionalJobs ?? []),
              { scannerId: 'local-http', jobId: job.jobId, status: job.status },
            ],
          };
        } catch (localErr) {
          const isOwnerOnly = localErr instanceof OperationalApiError && localErr.status === 403;
          const safeMsg = formatWorkerError(localErr);
          const reason = isOwnerOnly
            ? 'Local website assessment agent is owner-exclusive and restricted to the platform owner\'s local machine. All source analysis, privacy inspection, and supported public website checks were preserved.'
            : `Local website passive HTTP/TLS check could not be queued (${safeMsg}). Source analysis, privacy inspection, and any completed Docker scanner jobs were preserved.`;
          const state = isOwnerOnly ? 'restricted' : 'unavailable';
          primary = {
            ...primary,
            targetUrl: trimmedUrl,
            scannerPlan: [
              ...primary.scannerPlan,
              {
                scannerId: 'local-http',
                scannerName: 'Local Website Passive HTTP/TLS Check',
                applicability: 'applies',
                availability: state,
                requiredInputs: ['local_url'],
                executionMethod: 'local_agent_passive',
                state,
                selectionReason: 'Local loopback URL submitted in assessment',
                skipReason: reason,
                requiredAuthorization: 'owner_local_agent',
                expectedCoverage: 'Loopback HTTP security headers and TLS metadata',
              },
            ],
            executionStatus: {
              ...primary.executionStatus,
              ...(isOwnerOnly
                ? { restricted: [...primary.executionStatus.restricted, { scannerId: 'local-http', reason }] }
                : { skipped: [...primary.executionStatus.skipped, { scannerId: 'local-http', state: 'unavailable', reason }] }),
            },
            limitations: [reason, ...primary.limitations],
          };
        }
      }

      setResult(primary);
      mergedJobIdsRef.current.clear();
      pollCountRef.current = 0;
      setOptionalJobNote('');
      // Save individual sub-reports into per-account browser-local history
      try {
        for (const rep of primary.subReports || []) {
          saveScanRecord({
            id: `${primary.assessmentId}-${rep.capability}-${rep.integritySha256.slice(0, 6)}`,
            label: `${primary.projectName} · ${rep.capability}`,
            target: primary.targetUrl || primary.projectName,
            report: rep,
          });
        }
      } catch {
        // Browser storage quota or access restriction must never discard live assessment results.
      }
      setStage('results');
    } catch (err) {
      if (err instanceof AssessmentApiError) {
        setError(`${err.status}: ${err.message}`);
      } else if (err instanceof OperationalApiError) {
        setError(formatWorkerError(err));
      } else {
        setError('Automated assessment failed. Please retry or check server availability.');
      }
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
  const coverage = result
    ? buildScannerCoverageModel(result, {
        privacyRan: Boolean(privacyReport),
        privacyExcludedCount: privacyReport?.excludedFiles.length ?? 0,
        privacyFindingCount: privacyReport?.findings.length ?? 0,
        cancelled: error === 'Assessment cancelled by user.',
        isLocalUrl: /^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?(?:\/|$)/i.test(result.targetUrl || ''),
        hasSource,
      })
    : null;

  function coverageBadgeClass(status: CoverageStatus): string {
    if (status === 'completed' || status === 'selected') return 'sat-badge sat-badge-ok';
    if (status === 'failed' || status === 'restricted' || status === 'cancelled') return 'sat-badge sat-badge-warn';
    if (status === 'running' || status === 'waiting') return 'sat-badge sat-badge-info';
    return 'sat-badge sat-badge-off';
  }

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
                  ? 'Choose a cloud-hosted HTTPS website or an explicitly approved locally hosted loopback target.'
                  : `Upload individual files, a ZIP archive (browser-side extraction up to 100 MiB compressed / 250 MiB extracted / 5 MiB file / 10,000 files; noisy venv/node_modules/build dirs skipped before decompression), or a complete project folder. Hosted scans process in bounded batches (${MAX_FILES} max / 1.6 MiB per batch).`}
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
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                <div className="sat-btn-row" role="radiogroup" aria-label="Website hosting type">
                  <button type="button" role="radio" aria-checked={urlHostType === 'cloud'} className={urlHostType === 'cloud' ? 'sat-btn-primary' : 'sat-btn-secondary'} onClick={() => setUrlHostType('cloud')}>
                    Cloud-Hosted Website (HTTPS)
                  </button>
                  <button type="button" role="radio" aria-checked={urlHostType === 'local'} className={urlHostType === 'local' ? 'sat-btn-primary' : 'sat-btn-secondary'} onClick={() => setUrlHostType('local')}>
                    Locally Hosted Website (Loopback)
                  </button>
                </div>
                <label style={{ fontSize: '0.84rem', fontWeight: 600 }}>
                  {urlHostType === 'cloud' ? 'Authorized Cloud HTTPS URL' : 'Approved Local Loopback URL (127.0.0.1 / localhost)'}
                  <input
                    className="sat-input"
                    type="url"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    placeholder={urlHostType === 'cloud' ? 'https://sentinelaudit.pages.dev' : 'http://127.0.0.1:5000'}
                    maxLength={256}
                  />
                </label>
                {urlHostType === 'local' && (
                  <p className="sat-note">
                    Cloud backend never accesses localhost or private networks directly (SSRF protection). Loopback passive assessment runs strictly through the Docker-independent SentinelAudit Local Assessment Agent (`local-website-agent.mjs`).
                  </p>
                )}
              </div>
            )}

            {hasSource && (
              <div
                onDragOver={(e) => e.preventDefault()}
                onDrop={async (e) => {
                  e.preventDefault();
                  const dropped = Array.from(e.dataTransfer.files ?? []);
                  if (!dropped.length) return;
                  if (dropped.length === 1 && /\.zip$/i.test(dropped[0].name)) {
                    await applyIngestion(await extractSecureZipArchive(dropped[0]));
                  } else {
                    await applyIngestion(await ingestBrowserFiles(dropped, 'files'));
                  }
                }}
                style={{ border: '1px dashed #94a3b8', borderRadius: '10px', padding: '0.85rem', background: '#f8fafc' }}
              >
                <div className="sat-btn-row" style={{ marginBottom: '0.55rem' }}>
                  <button type="button" className={uploadKind === 'files' ? 'sat-btn-primary' : 'sat-btn-secondary'} onClick={() => fileRef.current?.click()}>
                    Select Files
                  </button>
                  <button type="button" className={uploadKind === 'zip' ? 'sat-btn-primary' : 'sat-btn-secondary'} onClick={() => zipRef.current?.click()}>
                    Upload ZIP Archive
                  </button>
                  <button type="button" className={uploadKind === 'folder' ? 'sat-btn-primary' : 'sat-btn-secondary'} onClick={() => folderRef.current?.click()}>
                    Select Project Folder
                  </button>
                  {files.length > 0 && (
                    <button type="button" className="sat-btn-danger" onClick={clearFiles}>Clear All</button>
                  )}
                </div>
                <p className="sat-sub" style={{ margin: '0 0 0.45rem' }}>
                  Drag and drop source files or a <code>.zip</code> archive here ({files.length} accepted · {Math.round(totalBytes / 1024)} KiB extracted).
                </p>
                <input ref={fileRef} type="file" multiple style={{ display: 'none' }} onChange={handleFilesChange} />
                <input ref={zipRef} type="file" accept=".zip,application/zip" style={{ display: 'none' }} onChange={handleZipChange} />
                <input
                  ref={folderRef}
                  type="file"
                  multiple
                  {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
                  style={{ display: 'none' }}
                  onChange={handleFolderChange}
                />
                {ingestSummary && (
                  <dl className="sat-meta-grid" style={{ margin: '0.6rem 0' }}>
                    <div className="sat-meta-item"><dt>Upload Type</dt><dd>{ingestSummary.uploadKind.toUpperCase()}</dd></div>
                    <div className="sat-meta-item"><dt>Accepted Files</dt><dd>{files.length}</dd></div>
                    <div className="sat-meta-item"><dt>Skipped Files</dt><dd>{ingestSummary.skipped.length}</dd></div>
                    <div className="sat-meta-item"><dt>Compressed / Extracted</dt><dd>{Math.round(ingestSummary.compressedBytes / 1024)} KiB / {Math.round(ingestSummary.extractedBytes / 1024)} KiB</dd></div>
                    {ingestSummary.excludedDirs.length > 0 && (
                      <div className="sat-meta-item"><dt>Excluded Dirs</dt><dd>{ingestSummary.excludedDirs.join(', ')}</dd></div>
                    )}
                  </dl>
                )}

                {/* Option B — Direct Public GitHub Repository (fetched directly into browser for local privacy inspection) */}
                <div style={{ marginTop: '0.75rem', paddingTop: '0.75rem', borderTop: '1px solid #cbd5e1', display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                  <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>Option B — Public GitHub Repository (optional, can combine with local files)</div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.45rem' }}>
                    <input
                      className="sat-input"
                      style={{ flex: 2, minWidth: '220px' }}
                      type="url"
                      value={githubUrl}
                      onChange={(e) => setGithubUrl(e.target.value)}
                      placeholder="https://github.com/owner/repository"
                      maxLength={256}
                    />
                    <input
                      className="sat-input"
                      style={{ flex: 1, minWidth: '120px' }}
                      type="text"
                      value={githubBranch}
                      onChange={(e) => setGithubBranch(e.target.value)}
                      placeholder="Branch (default)"
                      maxLength={100}
                    />
                    <button type="button" className="sat-btn-secondary" disabled={githubLoading || !githubUrl.trim()} onClick={() => void handleFetchGitHub()}>
                      {githubLoading ? 'Fetching…' : 'Fetch Repository'}
                    </button>
                  </div>
                  <p className="sat-sub" style={{ margin: 0 }}>
                    Public repositories load directly into your browser for local privacy inspection (zero GitHub passwords or pasted PATs). Private repositories require authorized read-only GitHub App setup.
                  </p>
                  {githubMeta && (
                    <p className="sat-note" style={{ margin: 0 }}>
                      Loaded <code>{githubMeta.canonicalUrl}</code> · branch <code>{githubMeta.branch}</code> · commit <code>{githubMeta.commitSha.slice(0, 12)}</code> ({githubMeta.files.length} file(s)).
                    </p>
                  )}
                </div>

                {/* Mandatory Pre-Upload Source Privacy Inspection Summary */}
                {privacyReport && (
                  <div style={{ marginTop: '0.75rem', padding: '0.75rem', borderRadius: '8px', border: privacyReport.hasSensitiveExclusions ? '1px solid #f59e0b' : '1px solid #cbd5e1', background: privacyReport.hasSensitiveExclusions ? '#fffbeb' : '#ffffff' }}>
                    <div style={{ fontSize: '0.86rem', fontWeight: 700, marginBottom: '0.35rem', color: '#0b1f3a' }}>
                      Source Privacy Inspection Summary
                    </div>
                    {privacyReport.hasSensitiveExclusions && (
                      <p role="status" className="sat-note" style={{ margin: '0 0 0.45rem', color: '#92400e' }}>
                        Potentially sensitive files were detected and automatically excluded from cloud upload. Their original contents will not be transmitted. Sanitized security findings will be included in your final report.
                      </p>
                    )}
                    <dl className="sat-meta-grid" style={{ margin: '0 0 0.45rem' }}>
                      <div className="sat-meta-item"><dt>Discovered</dt><dd>{privacyReport.totalDiscovered}</dd></div>
                      <div className="sat-meta-item"><dt>Inspected Locally</dt><dd>{privacyReport.filesInspected}</dd></div>
                      <div className="sat-meta-item"><dt>Eligible for Upload</dt><dd>{privacyReport.eligibleFiles.length} ({Math.round(privacyReport.eligibleBytes / 1024)} KiB)</dd></div>
                      <div className="sat-meta-item"><dt>Excluded Sensitive Files</dt><dd>{privacyReport.excludedFiles.length}</dd></div>
                      <div className="sat-meta-item"><dt>Operational Credentials</dt><dd>{privacyReport.operationalFindingCount}</dd></div>
                      <div className="sat-meta-item"><dt>Test / Doc Credentials</dt><dd>{privacyReport.testOrDocFindingCount}</dd></div>
                      {privacyReport.excludedSensitiveDirs.length > 0 && (
                        <div className="sat-meta-item"><dt>Sensitive Dirs Excluded</dt><dd>{privacyReport.excludedSensitiveDirs.join(', ')}</dd></div>
                      )}
                    </dl>
                    {privacyReport.excludedFiles.length > 0 && (
                      <details style={{ marginBottom: '0.45rem', fontSize: '0.8rem' }}>
                        <summary style={{ cursor: 'pointer', fontWeight: 600 }}>Review excluded files &amp; reasons ({privacyReport.excludedFiles.length})</summary>
                        <ul style={{ margin: '0.35rem 0 0', paddingLeft: '1.1rem' }}>
                          {privacyReport.excludedFiles.slice(0, 50).map((ex) => (
                            <li key={ex.path}><code>{ex.path}</code> — {ex.reason}</li>
                          ))}
                        </ul>
                      </details>
                    )}
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.8rem', cursor: 'pointer' }}>
                      <input type="checkbox" checked={privacyConfirmed} onChange={(e) => setPrivacyConfirmed(e.target.checked)} />
                      <span>I reviewed the privacy inspection results and confirm uploading only the eligible files. Automated inspection may not detect every sensitive value.</span>
                    </label>
                  </div>
                )}

                {files.length > 0 && (
                  <div className="sat-table-wrap" style={{ marginTop: '0.5rem', maxHeight: '260px', overflowY: 'auto' }}>
                    <table className="sat-table">
                      <thead><tr><th className="sat-col-pick">Exclude</th><th className="sat-col-title">Path</th><th className="sat-col-num">Size</th><th className="sat-col-pick">Action</th></tr></thead>
                      <tbody>
                        {files.slice(0, 100).map((f) => (
                          <tr key={f.path}>
                            <td className="sat-col-pick">
                              <input type="checkbox" aria-label={`Exclude ${f.path}`} checked={manualExcluded.has(f.path)} onChange={() => toggleManualExclude(f.path)} />
                            </td>
                            <td className="sat-col-title"><code>{f.path}</code></td>
                            <td className="sat-col-num">{f.bytes} B</td>
                            <td className="sat-col-pick">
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
              <button
                type="button"
                className="sat-btn-primary"
                disabled={running || !authorized || (hasSource && Boolean(privacyReport) && !privacyConfirmed)}
                onClick={() => void handleRun()}
              >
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
      {stage === 'plan' && result && coverage && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>Automatic Scanner Execution Plan</h2>
              <p className="sat-sub">
                Mode: <strong>{result.mode === 'combined' ? 'Complete Security Assessment' : result.mode === 'url_only' ? 'Website Assessment' : 'Source Code Assessment'}</strong>
                {' · '}{coverage.summary.selectedCompleted} / {coverage.summary.selectedTotal} selected completed
                {' · '}{coverage.summary.distinctTechnologies} distinct technologies ({coverage.rows.length} execution routes)
              </p>
            </div>
            <button type="button" className="sat-btn-primary" onClick={() => setStage('results')}>View Results</button>
          </div>
          <div className="sat-kpi-grid" style={{ marginBottom: '0.8rem' }}>
            <div className="sat-kpi"><span>Selected</span><strong>{coverage.summary.selectedTotal}</strong></div>
            <div className="sat-kpi"><span>Completed</span><strong>{coverage.summary.completed}</strong></div>
            <div className="sat-kpi"><span>Waiting / Running</span><strong>{coverage.summary.waiting + coverage.summary.running}</strong></div>
            <div className="sat-kpi"><span>Failed</span><strong>{coverage.summary.failed}</strong></div>
            <div className="sat-kpi"><span>Unavailable / Restricted</span><strong>{coverage.summary.unavailable + coverage.summary.restricted}</strong></div>
          </div>
          <div className="sat-table-wrap">
            <table className="sat-table">
              <thead><tr><th>Security Analyzer</th><th>Execution Method</th><th>Status</th><th>Reason / Limitation</th></tr></thead>
              <tbody>
                {coverage.rows.map((r) => (
                  <tr key={r.id}>
                    <td><strong>{r.name}</strong></td>
                    <td>{r.executionMethod}</td>
                    <td><span className={coverageBadgeClass(r.status)}>{r.statusLabel}</span></td>
                    <td>{r.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div style={{ marginTop: '0.8rem', padding: '0.65rem 0.8rem', borderRadius: '8px', border: '1px solid #cbd5e1', background: '#f8fafc' }}>
            <strong style={{ fontSize: '0.86rem', color: '#0b1f3a' }}>External Security Report Imports (Separate from Executed Scanners)</strong>
            {coverage.importAdapters.map((ad) => (
              <p key={ad.id} className="sat-sub" style={{ margin: '0.25rem 0 0' }}>
                <span className="sat-badge sat-badge-off" style={{ marginRight: '0.45rem' }}>{ad.statusLabel}</span>
                <strong>{ad.name}</strong> ({ad.formats}) — {ad.note}
              </p>
            ))}
          </div>
        </section>
      )}

      {/* Stage 5: Honest Synchronous Execution State */}
      {stage === 'progress' && (
        <section className="sat-progress-box" aria-live="polite">
          <h2 style={{ margin: 0, color: '#0b1f3a' }}>Running Automated Assessment…</h2>
          <p className="sat-sub">
            {progressNote || 'Running applicable security checks on the server. Results will open automatically when complete.'}
          </p>
          <div className="sat-btn-row" style={{ marginTop: '0.6rem' }}>
            <button type="button" className="sat-btn-secondary" onClick={() => { cancelRef.current = true; }}>
              Cancel Assessment
            </button>
          </div>
        </section>
      )}

      {/* Stage 6: Unified Results */}
      {stage === 'results' && result && coverage && (
        <section className="sat-card">
          <div className="sat-card-head">
            <div>
              <h2>{result.projectName} — Unified Results</h2>
              <p className="sat-sub">
                <code>{result.assessmentId}</code>
                {' · '}Mode: <strong>{result.mode === 'combined' ? 'Complete Security Assessment' : result.mode === 'url_only' ? 'Website Assessment' : 'Source Code Assessment'}</strong>
                {' · '}{coverage.summary.selectedCompleted} / {coverage.summary.selectedTotal} selected completed
                {coverage.summary.failed > 0 ? `, ${coverage.summary.failed} failed` : ''}
                {coverage.summary.unavailable > 0 ? `, ${coverage.summary.unavailable} unavailable` : ''}
                {coverage.summary.restricted > 0 ? `, ${coverage.summary.restricted} restricted` : ''}
              </p>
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

          <h3 style={{ margin: '0.6rem 0 0.45rem', fontSize: '0.96rem', color: '#0b1f3a' }}>
            Security Scanner Execution &amp; Coverage ({coverage.summary.selectedCompleted} / {coverage.summary.selectedTotal} Selected Completed)
          </h3>
          <div style={{ marginBottom: '0.6rem', height: '8px', width: '100%', background: '#e2e8f0', borderRadius: '999px', overflow: 'hidden' }} role="progressbar" aria-label="Selected analyzers completed" aria-valuemin={0} aria-valuemax={Math.max(coverage.summary.selectedTotal, 1)} aria-valuenow={coverage.summary.selectedCompleted}>
            <div style={{ height: '100%', width: `${coverage.summary.selectedTotal > 0 ? Math.round((coverage.summary.selectedCompleted / coverage.summary.selectedTotal) * 100) : 0}%`, background: '#125fae', transition: 'width .2s ease' }} />
          </div>
          <div className="sat-table-wrap" style={{ marginBottom: '0.8rem' }}>
            <table className="sat-table">
              <thead>
                <tr>
                  <th>Security Analyzer</th>
                  <th>Execution Method</th>
                  <th>Final Status</th>
                  <th className="sat-col-num">Findings</th>
                  <th>Reason / Limitation</th>
                  <th>Job ID</th>
                </tr>
              </thead>
              <tbody>
                {coverage.rows.map((r) => (
                  <tr key={r.id}>
                    <td><strong>{r.name}</strong></td>
                    <td>{r.executionMethod}</td>
                    <td><span className={coverageBadgeClass(r.status)}>{r.statusLabel}</span></td>
                    <td className="sat-col-num">{r.findingCount === null ? '—' : r.findingCount}</td>
                    <td>{r.reason}</td>
                    <td>{r.jobIds.length > 0 ? <code>{r.jobIds.map((id) => id.slice(0, 8)).join(', ')}</code> : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div style={{ marginBottom: '0.9rem', padding: '0.55rem 0.75rem', borderRadius: '8px', border: '1px solid #cbd5e1', background: '#f8fafc', fontSize: '0.82rem' }}>
            {coverage.importAdapters.map((ad) => (
              <span key={ad.id}>
                <span className="sat-badge sat-badge-off" style={{ marginRight: '0.4rem' }}>{ad.statusLabel}</span>
                <strong>{ad.name}</strong> ({ad.formats}) — {ad.note}
              </span>
            ))}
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
                  extraLimitations: result.limitations,
                  coverageRows: (coverage ? coverage.rows : buildScannerCoverageModel(result).rows).map((r) => ({
                    scanner: r.name,
                    status: r.statusLabel,
                    detail: `${r.executionMethod}${r.findingCount !== null ? ` · ${r.findingCount} finding(s)` : ''} · ${r.reason}`,
                  })),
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
