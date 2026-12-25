// scanner-coverage.ts — Single source of truth for SentinelAudit scanner inventory,
// human-readable labels, execution-route classification, honest status mapping, and counts.
// Used identically across Execution Plan, Live Progress, Unified Results, and PDF export.
import type { AutomatedAssessmentResult, OptionalDockerJobRef, ScannerDecision } from './assessment-api';

export type CoverageStatus =
  | 'selected'
  | 'waiting'
  | 'running'
  | 'completed'
  | 'failed'
  | 'not_applicable'
  | 'missing_required_input'
  | 'unavailable'
  | 'restricted'
  | 'cancelled';

export type AnalyzerCategory = 'privacy' | 'native' | 'website_cloud' | 'website_local' | 'docker';

export type ScannerCoverageRow = {
  id: string;
  name: string;
  executionMethod: string;
  executionMethodCode: string;
  category: AnalyzerCategory;
  status: CoverageStatus;
  statusLabel: string;
  findingCount: number | null;
  reason: string;
  jobIds: string[];
  isSelected: boolean;
  optionalDocker: boolean;
};

export type ImportAdapterRow = {
  id: string;
  name: string;
  formats: string;
  statusLabel: string;
  note: string;
};

export type ScannerCoverageSummary = {
  totalAnalyzers: number;
  selected: number;
  waiting: number;
  running: number;
  completed: number;
  failed: number;
  notApplicable: number;
  missingRequiredInput: number;
  unavailable: number;
  restricted: number;
  cancelled: number;
  selectedCompleted: number;
  selectedTotal: number;
  /** Distinct website technology count: cloud & local routes share 1 passive website technology slot. */
  distinctTechnologies: number;
};

export type ScannerCoverageModel = {
  rows: ScannerCoverageRow[];
  importAdapters: ImportAdapterRow[];
  summary: ScannerCoverageSummary;
};

export const STATUS_LABELS: Record<CoverageStatus, string> = {
  selected: 'Selected',
  waiting: 'Waiting',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
  not_applicable: 'Not applicable',
  missing_required_input: 'Missing required input',
  unavailable: 'Unavailable',
  restricted: 'Restricted',
  cancelled: 'Cancelled',
};

const METHOD_LABELS: Record<string, string> = {
  local_browser_privacy: 'Local Browser Inspection (Pre-Upload)',
  native_server_static: 'Native Server Analyzer',
  native_static_analysis: 'Native Server Analyzer',
  native_secret_detection: 'Native Server Analyzer',
  passive_cloud_http_tls: 'Cloud Passive HTTPS Check',
  passive_http_tls: 'Cloud Passive HTTPS Check',
  local_agent_passive: 'Docker-Independent Local Agent',
  local_worker_agent: 'Docker-Independent Local Agent',
  docker_isolated_worker: 'Optional Docker Worker',
  local_docker_worker: 'Optional Docker Worker',
};

const ANALYZER_CATALOG: ReadonlyArray<{
  id: string;
  matchIds: readonly string[];
  jobScannerId?: OptionalDockerJobRef['scannerId'];
  name: string;
  executionMethod: string;
  executionMethodCode: string;
  category: AnalyzerCategory;
  optionalDocker: boolean;
}> = [
  {
    id: 'local_privacy_inspection',
    matchIds: ['local_privacy_inspection', 'privacy_inspection'],
    name: 'Privacy-First Source Inspection',
    executionMethod: 'Local Browser Inspection (Pre-Upload)',
    executionMethodCode: 'local_browser_privacy',
    category: 'privacy',
    optionalDocker: false,
  },
  {
    id: 'native_secret_detection',
    matchIds: ['native_secret_detection', 'native_secrets'],
    name: 'Native Static Secret Detection',
    executionMethod: 'Native Server Analyzer',
    executionMethodCode: 'native_secret_detection',
    category: 'native',
    optionalDocker: false,
  },
  {
    id: 'static_dockerfile',
    matchIds: ['static_dockerfile', 'dockerfile_security'],
    name: 'Dockerfile Security Analysis',
    executionMethod: 'Native Server Analyzer',
    executionMethodCode: 'native_server_static',
    category: 'native',
    optionalDocker: false,
  },
  {
    id: 'static_deps',
    matchIds: ['static_deps', 'dependency_manifests'],
    name: 'Dependency Manifest Analysis',
    executionMethod: 'Native Server Analyzer',
    executionMethodCode: 'native_server_static',
    category: 'native',
    optionalDocker: false,
  },
  {
    id: 'static_openapi',
    matchIds: ['static_openapi', 'openapi_security'],
    name: 'OpenAPI Security Analysis',
    executionMethod: 'Native Server Analyzer',
    executionMethodCode: 'native_server_static',
    category: 'native',
    optionalDocker: false,
  },
  {
    id: 'static_config',
    matchIds: ['static_config', 'application_config'],
    name: 'Application Configuration Analysis',
    executionMethod: 'Native Server Analyzer',
    executionMethodCode: 'native_server_static',
    category: 'native',
    optionalDocker: false,
  },
  {
    id: 'live_http_tls',
    matchIds: ['live_http_tls', 'passive_http_tls', 'http_tls'],
    name: 'Passive Cloud HTTP/TLS Analysis',
    executionMethod: 'Cloud Passive HTTPS Check',
    executionMethodCode: 'passive_cloud_http_tls',
    category: 'website_cloud',
    optionalDocker: false,
  },
  {
    id: 'local_http',
    matchIds: ['local_http', 'local_website_passive'],
    jobScannerId: 'local-http',
    name: 'Local Website Security Analysis',
    executionMethod: 'Docker-Independent Local Agent',
    executionMethodCode: 'local_agent_passive',
    category: 'website_local',
    optionalDocker: false,
  },
  {
    id: 'docker_gitleaks',
    matchIds: ['docker_gitleaks', 'gitleaks'],
    jobScannerId: 'gitleaks',
    name: 'Gitleaks Secret Detection',
    executionMethod: 'Optional Docker Worker',
    executionMethodCode: 'docker_isolated_worker',
    category: 'docker',
    optionalDocker: true,
  },
  {
    id: 'docker_trivy_config',
    matchIds: ['docker_trivy_config', 'trivy_config', 'trivy'],
    jobScannerId: 'trivy',
    name: 'Trivy Configuration Analysis',
    executionMethod: 'Optional Docker Worker',
    executionMethodCode: 'docker_isolated_worker',
    category: 'docker',
    optionalDocker: true,
  },
];

export const DEFAULT_IMPORT_ADAPTERS: readonly ImportAdapterRow[] = [
  {
    id: 'import_reports',
    name: 'External Security Report Imports',
    formats: 'SARIF, Trivy, Opengrep, OWASP ZAP, Gitleaks, CycloneDX',
    statusLabel: 'Import only',
    note: 'Normalizes uploaded external reports separately; never counted as directly executed scanners.',
  },
];

export function formatExecutionMethod(code: string | null | undefined): string {
  if (!code) return '—';
  return METHOD_LABELS[code] || code.replace(/_/g, ' ');
}

export function formatScannerStatus(status: CoverageStatus): string {
  return STATUS_LABELS[status] || status;
}

function mapPlanStateToStatus(state: ScannerDecision['state'] | undefined): CoverageStatus {
  switch (state) {
    case 'selected': return 'selected';
    case 'not_applicable': return 'not_applicable';
    case 'missing_required_input': return 'missing_required_input';
    case 'unavailable': return 'unavailable';
    case 'restricted': return 'restricted';
    case 'deferred': return 'waiting';
    default: return 'not_applicable';
  }
}

function mapJobStatusToCoverage(status: OptionalDockerJobRef['status']): CoverageStatus {
  switch (status) {
    case 'queued': return 'waiting';
    case 'running': return 'running';
    case 'completed': return 'completed';
    case 'failed': return 'failed';
    case 'expired': return 'unavailable';
    default: return 'waiting';
  }
}

function isSelectedStatus(s: CoverageStatus): boolean {
  return s === 'selected' || s === 'waiting' || s === 'running' || s === 'completed' || s === 'failed' || s === 'cancelled';
}

function findPlanEntry(plan: ScannerDecision[], matchIds: readonly string[]): ScannerDecision | undefined {
  return plan.find((p) => matchIds.includes(p.scannerId));
}

function countSubReportFindings(
  result: AutomatedAssessmentResult,
  matchIds: readonly string[],
  jobScannerId?: OptionalDockerJobRef['scannerId']
): number | null {
  const matched = (result.subReports || []).filter((r) => {
    const cap = (r.capability || '').toLowerCase();
    const org = (r.origin || '').toLowerCase();
    return matchIds.some((id) => cap === id || org === id || org.endsWith(`_${id}`)) ||
      (jobScannerId ? (cap.includes(jobScannerId) || org.includes(jobScannerId)) : false);
  });
  if (matched.length === 0) return null;
  return matched.reduce((sum, r) => sum + (Array.isArray(r.findings) ? r.findings.length : 0), 0);
}

/**
 * Collapses duplicate batch/retry jobs by scannerId (latest entry wins for status,
 * all unique jobIds retained for provenance without inflating scanner counts).
 */
function collapseJobsByScanner(jobs: OptionalDockerJobRef[] | undefined) {
  const map = new Map<OptionalDockerJobRef['scannerId'], { latest: OptionalDockerJobRef; jobIds: string[] }>();
  for (const job of jobs || []) {
    const existing = map.get(job.scannerId);
    if (!existing) {
      map.set(job.scannerId, { latest: job, jobIds: [job.jobId] });
    } else {
      if (!existing.jobIds.includes(job.jobId)) existing.jobIds.push(job.jobId);
      existing.latest = job;
    }
  }
  return map;
}

export function buildScannerCoverageModel(
  result: AutomatedAssessmentResult,
  options?: {
    privacyRan?: boolean;
    privacyExcludedCount?: number;
    privacyFindingCount?: number;
    cancelled?: boolean;
    isLocalUrl?: boolean;
    hasSource?: boolean;
  }
): ScannerCoverageModel {
  const plan = result.scannerPlan || [];
  const completedSet = new Set((result.executionStatus?.completed || []).map((c) => c.scannerId));
  const failedMap = new Map((result.executionStatus?.failed || []).map((f) => [f.scannerId, f.error]));
  const restrictedMap = new Map((result.executionStatus?.restricted || []).map((r) => [r.scannerId, r.reason]));
  const skippedMap = new Map((result.executionStatus?.skipped || []).map((s) => [s.scannerId, s]));
  const jobMap = collapseJobsByScanner(result.optionalJobs);
  const cancelled = Boolean(options?.cancelled);

  const hasPrivacySubReport = (result.subReports || []).some((r) => r.capability === 'local_privacy_inspection');
  const effectiveMode = result.mode;

  const rows: ScannerCoverageRow[] = ANALYZER_CATALOG.map((entry) => {
    const planEntry = findPlanEntry(plan, entry.matchIds);
    const jobGroup = entry.jobScannerId ? jobMap.get(entry.jobScannerId) : undefined;
    const completedHit = entry.matchIds.some((id) => completedSet.has(id));
    const failedReason = entry.matchIds.map((id) => failedMap.get(id)).find(Boolean);
    const restrictedReason = entry.matchIds.map((id) => restrictedMap.get(id)).find(Boolean);
    const skippedEntry = entry.matchIds.map((id) => skippedMap.get(id)).find(Boolean);

    let status: CoverageStatus = 'not_applicable';
    let reason = 'Not applicable to the submitted target.';
    let findingCount = countSubReportFindings(result, entry.matchIds, entry.jobScannerId);
    const jobIds = jobGroup ? jobGroup.jobIds : [];

    if (entry.id === 'local_privacy_inspection') {
      const ran = Boolean(options?.privacyRan || hasPrivacySubReport);
      const sourceSubmitted = Boolean(options?.hasSource || effectiveMode === 'source_code' || effectiveMode === 'combined');
      if (ran) {
        status = 'completed';
        const excl = options?.privacyExcludedCount ?? 0;
        const found = options?.privacyFindingCount ?? findingCount ?? 0;
        findingCount = found;
        reason = excl > 0
          ? `Inspected locally before upload; ${excl} sensitive file(s) excluded from cloud transmission.`
          : 'Inspected locally in browser before cloud upload; zero sensitive files excluded.';
      } else if (!sourceSubmitted) {
        status = 'not_applicable';
        reason = 'Applies to source code submissions only.';
      } else {
        status = 'missing_required_input';
        reason = 'No local source files were provided for browser privacy inspection.';
      }
    } else if (cancelled && (planEntry?.state === 'selected' || jobGroup?.latest.status === 'queued' || jobGroup?.latest.status === 'running')) {
      status = 'cancelled';
      reason = 'Assessment cancelled by user before completion.';
    } else if (jobGroup) {
      status = mapJobStatusToCoverage(jobGroup.latest.status);
      reason = jobGroup.latest.summary || (status === 'waiting'
        ? (entry.id === 'local_http' ? 'Queued for Docker-independent local assessment agent.' : 'Queued for optional isolated Docker worker.')
        : status === 'running'
          ? 'Executing in isolated environment.'
          : status === 'completed'
            ? (findingCount === 0 ? 'Completed with zero findings in evaluated scope.' : 'Completed.')
            : status === 'unavailable'
              ? 'Job expired before a worker claimed it.'
              : 'Execution failed.');
      if (findingCount === null && status === 'completed') findingCount = 0;
    } else if (completedHit) {
      status = 'completed';
      reason = planEntry?.selectionReason || (findingCount === 0 ? 'Completed with zero findings in evaluated scope.' : 'Completed.');
      if (findingCount === null) findingCount = 0;
    } else if (failedReason !== undefined) {
      status = 'failed';
      reason = failedReason || 'Analyzer execution failed.';
    } else if (restrictedReason !== undefined) {
      status = 'restricted';
      reason = restrictedReason || 'Capability is disabled or restricted by policy.';
    } else if (skippedEntry) {
      status = mapPlanStateToStatus(skippedEntry.state as ScannerDecision['state']);
      reason = skippedEntry.reason || planEntry?.skipReason || 'Skipped.';
    } else if (planEntry) {
      status = mapPlanStateToStatus(planEntry.state);
      reason = planEntry.skipReason || planEntry.selectionReason || '—';
    } else {
      // Honest defaults when the backend omitted an entry from scannerPlan (e.g. URL-only vs local URL)
      if (entry.id === 'local_http') {
        if (options?.isLocalUrl) {
          status = 'waiting';
          reason = 'Local loopback URL submitted; pending Docker-independent local assessment agent.';
        } else {
          status = 'not_applicable';
          reason = 'No local loopback website URL submitted.';
        }
      } else if (entry.id === 'live_http_tls') {
        if (options?.isLocalUrl) {
          status = 'not_applicable';
          reason = 'Local loopback targets use the Local Website Security Analysis agent route.';
        } else if (effectiveMode === 'source_code') {
          status = 'not_applicable';
          reason = 'No cloud-hosted website URL submitted.';
        }
      } else if (effectiveMode === 'url_only') {
        status = 'not_applicable';
        reason = 'Applies to source code submissions only.';
      } else if (entry.optionalDocker) {
        status = 'unavailable';
        reason = 'Optional Docker scanner unavailable or disabled; core assessment continues without Docker.';
      }
    }

    return {
      id: entry.id,
      name: entry.name,
      executionMethod: entry.executionMethod,
      executionMethodCode: entry.executionMethodCode,
      category: entry.category,
      status,
      statusLabel: formatScannerStatus(status),
      findingCount,
      reason,
      jobIds,
      isSelected: isSelectedStatus(status),
      optionalDocker: entry.optionalDocker,
    };
  });

  const summary: ScannerCoverageSummary = {
    totalAnalyzers: rows.length,
    selected: rows.filter((r) => r.status === 'selected').length,
    waiting: rows.filter((r) => r.status === 'waiting').length,
    running: rows.filter((r) => r.status === 'running').length,
    completed: rows.filter((r) => r.status === 'completed').length,
    failed: rows.filter((r) => r.status === 'failed').length,
    notApplicable: rows.filter((r) => r.status === 'not_applicable').length,
    missingRequiredInput: rows.filter((r) => r.status === 'missing_required_input').length,
    unavailable: rows.filter((r) => r.status === 'unavailable').length,
    restricted: rows.filter((r) => r.status === 'restricted').length,
    cancelled: rows.filter((r) => r.status === 'cancelled').length,
    selectedCompleted: rows.filter((r) => r.status === 'completed').length,
    selectedTotal: rows.filter((r) => r.isSelected).length,
    // Cloud and Local website routes are 2 execution routes for 1 website technology slot (9 distinct technologies total).
    distinctTechnologies: 9,
  };

  return {
    rows,
    importAdapters: [...DEFAULT_IMPORT_ADAPTERS],
    summary,
  };
}
