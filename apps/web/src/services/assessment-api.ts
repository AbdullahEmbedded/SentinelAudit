// assessment-api.ts — Typed frontend client for Docker-independent automated assessments.
// Uses same-origin session cookies, no-store caching, 30s timeout, and sanitized errors.
import type { UnifiedFinding, UnifiedReport } from './operational-api';

export type AssessmentMode = 'source_code' | 'url_only' | 'combined';

export type DetectionEntry = {
  name: string;
  category: string;
  confidence: 'high' | 'medium' | 'low';
  source: string;
  evidence: string[];
};

export type TechDetectionBlock = {
  source: 'source_code' | 'passive_url';
  appType: string;
  languages: DetectionEntry[];
  frontendFrameworks: DetectionEntry[];
  backendFrameworks: DetectionEntry[];
  cms: DetectionEntry[];
  dependencyEcosystems: DetectionEntry[];
  infrastructureIndicators: DetectionEntry[];
  apiIndicators: DetectionEntry[];
  unknownTechnologies: string[];
  limitations: string[];
};

export type ScannerDecision = {
  scannerId: string;
  scannerName: string;
  applicability: string;
  availability: string;
  requiredInputs: string[];
  executionMethod: string;
  state: 'selected' | 'not_applicable' | 'unavailable' | 'restricted' | 'missing_required_input' | 'deferred';
  selectionReason: string | null;
  skipReason: string | null;
  requiredAuthorization: string;
  expectedCoverage: string;
};

export type AutomatedFinding = UnifiedFinding & {
  sourceChannel?: 'source_code' | 'live_website';
};

export type OptionalDockerJobRef = {
  scannerId: 'gitleaks' | 'trivy' | 'local-http';
  jobId: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'expired';
  inputRef?: string | null;
  summary?: string | null;
};

export type AutomatedAssessmentResult = {
  assessmentId: string;
  integritySha256: string;
  integrityScope: string;
  schema: string;
  mode: AssessmentMode;
  projectName: string;
  targetUrl: string | null;
  generatedAt: string;
  dockerDependency: boolean;
  technologyDetection: {
    source: TechDetectionBlock | null;
    website: TechDetectionBlock | null;
  };
  scannerPlan: ScannerDecision[];
  executionStatus: {
    completed: Array<{ scannerId: string; executionMethod: string }>;
    failed: Array<{ scannerId: string; error: string }>;
    skipped: Array<{ scannerId: string; state: string; reason: string | null }>;
    restricted: Array<{ scannerId: string; reason: string | null }>;
  };
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: AutomatedFinding[];
  subReports: UnifiedReport[];
  limitations: string[];
  optionalJobs?: OptionalDockerJobRef[];
};

export class AssessmentApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function runAutomatedAssessmentApi(payload: {
  mode: AssessmentMode;
  projectName: string;
  files: Array<{ path: string; content: string }>;
  targetUrl?: string;
}): Promise<AutomatedAssessmentResult> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 30_000);
  try {
    const res = await fetch('/api/assessments/run', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    let body: Record<string, unknown> | null = null;
    try {
      body = (await res.json()) as Record<string, unknown>;
    } catch {
      body = null;
    }
    if (!res.ok) {
      if (res.status === 401) throw new AssessmentApiError(401, 'Session expired. Please sign in again.');
      if (res.status === 403) throw new AssessmentApiError(403, typeof body?.error === 'string' ? body.error : 'Automated assessment capability is disabled or requires owner access.');
      if (res.status === 413) throw new AssessmentApiError(413, 'Submitted source files exceed the 2.5 MB request limit.');
      if (res.status === 429) throw new AssessmentApiError(429, 'Rate limit reached. Please wait briefly before retrying.');
      throw new AssessmentApiError(res.status, typeof body?.error === 'string' ? body.error : `Assessment failed (${res.status}).`);
    }
    const assessment = body?.assessment as AutomatedAssessmentResult | undefined;
    if (!assessment || !assessment.assessmentId) {
      throw new AssessmentApiError(502, 'Server returned an incomplete assessment response.');
    }
    return assessment;
  } catch (err) {
    if (err instanceof AssessmentApiError) throw err;
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new AssessmentApiError(504, 'Assessment request timed out after 30s.');
    }
    throw new AssessmentApiError(0, 'Network error while running automated assessment.');
  } finally {
    window.clearTimeout(timer);
  }
}

export function formatAssessmentMarkdown(a: AutomatedAssessmentResult): string {
  const lines = [
    `# SentinelAudit Automated Assessment — ${a.projectName}`,
    '',
    `- **Assessment ID:** \`${a.assessmentId}\``,
    `- **Mode:** \`${a.mode}\``,
    `- **Docker Dependency:** ${a.dockerDependency ? 'Yes' : 'No (native pure-JS execution)'}`,
    `- **Target URL:** ${a.targetUrl ?? 'None'}`,
    `- **Generated:** ${a.generatedAt}`,
    `- **Canonical Payload SHA-256:** \`${a.integritySha256}\` _(key-sorted JSON payload, not a signature)_`,
    '',
    '## Severity Summary',
    '',
    '| Total | Critical | High | Medium | Low | Info |',
    '| --- | --- | --- | --- | --- | --- |',
    `| ${a.summary.total} | ${a.summary.critical} | ${a.summary.high} | ${a.summary.medium} | ${a.summary.low} | ${a.summary.info} |`,
    '',
    '## Scanner Outcomes',
    '',
    `- **Completed (${a.executionStatus.completed.length}):** ${a.executionStatus.completed.map((s) => s.scannerId).join(', ') || 'None'}`,
    `- **Failed (${a.executionStatus.failed.length}):** ${a.executionStatus.failed.map((s) => s.scannerId).join(', ') || 'None'}`,
    `- **Restricted (${a.executionStatus.restricted.length}):** ${a.executionStatus.restricted.map((s) => s.scannerId).join(', ') || 'None'}`,
    `- **Skipped (${a.executionStatus.skipped.length}):** ${a.executionStatus.skipped.map((s) => s.scannerId).join(', ') || 'None'}`,
    '',
    '## Findings',
    '',
  ];
  if (a.findings.length === 0) {
    lines.push('_No findings reported within the evaluated scope. Zero findings does not prove the application is free of vulnerabilities._');
  } else {
    for (const f of a.findings) {
      lines.push(`### ${f.index}. [${f.severity.toUpperCase()}] \`${f.ruleId}\` — ${f.title} (${f.sourceChannel ?? f.origin})`);
      if (f.location) lines.push(`- **Location:** ${f.location}`);
      if (f.evidence) lines.push(`- **Evidence:** ${f.evidence}`);
      if (f.impact) lines.push(`- **Impact:** ${f.impact}`);
      if (f.remediation) lines.push(`- **Remediation:** ${f.remediation}`);
      lines.push('');
    }
  }
  if (a.limitations.length) {
    lines.push('## Limitations', '');
    for (const l of a.limitations) lines.push(`- ${l}`);
  }
  return lines.join('\n');
}
