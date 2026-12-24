// operational-api.ts — Typed frontend client for Option C owner-only operational API routes.
// Strictly uses same-origin cookies (`credentials: 'same-origin'`), never sets Authorization headers,
// and surfaces exact HTTP status codes (400/401/403/413/502/504) without swallowing errors.

export type CapabilityStatus = {
  envKey: string;
  enabled: boolean;
  ownerOnly: boolean;
  execution: 'serverless_pure_js' | 'local_worker';
};

export type CapabilityMap = Record<string, CapabilityStatus>;

export type UnifiedFinding = {
  index: number;
  ruleId: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  state: string;
  title: string;
  evidence: string;
  remediation: string;
  location?: string;
  codeExample?: string;
  impact?: string;
  origin: string;
  originLabel: string;
  unverified: boolean;
};

export type PassiveTlsInfo = {
  protocol: string | null;
  authorized: boolean;
  subjectCN: string | null;
  issuerCN: string | null;
  validTo: string | null;
  daysRemaining: number | null;
};

export type PassiveTargetMetadata = {
  origin?: string;
  hostname?: string;
  pinnedAddress?: string;
  statusCode?: number;
  durationMs?: number;
  redirectRefused?: boolean;
  tls?: PassiveTlsInfo | null;
  observedHeaders?: Record<string, string | null>;
  checks?: {
    completed: string[];
    skipped: string[];
    unavailable: string[];
  };
  limitations?: string[];
};

export type UnifiedReport = {
  schema: string;
  capability: string;
  origin: string;
  originLabel: string;
  unverified: boolean;
  syntheticDemo: boolean;
  generatedAt: string;
  inputBytes: number;
  integritySha256: string;
  target?: PassiveTargetMetadata;
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  findings: UnifiedFinding[];
};

export type OperationalResponse = {
  origin: string;
  syntheticDemo: boolean;
  unverified?: boolean;
  report: UnifiedReport;
};

export class OperationalApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
    ...init,
    headers: {
      ...(init?.method && init.method !== 'GET' ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers ?? {}),
    },
  });
  let body: Record<string, unknown> | null = null;
  try {
    body = (await res.json()) as Record<string, unknown>;
  } catch {
    body = null;
  }
  if (!res.ok) {
    const msg = typeof body?.error === 'string' ? body.error : `Request failed (${res.status})`;
    throw new OperationalApiError(res.status, msg);
  }
  return body as T;
}

export async function fetchCapabilities(): Promise<CapabilityMap> {
  const data = await requestJson<{ capabilities: CapabilityMap }>('/api/capabilities', { method: 'GET' });
  return data.capabilities ?? {};
}

export async function runStaticAnalysisApi(payload: {
  capability: 'static_dockerfile' | 'static_deps' | 'static_openapi' | 'static_config';
  text: string;
  format?: 'npm' | 'composer';
  profile?: 'django' | 'spring';
}): Promise<OperationalResponse> {
  return requestJson<OperationalResponse>('/api/static/analyze', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function importExternalReportApi(payload: {
  format: 'sarif' | 'trivy' | 'opengrep' | 'zap' | 'gitleaks' | 'cyclonedx';
  text: string;
}): Promise<OperationalResponse> {
  return requestJson<OperationalResponse>('/api/reports/import', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function runPassiveHttpTlsApi(targetUrl: string): Promise<OperationalResponse> {
  return requestJson<OperationalResponse>('/api/passive-check', {
    method: 'POST',
    body: JSON.stringify({ targetUrl }),
  });
}

export function formatReportMarkdown(report: UnifiedReport): string {
  const lines = [
    '# SentinelAudit Assessment Report',
    '',
    `- **Capability:** \`${report.capability}\``,
    `- **Origin:** ${report.originLabel} (\`${report.origin}\`)`,
    `- **Unverified Import:** ${report.unverified ? 'Yes — not executed by SentinelAudit' : 'No'}`,
    `- **Synthetic Demo:** ${report.syntheticDemo ? 'Yes' : 'No'}`,
    `- **Generated:** ${report.generatedAt}`,
    `- **Integrity SHA-256:** \`${report.integritySha256}\``,
    '',
    '## Severity Summary',
    '',
    '| Total | Critical | High | Medium | Low | Info |',
    '| --- | --- | --- | --- | --- | --- |',
    `| ${report.summary.total} | ${report.summary.critical} | ${report.summary.high} | ${report.summary.medium} | ${report.summary.low} | ${report.summary.info} |`,
    '',
    '## Findings',
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('_No findings reported._');
  } else {
    for (const f of report.findings) {
      lines.push(`### ${f.index}. [${f.severity.toUpperCase()}] \`${f.ruleId}\` — ${f.title}`);
      if (f.evidence) lines.push(`- **Evidence:** ${f.evidence}`);
      if (f.remediation) lines.push(`- **Remediation:** ${f.remediation}`);
      lines.push('');
    }
  }
  return lines.join('\n');
}
