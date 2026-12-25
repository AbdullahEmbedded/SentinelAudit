// unified-report.mjs — Phase C7 unified findings normalizer, severity summary,
// secret-redacted evidence, deterministic integrity SHA-256, and Markdown/JSON export builders.
import { createHash } from 'node:crypto';
import { redactSecrets } from './input-validation.mjs';

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);

const ORIGIN_LABELS = Object.freeze({
  native_static_analysis:    'Native Static Analysis',
  local_privacy_inspection:  'Local Privacy Inspection (Pre-Upload)',
  imported_external_report:  'Imported External Report (Unverified)',
  passive_http_tls:          'Passive HTTP/TLS Observation',
  local_website_passive:     'Local Website Passive Assessment (Loopback)',
  local_worker_gitleaks:     'Docker Worker — Gitleaks',
  local_worker_trivy_config: 'Docker Worker — Trivy Config (IaC)',
  synthetic_demo:            'Synthetic Demonstration',
});

function normalizeSeverity(raw) {
  const s = String(raw || 'info').trim().toLowerCase();
  if (s === 'error' || s === 'severe') return 'high';
  if (s === 'warning' || s === 'warn' || s === 'moderate') return 'medium';
  if (s === 'note') return 'info';
  return VALID_SEVERITIES.has(s) ? s : 'info';
}

export function normalizeUnifiedFindings(result) {
  const origin = ORIGIN_LABELS[result?.origin] ? result.origin : 'imported_external_report';
  const unverified = result?.unverified === true || origin === 'imported_external_report';
  const syntheticDemo = result?.syntheticDemo === true || origin === 'synthetic_demo';

  let rawList = [];
  if (Array.isArray(result?.findings)) {
    rawList = result.findings;
  } else if (Array.isArray(result?.raw?.findings)) {
    rawList = result.raw.findings;
  }

  const findings = rawList.slice(0, 500).map((f, idx) => {
    const title = redactSecrets(String(f?.title ?? f?.message ?? 'Finding')).text.slice(0, 300);
    const remediation = redactSecrets(String(f?.remediation ?? f?.recommendation ?? '')).text.slice(0, 600);
    const evidence = redactSecrets(String(f?.evidence ?? f?.location ?? '')).text.slice(0, 600);
    const location = f?.location ? redactSecrets(String(f.location)).text.slice(0, 200) : '';
    const codeExample = f?.codeExample ? redactSecrets(String(f.codeExample)).text.slice(0, 400) : '';
    const impact = f?.impact ? redactSecrets(String(f.impact)).text.slice(0, 300) : '';
    return {
      index: idx + 1,
      ruleId: String(f?.ruleId ?? f?.id ?? f?.code ?? `SA-${idx + 1}`).slice(0, 80),
      severity: normalizeSeverity(f?.severity),
      state: String(f?.state ?? 'flagged').slice(0, 32),
      title,
      evidence,
      remediation,
      ...(location ? { location } : {}),
      ...(codeExample ? { codeExample } : {}),
      ...(impact ? { impact } : {}),
      origin,
      originLabel: ORIGIN_LABELS[origin],
      unverified,
    };
  });

  const summary = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) summary[f.severity] += 1;

  const target = result?.target && typeof result.target === 'object' ? result.target : undefined;
  const core = {
    schema: 'sentinelaudit.unified-report.v1',
    capability: String(result?.capability ?? result?.format ?? 'unknown'),
    origin,
    originLabel: ORIGIN_LABELS[origin],
    unverified,
    syntheticDemo,
    generatedAt: result?.analyzedAt ?? result?.importedAt ?? result?.checkedAt ?? new Date().toISOString(),
    inputBytes: Number(result?.inputBytes ?? 0),
    ...(target ? { target } : {}),
    summary,
    findings,
  };
  const sha256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');
  return { ...core, integritySha256: sha256 };
}

export function renderUnifiedMarkdown(report) {
  const lines = [
    '# SentinelAudit Assessment Report',
    '',
    `- **Capability:** \`${report.capability}\``,
    `- **Origin:** ${report.originLabel} (\`${report.origin}\`)`,
    `- **Unverified Import:** ${report.unverified ? 'Yes — external report not executed by SentinelAudit' : 'No'}`,
    `- **Synthetic Demo:** ${report.syntheticDemo ? 'Yes' : 'No'}`,
    `- **Generated:** ${report.generatedAt}`,
    `- **Integrity SHA-256:** \`${report.integritySha256}\``,
    '',
    '## Severity Summary',
    '',
    `| Total | Critical | High | Medium | Low | Info |`,
    `| --- | --- | --- | --- | --- | --- |`,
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
