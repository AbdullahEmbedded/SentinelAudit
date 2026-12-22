import {verifyAtCommit} from '../authz.js';
// ============================================================
// SentinelAudit — Secure Private Report Service
// ============================================================

import crypto from 'node:crypto';
import type {
  Audit,
  ProjectInspection,
  AuditScan,
  NormalizedFinding,
  ScanCoverageLimitation,
  ScanCoverageStatus,
  ScanFindingOutcome,
} from '@sentinelaudit/contracts';
import { getAuditById, getAuditByIdForTenant } from './audit.js';
import type { TenantScope } from '../auth/middleware.js';
import { getInspectionByAuditId } from './inspection.js';
import { getLatestScan, getAuditFindings } from './scan.js';
import { reportStore as getStorage } from '../storage/demo.js';
import { getDatabaseAdapter, type IDatabaseClient } from '../db/index.js';
import { quotaService } from './quota.js';

export const MAX_SAVED_REPORTS_PER_AUDIT = 20;

class AuditMissingDuringReportSaveError extends Error {
  constructor() {
    super('AUDIT_NOT_FOUND');
    this.name = 'AuditMissingDuringReportSaveError';
  }
}

export class ReportQuotaError extends Error {
  public readonly statusCode: 409 | 429;
  constructor(message: string, statusCode: 409 | 429 = 429) {
    super(message);
    this.name = 'ReportQuotaError';
    this.statusCode = statusCode;
  }
}

export interface AuditReportData {
  dockerScope?: Omit<import('../routes/docker-user.js').DockerScope,'latest'|'historical'>;
  historicalDockerUser?: import('../routes/docker-user.js').DockerReport;
  dockerUser?: import('../routes/docker-user.js').DockerReport;
  fixture?: import('../fixture.js').FixtureEvent;
  audit: Audit;
  inspection: ProjectInspection | null;
  scan: AuditScan | null;
  findings: NormalizedFinding[];
  generatedAt: string;
  assessment?: ReportAssessment;
}

// Presentation only. Paths may carry tokens too. Never change the persisted target.
function reportTarget(raw: string | null): string | null {
  if (!raw || !/^https?:\/\/[a-z0-9.\-\[\]:]+(?:[/?#]|$)/i.test(raw) || /[\s\\\x00-\x1f\x7f]/.test(raw)) {
    return null;
  }
  try {
    return new URL(raw).origin;
  } catch {
    return null;
  }
}

type Level = NormalizedFinding['severity'];
const levels: Level[] = ['critical', 'high', 'medium', 'low', 'info'];
type ReportAssessment = {
  selectedScanId: string | null;
  // Zero-based positions in the unchanged, audit-wide findings array.
  findingIndexes: { selected: number[]; historical: number[]; uncertain: number[] };
  counts: Record<Level, number>;
  total: number;
  coverage: ScanCoverageStatus | null;
  outcome: ScanFindingOutcome;
  complete: boolean;
  limitations: ScanCoverageLimitation[];
  warnings: string[];
  advisoryWarnings: string[];
};

function validId(value: unknown): value is string {
  return typeof value === 'string' && !!value && !/\s|[\x00-\x1f\x7f]/.test(value);
}

function assertAssociation(audit: Audit, row: { audit_id: string }) {
  const owner = (row as { user_id?: unknown }).user_id;
  if ((row.audit_id != null && row.audit_id !== audit.id) ||
      (owner != null && owner !== audit.user_id)) {
    throw new Error('Invalid report association');
  }
}

// Keep persisted scan metrics intact as source evidence. All presentation uses this projection.
function assessReport(data: AuditReportData, verifiedHistory: Set<string>): ReportAssessment {
  const { audit, scan, findings, inspection } = data;
  if (!validId(audit.id) || (scan && (!validId(scan.id) || scan.audit_id !== audit.id)) ||
      (inspection && inspection.audit_id !== audit.id)) throw new Error('Invalid report scope');
  if (scan) assertAssociation(audit, scan);
  if (inspection) assertAssociation(audit, inspection);
  const result: ReportAssessment = {
    selectedScanId: scan?.id ?? null,
    findingIndexes: { selected: [], historical: [], uncertain: [] },
    counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    total: 0, coverage: null, outcome: 'unknown', complete: false,
    limitations: [], warnings: [], advisoryWarnings: [],
  };
  const { selected, historical, uncertain } = result.findingIndexes;
  const { counts, warnings } = result;
  findings.forEach((f, index) => {
    assertAssociation(audit, f);
    if (!scan || f.audit_id !== audit.id || !validId(f.scan_id)) uncertain.push(index);
    else if (f.scan_id === scan.id) {
      if (!levels.includes(f.severity)) throw new Error('Invalid report severity');
      selected.push(index);
      counts[f.severity]++;
    } else if (verifiedHistory.has(f.scan_id)) historical.push(index);
    else uncertain.push(index);
  });
  result.total = selected.length;
  if (uncertain.length) warnings.push('Some findings cannot be attributed to a verified scan. They are excluded from selected totals.');
  if (!scan) {
    warnings.push('No selected scanner assessment is available.');
    return result;
  }

  const summary = scan.coverage_summary;
  const ran = scan.scanners_run;
  const failed = scan.scanners_failed;
  const skipped = scan.scanners_skipped;
  const limitations = new Set<ScanCoverageLimitation>(summary?.limitations ?? []);
  const pending = scan.scan_status === 'queued' || scan.scan_status === 'scanning';
  const cancelled = /^(?:cancelled|canceled|aborted)$/i.test(scan.scan_status) ||
    /^(?:SCAN_ABORTED:|(?:scan |assessment )?(?:cancelled|canceled|aborted)\b)/i.test(scan.error_message?.trim() ?? '');
  if (cancelled) warnings.push('Cancellation recorded. Assessment incomplete.');
  const completed = scan.scan_status === 'completed' && !cancelled;
  let coverage = scan.coverage_status ?? summary?.coverageStatus;
  if (!completed && !pending && (!coverage || coverage === 'complete' || coverage === 'partial_coverage')) {
    coverage = skipped.length && !ran.length && !failed.length ? 'scanner_unavailable' : 'scanner_execution_failure';
  }
  if (completed && !coverage) {
    coverage = !ran.length && !skipped.length && !failed.length ? 'unsupported_ecosystem' : 'partial_coverage';
  }
  if (coverage && coverage !== 'complete') limitations.add(coverage);
  if (summary && summary.coverageStatus !== 'complete') limitations.add(summary.coverageStatus);
  if (scan.total_findings !== selected.length || levels.some(level => counts[level] !== scan[`${level}_count`])) {
    warnings.push('Stored scan totals differ from the selected records. Counts below use the selected records only.');
  }
  const expected = selected.length ? 'vulnerability_found' : 'no_vulnerabilities_found';
  if (completed && (((scan.finding_outcome ?? summary?.findingOutcome) !== expected) ||
      (summary && summary.findingOutcome !== expected))) {
    warnings.push('Recorded outcome is unknown or inconsistent with the selected findings.');
  }
  if (summary?.limitations.includes('partial_coverage') && scan.error_message?.includes('Inconsistent stored assessment')) {
    warnings.push('Inconsistent stored assessment. Coverage cannot be confirmed.');
  }
  if (completed && (!ran.length || ran.some(id => !validId(id)) ||
      new Set(ran).size !== ran.length || selected.some(i => !ran.includes(findings[i].scanner_id)))) {
    warnings.push('Completed scanner identities cannot be reconciled with the selected records.');
  }
  if (summary) {
    const same = (ids: string[]) => ids.length === ran.length && ran.every(id => ids.includes(id));
    if (summary.partialCoverage || summary.failedScanners.length || summary.skippedScanners.length ||
        !same(summary.completedScanners) || !same(summary.applicableScanners) ||
        (summary.scanners.length && !same(summary.scanners.map(sc => sc.scannerId)))) limitations.add('partial_coverage');
    for (const sc of summary.scanners) {
      const db = sc.advisoryDb;
      if (db && (db.isStale || db.verified !== true)) {
        const flags = [db.isStale && 'STALE', db.verified !== true && 'unverified'].filter(Boolean);
        result.advisoryWarnings.push(`\`${sc.scannerId}\`: ${flags.join(', ')}${db.version ? ' (version: ' + db.version + ')' : ''}`);
        limitations.add(db.isStale ? 'db_stale' : 'partial_coverage');
      }
      for (const reason of sc.limitations) limitations.add(reason);
      if (sc.coverageReason) limitations.add(sc.coverageReason);
      // Correlated detections can share a primary row. An explicit primary negative
      // still contradicts that row, and no scanner may report a positive on zero rows.
      const primary = selected.some(i => findings[i].scanner_id === sc.scannerId);
      if (!sc.executionCompleted || sc.coverageStatus !== 'complete' ||
          !['vulnerability_found', 'no_vulnerabilities_found'].includes(sc.findingOutcome) ||
          (primary && sc.findingOutcome !== 'vulnerability_found') ||
          (!selected.length && sc.findingOutcome === 'vulnerability_found')) {
        limitations.add('partial_coverage');
      }
    }
  }
  if (failed.length || skipped.length || warnings.length) limitations.add('partial_coverage');
  if (coverage === 'complete' && limitations.size) coverage = 'partial_coverage';
  result.coverage = pending ? null : coverage ?? null;
  result.limitations = [...limitations];
  result.complete = completed && result.coverage === 'complete';
  result.outcome = selected.length ? 'vulnerability_found' : result.complete ? 'no_vulnerabilities_found' : 'unknown';
  return result;
}

function codeText(value: string): string {
  return value.replace(/[`\r\n]/g, ' ');
}

function markdownText(value: string): string {
  return value.replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').replace(/[\\`*_[\]<>|!]/g, '\\$&');
}

// Fresh private exports only. Discard the remainder of a credential-bearing line,
// including quoted or whitespace-separated values. Keep unrelated guidance.
function privateText(value: string): string {
  return value
    .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*/gi, '[REDACTED_SECRET]')
    .replace(/(?:["']?(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key)["']?\s*[:=]|(?:basic|bearer)\s+)[^\r\n]*/gi, '[REDACTED_SECRET]')
    .replace(/\b(?:gh[pousr]_[\w-]{12,}|github_pat_[\w-]+|AKIA[A-Z0-9]{16}|sk-[\w-]{12,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)\b/g, '[REDACTED_SECRET]')
    .replace(/\b[a-z][\w+.-]*:\/\/[^\s/]*@[^\s]*/gi, '[REDACTED_URL]')
    .replace(/(?:\b[a-z]:[\\/]|\\\\|(?:^|[\s("'=])\/(?!\/))[^\r\n]*/gi, ' [PRIVATE_PATH]');
}

function privateCopy<T>(input: T): T {
  const copy = (value: unknown): unknown => {
    if (typeof value === 'string') return privateText(value);
    if (Array.isArray(value)) return value.map(copy);
    if (value instanceof Date) return new Date(value.getTime());
    if (!value || typeof value !== 'object') return value;
    return Object.fromEntries(Object.entries(value).map(([key, item]) => {
      if (key === 'stored_filename') return [key, null];
      if (/(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key)$/i.test(key) && item != null) {
        return [privateText(key), '[REDACTED_SECRET]'];
      }
      const clean = copy(item);
      if (/^(?:id|audit_id|scan_id|scanner_id|scannerId|selectedScanId)$/.test(key) && clean !== item) {
        throw new Error('Unsafe report identifier');
      }
      return [privateText(key), clean];
    }));
  };
  return copy(input) as T;
}

function exportFinding(f: NormalizedFinding): NormalizedFinding {
  const secret = /^secrets?$/i.test(f.category?.trim()) || /^gitleaks$/i.test(f.scanner_id?.trim());
  return secret && f.evidence != null ? { ...f, evidence: '[REDACTED_SECRET]' } : f;
}

async function reportSnapshot<T>(read: (tx: IDatabaseClient) => Promise<T>): Promise<T> {
  const db = getDatabaseAdapter();
  return db.transaction(async tx => {
    // SQLite already holds BEGIN IMMEDIATE. Pin the PostgreSQL view before the first read.
    if (db.type === 'postgres') await tx.exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY');
    else if (db.type !== 'sqlite') throw new Error('Unsupported report database');
    return read(tx);
  });
}

// Never order tied publications by random scan IDs. Check the mapped selection against
// the two newest stored identities, including publications without any findings.
async function checkSelection(tx: IDatabaseClient, auditId: string, scan: AuditScan | null) {
  const heads = await tx.all<{ id: string; created_at: string | Date }>(
    'SELECT id, created_at FROM audit_scans WHERE audit_id = ? ORDER BY created_at DESC LIMIT 2', [auditId]);
  const time = (value: string | Date) => {
    if (value instanceof Date) return value.getTime();
    const ms = Date.parse(value);
    if (!Number.isFinite(ms) || !/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:\d\d)$/.test(value)) return NaN;
    const day = value.slice(0, 10);
    return new Date(day).toISOString().startsWith(day) ? ms : NaN;
  };
  if (!scan && !heads.length) return;
  if (!scan || heads[0]?.id !== scan.id || time(heads[0].created_at) !== time(scan.created_at) ||
      (heads.length > 1 && !(time(heads[0].created_at) > time(heads[1].created_at)))) {
    throw new Error('Ambiguous report scan order');
  }
  if (heads.length > 1) {
    // A third SQLite TEXT timestamp with a different offset can outrank both heads.
    const stored = await tx.all<{ id: string; created_at: string | Date }>(
      'SELECT id, created_at FROM audit_scans WHERE audit_id = ?', [auditId]);
    if (stored.length < 2 || !stored.some(row => row.id === scan.id) ||
        stored.some(row => row.id !== scan.id && !(time(row.created_at) < time(scan.created_at)))) {
      throw new Error('Ambiguous report scan order');
    }
  }
}

export interface SavedReportSummary {
  id: string;
  audit_id: string;
  format: 'json' | 'markdown' | 'pdf';
  size_bytes: number;
  created_at: string;
}

export class ReportService {
  dockerReader?: (auditId: string, inspection: ProjectInspection | null, tx: IDatabaseClient) =>
    Promise<import('../routes/docker-user.js').DockerScope>;
  private async policyFields(auditId: string, inspection: ProjectInspection | null, tx: IDatabaseClient) {
    const scope = await this.dockerReader?.(auditId, inspection, tx);
    if (!scope) return {};
    const {latest,historical,...dockerScope}=scope;
    return {dockerScope,dockerUser:latest,historicalDockerUser:historical};
  }
  fixtureReader?: (auditId: string, tx: IDatabaseClient) => Promise<AuditReportData['fixture']>;
  private async buildReport(tx: IDatabaseClient, auditId: string, audit: Audit, requireAuditLink = false): Promise<AuditReportData> {
    if (audit.id !== auditId) throw new Error('Invalid report scope');
    const inspection = await getInspectionByAuditId(auditId, tx);
    const scan = await getLatestScan(auditId, tx);
    const findings = (await getAuditFindings(auditId, tx)).map(exportFinding);
    await checkSelection(tx, auditId, scan);
    if (requireAuditLink && findings.some(f => f.audit_id !== auditId)) throw new Error('Invalid report association');
    const verifiedHistory = new Set<string>();
    // Resolve other scan links in one bounded-column read without returning foreign audit data.
    if (findings.some(f => validId(f.scan_id) && f.scan_id !== scan?.id)) {
      const links = await tx.all<{ scan_id: string; association: string }>(
        `SELECT DISTINCT f.scan_id,
           CASE WHEN s.id IS NULL THEN 'missing'
                WHEN s.audit_id = f.audit_id THEN 'matched' ELSE 'invalid' END AS association
         FROM vulnerability_findings f LEFT JOIN audit_scans s ON s.id = f.scan_id
         WHERE f.audit_id = ?`, [auditId]);
      for (const link of links) {
        if (link.association === 'invalid') throw new Error('Invalid report association');
        if (link.association === 'matched') verifiedHistory.add(link.scan_id);
      }
    }
    const data: AuditReportData = {
      audit: { ...audit, target_url: reportTarget(audit.target_url) },
      fixture: await this.fixtureReader?.(auditId, tx),
      ...await this.policyFields(auditId, inspection, tx),
      inspection, scan, findings, generatedAt: new Date().toISOString(),
    };
    data.assessment = assessReport(data, verifiedHistory);
    return privateCopy(data);
  }

  public async getReportData(auditId: string): Promise<AuditReportData> {
    return reportSnapshot(async tx => {
      const audit = await getAuditById(auditId, tx);
      if (!audit) throw new Error(`Audit not found: ${auditId}`);
      return this.buildReport(tx, auditId, audit);
    });
  }

  public async getReportDataForTenant(auditId: string, scope: TenantScope): Promise<AuditReportData | null> {
    return reportSnapshot(async tx => {
      const audit = await getAuditByIdForTenant(auditId, scope, tx);
      if (!audit || audit.id !== auditId || (!scope.isAdmin && (!scope.userId || audit.user_id !== scope.userId))) {
        return null;
      }
      return this.buildReport(tx, auditId, audit, true);
    });
  }

  public generateMarkdownReport(data: AuditReportData): string {
    data = privateCopy(data);
    const { audit, inspection, scan, generatedAt } = data;
    const history = new Set(data.assessment?.findingIndexes.historical.map(i => data.findings[i].scan_id));
    const assessment = assessReport(data, history);
    const { coverage: effectiveCoverageStatus, outcome: effectiveFindingOutcome,
      limitations, advisoryWarnings, counts, findingIndexes } = assessment;
    const findings = findingIndexes.selected.map(i => data.findings[i]);
    const isPartialCoverage = effectiveCoverageStatus === 'partial_coverage' || scan?.coverage_summary?.partialCoverage;
    const isVerifiedClean = assessment.complete && effectiveFindingOutcome === 'no_vulnerabilities_found';

    const sanitizedHumanError = scan?.error_message
      ? scan.error_message.split(/\r?\nSA_META_V1:/)[0].replace(/SA_META_V1:/gi, '[REDACTED_META_MARKER]').trim()
      : null;

    let md = `# SentinelAudit Security Assessment Report\n\n`;
    md += `**Project:** ${markdownText(audit.project_name)}  \n`;
    md += `**Audit ID:** \`${audit.id}\`  \n`;
    md += `**Generated:** ${generatedAt}  \n`;
    md += `**Input Mode:** \`${audit.input_mode}\`  \n`;
    const target = reportTarget(audit.target_url);
    if (target) md += `**Target URL:** ${target}  \n`;
    md += `\n---\n\n`;

    md += `## 1. Executive Summary\n\n`;
    md += `- **Assessment:** ${assessment.complete ? 'Complete for the reported scope' : 'Incomplete or unconfirmed'}\n`;
    for (const warning of assessment.warnings) md += `- **Limitation:** ${warning}\n`;
    if (scan) {
      md += `- **Selected scan:** \`${codeText(scan.id)}\` · ${scan.completed_at ?? scan.started_at ?? scan.created_at}\n`;
      md += `- **Scan Status:** \`${scan.scan_status}\`\n`;
      md += `- **Finding Outcome:** \`${effectiveFindingOutcome}\`\n`;
      md += `- **Coverage Status:** ${effectiveCoverageStatus ? `\`${effectiveCoverageStatus}\`` : 'Pending (scan not yet complete)'}\n`;
      md += `- **Partial Coverage:** ${isPartialCoverage ? 'Yes' : 'No'}\n`;
      if (limitations.length > 0) {
        md += `- **Coverage Limitations:** ${limitations.map((l) => `\`${l}\``).join(', ')}\n`;
      }
      md += `- **Scanners Completed:** ${scan.scanners_run.length > 0 ? scan.scanners_run.map((s) => `\`${codeText(s)}\``).join(', ') : 'None'}\n`;
      md += `- **Scanners Failed:** ${scan.scanners_failed.length > 0 ? scan.scanners_failed.map((s) => `\`${codeText(s)}\``).join(', ') : 'None'}\n`;
      md += `- **Scanners Skipped:** ${scan.scanners_skipped.length > 0 ? scan.scanners_skipped.map((s) => `\`${codeText(s)}\``).join(', ') : 'None'}\n`;
      if (advisoryWarnings.length > 0) {
        md += `- **Advisory Database Warnings:** ${advisoryWarnings.join('; ')}\n`;
      }
      if (sanitizedHumanError) {
        md += `- **Scan Error / Notice:** ${sanitizedHumanError}\n`;
      }
      md += `\n`;

      md += `| Severity | Finding Count |\n|---|---|\n`;
      md += `| 🔴 Critical | ${counts.critical} |\n`;
      md += `| 🟠 High | ${counts.high} |\n`;
      md += `| 🟡 Medium | ${counts.medium} |\n`;
      md += `| 🔵 Low | ${counts.low} |\n`;
      md += `| ⚪ Info | ${counts.info} |\n`;
      md += `| **Total** | **${assessment.total}** |\n\n`;
    } else {
      if (data.dockerScope) md += `*Scanner results unavailable. Dockerfile policy is reported separately.*\n\n`;
      else md += `*No security scans have been completed for this audit yet. Results are unavailable.*\n\n`;
    }

    const policyRun=data.dockerUser ?? data.historicalDockerUser;
    if (data.dockerScope) {
      const {currentAttempt,availability}=data.dockerScope;
      md += `**Current Dockerfile policy** · Inspection attempt ${currentAttempt ?? 'unverified'} · ${data.dockerUser?.state ?? availability}\n\n`;
      const p=data.dockerUser?.policy;
      md += p ? `Policy findings · ${p.findings.length} · ${p.counts.evaluated} evaluated of ${p.counts.eligible} eligible · ${p.coverage}. Configuration only.\n\n`
        : 'No current policy decisions or coverage available. No clean conclusion.\n\n';
      if (data.historicalDockerUser) md += `Historical Dockerfile assessment · ${data.historicalDockerUser.state}. Excluded from current results.\n\n`;
    }

    if (inspection) {
      md += `## 2. Technology Inventory\n\n`;
      md += `- **Detected Languages:** ${inspection.detected_languages.join(', ') || 'None'}\n`;
      md += `- **Frameworks:** ${inspection.detected_frameworks.join(', ') || 'None'}\n`;
      md += `- **Total Files:** ${inspection.total_files} (${inspection.total_directories} directories)\n`;
      md += `- **Manifests:** ${inspection.dependency_manifests.join(', ') || 'None'}\n\n`;
    }

    md += `## 3. Vulnerability Findings & Remediation Guidance\n\n`;
    if (findings.length === 0) {
      if (isVerifiedClean) {
        md += `*No vulnerabilities identified during static analysis.*\n`;
      } else if (!scan) {
        if (data.dockerScope) md += `*No scanner run recorded. See the separate Dockerfile policy status above.*\n`;
        else md += `*Assessment incomplete: no security scan has run yet; absence of findings is inconclusive.*\n`;
      } else if (scan.scan_status === 'queued' || scan.scan_status === 'scanning') {
        md += `*Assessment incomplete: security scan is currently \`${scan.scan_status}\`; results are inconclusive until completion.*\n`;
      } else if (scan.scan_status === 'failed') {
        md += `*Assessment failed (${effectiveCoverageStatus ?? 'scanner_execution_failure'}): scan coverage was incomplete and the absence of findings is inconclusive—this does not represent a clean security assessment.${limitations.length > 0 ? ` Limitations: ${limitations.join(', ')}.` : ''}${sanitizedHumanError ? ` Details: ${sanitizedHumanError}` : ''}*\n`;
      } else {
        md += `*Assessment incomplete (${effectiveCoverageStatus ?? 'partial_coverage'}): not all applicable scanners or advisory databases completed with verified full coverage, so the absence of reported findings is inconclusive and does not confirm a clean assessment.${limitations.length > 0 ? ` Limitations: ${limitations.join(', ')}.` : ''}*\n`;
      }
    } else {
      if (scan && effectiveCoverageStatus !== 'complete') {
        md += `> **Warning — Incomplete Coverage (\`${effectiveCoverageStatus ?? 'partial_coverage'}\`):** Coverage limitations apply (${limitations.join(', ') || 'partial_coverage'}). These records belong to the selected scan. Additional vulnerabilities may remain undetected.\n\n`;
      }
    }
    for (const group of ['selected', 'historical', 'uncertain'] as const) {
      const positions = findingIndexes[group];
      if (!positions.length) continue;
      if (group === 'historical') {
        md += '\n## Historical findings and remediation\n\nExcluded from selected counts. A later scan does not establish remediation.\n\n';
      } else if (group === 'uncertain') {
        md += '\n## Uncertain scan association\n\nThese observations are excluded from selected counts.\n\n';
      }
      for (const [i, position] of positions.entries()) {
        const f = exportFinding(data.findings[position]);
        md += `### ${i + 1}. [${f.severity.toUpperCase()}] ${markdownText(f.title)}\n\n`;
        if (group === 'historical') md += `- **Historical scan:** \`${codeText(f.scan_id)}\`\n`;
        md += `- **Scanner:** \`${codeText(f.scanner_id)}\` (\`${codeText(f.rule_id)}\`)\n`;
        md += `- **Category:** \`${f.category}\`\n`;
        if (f.file_path) {
          md += `- **Location:** \`${codeText(f.file_path)}${f.line_number ? `:${f.line_number}` : ''}\`\n`;
        }
        if (f.cve_id) md += `- **CVE:** ${markdownText(f.cve_id)}\n`;
        if (f.cwe_ids && f.cwe_ids.length > 0) md += `- **CWE:** ${f.cwe_ids.map(markdownText).join(', ')}\n`;
        md += `\n**Description:**\n${markdownText(f.description)}\n\n`;
        if (f.evidence) {
          md += `**Redacted Evidence:**\n\`\`\`\n${f.evidence.replace(/`/g, 'ˋ')}\n\`\`\`\n\n`;
        }
        md += `**Recommendation:**\n${markdownText(f.recommendation)}\n\n`;
        md += `---\n\n`;
      }
    }

    if (data.fixture) {
      const { source, run, state, at, result } = data.fixture;
      md += `\n## Controlled HTTP/TLS observation\n\n${source} · ${run} · ${at} · ${state}\n\n`;
      md += 'Local fixture only. No redirects. No vulnerability or clean assessment conclusion.\n\n';
      for (const [key, value] of Object.entries(result ?? {})) md += `- ${key}: ${value}\n`;
      const policy = data.fixture.policy;
      if (!policy) {
        md += '\nPolicy unavailable · ' + (state === 'completed' ? 'no policy recorded' : state) + '\n';
      } else {
        const c = policy.counts;
        md += `\n### HTTP/TLS policy · ${policy.version}\n\nObservation ${policy.observation}\n\n`;
        md += `${c.compliant + c.noncompliant} of ${policy.rules.length} decided · ${c.compliant} compliant · ${c.noncompliant} noncompliant · ${c.unavailable} unavailable · ${c.not_applicable} not applicable\n\n`;
        md += 'Policy findings are local review priorities, separate from secrets and confirmed vulnerabilities.\n';
        for (const rule of policy.rules) {
          const finding = policy.findings.find(f => f.rule === rule.id);
          md += `\n#### ${rule.id} · ${rule.title} · ${rule.outcome.replace('_',' ')}\n\n`;
          md += `${rule.requirement}\n\nEvidence · ${rule.evidence}\n\n${rule.limitation}\n\n`;
          if (finding) md += `${finding.severity} policy priority · ${finding.fingerprint}\n\nReview · ${finding.remediation}\n\n`;
          md += `[Reference](${rule.reference})\n`;
        }
      }
    }
    if (policyRun) {
      const {run,attempt,started,state,version,policy}=policyRun;
      md += `\n## SentinelAudit Dockerfile user · ${version} · ${data.historicalDockerUser?'Historical only':'Current'}\n\nRun ${run} · ${state} · Started ${started}\n\nInspection attempt ${attempt}\n`;
      if (policy) {
        const c=policy.counts;
        md += `\n### ${policy.rule} · ${policy.title}\n\n${policy.requirement}\n\n${policy.limitation}\n\n`;
        md += `Coverage · ${policy.coverage} · ${c.evaluated} evaluated of ${c.eligible} eligible · ${c.compliant} compliant · ${c.noncompliant} noncompliant · ${c.indeterminate} indeterminate · ${c.unsupported} unsupported · ${c.otherNames} excluded names\n\n`;
        for (const file of policy.files) {
          md += `- \`${file.path}${file.line ? ':'+file.line : ''}\` · stage count at decision ${file.stage} · ${file.outcome} · ${file.summary}\n`;
        }
        for (const finding of policy.findings) {
          md += `\nLow policy priority · \`${finding.path}\` · ${finding.fingerprint}\n\n${finding.remediation}\n`;
        }
        md += `\n[Docker guidance](${policy.reference}) · Configuration review only. No exploitation or runtime identity established.\n`;
      } else md += '\nNo file decisions available.\n';
    }
    md += '\n## Methodology and limitations\n\nCounts use only findings linked to the selected scan. Native policy observations are separate. No result establishes overall security or remediation of earlier findings.\n';
    return md;
  }

  /**
   * Persists generated report to private storage and records metadata in database.
   * Derives storage key with a random UUID and verifies audit ownership.
   */
  public async saveReport(auditId: string, format: 'json' | 'markdown', userId?: string | null): Promise<string> {
    const data = await this.getReportData(auditId);
    if (userId && data.audit.user_id && userId !== data.audit.user_id) {
      throw new Error('FORBIDDEN: Cross-tenant report creation denied.');
    }

    const effectiveOwner = data.audit.user_id ?? userId ?? null;
    const content = format === 'json' ? JSON.stringify(data, null, 2) : this.generateMarkdownReport(data);
    const buffer = Buffer.from(content, 'utf8');

    const storage = getStorage();
    const reportId = crypto.randomUUID();
    const ext = format === 'json' ? 'json' : 'md';
    const key = `tenants/${effectiveOwner ?? 'local'}/reports/${auditId}/${reportId}.${ext}`;
    const contentType = format === 'json' ? 'application/json' : 'text/markdown';

    if(process.env.SA_UNIVERSITY!=='1') await storage.put(key, buffer, {
      contentType,
      ownerId: effectiveOwner,
      isPrivate: true,
    });

    const db = getDatabaseAdapter();
    const now = new Date().toISOString();

    if(process.env.SA_UNIVERSITY==='1')throw Error('Use tenant save');
    await db.run(
      'INSERT INTO reports (id, audit_id, user_id, format, stored_key, size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [reportId, auditId, effectiveOwner, format, key, buffer.byteLength, now]
    );

    return key;
  }

  /**
   * Fetches saved report metadata only if the caller owns both the report and its parent audit.
   */
  public async getReportRecordForTenant(
    reportId: string,
    scope: TenantScope
  ): Promise<{
    id: string;
    audit_id: string;
    user_id: string | null;
    format: string;
    stored_key: string;
    size_bytes: number;
    created_at: string;
  } | null> {
    if (!scope.isAdmin && !scope.userId) {
      return null;
    }

    const db = getDatabaseAdapter();
    const row = scope.isAdmin
      ? await db.get<{
          id: string;
          audit_id: string;
          user_id: string | null;
          format: string;
          stored_key: string;
          size_bytes: number;
          created_at: string;
        }>(
          `SELECT r.id, r.audit_id, r.user_id, r.format, r.stored_key, r.size_bytes, r.created_at
           FROM reports r
           JOIN audits a ON r.audit_id = a.id
           WHERE r.id = ?`,
          [reportId]
        )
      : await db.get<{
          id: string;
          audit_id: string;
          user_id: string | null;
          format: string;
          stored_key: string;
          size_bytes: number;
          created_at: string;
        }>(
          `SELECT r.id, r.audit_id, r.user_id, r.format, r.stored_key, r.size_bytes, r.created_at
           FROM reports r
           JOIN audits a ON r.audit_id = a.id
           WHERE r.id = ? AND a.user_id = ? AND r.user_id = ?`,
          [reportId, scope.userId, scope.userId]
        );

    return row ?? null;
  }

  /**
   * Downloads stored report bytes only after verifying tenant ownership in the database.
   */
  public async downloadSavedReportForTenant(
    reportId: string,
    scope: TenantScope
  ): Promise<{
    record: {
      id: string;
      audit_id: string;
      user_id: string | null;
      format: string;
      stored_key: string;
      size_bytes: number;
      created_at: string;
    };
    content: Buffer;
  } | null> {
    const record = await this.getReportRecordForTenant(reportId, scope);
    if (!record) {
      return null;
    }

    const storage = getStorage();
    const content = await storage.get(record.stored_key);
    return { record, content };
  }

  /**
   * Lists saved report metadata for an audit without exposing internal storage keys.
   */
  public async listReportsForTenant(
    auditId: string,
    scope: TenantScope
  ): Promise<SavedReportSummary[]> {
    if (!scope.isAdmin && !scope.userId) {
      return [];
    }

    const db = getDatabaseAdapter();
    const rows = scope.isAdmin
      ? await db.all<{
          id: string;
          audit_id: string;
          format: string;
          size_bytes: number | string;
          created_at: string | Date;
        }>(
          `SELECT r.id, r.audit_id, r.format, r.size_bytes, r.created_at
           FROM reports r
           JOIN audits a ON r.audit_id = a.id
           WHERE r.audit_id = ?
           ORDER BY r.created_at DESC`,
          [auditId]
        )
      : await db.all<{
          id: string;
          audit_id: string;
          format: string;
          size_bytes: number | string;
          created_at: string | Date;
        }>(
          `SELECT r.id, r.audit_id, r.format, r.size_bytes, r.created_at
           FROM reports r
           JOIN audits a ON r.audit_id = a.id
           WHERE r.audit_id = ? AND a.user_id = ? AND r.user_id = ?
           ORDER BY r.created_at DESC`,
          [auditId, scope.userId, scope.userId]
        );

    return rows.map((row) => {
      if (row.format !== 'json' && row.format !== 'markdown' && row.format !== 'pdf') {
        throw new Error('INVALID_REPORT_FORMAT');
      }
      return {
        id: row.id,
        audit_id: row.audit_id,
        format: row.format,
        size_bytes: Number(row.size_bytes),
        created_at:
          row.created_at instanceof Date
            ? row.created_at.toISOString()
            : String(row.created_at),
      };
    });
  }

  /**
   * Persists a private report snapshot for the verified tenant and returns safe metadata
   * (never exposing `stored_key`). Enforces per-audit snapshot cap and tenant storage quota,
   * and rolls back the stored object if the DB transaction fails.
   */
  public async saveReportForTenant(
    auditId: string,
    format: 'json' | 'markdown',
    scope: TenantScope
  ): Promise<SavedReportSummary | null> {
    if (!scope.isAdmin && !scope.userId) {
      return null;
    }

    const data = await this.getReportDataForTenant(auditId, scope);
    if (!data) {
      return null;
    }
    if (!scope.isAdmin && (!data.audit.user_id || data.audit.user_id !== scope.userId)) {
      return null;
    }

    const effectiveOwner = data.audit.user_id ?? scope.userId ?? null;
    const quotaOwner = effectiveOwner ?? 'anonymous';
    const content =
      format === 'json'
        ? JSON.stringify(data, null, 2)
        : this.generateMarkdownReport(data);
    const buffer = Buffer.from(content, 'utf8');

    const db = getDatabaseAdapter();

    // Fast pre-flight limit and quota checks before writing private blob/file
    const preCount = await db.get<{ count: number | string }>(
      'SELECT COUNT(*) as count FROM reports WHERE audit_id = ?',
      [auditId]
    );
    if (Number(preCount?.count || 0) >= MAX_SAVED_REPORTS_PER_AUDIT) {
      throw new ReportQuotaError(
        `Maximum saved report snapshots per audit reached (${MAX_SAVED_REPORTS_PER_AUDIT}).`,
        409
      );
    }
    const preQuota = await quotaService.checkStorageQuota(quotaOwner, buffer.byteLength, db);
    if (!preQuota.allowed) {
      throw new ReportQuotaError(preQuota.reason || 'Storage quota exceeded.', 429);
    }

    const storage = getStorage();
    const reportId = crypto.randomUUID();
    const ext = format === 'json' ? 'json' : 'md';
    const key = `tenants/${effectiveOwner ?? 'local'}/reports/${auditId}/${reportId}.${ext}`;
    const contentType = format === 'json' ? 'application/json' : 'text/markdown';

    if(process.env.SA_UNIVERSITY!=='1') await storage.put(key, buffer, {
      contentType,
      ownerId: effectiveOwner,
      isPrivate: true,
    });

    const now = new Date().toISOString();

    try {
      await db.transaction(async (tx) => {
        await verifyAtCommit(tx);
        if (db.type === 'postgres' && effectiveOwner) {
          await tx.get<{ id: string }>('SELECT id FROM users WHERE id = ? FOR UPDATE', [effectiveOwner]);
        }
        const stillExists = await tx.get<{ id: string }>(
          db.type === 'postgres'
            ? 'SELECT id FROM audits WHERE id = ? FOR UPDATE'
            : 'SELECT id FROM audits WHERE id = ?',
          [auditId]
        );
        if (!stillExists) {
          throw new AuditMissingDuringReportSaveError();
        }
        const currentCount = await tx.get<{ count: number | string }>(
          'SELECT COUNT(*) as count FROM reports WHERE audit_id = ?',
          [auditId]
        );
        if (Number(currentCount?.count || 0) >= MAX_SAVED_REPORTS_PER_AUDIT) {
          throw new ReportQuotaError(
            `Maximum saved report snapshots per audit reached (${MAX_SAVED_REPORTS_PER_AUDIT}).`,
            409
          );
        }
        const txQuota = await quotaService.checkStorageQuota(quotaOwner, buffer.byteLength, tx);
        if (!txQuota.allowed) {
          throw new ReportQuotaError(txQuota.reason || 'Storage quota exceeded.', 429);
        }
        if(process.env.SA_UNIVERSITY==='1')await tx.run('INSERT INTO sa_files(key,bytes) VALUES(?,?)',[key,buffer]);
        await tx.run(
          'INSERT INTO reports (id, audit_id, user_id, format, stored_key, size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
          [reportId, auditId, effectiveOwner, format, key, buffer.byteLength, now]
        );
      });
    } catch (err) {
      if(process.env.SA_UNIVERSITY!=='1') await storage.delete(key).catch(() => {});
      if (err instanceof AuditMissingDuringReportSaveError) {
        return null;
      }
      throw err;
    }

    return {
      id: reportId,
      audit_id: auditId,
      format,
      size_bytes: buffer.byteLength,
      created_at: now,
    };
  }

  /**
   * Internal cleanup helper: returns ALL stored report object keys for an audit owned by `scope`
   * (including snapshots saved by an admin on that audit, so cascade delete never orphans storage).
   * Never expose these keys in HTTP responses.
   */
  public async getReportStorageKeysForAudit(
    auditId: string,
    scope: TenantScope,
    client?: IDatabaseClient
  ): Promise<string[]> {
    if (!scope.isAdmin && !scope.userId) {
      return [];
    }

    const db = client ?? getDatabaseAdapter();
    const rows = scope.isAdmin
      ? await db.all<{ stored_key: string }>(
          `SELECT r.stored_key
           FROM reports r
           JOIN audits a ON r.audit_id = a.id
           WHERE r.audit_id = ?`,
          [auditId]
        )
      : await db.all<{ stored_key: string }>(
          `SELECT r.stored_key
           FROM reports r
           JOIN audits a ON r.audit_id = a.id
           WHERE r.audit_id = ? AND a.user_id = ?`,
          [auditId, scope.userId]
        );

    return rows.map((row) => row.stored_key).filter((k): k is string => typeof k === 'string' && k.length > 0);
  }
}

export const reportService = new ReportService();
