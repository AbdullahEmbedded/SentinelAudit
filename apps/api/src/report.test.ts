// ============================================================
// SentinelAudit — Batch 4.0A.1 Markdown Report Truthfulness Tests
// ============================================================

import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  Audit,
  AuditScan,
  NormalizedFinding,
  ProjectInspection,
  ScannerAdapter,
  ScannerExecutionContext,
  ScannerExecutionResult,
} from '@sentinelaudit/contracts';
import { config } from './config/index.js';
import { closeDb, getDatabaseAdapter, initializeDatabase } from './db/index.js';
import { ScanOrchestrator } from './modules/scanners/orchestrator.js';
import { scannerRegistry } from './modules/scanners/registry.js';
import { ReportService } from './services/report.js';

describe('ReportService Markdown Truthfulness (Batch 4.0A.1)', () => {
  const reportService = new ReportService();
  const createdAuditIds: string[] = [];

  beforeAll(() => {
    initializeDatabase();
  });

  afterAll(async () => {
    const db = getDatabaseAdapter();
    for (const id of createdAuditIds) {
      try {
        await db.run('DELETE FROM audits WHERE id = ?', [id]);
      } catch {
        // ignore DB cleanup failure
      }
      try {
        fs.rmSync(path.resolve(config.uploads.workspacesDir, id), { recursive: true, force: true });
      } catch {
        // ignore cleanup failure
      }
    }
    closeDb();
  });

  const baseAudit: Audit = {
    id: 'audit-rep-1',
    project_name: 'Truthful Report App',
    input_mode: 'source_code',
    target_url: null,
    original_filename: 'src.zip',
    stored_filename: 'src.zip',
    uploaded_file_size: 1024,
    authorization_confirmed: true,
    scope_description: 'Static scan test',
    status: 'scan_complete',
    created_at: '2026-12-09T00:00:00.000Z',
    updated_at: '2026-12-09T00:00:00.000Z',
  };

  const baseInspection: ProjectInspection = {
    id: 'insp-rep-1',
    audit_id: 'audit-rep-1',
    inspection_status: 'completed',
    project_root_count: 1,
    total_files: 10,
    total_directories: 2,
    total_uncompressed_bytes: 2048,
    total_extracted_bytes: 2048,
    detected_languages: ['TypeScript'],
    detected_frameworks: ['Express'],
    detected_components: [],
    detected_technologies: [],
    dependency_manifests: ['package.json'],
    lockfiles: ['package-lock.json'],
    configuration_files: [],
    api_specifications: [],
    skipped_entries: [],
    created_at: '2026-12-09T00:00:00.000Z',
  };

  const sampleFinding: NormalizedFinding = {
    id: 'find-rep-1',
    audit_id: 'audit-rep-1',
    scan_id: 'scan-rep-1',
    scanner_id: 'osv_scanner',
    rule_id: 'CVE-2024-1111',
    category: 'sca',
    severity: 'high',
    title: 'Prototype Pollution in demo-pkg',
    description: 'Vulnerable dependency.',
    file_path: 'package-lock.json',
    line_number: null,
    end_line_number: null,
    cve_id: 'CVE-2024-1111',
    package_name: 'demo-pkg',
    cwe_ids: ['CWE-1321'],
    evidence: null,
    recommendation: 'Upgrade demo-pkg',
    confidence: 'high',
    fingerprint: 'fp-rep-1',
    correlated_findings: [],
    created_at: '2026-12-09T00:00:00.000Z',
  };

  function makeScan(overrides: Partial<AuditScan>): AuditScan {
    return {
      id: 'scan-rep-1',
      audit_id: 'audit-rep-1',
      scan_status: 'completed',
      total_findings: 0,
      critical_count: 0,
      high_count: 0,
      medium_count: 0,
      low_count: 0,
      info_count: 0,
      scanners_run: ['gitleaks'],
      scanners_failed: [],
      scanners_skipped: [],
      isolation_type: 'windows_job_object',
      error_message: null,
      finding_outcome: 'no_vulnerabilities_found',
      coverage_status: 'complete',
      coverage_summary: {
        findingOutcome: 'no_vulnerabilities_found',
        coverageStatus: 'complete',
        limitations: [],
        applicableScanners: ['gitleaks'],
        completedScanners: ['gitleaks'],
        failedScanners: [],
        skippedScanners: [],
        scanners: [],
        partialCoverage: false,
      },
      created_at: '2026-12-09T00:00:00.000Z',
      ...overrides,
    };
  }

  it('1. Permits clean statement ONLY on complete zero-finding scan', () => {
    const md = reportService.generateMarkdownReport({
      audit: baseAudit,
      inspection: baseInspection,
      scan: makeScan({}),
      findings: [],
      generatedAt: '2026-12-09T00:05:00.000Z',
    });
    expect(md).toContain('`completed`');
    expect(md).toContain('`no_vulnerabilities_found`');
    expect(md).toContain('`complete`');
    expect(md).toContain('*No vulnerabilities identified during static analysis.*');
  });

  it('2. Reports findings on complete scan with vulnerabilities', () => {
    const md = reportService.generateMarkdownReport({
      audit: baseAudit,
      inspection: baseInspection,
      scan: makeScan({
        total_findings: 1,
        high_count: 1,
        finding_outcome: 'vulnerability_found',
      }),
      findings: [sampleFinding],
      generatedAt: '2026-12-09T00:05:00.000Z',
    });
    expect(md).toContain('`vulnerability_found`');
    expect(md).toContain('Prototype Pollution in demo-pkg');
    expect(md).not.toContain('No vulnerabilities identified during static analysis.');
  });

  it('3. Forbids clean wording on failed zero-finding scan', () => {
    const md = reportService.generateMarkdownReport({
      audit: { ...baseAudit, status: 'failed' },
      inspection: baseInspection,
      scan: makeScan({
        scan_status: 'failed',
        scanners_run: [],
        scanners_failed: ['gitleaks'],
        finding_outcome: 'unknown',
        coverage_status: 'scanner_execution_failure',
        error_message: 'Launcher crashed',
        coverage_summary: {
          findingOutcome: 'unknown',
          coverageStatus: 'scanner_execution_failure',
          limitations: ['scanner_execution_failure'],
          applicableScanners: ['gitleaks'],
          completedScanners: [],
          failedScanners: ['gitleaks'],
          skippedScanners: [],
          scanners: [],
          partialCoverage: false,
        },
      }),
      findings: [],
      generatedAt: '2026-12-09T00:05:00.000Z',
    });
    expect(md).toContain('`failed`');
    expect(md).toContain('`scanner_execution_failure`');
    expect(md).toContain('inconclusive');
    expect(md).toContain('Launcher crashed');
    expect(md).not.toContain('No vulnerabilities identified during static analysis.');
  });

  it('4-7. Truthfully reports unsupported_ecosystem, missing_lockfile, db_unavailable, and scanner_execution_failure', () => {
    const cases: Array<{ status: AuditScan['coverage_status']; msg: string }> = [
      { status: 'unsupported_ecosystem', msg: 'No applicable scanner for ecosystem' },
      { status: 'missing_lockfile', msg: 'package-lock.json missing' },
      { status: 'db_unavailable', msg: 'trivy.db missing in offline cache' },
      { status: 'scanner_execution_failure', msg: 'Worker process aborted' },
    ];

    for (const c of cases) {
      const md = reportService.generateMarkdownReport({
        audit: { ...baseAudit, status: 'failed' },
        inspection: baseInspection,
        scan: makeScan({
          scan_status: 'failed',
          scanners_run: [],
          scanners_failed: c.status === 'db_unavailable' || c.status === 'scanner_execution_failure' ? ['trivy'] : [],
          scanners_skipped: c.status === 'missing_lockfile' ? ['osv_scanner'] : [],
          finding_outcome: 'unknown',
          coverage_status: c.status,
          error_message: c.msg,
          coverage_summary: {
            findingOutcome: 'unknown',
            coverageStatus: c.status!,
            limitations: [c.status!],
            applicableScanners: c.status === 'unsupported_ecosystem' ? [] : ['trivy'],
            completedScanners: [],
            failedScanners: c.status === 'scanner_execution_failure' || c.status === 'db_unavailable' ? ['trivy'] : [],
            skippedScanners: c.status === 'missing_lockfile' ? ['osv_scanner'] : [],
            scanners: [],
            partialCoverage: false,
          },
        }),
        findings: [],
        generatedAt: '2026-12-09T00:05:00.000Z',
      });
      expect(md).toContain(`\`${c.status}\``);
      expect(md).toContain(c.msg);
      expect(md).toContain('inconclusive');
      expect(md).not.toContain('No vulnerabilities identified during static analysis.');
    }
  });

  it('8. Warns on partial coverage with zero findings and lists failed/skipped scanners', () => {
    const md = reportService.generateMarkdownReport({
      audit: baseAudit,
      inspection: baseInspection,
      scan: makeScan({
        scanners_run: ['gitleaks'],
        scanners_failed: ['trivy'],
        scanners_skipped: ['osv_scanner'],
        finding_outcome: 'unknown',
        coverage_status: 'partial_coverage',
        error_message: 'Partial coverage: trivy failed, osv_scanner missing lockfile',
        coverage_summary: {
          findingOutcome: 'unknown',
          coverageStatus: 'partial_coverage',
          limitations: ['missing_lockfile', 'scanner_execution_failure', 'partial_coverage'],
          applicableScanners: ['gitleaks', 'trivy', 'osv_scanner'],
          completedScanners: ['gitleaks'],
          failedScanners: ['trivy'],
          skippedScanners: ['osv_scanner'],
          scanners: [],
          partialCoverage: true,
        },
      }),
      findings: [],
      generatedAt: '2026-12-09T00:05:00.000Z',
    });
    expect(md).toContain('`partial_coverage`');
    expect(md).toContain('Partial Coverage:** Yes');
    expect(md).toContain('`gitleaks`');
    expect(md).toContain('`trivy`');
    expect(md).toContain('`osv_scanner`');
    expect(md).toContain('inconclusive');
    expect(md).not.toContain('No vulnerabilities identified during static analysis.');
  });

  it('9. Warns on allowed stale advisory database and blocks clean assessment wording', () => {
    const md = reportService.generateMarkdownReport({
      audit: baseAudit,
      inspection: baseInspection,
      scan: makeScan({
        scanners_run: ['osv_scanner'],
        finding_outcome: 'unknown',
        coverage_status: 'partial_coverage',
        coverage_summary: {
          findingOutcome: 'unknown',
          coverageStatus: 'partial_coverage',
          limitations: ['db_stale', 'partial_coverage'],
          applicableScanners: ['osv_scanner'],
          completedScanners: ['osv_scanner'],
          failedScanners: [],
          skippedScanners: [],
          scanners: [
            {
              scannerId: 'osv_scanner',
              executionCompleted: true,
              findingOutcome: 'unknown',
              coverageStatus: 'partial_coverage',
              coverageReason: 'db_stale',
              limitations: ['db_stale', 'partial_coverage'],
              advisoryDb: {
                version: '2026-09-01',
                isStale: true,
                stalePolicy: 'allow',
                verified: false,
              },
            },
          ],
          partialCoverage: true,
        },
      }),
      findings: [],
      generatedAt: '2026-12-09T00:05:00.000Z',
    });
    expect(md).toContain('`db_stale`');
    expect(md).toContain('STALE, unverified');
    expect(md).toContain('2026-09-01');
    expect(md).not.toContain('No vulnerabilities identified during static analysis.');
  });

  it('10. End-to-end DB-backed partial coverage with actual findings displays both warning and discovered findings', async () => {
    const db = getDatabaseAdapter();
    const orchestrator = new ScanOrchestrator();
    const auditId = crypto.randomUUID();
    const inspId = crypto.randomUUID();
    const attemptId = crypto.randomUUID();
    const runId = crypto.randomUUID();
    const now = new Date().toISOString();
    createdAuditIds.push(auditId);

    const attemptSourceDir = path.resolve(
      config.uploads.workspacesDir,
      auditId,
      'attempts',
      attemptId,
      'source'
    );
    fs.mkdirSync(attemptSourceDir, { recursive: true });
    fs.writeFileSync(path.join(attemptSourceDir, 'package.json'), '{"name":"report-e2e"}\n', 'utf8');

    await db.run(
      `INSERT INTO audits (id, project_name, input_mode, status, authorization_confirmed, created_at, updated_at)
       VALUES (?, 'E2E Partial Report', 'source_code', 'created', 1, ?, ?)`,
      [auditId, now, now]
    );
    await db.run(
      `INSERT INTO audit_inspections (
        id, audit_id, inspection_status, authoritative_attempt_id, total_files, detected_languages, created_at, completed_at
      ) VALUES (?, ?, 'completed', ?, 1, '["JavaScript"]', ?, ?)`,
      [inspId, auditId, attemptId, now, now]
    );
    await db.run(
      `INSERT INTO inspection_attempts (
        attempt_id, audit_id, inspection_id, job_id, worker_lease_id, run_id,
        status, created_at, started_at, completed_at, updated_at
      ) VALUES (?, ?, ?, NULL, NULL, ?, 'completed', ?, ?, ?, ?)`,
      [attemptId, auditId, inspId, runId, now, now, now, now]
    );

    const mk = (id: string, fn: (ctx: ScannerExecutionContext) => Promise<ScannerExecutionResult>): ScannerAdapter => ({
      id,
      name: id,
      category: 'sca',
      version: '1.0.0',
      checkAvailability: async () => ({ available: true, networkRequired: false, offlineSupported: true }),
      isApplicable: () => true,
      scan: fn,
    });

    vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
      mk('osv_scanner', async (ctx) => ({
        scannerId: 'osv_scanner',
        status: 'completed',
        executionTimeMs: 5,
        rawFindingsCount: 1,
        findings: [{ ...sampleFinding, id: crypto.randomUUID(), audit_id: ctx.auditId, scan_id: ctx.scanId }],
        networkUsed: false,
      })),
      mk('trivy', async () => ({
        scannerId: 'trivy',
        status: 'failed',
        executionTimeMs: 2,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        coverageReason: 'db_unavailable',
        errorMessage: 'Offline trivy.db unavailable',
      })),
    ]);

    try {
      await orchestrator.runScan(auditId);
      const data = await reportService.getReportData(auditId);
      const md = reportService.generateMarkdownReport(data);

      expect(md).toContain('`partial_coverage`');
      expect(md).toContain('Warning — Incomplete Coverage');
      expect(md).toContain('Prototype Pollution in demo-pkg');
      expect(md).toContain('Offline trivy.db unavailable');
      expect(md).not.toContain('No vulnerabilities identified during static analysis.');
    } finally {
      vi.restoreAllMocks();
    }
  });
});
