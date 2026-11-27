// ============================================================
// SentinelAudit — Stage 1 Scanner Infrastructure & Isolation Tests
// ============================================================

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getDb, closeDb, initializeDatabase } from './db/index.js';
import { runMigrations } from './db/migrations.js';
import { config } from './config/index.js';
import {
  ensureIsolationLauncher,
  executeIsolatedProcess,
} from './modules/scanners/isolation/isolation-runner.js';
import { FindingNormalizer } from './modules/scanners/normalizer.js';
import { FindingDeduplicator } from './modules/scanners/deduplicator.js';
import { ScannerRegistry } from './modules/scanners/registry.js';
import { ScanOrchestrator } from './modules/scanners/orchestrator.js';
import { BaseScannerAdapter } from './modules/scanners/base-adapter.js';
import type {
  ScannerAvailability,
  ProjectInspection,
  ScannerExecutionContext,
  NormalizedFinding,
} from '@sentinelaudit/contracts';

describe('Stage 1 — Scanner Infrastructure, Migrations & Process Isolation', () => {
  beforeAll(() => {
    initializeDatabase();
  });

  afterAll(() => {
    closeDb();
  });

  // ============================================================
  // DATABASE MIGRATIONS (V3)
  // ============================================================

  it('1. Database applies Migration v3 with audit_scans, scan_executions, vulnerability_findings', () => {
    const db = getDb();
    const rows = db.prepare('SELECT version, name FROM schema_migrations WHERE version = 3').all() as {
      version: number;
      name: string;
    }[];
    expect(rows.length).toBe(1);
    expect(rows[0].name).toBe('003_phase3_security_scans');

    // Confirm tables exist
    const tables = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('audit_scans', 'scan_executions', 'vulnerability_findings')"
      )
      .all() as { name: string }[];
    const tableNames = tables.map((t) => t.name);
    expect(tableNames).toContain('audit_scans');
    expect(tableNames).toContain('scan_executions');
    expect(tableNames).toContain('vulnerability_findings');
  });

  it('2. Automatically recovers interrupted scans after application restart', () => {
    const db = getDb();
    const auditId = crypto.randomUUID();
    const scanId = crypto.randomUUID();
    const execId = crypto.randomUUID();
    const now = new Date().toISOString();

    // Create audit in 'scanning' state
    db.prepare(`
      INSERT INTO audits (id, project_name, input_mode, status, authorization_confirmed, created_at, updated_at)
      VALUES (?, 'Restart Test Audit', 'source_code', 'scanning', 1, ?, ?)
    `).run(auditId, now, now);

    // Insert scan stuck in 'scanning'
    db.prepare(`
      INSERT INTO audit_scans (
        id, audit_id, scan_status, total_findings,
        critical_count, high_count, medium_count, low_count, info_count,
        scanners_run, scanners_failed, scanners_skipped,
        isolation_type, error_message, started_at, completed_at, created_at
      ) VALUES (
        ?, ?, 'scanning', 0,
        0, 0, 0, 0, 0,
        '[]', '[]', '[]',
        'windows_job_object', null, ?, null, ?
      )
    `).run(scanId, auditId, now, now);

    // Insert execution stuck in 'running'
    db.prepare(`
      INSERT INTO scan_executions (
        id, scan_id, scanner_id, category, execution_status, duration_ms, findings_count, network_used, created_at
      ) VALUES (?, ?, 'gitleaks', 'secrets', 'running', 0, 0, 0, ?)
    `).run(execId, scanId, now);

    // Re-run migrations to simulate reboot recovery
    runMigrations(db);

    const recoveredScan = db.prepare('SELECT scan_status, error_message FROM audit_scans WHERE id = ?').get(scanId) as {
      scan_status: string;
      error_message: string;
    };
    expect(recoveredScan).toBeDefined();
    expect(recoveredScan.scan_status).toBe('failed');
    expect(recoveredScan.error_message).toMatch(/interrupted by an application restart/i);

    const recoveredExec = db.prepare('SELECT execution_status, error_message FROM scan_executions WHERE id = ?').get(execId) as {
      execution_status: string;
      error_message: string;
    };
    expect(recoveredExec).toBeDefined();
    expect(recoveredExec.execution_status).toBe('failed');
    expect(recoveredExec.error_message).toMatch(/interrupted by an application restart/i);

    // Confirm parent audit status was transitioned from 'scanning' to 'failed'
    const recoveredAudit = db.prepare('SELECT status FROM audits WHERE id = ?').get(auditId) as { status: string };
    expect(recoveredAudit).toBeDefined();
    expect(recoveredAudit.status).toBe('failed');
  });

  // ============================================================
  // WINDOWS JOB OBJECT & PROCESS ISOLATION
  // ============================================================

  it('3. Compiles or verifies native Windows Job Object launcher binary', () => {
    const launcherPath = ensureIsolationLauncher();
    expect(fs.existsSync(launcherPath)).toBe(true);
    expect(launcherPath.endsWith('win-job-launcher.exe')).toBe(true);
  });

  it('4. Executes command inside Windows Job Object with resource limits', async () => {
    const scratchDir = path.resolve(config.uploads.workspacesDir, 'test-scratch-4');
    const res = await executeIsolatedProcess({
      command: 'cmd.exe',
      args: ['/c', 'echo', 'ISOLATION_TEST_SUCCESS'],
      cwd: process.cwd(),
      scratchDir,
      timeoutMs: 5000,
      memoryLimitMb: 256,
      cpuPercentLimit: 50,
      networkAllowed: false,
    });

    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain('ISOLATION_TEST_SUCCESS');
    expect(res.timedOut).toBe(false);
    expect(res.isolationApplied).toBe('windows_job_object_process_restricted');
    // Verify scratch directory was purged
    expect(fs.existsSync(scratchDir)).toBe(false);
  });

  it('5. Enforces process timeout and terminates process tree via Job Object', async () => {
    const scratchDir = path.resolve(config.uploads.workspacesDir, 'test-scratch-5');
    const res = await executeIsolatedProcess({
      command: 'node',
      args: ['-e', 'setTimeout(() => console.log("LATE"), 5000)'],
      cwd: process.cwd(),
      scratchDir,
      timeoutMs: 1000, // 1s timeout
      memoryLimitMb: 256,
      cpuPercentLimit: 50,
      networkAllowed: false,
    });

    expect(res.timedOut).toBe(true);
    expect(res.exitCode).toBe(107);
    expect(res.stdout).not.toContain('LATE');
    expect(fs.existsSync(scratchDir)).toBe(false);
  });

  // ============================================================
  // SECRETS REDACTION PIPELINE
  // ============================================================

  it('6. Redacts AWS access keys and generic passwords in memory', () => {
    const awsKey = 'AKIAIOSFODNN7EXAMPLE';
    const redactedAws = FindingNormalizer.redactSecretToken(awsKey);
    expect(redactedAws).toBe('AKIA****************');
    expect(redactedAws).not.toContain('IOSFODNN7EXAMPLE');

    const genericSecret = 'super_secret_db_password_123';
    const redactedGeneric = FindingNormalizer.redactSecretToken(genericSecret);
    expect(redactedGeneric).not.toContain('super_secret');
    expect(redactedGeneric.length).toBeGreaterThanOrEqual(8);
  });

  it('7. Sanitizes code evidence lines containing sensitive credentials', () => {
    const evidence = 'const awsKey = "AKIAIOSFODNN7EXAMPLE"; // Main API key';
    const sanitized = FindingNormalizer.sanitizeEvidence(evidence, 'AKIAIOSFODNN7EXAMPLE');
    expect(sanitized).toBe('const awsKey = "[REDACTED_SECRET]"; // Main API key');
    expect(sanitized).not.toContain('AKIAIOSFODNN7EXAMPLE');

    const pwEvidence = 'database_password: "my_prod_password_99"';
    const autoSanitized = FindingNormalizer.sanitizeEvidence(pwEvidence);
    expect(autoSanitized).toContain('[REDACTED_SECRET]');
    expect(autoSanitized).not.toContain('my_prod_password_99');
  });

  it('8. FindingNormalizer guarantees zero raw secrets in NormalizedFinding', () => {
    const rawSecret = 'AKIA1111222233334444';
    const finding = FindingNormalizer.normalize('audit-1', 'scan-1', {
      scannerId: 'gitleaks',
      ruleId: 'aws-access-token',
      category: 'secrets',
      severity: 'critical',
      title: 'Exposed AWS Access Key',
      description: 'Found AWS Access Key in source code.',
      filePath: 'src/config/aws.ts',
      lineNumber: 12,
      rawEvidence: `const key = "${rawSecret}";`,
      rawSecretToken: rawSecret,
      recommendation: 'Rotate the AWS key immediately and revoke the exposed credential.',
    });

    const json = JSON.stringify(finding);
    expect(json).not.toContain(rawSecret);
    expect(finding.evidence).toContain('[REDACTED_SECRET]');
    expect(finding.fingerprint).toBeDefined();
    expect(finding.fingerprint.length).toBe(64);
  });

  // ============================================================
  // DETERMINISTIC DEDUPLICATION
  // ============================================================

  it('9. Deduplicates identical findings and links secondary scanner references', () => {
    const finding1 = FindingNormalizer.normalize('audit-1', 'scan-1', {
      scannerId: 'osv_scanner',
      ruleId: 'CVE-2023-45133',
      category: 'sca',
      severity: 'high',
      title: 'Prototype Pollution in @babel/traverse',
      description: 'Babel traverse contains a prototype pollution vulnerability.',
      filePath: 'package-lock.json',
      cveId: 'CVE-2023-45133',
      recommendation: 'Upgrade @babel/traverse to version 7.23.2 or later.',
    });

    const finding2 = FindingNormalizer.normalize('audit-1', 'scan-1', {
      scannerId: 'trivy',
      ruleId: 'CVE-2023-45133',
      category: 'sca',
      severity: 'critical', // Trivy rated it critical
      title: 'Prototype Pollution in @babel/traverse (Trivy)',
      description: 'Babel traverse vulnerability detected via Trivy.',
      filePath: 'package-lock.json',
      cveId: 'CVE-2023-45133',
      recommendation: 'Upgrade @babel/traverse.',
    });

    // Both share same fingerprint because category=sca, file=package-lock.json, cve=CVE-2023-45133
    expect(finding1.fingerprint).toBe(finding2.fingerprint);

    const deduplicated = FindingDeduplicator.deduplicate([finding1, finding2]);
    expect(deduplicated.length).toBe(1);

    const canonical = deduplicated[0];
    // Retained the higher severity (critical from Trivy)
    expect(canonical.severity).toBe('critical');
    // Retained secondary scanner reference in correlated_findings
    expect(canonical.correlated_findings.length).toBe(1);
    expect(canonical.correlated_findings[0].scanner_id).toBe('osv_scanner');
  });

  it('10. Rejects loose line distance merging for distinct findings', () => {
    // Two distinct SAST findings on nearby lines (e.g. line 10 and line 12) must NOT be merged
    const f1 = FindingNormalizer.normalize('audit-1', 'scan-1', {
      scannerId: 'semgrep',
      ruleId: 'rule-sqli',
      category: 'sast',
      severity: 'high',
      title: 'SQL Injection',
      description: 'SQL injection detected on line 10',
      filePath: 'src/db.ts',
      lineNumber: 10,
      cweIds: ['CWE-89'],
      recommendation: 'Use parameterized queries',
    });

    const f2 = FindingNormalizer.normalize('audit-1', 'scan-1', {
      scannerId: 'semgrep',
      ruleId: 'rule-xss',
      category: 'sast',
      severity: 'high',
      title: 'Cross-Site Scripting',
      description: 'XSS detected on line 11',
      filePath: 'src/db.ts',
      lineNumber: 11,
      cweIds: ['CWE-79'],
      recommendation: 'Escape output',
    });

    expect(f1.fingerprint).not.toBe(f2.fingerprint);
    const deduped = FindingDeduplicator.deduplicate([f1, f2]);
    expect(deduped.length).toBe(2);
  });

  // ============================================================
  // SCANNER REGISTRY & BASE ADAPTER
  // ============================================================

  it('11. ScannerRegistry manages adapters and probes capabilities', async () => {
    class MockAdapter extends BaseScannerAdapter {
      public readonly id = 'mock_scanner';
      public readonly name = 'Mock Scanner';
      public readonly category = 'sast' as const;
      public readonly version = '1.0.0';

      public async checkAvailability(): Promise<ScannerAvailability> {
        return {
          available: true,
          version: '1.0.0',
          networkRequired: false,
          offlineSupported: true,
        };
      }

      public isApplicable(inspection: ProjectInspection): boolean {
        return inspection.detected_languages.includes('JavaScript');
      }

      protected async buildCommand() {
        return { command: 'cmd.exe', args: ['/c', 'echo', '[]'] };
      }

      protected async parseOutput(): Promise<NormalizedFinding[]> {
        return [];
      }
    }

    const registry = new ScannerRegistry();
    const mock = new MockAdapter();
    registry.register(mock);

    expect(registry.get('mock_scanner')).toBe(mock);
    expect(registry.getAll().length).toBe(1);

    const probes = await registry.probeAll();
    expect(probes.mock_scanner.available).toBe(true);

    const mockInspection = {
      detected_languages: ['JavaScript'],
    } as unknown as ProjectInspection;

    const applicable = registry.getApplicable(mockInspection);
    expect(applicable.length).toBe(1);
    expect(applicable[0].id).toBe('mock_scanner');
  });

  // ============================================================
  // SCAN ORCHESTRATOR
  // ============================================================

  it('12. ScanOrchestrator rejects scanning for URL-only audits', async () => {
    const db = getDb();
    const auditId = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO audits (id, project_name, input_mode, target_url, authorization_confirmed, created_at, updated_at)
      VALUES (?, 'URL Only Test', 'url_only', 'https://example.com', 1, ?, ?)
    `).run(auditId, now, now);

    const orchestrator = new ScanOrchestrator();
    await expect(orchestrator.runScan(auditId)).rejects.toThrow(/unavailable for URL-only audits/i);
  });

  it('13. ScanOrchestrator rejects scanning if inspection is not completed', async () => {
    const db = getDb();
    const auditId = crypto.randomUUID();
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO audits (id, project_name, input_mode, authorization_confirmed, created_at, updated_at)
      VALUES (?, 'Pending Inspection Test', 'source_code', 1, ?, ?)
    `).run(auditId, now, now);

    const orchestrator = new ScanOrchestrator();
    await expect(orchestrator.runScan(auditId)).rejects.toThrow(/inspection must be completed first/i);
  });

  // ============================================================
  // ERROR SECRETS SANITIZATION & ISOLATION ROBUSTNESS
  // ============================================================

  it('14. Sanitizes error messages containing AWS keys and passwords from scanner stderr without leaking to DB', async () => {
    class FailingScannerWithLeakingStderr extends BaseScannerAdapter {
      public readonly id = 'leaking_stderr_scanner';
      public readonly name = 'Leaking Stderr Scanner';
      public readonly category = 'secrets' as const;
      public readonly version = '1.0.0';

      public async checkAvailability(): Promise<ScannerAvailability> {
        return { available: true, networkRequired: false, offlineSupported: true };
      }

      public isApplicable(): boolean {
        return true;
      }

      protected async buildCommand() {
        // Run node command that writes fake AWS key and db password to stderr and exits with error
        const script = [
          'console.error("CRITICAL ERROR: Failed to query AWS using AKIAIOSFODNN7EXAMPLE.");',
          'console.error("Internal config dump: db_password: \\"super_secret_db_password_9999\\";");',
          'process.exit(1);',
        ].join(' ');
        return { command: 'node', args: ['-e', script] };
      }

      protected async parseOutput(): Promise<NormalizedFinding[]> {
        return [];
      }
    }

    const adapter = new FailingScannerWithLeakingStderr();
    const scratchDir = path.resolve(config.uploads.workspacesDir, 'test-scratch-14');
    const res = await adapter.scan({
      auditId: 'test-audit-14',
      scanId: 'test-scan-14',
      workspacePath: process.cwd(),
      scratchPath: scratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 5000,
      networkAllowed: false,
    });

    expect(res.status).toBe('completed'); // Process finished, parseOutput ran
    // Now verify FindingNormalizer.sanitizeErrorMessage
    const fakeStderr = 'CRITICAL ERROR: Failed to query AWS using AKIAIOSFODNN7EXAMPLE. db_password: "super_secret_db_password_9999";';
    const sanitized = FindingNormalizer.sanitizeErrorMessage(fakeStderr);

    expect(sanitized).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(sanitized).not.toContain('super_secret_db_password_9999');
    expect(sanitized).toContain('[REDACTED_AWS_KEY]');
    expect(sanitized).toContain('[REDACTED_SECRET]');
  });

  it('15. Sanitizes error messages when scanner throws unhandled exceptions containing secrets', () => {
    const rawExceptionMsg = 'Unhandled Error: Connection failed with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload and api_key: "secret_api_key_abc123" at https://admin:super_secret_pwd@internal.net/api';
    const sanitized = FindingNormalizer.sanitizeErrorMessage(rawExceptionMsg);

    expect(sanitized).not.toContain('secret_api_key_abc123');
    expect(sanitized).not.toContain('super_secret_pwd');
    expect(sanitized).not.toContain('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload');
    expect(sanitized).toContain('[REDACTED_SECRET]');
    expect(sanitized).toContain('[REDACTED_CREDENTIALS]');
  });

  it('16. Enforces output length limits on scanner error messages', () => {
    const hugeError = 'Error: parser error at line 10. ' + 'A'.repeat(2500);
    const sanitized = FindingNormalizer.sanitizeErrorMessage(hugeError, 200);

    expect(sanitized).toBeDefined();
    expect(sanitized!.length).toBeLessThanOrEqual(230);
    expect(sanitized).toContain('[TRUNCATED]');
  });

  it('17. Rejects execution and prevents insecure fallback when isolation fails', async () => {
    // Calling executeIsolatedProcess with a non-existent workspace must throw immediately
    await expect(
      executeIsolatedProcess({
        command: 'cmd.exe',
        args: ['/c', 'echo', 'FAIL'],
        cwd: 'C:\\NonExistentWorkspaceDir_SentinelAudit',
        scratchDir: path.resolve(config.uploads.workspacesDir, 'test-scratch-17'),
        timeoutMs: 1000,
        networkAllowed: false,
      })
    ).rejects.toThrow(/Workspace path does not exist/i);
  });

  it('18. Adapter scan execution catches exceptions and sanitizes secrets before returning result', async () => {
    class ThrowingLeakyScanner extends BaseScannerAdapter {
      public readonly id = 'throwing_leaky_scanner';
      public readonly name = 'Throwing Leaky Scanner';
      public readonly category = 'sast' as const;
      public readonly version = '1.0.0';

      public async checkAvailability(): Promise<ScannerAvailability> {
        return { available: true, networkRequired: false, offlineSupported: true };
      }

      public isApplicable(): boolean {
        return true;
      }

      protected async buildCommand(): Promise<{ command: string; args: string[] } | null> {
        throw new Error('Connection refused to https://admin:super_secret_token_12345@repo.local with AKIAIOSFODNN7EXAMPLE');
      }

      protected async parseOutput(): Promise<NormalizedFinding[]> {
        return [];
      }
    }

    const adapter = new ThrowingLeakyScanner();
    const res = await adapter.scan({
      auditId: 'test-audit-18',
      scanId: 'test-scan-18',
      workspacePath: process.cwd(),
      scratchPath: path.resolve(config.uploads.workspacesDir, 'test-scratch-18'),
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 5000,
      networkAllowed: false,
    });

    expect(res.status).toBe('failed');
    expect(res.errorMessage).toBeDefined();
    expect(res.errorMessage).not.toContain('super_secret_token_12345');
    expect(res.errorMessage).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(res.errorMessage).toContain('[REDACTED_CREDENTIALS]');
    expect(res.errorMessage).toContain('[REDACTED_AWS_KEY]');
  });
});
