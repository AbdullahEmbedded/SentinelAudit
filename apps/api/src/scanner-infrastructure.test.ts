// ============================================================
// SentinelAudit — Stage 1 Scanner Infrastructure & Isolation Tests
// ============================================================

import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getDb, closeDb, initializeDatabase, getDatabaseAdapter } from './db/index.js';
import { runMigrations } from './db/migrations.js';
import { config } from './config/index.js';
import * as isolationRunner from './modules/scanners/isolation/isolation-runner.js';
import {
  ensureIsolationLauncher,
  ensureTestIsolationLauncher,
  cleanupTestIsolationLauncher,
  executeIsolatedProcess,
  classifyLauncherExitCode,
  buildSanitizedEnvironment,
  resolveScannerTimeoutMs,
  DEFAULT_SCANNER_TIMEOUT_MS,
  MAX_SCANNER_TIMEOUT_MS,
} from './modules/scanners/isolation/isolation-runner.js';
import {
  TRUSTED_HASHES,
  computeFileSha256,
  verifyLauncherBinary,
  checkFileIntegrity,
} from './modules/scanners/isolation/trusted-hashes.js';
import {
  GitleaksAdapter,
  buildGitleaksScanArgs,
  normalizeGitleaksFilePath,
} from './modules/scanners/adapters/gitleaks-adapter.js';
import { FindingNormalizer } from './modules/scanners/normalizer.js';
import { FindingDeduplicator } from './modules/scanners/deduplicator.js';
import { ScannerRegistry, scannerRegistry } from './modules/scanners/registry.js';
import { ScanOrchestrator } from './modules/scanners/orchestrator.js';
import { BaseScannerAdapter } from './modules/scanners/base-adapter.js';
import type {
  ScannerAvailability,
  ScannerAdapter,
  ScannerExecutionResult,
  ProjectInspection,
  ScannerExecutionContext,
  NormalizedFinding,
} from '@sentinelaudit/contracts';

describe('Stage 1 — Scanner Infrastructure, Migrations & Process Isolation', () => {
  beforeAll(() => {
    initializeDatabase();
  });

  afterAll(() => {
    cleanupTestIsolationLauncher();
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
      protected override readonly requireAppContainer = false;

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
      protected override readonly requireAppContainer = false;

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
      protected override readonly requireAppContainer = false;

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

  // ============================================================
  // BATCH F.2: FAIL-CLOSED JOB OBJECT, TIMEOUT & ENV SCRUBBING
  // ============================================================

  it('19. Enforces 30,000 ms default timeout and strictly rejects invalid explicit timeouts', async () => {
    expect(DEFAULT_SCANNER_TIMEOUT_MS).toBe(30_000);
    expect(MAX_SCANNER_TIMEOUT_MS).toBe(300_000);
    expect(config.scanners.defaultTimeoutMs).toBe(30_000);

    // Omitted -> default 30,000 ms; valid explicit -> accepted
    expect(resolveScannerTimeoutMs(undefined)).toBe(30_000);
    expect(resolveScannerTimeoutMs(15_000)).toBe(15_000);
    expect(resolveScannerTimeoutMs(300_000)).toBe(300_000);

    // Explicit invalid values must be rejected (never silently defaulted or capped)
    expect(() => resolveScannerTimeoutMs(0)).toThrow(/Invalid scanner timeout/i);
    expect(() => resolveScannerTimeoutMs(-500)).toThrow(/Invalid scanner timeout/i);
    expect(() => resolveScannerTimeoutMs(0.5)).toThrow(/Invalid scanner timeout/i);
    expect(() => resolveScannerTimeoutMs(Number.NaN)).toThrow(/Invalid scanner timeout/i);
    expect(() => resolveScannerTimeoutMs(Number.POSITIVE_INFINITY)).toThrow(/Invalid scanner timeout/i);
    expect(() => resolveScannerTimeoutMs(300_001)).toThrow(/Invalid scanner timeout/i);
    expect(() => resolveScannerTimeoutMs('invalid' as unknown as number)).toThrow(/Invalid scanner timeout/i);

    await expect(
      executeIsolatedProcess({
        command: 'node',
        args: ['-e', 'console.log(1)'],
        cwd: process.cwd(),
        scratchDir: path.resolve(config.uploads.workspacesDir, 'test-scratch-19'),
        timeoutMs: 0,
      })
    ).rejects.toThrow(/Invalid scanner timeout/i);

    await expect(
      executeIsolatedProcess({
        command: 'node',
        args: ['-e', 'console.log(1)'],
        cwd: process.cwd(),
        scratchDir: path.resolve(config.uploads.workspacesDir, 'test-scratch-19'),
        timeoutMs: 300_001,
      })
    ).rejects.toThrow(/Invalid scanner timeout/i);
  });

  it('20. Scrubs USERPROFILE and application secrets from scanner environment while redirecting TMP/TEMP', () => {
    const prevUserProfile = process.env.USERPROFILE;
    const prevDbUrl = process.env.DATABASE_URL;
    const prevBootstrap = process.env.AUTH_BOOTSTRAP_SECRET;
    process.env.USERPROFILE = 'C:\\Users\\SensitiveUser';
    process.env.DATABASE_URL = 'postgres://user:pass@host/db';
    process.env.AUTH_BOOTSTRAP_SECRET = 'super-secret-bootstrap';

    try {
      const scratchDir = path.resolve(config.uploads.workspacesDir, 'test-scratch-20');
      const env = buildSanitizedEnvironment(scratchDir, false);

      expect(env.USERPROFILE).toBeUndefined();
      expect(env.DATABASE_URL).toBeUndefined();
      expect(env.AUTH_BOOTSTRAP_SECRET).toBeUndefined();
      expect(env.TMP).toBe(scratchDir);
      expect(env.TEMP).toBe(scratchDir);
      expect(env.NO_PROXY).toBe('*');
    } finally {
      if (prevUserProfile === undefined) delete process.env.USERPROFILE;
      else process.env.USERPROFILE = prevUserProfile;
      if (prevDbUrl === undefined) delete process.env.DATABASE_URL;
      else process.env.DATABASE_URL = prevDbUrl;
      if (prevBootstrap === undefined) delete process.env.AUTH_BOOTSTRAP_SECRET;
      else process.env.AUTH_BOOTSTRAP_SECRET = prevBootstrap;
    }
  });

  it('21. Native win-job-launcher uses 30s default when --timeout-ms is omitted and rejects invalid/missing-value --timeout-ms without executing target', () => {
    const launcherPath = ensureTestIsolationLauncher();
    const { spawnSync } = require('node:child_process');
    const markerFile = path.resolve(config.uploads.workspacesDir, `should-not-exist-${Date.now()}.txt`);

    // Omitted --timeout-ms uses 30,000 ms default and runs target cleanly
    const omittedTimeoutRun = spawnSync(
      launcherPath,
      [
        '--cwd',
        process.cwd(),
        '--memory-mb',
        '512',
        '--cpu-percent',
        '50',
        '--',
        'node',
        '-e',
        'console.log(42)',
      ],
      { encoding: 'utf8' }
    );
    expect(omittedTimeoutRun.status).toBe(0);
    expect(omittedTimeoutRun.stdout).toContain('42');

    // Invalid --cpu-percent 0 fails closed with exit 108
    const badCpuRun = spawnSync(
      launcherPath,
      [
        '--cwd',
        process.cwd(),
        '--memory-mb',
        '512',
        '--cpu-percent',
        '0',
        '--timeout-ms',
        '5000',
        '--',
        'node',
        '-e',
        `require('fs').writeFileSync(${JSON.stringify(markerFile)}, 'RAN')`,
      ],
      { encoding: 'utf8' }
    );

    expect(badCpuRun.status).toBe(108);
    expect(badCpuRun.stderr).toMatch(/CPU rate/i);
    expect(fs.existsSync(markerFile)).toBe(false);

    // Invalid explicit --timeout-ms values (0, negative, fractional, NaN, Infinity, oversized, malformed)
    for (const badTimeout of ['0', '-5', '1.5', 'NaN', 'Infinity', 'abc', '300001']) {
      const badTimeoutRun = spawnSync(
        launcherPath,
        [
          '--cwd',
          process.cwd(),
          '--memory-mb',
          '512',
          '--cpu-percent',
          '50',
          '--timeout-ms',
          badTimeout,
          '--',
          'node',
          '-e',
          `require('fs').writeFileSync(${JSON.stringify(markerFile)}, 'RAN')`,
        ],
        { encoding: 'utf8' }
      );
      expect(badTimeoutRun.status).toBe(101);
      expect(badTimeoutRun.stderr).toMatch(/Invalid --timeout-ms/i);
      expect(fs.existsSync(markerFile)).toBe(false);
    }

    // --timeout-ms supplied without a value before '--' must also be rejected
    const missingValueRun = spawnSync(
      launcherPath,
      [
        '--cwd',
        process.cwd(),
        '--memory-mb',
        '512',
        '--cpu-percent',
        '50',
        '--timeout-ms',
        '--',
        'node',
        '-e',
        `require('fs').writeFileSync(${JSON.stringify(markerFile)}, 'RAN')`,
      ],
      { encoding: 'utf8' }
    );
    expect(missingValueRun.status).toBe(101);
    expect(fs.existsSync(markerFile)).toBe(false);
  });

  it('22. Verifies win-job-launcher.cs captures Win32 error immediately before FreeHGlobal and terminates suspended process on failure', () => {
    const csPath = path.resolve(
      process.cwd(),
      'src/modules/scanners/isolation/win-job-launcher.cs'
    );
    const csSource = fs.readFileSync(csPath, 'utf8');

    expect(csSource).toMatch(
      /bool okExt = SetInformationJobObject[\s\S]*?int extErr = okExt \? 0 : Marshal\.GetLastWin32Error\(\);\s*Marshal\.FreeHGlobal\(pExt\)/
    );
    expect(csSource).toMatch(
      /bool okCpu = SetInformationJobObject[\s\S]*?int cpuErr = okCpu \? 0 : Marshal\.GetLastWin32Error\(\);\s*Marshal\.FreeHGlobal\(pCpu\)/
    );
    expect(csSource).toMatch(
      /bool okUi = SetInformationJobObject[\s\S]*?int uiErr = okUi \? 0 : Marshal\.GetLastWin32Error\(\);\s*Marshal\.FreeHGlobal\(pUi\)/
    );
    expect(csSource).toContain('return 108;');
    expect(csSource).toContain('return 109;');
    expect(csSource).toContain('TerminateProcess(pi.hProcess, 106);');
    expect(csSource).toContain('const uint DEFAULT_TIMEOUT_MS = 30000;');
    expect(csSource).not.toContain('TerminateProcess(pi.hProcess, 107)');
    expect(csSource).toContain('TerminateJobObject(hJob, exitCode)');
    expect(csSource).toContain('WaitForJobActiveProcessesZero(');
    expect(csSource).toContain('JobObjectBasicAccountingInformation');
    expect(csSource).toContain('TIMEOUT_CLEANUP_FAILED_EXIT_CODE = 110');
    expect(csSource).toContain('STARTUPINFOEX');
    expect(csSource).toContain('PROC_THREAD_ATTRIBUTE_HANDLE_LIST');
    expect(csSource).toContain('EXTENDED_STARTUPINFO_PRESENT');
    expect(csSource).toContain('DeleteProcThreadAttributeList');
    expect(csSource).toContain('Win32OpenNullStdinReadOnly');
    expect(csSource).toContain('"NUL"');
    expect(csSource).toContain('GENERIC_READ');
    expect(csSource).toContain('new IntPtr[] { hInRead, hOutWrite, hErrWrite }');
    expect(csSource).not.toContain('hStdInput = IntPtr.Zero');
    expect(csSource).toContain('CREATE_UNICODE_ENVIRONMENT');
    expect(csSource).toContain('GetWindowsDirectoryW');
    expect(csSource).toContain('GetSystemDirectoryW');
    expect(csSource).toContain('BuildUnicodeEnvironmentBlock');
    expect(csSource).toContain('pEnvBlock,');
    expect(csSource).not.toMatch(/creationFlags,\s*IntPtr\.Zero,\s*cwd,/);
    expect(csSource).toContain('PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES');
    expect(csSource).toContain('SECURITY_CAPABILITIES');
    expect(csSource).toContain('CreateAppContainerProfile');
    expect(csSource).toContain('DeriveAppContainerSidFromAppContainerName');
    expect(csSource).toContain('VerifyAppContainerToken');
    expect(csSource).toContain('GateSuspendedProcess');
    expect(csSource).toContain('GITLEAKS_APPCONTAINER_PROFILE_NAME');
    expect(csSource).toContain('SE_DACL_PROTECTED');
    expect(csSource).toContain('SetSecurityDescriptorControl');
    expect(csSource).toContain('CreateProtectedDirectoryWithDacl');
    expect(csSource).toContain('ApplyProtectedDaclToSourceTree');
    expect(csSource).toContain('StageProtectedScannerResource');
    expect(csSource).toContain('VerifyProtectedDacl');
    expect(csSource).toContain('ValidateReportFileHandlePostExit');
    expect(csSource).toContain('--ac-profile');
    expect(csSource).toContain('ExecuteGitleaksAppContainerWorkflow');
    expect(csSource).toContain('CopyAndProtectWorkspaceTree');
    expect(csSource).toContain('DeleteDirectoryTreeRobust');
    expect(csSource).toContain('--gitleaks-ac-run');
    expect(csSource).toContain('--cleanup-ac-run');
    expect(csSource).not.toContain('0x0002000F');
    expect(csSource).not.toContain('ALL_APPLICATION_PACKAGES_OPT_OUT');
    expect(csSource).not.toMatch(/\bCreateProcess\s*\(/);
  });

  it('23. BaseScannerAdapter reports timed_out status (never completed) when scanner exceeds timeout', async () => {
    class SlowScanner extends BaseScannerAdapter {
      public readonly id = 'slow_timeout_scanner';
      public readonly name = 'Slow Timeout Scanner';
      public readonly category = 'sast' as const;
      public readonly version = '1.0.0';
      protected override readonly requireAppContainer = false;

      public async checkAvailability(): Promise<ScannerAvailability> {
        return { available: true, networkRequired: false, offlineSupported: true };
      }

      public isApplicable(): boolean {
        return true;
      }

      protected async buildCommand() {
        return { command: 'node', args: ['-e', 'setTimeout(() => {}, 10000)'] };
      }

      protected async parseOutput(): Promise<NormalizedFinding[]> {
        return [];
      }
    }

    const adapter = new SlowScanner();
    const scratchDir = path.resolve(config.uploads.workspacesDir, 'test-scratch-23');
    const res = await adapter.scan({
      auditId: 'test-audit-23',
      scanId: 'test-scan-23',
      workspacePath: process.cwd(),
      scratchPath: scratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 300,
      networkAllowed: false,
    });

    expect(res.status).toBe('timed_out');
    expect(res.status).not.toBe('completed');
    expect(res.errorMessage).toMatch(/timed out/i);
  });

  it('24. Trusted launcher SHA-256 matches rebuilt win-job-launcher.exe and passes normal verification', () => {
    const launcherPath = ensureIsolationLauncher();
    const actualExeHash = computeFileSha256(launcherPath);

    expect(actualExeHash).toBe(TRUSTED_HASHES.WIN_JOB_LAUNCHER_EXE);
    expect(verifyLauncherBinary(launcherPath)).toBe(true);
  });

  // ============================================================
  // BATCH F.3.10: JOB OBJECT TIMEOUT HARDENING & PROCESS-TREE EVIDENCE
  // ============================================================

  it('25. Part D — Validates actual production Job Object process accounting and conhost.exe behavior', async () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    expect(fs.existsSync(cscPath)).toBe(true);

    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f310-partd-'));
    const probeCs = path.join(tempDir, 'f310-job-probe.cs');
    const probeExe = path.join(tempDir, 'f310-job-probe.exe');
    const scratchSingle = path.resolve(config.uploads.workspacesDir, `test-scratch-25a-${Date.now()}`);
    const scratchChild = path.resolve(config.uploads.workspacesDir, `test-scratch-25b-${Date.now()}`);
    const stateDir = path.join(tempDir, 'state');
    fs.mkdirSync(stateDir, { recursive: true });

    const csLines = [
      'using System;',
      'using System.Collections.Generic;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using System.Threading;',
      'namespace ProbeD {',
      '  class Program {',
      '    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong a, b, c, d, e, f; }',
      '    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_LIMIT_INFORMATION { public long a, b; public uint LimitFlags; public UIntPtr c, d; public uint ActiveProcessLimit; public UIntPtr e; public uint f, g; }',
      '    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION { public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr pm, jm, ppm, pjm; }',
      '    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION { public long u, k, pu, pk; public uint pf, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses; }',
      '    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOW { public int cb; public IntPtr lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }',
      '    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr hJob, int cls, IntPtr buf, uint len, out uint ret);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acc, bool inh, int pid);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr hProc, uint flags, StringBuilder buf, ref uint sz);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    static string ResolveName(int pid) {',
      '      IntPtr h = OpenProcess(0x1000, false, pid);',
      '      if (h == IntPtr.Zero) return "unknown";',
      '      try {',
      '        var sb = new StringBuilder(512); uint sz = 512;',
      '        if (QueryFullProcessImageNameW(h, 0, sb, ref sz)) return Path.GetFileName(sb.ToString());',
      '        return "unknown";',
      '      } finally { CloseHandle(h); }',
      '    }',
      '    static void EmitReport(string mode, int rootPid, int childPid) {',
      '      int szExt = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));',
      '      IntPtr pExt = Marshal.AllocHGlobal(szExt); uint ret;',
      '      QueryInformationJobObject(IntPtr.Zero, 9, pExt, (uint)szExt, out ret);',
      '      var ext = (JOBOBJECT_EXTENDED_LIMIT_INFORMATION)Marshal.PtrToStructure(pExt, typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));',
      '      Marshal.FreeHGlobal(pExt);',
      '      int szAcct = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));',
      '      IntPtr pAcct = Marshal.AllocHGlobal(szAcct);',
      '      QueryInformationJobObject(IntPtr.Zero, 1, pAcct, (uint)szAcct, out ret);',
      '      var acct = (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(pAcct, typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));',
      '      Marshal.FreeHGlobal(pAcct);',
      '      IntPtr pList = Marshal.AllocHGlobal(512);',
      '      QueryInformationJobObject(IntPtr.Zero, 3, pList, 512, out ret);',
      '      int assigned = Marshal.ReadInt32(pList, 0); int inList = Marshal.ReadInt32(pList, 4);',
      '      var entries = new List<string>(); bool hasConhost = false; bool hasRoot = false; bool hasChild = false;',
      '      for (int i = 0; i < inList; i++) {',
      '        int pid = Marshal.ReadIntPtr(pList, 8 + i * IntPtr.Size).ToInt32();',
      '        string img = ResolveName(pid);',
      '        if (string.Equals(img, "conhost.exe", StringComparison.OrdinalIgnoreCase)) hasConhost = true;',
      '        if (pid == rootPid) hasRoot = true;',
      '        if (childPid > 0 && pid == childPid) hasChild = true;',
      '        entries.Add(pid + ":" + img);',
      '      }',
      '      Marshal.FreeHGlobal(pList);',
      '      Console.WriteLine(string.Format("MODE={0}|ROOT_PID={1}|CHILD_PID={2}|ACTIVE_LIMIT={3}|TOTAL_PROCS={4}|ACTIVE_PROCS={5}|ASSIGNED={6}|HAS_CONHOST={7}|ROOT_IN_JOB={8}|CHILD_IN_JOB={9}|PIDS={10}",',
      '        mode, rootPid, childPid, ext.BasicLimitInformation.ActiveProcessLimit, acct.TotalProcesses, acct.ActiveProcesses, assigned, hasConhost, hasRoot, hasChild, string.Join(",", entries.ToArray())));',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length >= 2 && args[0] == "--child") {',
      '        string stateDir = args[1];',
      '        File.WriteAllText(Path.Combine(stateDir, "child.pid"), Process.GetCurrentProcess().Id.ToString());',
      '        string stop = Path.Combine(stateDir, "stop.flag");',
      '        for (int i = 0; i < 200; i++) { if (File.Exists(stop)) break; Thread.Sleep(50); }',
      '        return 0;',
      '      }',
      '      if (args.Length >= 2 && args[0] == "--mode" && args[1] == "single") {',
      '        EmitReport("single", Process.GetCurrentProcess().Id, 0);',
      '        return 0;',
      '      }',
      '      if (args.Length >= 3 && args[0] == "--mode" && args[1] == "spawn-one-child") {',
      '        string stateDir = args[2];',
      '        int rootPid = Process.GetCurrentProcess().Id;',
      '        string self = Process.GetCurrentProcess().MainModule.FileName;',
      '        var cmd = new StringBuilder("\\"" + self + "\\" --child \\"" + stateDir + "\\"");',
      '        var si = new STARTUPINFOW(); si.cb = Marshal.SizeOf(typeof(STARTUPINFOW)); PROCESS_INFORMATION pi;',
      '        if (!CreateProcessW(self, cmd, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, stateDir, ref si, out pi)) return 2;',
      '        try {',
      '          string cFile = Path.Combine(stateDir, "child.pid"); int childPid = 0;',
      '          for (int i = 0; i < 100; i++) { if (File.Exists(cFile) && int.TryParse(File.ReadAllText(cFile).Trim(), out childPid)) break; Thread.Sleep(30); }',
      '          EmitReport("spawn-one-child", rootPid, childPid);',
      '          File.WriteAllText(Path.Combine(stateDir, "stop.flag"), "1");',
      '          WaitForSingleObject(pi.hProcess, 3000);',
      '        } finally { CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }',
      '        return 0;',
      '      }',
      '      return 1;',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(probeCs, csLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/out:${probeExe}`, probeCs], { stdio: 'pipe' });

      const singleRes = await executeIsolatedProcess({
        command: probeExe,
        args: ['--mode', 'single'],
        cwd: tempDir,
        scratchDir: scratchSingle,
        timeoutMs: 10_000,
        memoryLimitMb: 512,
        cpuPercentLimit: 50,
        networkAllowed: false,
      });

      expect(singleRes.exitCode).toBe(0);
      expect(singleRes.timedOut).toBe(false);
      console.info('[F.3.10 Part D Single]', singleRes.stdout.trim());
      expect(singleRes.stdout).toContain('ACTIVE_LIMIT=4|');
      expect(singleRes.stdout).toContain('|ROOT_IN_JOB=True|');
      const singleActiveMatch = singleRes.stdout.match(/\|ACTIVE_PROCS=(\d+)\|/);
      expect(singleActiveMatch).not.toBeNull();
      expect(Number(singleActiveMatch![1])).toBeLessThanOrEqual(4);

      const childRes = await executeIsolatedProcess({
        command: probeExe,
        args: ['--mode', 'spawn-one-child', stateDir],
        cwd: tempDir,
        scratchDir: scratchChild,
        timeoutMs: 10_000,
        memoryLimitMb: 512,
        cpuPercentLimit: 50,
        networkAllowed: false,
      });

      expect(childRes.exitCode).toBe(0);
      expect(childRes.timedOut).toBe(false);
      console.info('[F.3.10 Part D Root+Child]', childRes.stdout.trim());
      expect(childRes.stdout).toContain('ACTIVE_LIMIT=4|');
      expect(childRes.stdout).toContain('|ROOT_IN_JOB=True|CHILD_IN_JOB=True|');
      const childActiveMatch = childRes.stdout.match(/\|ACTIVE_PROCS=(\d+)\|/);
      expect(childActiveMatch).not.toBeNull();
      expect(Number(childActiveMatch![1])).toBeLessThanOrEqual(4);
    } finally {
      try { fs.rmSync(scratchSingle, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(scratchChild, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
    }
  });

  it('26. Part E — Enforces 30-second production timeout and TerminateJobObject kills root and child with exit code 107', async () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f310-parte-'));
    const helperCs = path.join(tempDir, 'f310-tree-helper.cs');
    const helperExe = path.join(tempDir, 'f310-tree-helper.exe');
    const stateDir = path.join(tempDir, 'state');
    const scratchDir = path.resolve(config.uploads.workspacesDir, `test-scratch-26-${Date.now()}`);
    fs.mkdirSync(stateDir, { recursive: true });

    const treeLines = [
      'using System;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using System.Threading;',
      'namespace TreeTimeoutTest {',
      '  class Program {',
      '    const uint SYNCHRONIZE = 0x00100000;',
      '    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000;',
      '    const uint WAIT_OBJECT_0 = 0x00000000;',
      '    const uint WAIT_TIMEOUT = 0x00000102;',
      '    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOW { public int cb; public IntPtr lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }',
      '    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr hJob, int cls, IntPtr buf, uint len, out uint ret);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool IsProcessInJob(IntPtr hProc, IntPtr hJob, out bool res);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acc, bool inh, int pid);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    static int Main(string[] args) {',
      '      if (args.Length < 2) return 1;',
      '      string role = args[0]; string dir = args[1];',
      '      if (role == "--tree-child") {',
      '        File.WriteAllText(Path.Combine(dir, "child.pid"), Process.GetCurrentProcess().Id.ToString());',
      '        for (int i = 0; i < 480; i++) Thread.Sleep(250);',
      '        return 0;',
      '      }',
      '      if (role == "--tree-root") {',
      '        int rPid = Process.GetCurrentProcess().Id;',
      '        File.WriteAllText(Path.Combine(dir, "root.pid"), rPid.ToString());',
      '        string self = Process.GetCurrentProcess().MainModule.FileName;',
      '        var cmd = new StringBuilder("\\"" + self + "\\" --tree-child \\"" + dir + "\\"");',
      '        var si = new STARTUPINFOW(); si.cb = Marshal.SizeOf(typeof(STARTUPINFOW)); PROCESS_INFORMATION pi;',
      '        if (!CreateProcessW(self, cmd, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, dir, ref si, out pi)) return 2;',
      '        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);',
      '        int cPid = 0; string cf = Path.Combine(dir, "child.pid");',
      '        for (int i = 0; i < 100; i++) { if (File.Exists(cf) && int.TryParse(File.ReadAllText(cf).Trim(), out cPid)) break; Thread.Sleep(30); }',
      '        IntPtr pList = Marshal.AllocHGlobal(512); uint ret;',
      '        bool okList = QueryInformationJobObject(IntPtr.Zero, 3, pList, 512, out ret);',
      '        int inList = okList ? Marshal.ReadInt32(pList, 4) : 0;',
      '        bool rFound = false; bool cFound = false;',
      '        for (int i = 0; i < inList; i++) {',
      '          int p = Marshal.ReadIntPtr(pList, 8 + i * IntPtr.Size).ToInt32();',
      '          if (p == rPid) rFound = true;',
      '          if (p == cPid) cFound = true;',
      '        }',
      '        Marshal.FreeHGlobal(pList);',
      '        File.WriteAllText(Path.Combine(dir, "job_list.txt"), string.Format("OK={0}|SAME_JOB={1}|COUNT={2}", okList, rFound && cFound, inList));',
      '        for (int i = 0; i < 480; i++) Thread.Sleep(250);',
      '        return 0;',
      '      }',
      '      if (role == "--observer") {',
      '        int rPid = 0, cPid = 0;',
      '        string rf = Path.Combine(dir, "root.pid"); string cf = Path.Combine(dir, "child.pid");',
      '        for (int i = 0; i < 200; i++) {',
      '          if (File.Exists(rf) && rPid == 0) int.TryParse(File.ReadAllText(rf).Trim(), out rPid);',
      '          if (File.Exists(cf) && cPid == 0) int.TryParse(File.ReadAllText(cf).Trim(), out cPid);',
      '          if (rPid > 0 && cPid > 0) break;',
      '          Thread.Sleep(50);',
      '        }',
      '        if (rPid <= 0 || cPid <= 0) { Console.WriteLine("ERR_PIDS=" + rPid + "," + cPid); return 10; }',
      '        IntPtr hR = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, rPid);',
      '        IntPtr hC = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, cPid);',
      '        try {',
      '          bool rInJob = false, cInJob = false;',
      '          IsProcessInJob(hR, IntPtr.Zero, out rInJob); IsProcessInJob(hC, IntPtr.Zero, out cInJob);',
      '          var sw = Stopwatch.StartNew();',
      '          while (sw.ElapsedMilliseconds < 27000) Thread.Sleep(100);',
      '          bool preR = WaitForSingleObject(hR, 0) == WAIT_TIMEOUT;',
      '          bool preC = WaitForSingleObject(hC, 0) == WAIT_TIMEOUT;',
      '          string done = Path.Combine(dir, "done.signal");',
      '          for (int i = 0; i < 300; i++) { if (File.Exists(done)) break; Thread.Sleep(50); }',
      '          bool sigR = WaitForSingleObject(hR, 2000) == WAIT_OBJECT_0;',
      '          bool sigC = WaitForSingleObject(hC, 2000) == WAIT_OBJECT_0;',
      '          uint exR = 999, exC = 999;',
      '          GetExitCodeProcess(hR, out exR); GetExitCodeProcess(hC, out exC);',
      '          int selfPid = Process.GetCurrentProcess().Id;',
      '          int rem = 0;',
      '          foreach (var p in Process.GetProcessesByName("f310-tree-helper")) { if (p.Id != selfPid) rem++; p.Dispose(); }',
      '          string jobList = File.Exists(Path.Combine(dir, "job_list.txt")) ? File.ReadAllText(Path.Combine(dir, "job_list.txt")).Trim() : "MISSING";',
      '          Console.WriteLine(string.Format("ROOT_PID={0}|CHILD_PID={1}|IN_JOB={2},{3}|{4}|ALIVE_PRE={5},{6}|SIG={7},{8}|EXITS={9},{10}|REM={11}",',
      '            rPid, cPid, rInJob, cInJob, jobList, preR, preC, sigR, sigC, exR, exC, rem));',
      '          return (rInJob && cInJob && preR && preC && sigR && sigC && exR == 107 && exC == 107 && rem == 0) ? 0 : 1;',
      '        } finally { if (hR != IntPtr.Zero) CloseHandle(hR); if (hC != IntPtr.Zero) CloseHandle(hC); }',
      '      }',
      '      return 1;',
      '    }',
      '  }',
      '}',
    ];

    let observerChild: ReturnType<typeof spawn> | null = null;
    try {
      fs.writeFileSync(helperCs, treeLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/out:${helperExe}`, helperCs], { stdio: 'pipe' });

      observerChild = spawn(helperExe, ['--observer', stateDir], {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let obsStdout = '';
      let obsStderr = '';
      observerChild.stdout?.on('data', (d: Buffer) => { obsStdout += d.toString('utf8'); });
      observerChild.stderr?.on('data', (d: Buffer) => { obsStderr += d.toString('utf8'); });
      const obsDone = new Promise<number | null>((resolve) => {
        observerChild!.on('close', (code) => resolve(code));
      });

      const startMs = Date.now();
      const res = await executeIsolatedProcess({
        command: helperExe,
        args: ['--tree-root', stateDir],
        cwd: tempDir,
        scratchDir,
        // Omit timeoutMs to verify the production 30,000 ms default timeout end-to-end
        memoryLimitMb: 512,
        cpuPercentLimit: 50,
        networkAllowed: false,
      });
      const elapsedMs = Date.now() - startMs;

      fs.writeFileSync(path.join(stateDir, 'done.signal'), '1', 'utf8');
      const obsExit = await obsDone;

      console.info(`[F.3.10 Part E 30s Timeout] elapsedMs=${elapsedMs}`, obsStdout.trim());
      expect(res.timedOut).toBe(true);
      expect(res.exitCode).toBe(107);
      expect(elapsedMs).toBeGreaterThanOrEqual(29_500);
      expect(elapsedMs).toBeLessThan(36_000);
      expect(res.stderr).toContain('ActiveProcesses=0');
      expect(res.stderr).toContain('RootSignaled=True');
      expect(obsStderr).toBe('');
      expect(obsExit).toBe(0);
      expect(obsStdout).toContain('|IN_JOB=True,True|');
      expect(obsStdout).toContain('|SAME_JOB=True|');
      expect(obsStdout).toContain('|ALIVE_PRE=True,True|');
      expect(obsStdout).toContain('|SIG=True,True|');
      expect(obsStdout).toContain('|EXITS=107,107|REM=0');
    } finally {
      try { fs.writeFileSync(path.join(stateDir, 'done.signal'), '1', 'utf8'); } catch { }
      if (observerChild && observerChild.exitCode === null) {
        try { observerChild.kill(); } catch { }
      }
      try { fs.rmSync(scratchDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
    }
  }, 65_000);

  it('27. Part B — Verifies KILL_ON_JOB_CLOSE fallback, fails closed (110) on unverified cleanup, and propagates error in runner', () => {
    // 1. Runner boundary classification verification
    expect(classifyLauncherExitCode(0)).toEqual({ exitCode: 0, timedOut: false });
    expect(classifyLauncherExitCode(107)).toEqual({ exitCode: 107, timedOut: true });
    expect(() => classifyLauncherExitCode(102)).toThrow(/SCANNER_ISOLATION_UNAVAILABLE/);
    expect(() => classifyLauncherExitCode(110)).toThrow(/SCANNER_ISOLATION_CLEANUP_FAILED/);

    // 2. Real Win32 Job Object fallback & unverified ownership tests against SentinelAudit.Isolation.Program
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const launcherExe = ensureIsolationLauncher();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f310-partb-'));
    const drvCs = path.join(tempDir, 'f310-cleanup-test.cs');
    const drvExe = path.join(tempDir, 'f310-cleanup-test.exe');
    const stateDir = path.join(tempDir, 'state');
    fs.mkdirSync(stateDir, { recursive: true });

    const partBLines = [
      'using System;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.CompilerServices;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using System.Threading;',
      'using SentinelAudit.Isolation;',
      'namespace PartBTest {',
      '  class Driver {',
      '    const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;',
      '    const uint CREATE_SUSPENDED = 0x00000004;',
      '    const uint CREATE_NO_WINDOW = 0x08000000;',
      '    const uint HANDLE_FLAG_INHERIT = 0x00000001;',
      '    const uint WAIT_OBJECT_0 = 0;',
      '    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong a, b, c, d, e, f; }',
      '    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_LIMIT_INFORMATION { public long a, b; public uint LimitFlags; public UIntPtr c, d; public uint ActiveProcessLimit; public UIntPtr e; public uint f, g; }',
      '    [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION { public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr pm, jm, ppm, pjm; }',
      '    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOW { public int cb; public IntPtr lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }',
      '    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr attr, string name);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr hJob, int cls, IntPtr info, uint len);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProc);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateJobObject(IntPtr hJob, uint code);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inh, uint flags, IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr h);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acc, bool inh, int pid);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    static IntPtr MakeKillOnCloseJob(bool makeInheritable) {',
      '      IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null);',
      '      SetHandleInformation(hJob, HANDLE_FLAG_INHERIT, makeInheritable ? HANDLE_FLAG_INHERIT : 0);',
      '      var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();',
      '      ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;',
      '      int sz = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));',
      '      IntPtr p = Marshal.AllocHGlobal(sz); Marshal.StructureToPtr(ext, p, false);',
      '      SetInformationJobObject(hJob, 9, p, (uint)sz); Marshal.FreeHGlobal(p);',
      '      return hJob;',
      '    }',
      '    static bool FailTerminate(IntPtr hJob, uint exitCode, out int win32Error) { win32Error = 5; return false; }',
      '    [MethodImpl(MethodImplOptions.NoInlining)]',
      '    static int RunCases(string stateDir) {',
      '      string self = Process.GetCurrentProcess().MainModule.FileName;',
      '      // Case B1: Owned non-inheritable KILL_ON_JOB_CLOSE Job Object fallback succeeds when TerminateJobObject fails (Win32=5)',
      '      string dir1 = Path.Combine(stateDir, "b1"); Directory.CreateDirectory(dir1);',
      '      IntPtr hJob1 = MakeKillOnCloseJob(false);',
      '      var si1 = new STARTUPINFOW(); si1.cb = Marshal.SizeOf(typeof(STARTUPINFOW)); PROCESS_INFORMATION pi1;',
      '      var cmd1 = new StringBuilder("\\"" + self + "\\" --sleep-root \\"" + dir1 + "\\"");',
      '      if (!CreateProcessW(self, cmd1, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW, IntPtr.Zero, dir1, ref si1, out pi1)) return 10;',
      '      AssignProcessToJobObject(hJob1, pi1.hProcess); ResumeThread(pi1.hThread);',
      '      int cPid1 = 0; string cf1 = Path.Combine(dir1, "child.pid");',
      '      for (int i = 0; i < 100; i++) { if (File.Exists(cf1) && int.TryParse(File.ReadAllText(cf1).Trim(), out cPid1)) break; Thread.Sleep(30); }',
      '      IntPtr hChild1 = OpenProcess(0x00101000, false, cPid1);',
      '      bool b1Confirmed;',
      '      int b1Rc = Program.ExecuteTimeoutCleanup(ref hJob1, pi1.hProcess, null, null, 5000, FailTerminate, out b1Confirmed);',
      '      bool b1RootSig = WaitForSingleObject(pi1.hProcess, 1000) == WAIT_OBJECT_0;',
      '      bool b1ChildSig = hChild1 != IntPtr.Zero && WaitForSingleObject(hChild1, 1000) == WAIT_OBJECT_0;',
      '      if (hChild1 != IntPtr.Zero) CloseHandle(hChild1); CloseHandle(pi1.hThread); CloseHandle(pi1.hProcess);',
      '      if (hJob1 != IntPtr.Zero) CloseHandle(hJob1);',
      '      Console.WriteLine(string.Format("B1_RC={0}|B1_CONFIRMED={1}|B1_JOB_CLEARED={2}|B1_ROOT_SIG={3}|B1_CHILD_SIG={4}", b1Rc, b1Confirmed, hJob1 == IntPtr.Zero, b1RootSig, b1ChildSig));',
      '      if (b1Rc != 107 || !b1Confirmed || !b1RootSig || !b1ChildSig) return 11;',
      '      // Case B2: Inheritable Job Object violates last-handle ownership -> refuses fallback and fails closed with exit 110',
      '      string dir2 = Path.Combine(stateDir, "b2"); Directory.CreateDirectory(dir2);',
      '      IntPtr hJob2 = MakeKillOnCloseJob(true);',
      '      var si2 = new STARTUPINFOW(); si2.cb = Marshal.SizeOf(typeof(STARTUPINFOW)); PROCESS_INFORMATION pi2;',
      '      var cmd2 = new StringBuilder("\\"" + self + "\\" --sleep-child \\"" + dir2 + "\\"");',
      '      if (!CreateProcessW(self, cmd2, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW, IntPtr.Zero, dir2, ref si2, out pi2)) return 12;',
      '      AssignProcessToJobObject(hJob2, pi2.hProcess); ResumeThread(pi2.hThread);',
      '      bool b2Confirmed;',
      '      int b2Rc = Program.ExecuteTimeoutCleanup(ref hJob2, pi2.hProcess, null, null, 5000, FailTerminate, out b2Confirmed);',
      '      Console.WriteLine(string.Format("B2_RC={0}|B2_CONFIRMED={1}|B2_JOB_HELD={2}", b2Rc, b2Confirmed, hJob2 != IntPtr.Zero));',
      '      TerminateJobObject(hJob2, 107); WaitForSingleObject(pi2.hProcess, 2000);',
      '      CloseHandle(pi2.hThread); CloseHandle(pi2.hProcess); CloseHandle(hJob2);',
      '      return (b2Rc == 110 && !b2Confirmed) ? 0 : 13;',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length >= 2 && args[0] == "--sleep-child") {',
      '        File.WriteAllText(Path.Combine(args[1], "child.pid"), Process.GetCurrentProcess().Id.ToString());',
      '        for (int i = 0; i < 120; i++) Thread.Sleep(250);',
      '        return 0;',
      '      }',
      '      if (args.Length >= 2 && args[0] == "--sleep-root") {',
      '        string self = Process.GetCurrentProcess().MainModule.FileName;',
      '        var si = new STARTUPINFOW(); si.cb = Marshal.SizeOf(typeof(STARTUPINFOW)); PROCESS_INFORMATION pi;',
      '        var cmd = new StringBuilder("\\"" + self + "\\" --sleep-child \\"" + args[1] + "\\"");',
      '        if (!CreateProcessW(self, cmd, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, args[1], ref si, out pi)) return 2;',
      '        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);',
      '        for (int i = 0; i < 120; i++) Thread.Sleep(250);',
      '        return 0;',
      '      }',
      '      if (args.Length < 2) return 1;',
      '      string launcherPath = args[0]; string stateDir = args[1];',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(launcherPath);',
      '        return null;',
      '      };',
      '      return RunCases(stateDir);',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(drvCs, partBLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${drvExe}`, drvCs], { stdio: 'pipe' });

      const drvOut = execFileSync(drvExe, [launcherExe, stateDir], { encoding: 'utf8' });
      console.info('[F.3.10 Part B Fail-Closed]', drvOut.trim());
      expect(drvOut).toContain('B1_RC=107|B1_CONFIRMED=True|B1_JOB_CLEARED=True|B1_ROOT_SIG=True|B1_CHILD_SIG=True');
      expect(drvOut).toContain('B2_RC=110|B2_CONFIRMED=False|B2_JOB_HELD=True');
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
    }
  });

  // ============================================================
  // BATCH F.3.11: EXPLICIT HANDLE INHERITANCE ALLOWLIST
  // ============================================================

  it('28. Part C & E — Blocks inherited canary file and Job handles via PROC_THREAD_ATTRIBUTE_HANDLE_LIST while isolating read-only NUL stdin and preserving stdout/stderr', () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const launcherExe = ensureIsolationLauncher();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f311-canary-'));
    const csPath = path.join(tempDir, 'f311-canary-helper.cs');
    const exePath = path.join(tempDir, 'f311-canary-helper.exe');
    const workDir = path.join(tempDir, 'work');
    fs.mkdirSync(workDir, { recursive: true });

    const lines = [
      'using System;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.CompilerServices;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace CanaryTest {',
      '  class ProgramHelper {',
      '    const uint GENERIC_READ = 0x80000000;',
      '    const uint GENERIC_WRITE = 0x40000000;',
      '    const uint CREATE_ALWAYS = 2;',
      '    const uint FILE_ATTRIBUTE_NORMAL = 0x80;',
      '    const uint FILE_TYPE_DISK = 1;',
      '    const uint FILE_TYPE_CHAR = 2;',
      '    const int STD_INPUT_HANDLE = -10;',
      '    const uint HANDLE_FLAG_INHERIT = 0x00000001;',
      '    const uint STARTF_USESTDHANDLES = 0x00000100;',
      '    const uint CREATE_NO_WINDOW = 0x08000000;',
      '    [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }',
      '    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFOW { public int cb; public string lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }',
      '    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }',
      '    [StructLayout(LayoutKind.Sequential)] struct BY_HANDLE_FILE_INFORMATION { public uint dwFileAttributes; public long ftCreationTime, ftLastAccessTime, ftLastWriteTime; public uint dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks, nFileIndexHigh, nFileIndexLow; }',
      '    [StructLayout(LayoutKind.Sequential)] struct LOCAL_JOB_ACCT { public long a, b, c, d; public uint e, f, g, h; }',
      '    [StructLayout(LayoutKind.Sequential)] struct PROCESS_HANDLE_TABLE_ENTRY_INFO { public IntPtr HandleValue; public UIntPtr HandleCount, PointerCount; public uint GrantedAccess, ObjectTypeIndex, HandleAttributes, Reserved; }',
      '    [DllImport("ntdll.dll")] static extern uint NtQueryInformationProcess(IntPtr ProcessHandle, int ProcessInformationClass, IntPtr ProcessInformation, uint ProcessInformationLength, out uint ReturnLength);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetCurrentProcess();',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetStdHandle(int nStdHandle);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string path, uint access, uint share, ref SECURITY_ATTRIBUTES sa, uint disp, uint flags, IntPtr tmpl);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadFile(IntPtr h, byte[] buf, uint len, out uint read, IntPtr ovl);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool WriteFile(IntPtr h, byte[] buf, uint len, out uint written, IntPtr ovl);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(IntPtr h, out BY_HANDLE_FILE_INFORMATION info);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint GetFileType(IntPtr h);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetHandleInformation(IntPtr h, out uint flags);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, uint sz);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr attr, string name);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr hJob, int cls, IntPtr info, uint len, out uint ret);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inh, uint flags, IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    static void SpawnWithPipes(string exe, string argsLine, string cwd, bool inheritHandles, string hostStdinPayload, out int exitCode, out string stdout, out string stderr) {',
      '      var pipeSa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = 1 };',
      '      IntPtr outR, outW, errR, errW;',
      '      if (!CreatePipe(out outR, out outW, ref pipeSa, 0) || !CreatePipe(out errR, out errW, ref pipeSa, 0)) throw new InvalidOperationException("CreatePipe failed");',
      '      SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0);',
      '      IntPtr inR = IntPtr.Zero; IntPtr inW = IntPtr.Zero;',
      '      if (hostStdinPayload != null) {',
      '        if (!CreatePipe(out inR, out inW, ref pipeSa, 0)) throw new InvalidOperationException("CreatePipe stdin failed");',
      '        SetHandleInformation(inW, HANDLE_FLAG_INHERIT, 0);',
      '        byte[] sBytes = Encoding.ASCII.GetBytes(hostStdinPayload); uint sWritten;',
      '        WriteFile(inW, sBytes, (uint)sBytes.Length, out sWritten, IntPtr.Zero); CloseHandle(inW);',
      '      }',
      '      var si = new STARTUPINFOW(); si.cb = Marshal.SizeOf(typeof(STARTUPINFOW)); si.dwFlags = (int)STARTF_USESTDHANDLES; si.hStdOutput = outW; si.hStdError = errW; si.hStdInput = inR;',
      '      PROCESS_INFORMATION pi;',
      '      var cmd = new StringBuilder("\\"" + exe + "\\" " + argsLine);',
      '      bool ok = CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, inheritHandles, CREATE_NO_WINDOW, IntPtr.Zero, cwd, ref si, out pi);',
      '      if (inR != IntPtr.Zero) CloseHandle(inR);',
      '      CloseHandle(outW); CloseHandle(errW);',
      '      if (!ok) { int e = Marshal.GetLastWin32Error(); CloseHandle(outR); CloseHandle(errR); throw new InvalidOperationException("CreateProcessW failed: " + e); }',
      '      string errBuf = "";',
      '      var errT = System.Threading.Tasks.Task.Run(() => { using (var srErr = new StreamReader(new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(errR, true), FileAccess.Read), Encoding.UTF8)) { errBuf = srErr.ReadToEnd(); } });',
      '      using (var srOut = new StreamReader(new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(outR, true), FileAccess.Read), Encoding.UTF8)) { stdout = srOut.ReadToEnd(); }',
      '      errT.Wait(5000); stderr = errBuf;',
      '      WaitForSingleObject(pi.hProcess, 10000); uint rc; GetExitCodeProcess(pi.hProcess, out rc); exitCode = (int)rc;',
      '      CloseHandle(pi.hThread); CloseHandle(pi.hProcess);',
      '    }',
      '    [MethodImpl(MethodImplOptions.NoInlining)]',
      '    static int RunDriver(string launcherPath, string workDir, string testLauncherPath) {',
      '      var pipeSa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = 0 };',
      '      IntPtr jTest = CreateJobObjectW(IntPtr.Zero, null); SetHandleInformation(jTest, HANDLE_FLAG_INHERIT, 0);',
      '      int inErr; IntPtr inT = SentinelAudit.Isolation.Program.Win32OpenNullStdinReadOnly(out inErr);',
      '      if (inT == IntPtr.Zero || inT == new IntPtr(-1)) return 19;',
      '      IntPtr orT, owT, erT, ewT;',
      '      CreatePipe(out orT, out owT, ref pipeSa, 0); CreatePipe(out erT, out ewT, ref pipeSa, 0);',
      '      SetHandleInformation(owT, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); SetHandleInformation(ewT, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);',
      '      int vErr; IntPtr[] allow = SentinelAudit.Isolation.Program.BuildRequiredScannerHandleAllowlist(jTest, inT, orT, owT, erT, ewT, out vErr);',
      '      bool allowOk = allow != null && allow.Length == 3 && allow[0] == inT && allow[1] == owT && allow[2] == ewT && Array.IndexOf(allow, jTest) < 0 && Array.IndexOf(allow, IntPtr.Zero) < 0 && Array.IndexOf(allow, orT) < 0 && Array.IndexOf(allow, erT) < 0;',
      '      CloseHandle(inT); CloseHandle(orT); CloseHandle(owT); CloseHandle(erT); CloseHandle(ewT); CloseHandle(jTest);',
      '      Console.WriteLine("ALLOWLIST_OK=" + allowOk + "|COUNT=" + (allow != null ? allow.Length : 0));',
      '      if (!allowOk) return 20;',
      '      string canaryFile = Path.Combine(workDir, "canary-" + Guid.NewGuid().ToString("N") + ".txt");',
      '      var inhSa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = 1 };',
      '      IntPtr hCanary = CreateFileW(canaryFile, GENERIC_READ | GENERIC_WRITE, 0, ref inhSa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);',
      '      if (hCanary == IntPtr.Zero || hCanary == new IntPtr(-1)) return 21;',
      '      try {',
      '        uint cFlags; GetHandleInformation(hCanary, out cFlags);',
      '        byte[] payload = Encoding.ASCII.GetBytes("CANARY_SECRET_MARKER"); uint written; WriteFile(hCanary, payload, (uint)payload.Length, out written, IntPtr.Zero);',
      '        BY_HANDLE_FILE_INFORMATION fi;',
      '        if (!GetFileInformationByHandle(hCanary, out fi)) return 22;',
      '        Console.WriteLine(string.Format("CANARY_CREATED|INHERITABLE={0}|HANDLE={1}|VOL={2}|IDX={3}:{4}", (cFlags & HANDLE_FLAG_INHERIT) != 0, hCanary.ToInt64(), fi.dwVolumeSerialNumber, fi.nFileIndexHigh, fi.nFileIndexLow));',
      '        string self = Process.GetCurrentProcess().MainModule.FileName;',
      '        string probeArgs = string.Format("--probe {0} {1} {2} {3}", hCanary.ToInt64(), fi.dwVolumeSerialNumber, fi.nFileIndexHigh, fi.nFileIndexLow);',
      '        int ctrlRc; string ctrlOut, ctrlErr;',
      '        SpawnWithPipes(self, probeArgs, workDir, true, null, out ctrlRc, out ctrlOut, out ctrlErr);',
      '        Console.WriteLine("CONTROL_RC=" + ctrlRc + "|" + ctrlOut.Trim() + "|ERR=" + ctrlErr.Trim());',
      '        int prodRc; string prodOut, prodErr;',
      '        string launcherArgs = string.Format("--cwd \\"{0}\\" --memory-mb 512 --cpu-percent 50 --timeout-ms 10000 -- \\"{1}\\" {2} --check-stdin", workDir, self, probeArgs);',
      '        SpawnWithPipes(testLauncherPath, launcherArgs, workDir, true, "HOST_PARENT_STDIN_CANARY", out prodRc, out prodOut, out prodErr);',
      '        Console.WriteLine("PROD_RC=" + prodRc + "|" + prodOut.Trim().Replace("\\r", "").Replace("\\n", " ") + "|ERR=" + prodErr.Trim().Replace("\\r", "").Replace("\\n", " "));',
      '        return (ctrlRc == 0 && prodRc == 0) ? 0 : 23;',
      '      } finally { CloseHandle(hCanary); }',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length >= 5 && args[0] == "--probe") {',
      '        long cand = long.Parse(args[1]); uint vol = uint.Parse(args[2]); uint hi = uint.Parse(args[3]); uint lo = uint.Parse(args[4]);',
      '        bool checkStdin = args.Length >= 6 && args[5] == "--check-stdin";',
      '        return RunProbeLocal(cand, vol, hi, lo, checkStdin);',
      '      }',
      '      if (args.Length >= 3 && args[0] == "--drive") {',
      '        string pinnedLauncher = args[1];',
      '        AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '          if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(pinnedLauncher);',
      '          return null;',
      '        };',
      '        return RunDriver(pinnedLauncher, args[2], args.Length >= 4 ? args[3] : pinnedLauncher);',
      '      }',
      '      return 1;',
      '    }',
      '    static int RunProbeLocal(long cand, uint vol, uint hi, uint lo, bool checkStdin) {',
      '      uint bufSz = 4096; IntPtr pSnap = IntPtr.Zero; uint retLen = 0;',
      '      while (true) {',
      '        pSnap = Marshal.AllocHGlobal((int)bufSz);',
      '        uint st = NtQueryInformationProcess(GetCurrentProcess(), 51, pSnap, bufSz, out retLen);',
      '        if (st == 0) break;',
      '        Marshal.FreeHGlobal(pSnap); pSnap = IntPtr.Zero;',
      '        if (st != 0xC0000004 || bufSz >= 1048576) return 30;',
      '        bufSz = retLen > bufSz ? retLen + 1024 : bufSz * 2;',
      '      }',
      '      int acctSz = Marshal.SizeOf(typeof(LOCAL_JOB_ACCT)); IntPtr pAcct = Marshal.AllocHGlobal(acctSz);',
      '      int canaryMatches = 0; bool candMatch = false; int jobHandles = 0;',
      '      try {',
      '        int count = (int)Marshal.ReadIntPtr(pSnap, 0).ToInt64();',
      '        int headerSz = IntPtr.Size * 2;',
      '        int entrySz = Marshal.SizeOf(typeof(PROCESS_HANDLE_TABLE_ENTRY_INFO));',
      '        for (int i = 0; i < count; i++) {',
      '          var entry = (PROCESS_HANDLE_TABLE_ENTRY_INFO)Marshal.PtrToStructure(IntPtr.Add(pSnap, headerSz + i * entrySz), typeof(PROCESS_HANDLE_TABLE_ENTRY_INFO));',
      '          IntPtr h = entry.HandleValue;',
      '          uint ret; if (QueryInformationJobObject(h, 1, pAcct, (uint)acctSz, out ret)) jobHandles++;',
      '          if (GetFileType(h) == FILE_TYPE_DISK) {',
      '            BY_HANDLE_FILE_INFORMATION fi;',
      '            if (GetFileInformationByHandle(h, out fi) && fi.dwVolumeSerialNumber == vol && fi.nFileIndexHigh == hi && fi.nFileIndexLow == lo) {',
      '              canaryMatches++; if (h.ToInt64() == cand) candMatch = true;',
      '            }',
      '          }',
      '        }',
      '      } finally { Marshal.FreeHGlobal(pAcct); if (pSnap != IntPtr.Zero) Marshal.FreeHGlobal(pSnap); }',
      '      if (checkStdin) {',
      '        IntPtr hStdIn = GetStdHandle(STD_INPUT_HANDLE);',
      '        bool stdinValid = hStdIn != IntPtr.Zero && hStdIn != new IntPtr(-1);',
      '        uint stdinType = stdinValid ? GetFileType(hStdIn) : 0;',
      '        byte[] rBuf = new byte[64]; uint nRead = 999;',
      '        bool readOk = stdinValid && ReadFile(hStdIn, rBuf, (uint)rBuf.Length, out nRead, IntPtr.Zero);',
      '        bool stdinEof = readOk && nRead == 0;',
      '        byte[] wBuf = new byte[] { 65 }; uint nWritten = 0;',
      '        bool writeOk = WriteFile(hStdIn, wBuf, 1, out nWritten, IntPtr.Zero);',
      '        int writeErr = writeOk ? 0 : Marshal.GetLastWin32Error();',
      '        bool stdinWriteDenied = (!writeOk && writeErr == 5);',
      '        Console.Out.WriteLine(string.Format("PROBE_OK|CANARY_MATCHES={0}|CANDIDATE_MATCH={1}|JOB_HANDLES={2}|STDIN_VALID={3}|STDIN_TYPE={4}|STDIN_EOF={5}|STDIN_WRITE_DENIED={6}:{7}|F311_STDOUT_OK", canaryMatches, candMatch, jobHandles, stdinValid, stdinType, stdinEof, stdinWriteDenied, writeErr));',
      '      } else {',
      '        Console.Out.WriteLine(string.Format("PROBE_OK|CANARY_MATCHES={0}|CANDIDATE_MATCH={1}|JOB_HANDLES={2}|F311_STDOUT_OK", canaryMatches, candMatch, jobHandles));',
      '      }',
      '      Console.Error.WriteLine("F311_STDERR_OK");',
      '      return 0;',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(csPath, lines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${exePath}`, csPath], { stdio: 'pipe' });

      let out = '';
      try {
        out = execFileSync(exePath, ['--drive', launcherExe, workDir, ensureTestIsolationLauncher()], { encoding: 'utf8' });
      } catch (execErr: unknown) {
        const e = execErr as { status?: number; stdout?: string; stderr?: string };
        throw new Error(`f311-canary-helper failed (status=${e.status})\nSTDOUT:\n${e.stdout || ''}\nSTDERR:\n${e.stderr || ''}`);
      }
      console.info('[F.3.11 Part C Canary]', out.trim());
      expect(out).toContain('ALLOWLIST_OK=True|COUNT=3');
      expect(out).toContain('CANARY_CREATED|INHERITABLE=True|');
      expect(out).toContain('CONTROL_RC=0|PROBE_OK|CANARY_MATCHES=1|CANDIDATE_MATCH=True|');
      expect(out).toContain('PROD_RC=0|PROBE_OK|CANARY_MATCHES=0|CANDIDATE_MATCH=False|JOB_HANDLES=0|STDIN_VALID=True|STDIN_TYPE=2|STDIN_EOF=True|STDIN_WRITE_DENIED=True:5|F311_STDOUT_OK|ERR=F311_STDERR_OK');
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
    }
  });

  it('29. Part E — Fails closed on invalid stdio/NUL handles, attribute-list init/update failures, and CreateProcessW failure without leaking handles', () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const launcherExe = ensureIsolationLauncher();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f311-fail-'));
    const csPath = path.join(tempDir, 'f311-failclosed-driver.cs');
    const exePath = path.join(tempDir, 'f311-failclosed-driver.exe');

    const failLines = [
      'using System;',
      'using System.Diagnostics;',
      'using System.Reflection;',
      'using System.Runtime.CompilerServices;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace FailClosedHandleTest {',
      '  class Driver {',
      '    const uint HANDLE_FLAG_INHERIT = 0x00000001;',
      '    [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, uint sz);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr attr, string name);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr hThread);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetCurrentProcess();',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessHandleCount(IntPtr h, out uint count);',
      '    static void MakeTestStdio(out IntPtr inR, out IntPtr outR, out IntPtr outW, out IntPtr errR, out IntPtr errW) {',
      '      int inErr; inR = Program.Win32OpenNullStdinReadOnly(out inErr);',
      '      if (inR == IntPtr.Zero || inR == new IntPtr(-1)) throw new InvalidOperationException("Win32OpenNullStdinReadOnly failed: " + inErr);',
      '      var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = 0 };',
      '      CreatePipe(out outR, out outW, ref sa, 0); CreatePipe(out errR, out errW, ref sa, 0);',
      '      SetHandleInformation(outW, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);',
      '      SetHandleInformation(errW, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);',
      '    }',
      '    static void CleanupIfOpen(ref IntPtr h) { if (h != IntPtr.Zero && h != new IntPtr(-1)) { CloseHandle(h); } h = IntPtr.Zero; }',
      '    static int RunOneNoopCycle(IntPtr hJob, string selfExe) {',
      '      IntPtr ir, or, ow, er, ew;',
      '      MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '      Program.PROCESS_INFORMATION pi;',
      '      var okCmd = new StringBuilder("\\"" + selfExe + "\\" --noop");',
      '      int rc = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, okCmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '      if (rc != 0 || ir != IntPtr.Zero || ow != IntPtr.Zero || ew != IntPtr.Zero) return 23;',
      '      ResumeThread(pi.hThread);',
      '      WaitForSingleObject(pi.hProcess, 10000);',
      '      uint childExit; GetExitCodeProcess(pi.hProcess, out childExit);',
      '      CleanupIfOpen(ref or); CleanupIfOpen(ref er); CleanupIfOpen(ref pi.hThread); CleanupIfOpen(ref pi.hProcess);',
      '      if (childExit != 0) { Console.WriteLine("CASE9_EXIT_FAIL=" + childExit); return 24; }',
      '      return 0;',
      '    }',
      '    [MethodImpl(MethodImplOptions.NoInlining)]',
      '    static int RunAll() {',
      '      IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null); SetHandleInformation(hJob, HANDLE_FLAG_INHERIT, 0);',
      '      try {',
      '        string selfExe = Process.GetCurrentProcess().MainModule.FileName;',
      '        // Warmup once (including one normal spawn cycle) so lazy subsystem/stdio initialization does not skew handle counts',
      '        IntPtr w0, w1, w2, w3, w4; MakeTestStdio(out w0, out w1, out w2, out w3, out w4);',
      '        CleanupIfOpen(ref w0); CleanupIfOpen(ref w1); CleanupIfOpen(ref w2); CleanupIfOpen(ref w3); CleanupIfOpen(ref w4);',
      '        int warmRc = RunOneNoopCycle(hJob, selfExe);',
      '        if (warmRc != 0) return warmRc;',
      '        uint beforeHandles; GetProcessHandleCount(GetCurrentProcess(), out beforeHandles);',
      '        Program.PROCESS_INFORMATION pi; IntPtr ir, or, ow, er, ew;',
      '        var cmd = new StringBuilder("C:\\\\NonExistent_F311_Target_99999.exe");',
      '        // 5a: Null hOutWrite -> 104',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); IntPtr badOw = IntPtr.Zero;',
      '        int r5a = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref badOw, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        CleanupIfOpen(ref ow);',
      '        if (r5a != 104 || ir != IntPtr.Zero || or != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 10;',
      '        // 5b: INVALID_HANDLE_VALUE hErrWrite -> 104',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); IntPtr badEw = Program.INVALID_HANDLE_VALUE;',
      '        int r5b = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref badEw, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        CleanupIfOpen(ref ew);',
      '        if (r5b != 104 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero) return 11;',
      '        // 5c: Non-inheritable hOutWrite -> 104',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); SetHandleInformation(ow, HANDLE_FLAG_INHERIT, 0);',
      '        int r5c = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        if (r5c != 104 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 12;',
      '        // 5d: Invalid hInRead variants (Zero, INVALID_HANDLE_VALUE, non-inheritable, duplicate hOutWrite) -> 104',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); CleanupIfOpen(ref ir); IntPtr badIn0 = IntPtr.Zero;',
      '        int r5d0 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref badIn0, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        if (r5d0 != 104 || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 13;',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); CleanupIfOpen(ref ir); IntPtr badInInv = Program.INVALID_HANDLE_VALUE;',
      '        int r5d1 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref badInInv, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        if (r5d1 != 104 || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 14;',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); SetHandleInformation(ir, HANDLE_FLAG_INHERIT, 0);',
      '        int r5d2 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        if (r5d2 != 104 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 15;',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); CleanupIfOpen(ref ir); IntPtr dupIn = ow;',
      '        int r5d3 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref dupIn, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        if (r5d3 != 104 || dupIn != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 16;',
      '        // 5e: Inheritable hJob -> 104',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); SetHandleInformation(hJob, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);',
      '        int r5e = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        SetHandleInformation(hJob, HANDLE_FLAG_INHERIT, 0);',
      '        if (r5e != 104 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 17;',
      '        // 5f: CreateFileW("NUL", ...) failure -> 104 fail closed + pipe handles closed',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew); CleanupIfOpen(ref ir);',
      '        Program.OpenStdinDelegate failNul = delegate(out int err) { err = 5; return Program.INVALID_HANDLE_VALUE; };',
      '        int r5f = Program.OpenNullStdinReadOnly(failNul, ref ir, ref or, ref ow, ref er, ref ew);',
      '        if (r5f != 104 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 18;',
      '        // 6a: Attribute list size query fails -> 106',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        Program.InitAttrListDelegate failSize = delegate(IntPtr list, int cnt, int fl, ref IntPtr sz, out int err) { sz = IntPtr.Zero; err = 87; return false; };',
      '        int r6a = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, failSize, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        if (r6a != 106 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 19;',
      '        // 6b: Attribute list second-pass init fails -> 106',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        Program.InitAttrListDelegate failInit = delegate(IntPtr list, int cnt, int fl, ref IntPtr sz, out int err) { if (list == IntPtr.Zero) { sz = (IntPtr)48; err = 122; return false; } err = 14; return false; };',
      '        int r6b = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, failInit, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        if (r6b != 106 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 20;',
      '        // 7: UpdateProcThreadAttribute fails -> 106 + DeleteProcThreadAttributeList invoked',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        bool deleteCalled = false;',
      '        Program.UpdateAttrDelegate failUpdate = delegate(IntPtr list, uint fl, IntPtr attr, IntPtr val, IntPtr cb, out int err) { err = 87; return false; };',
      '        Program.DeleteAttrListDelegate trackDelete = delegate(IntPtr list) { deleteCalled = true; Program.Win32DeleteAttrList(list); };',
      '        int r7 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, failUpdate, trackDelete, out pi);',
      '        if (r7 != 106 || !deleteCalled || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 21;',
      '        // 8: CreateProcessW fails -> 105 + all stdio/pipe handles closed',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        int r8 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, cmd, Environment.CurrentDirectory, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi);',
      '        if (r8 != 105 || pi.hProcess != IntPtr.Zero || pi.hThread != IntPtr.Zero || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 22;',
      '        // 9: Five consecutive normal spawn/wait/close cycles close hInRead, hOutWrite, hErrWrite immediately and return handle count to baseline',
      '        int r9 = 0;',
      '        for (int iter = 0; iter < 5; iter++) {',
      '          r9 = RunOneNoopCycle(hJob, selfExe);',
      '          if (r9 != 0) return r9;',
      '        }',
      '        uint afterHandles; GetProcessHandleCount(GetCurrentProcess(), out afterHandles);',
      '        Console.WriteLine(string.Format("FAILCLOSED_OK|R5={0},{1},{2},{3},{4},{5},{6},{7},{8}|R6={9},{10}|R7={11}:DEL={12}|R8={13}|R9={14}|HANDLES={15}->{16}", r5a, r5b, r5c, r5d0, r5d1, r5d2, r5d3, r5e, r5f, r6a, r6b, r7, deleteCalled, r8, r9, beforeHandles, afterHandles));',
      '        return (afterHandles == beforeHandles) ? 0 : 25;',
      '      } finally { CloseHandle(hJob); }',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length >= 1 && args[0] == "--noop") return 0;',
      '      if (args.Length < 1) return 1;',
      '      string launcherPath = args[0];',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(launcherPath);',
      '        return null;',
      '      };',
      '      return RunAll();',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(csPath, failLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${exePath}`, csPath], { stdio: 'pipe' });

      let out = '';
      try {
        out = execFileSync(exePath, [launcherExe], { encoding: 'utf8' });
      } catch (execErr: unknown) {
        const e = execErr as { status?: number; stdout?: string; stderr?: string };
        throw new Error(`f311-failclosed-driver failed (status=${e.status})\nSTDOUT:\n${e.stdout || ''}\nSTDERR:\n${e.stderr || ''}`);
      }
      console.info('[F.3.11 Part E Fail-Closed]', out.trim());
      expect(out).toContain('FAILCLOSED_OK|R5=104,104,104,104,104,104,104,104,104|R6=106,106|R7=106:DEL=True|R8=105|R9=0|');

      // Also verify CLI CreateProcessW failure through actual win-job-launcher returns 105 cleanly
      const { spawnSync } = require('node:child_process');
      const testLauncherExe = ensureTestIsolationLauncher();
      const cliFail = spawnSync(
        testLauncherExe,
        ['--cwd', process.cwd(), '--memory-mb', '512', '--cpu-percent', '50', '--timeout-ms', '5000', '--', 'C:\\NonExistent_F311_Target_99999.exe'],
        { encoding: 'utf8' }
      );
      expect(cliFail.status).toBe(105);
      expect(cliFail.stderr).toMatch(/Failed to create scanner process/);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
    }
  });

  // ============================================================
  // BATCH F.3.12: STAGE F-1C MINIMAL UNICODE ENVIRONMENT BLOCK
  // ============================================================

  it('30. Part E — Replaces host environment with minimal sorted double-NUL Unicode block, blocks sentinels, preserves explicit cwd, and frees allocations fail-closed', () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const launcherExe = ensureIsolationLauncher();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f312-env-'));
    const csPath = path.join(tempDir, 'f312-env-helper.cs');
    const exePath = path.join(tempDir, 'f312-env-helper.exe');
    const workDir = path.join(tempDir, 'parent-cwd');
    const explicitCwd = path.join(tempDir, 'explicit-cwd');
    const missingCwd = path.join(tempDir, 'does-not-exist-cwd');
    fs.mkdirSync(workDir, { recursive: true });
    fs.mkdirSync(explicitCwd, { recursive: true });

    const envHelperLines = [
      'using System;',
      'using System.Collections.Generic;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.CompilerServices;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace EnvIsolationTest {',
      '  class Helper {',
      '    const uint HANDLE_FLAG_INHERIT = 0x00000001;',
      '    const uint STARTF_USESTDHANDLES = 0x00000100;',
      '    const uint CREATE_NO_WINDOW = 0x08000000;',
      '    [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }',
      '    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFOW { public int cb; public string lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }',
      '    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetEnvironmentStringsW();',
      '    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool FreeEnvironmentStringsW(IntPtr lpszEnvironmentBlock);',
      '    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetCurrentDirectoryW(uint nBufferLength, StringBuilder lpBuffer);',
      '    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetWindowsDirectoryW(StringBuilder lpBuffer, uint uSize);',
      '    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetSystemDirectoryW(StringBuilder lpBuffer, uint uSize);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, uint sz);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr attr, string name);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inh, uint flags, IntPtr env, string cwd, ref STARTUPINFOW si, out Program.PROCESS_INFORMATION pi);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr hThread);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetCurrentProcess();',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessHandleCount(IntPtr h, out uint count);',
      '    static void CleanupIfOpen(ref IntPtr h) { if (h != IntPtr.Zero && h != new IntPtr(-1)) { CloseHandle(h); } h = IntPtr.Zero; }',
      '    static string TrimDir(string s) {',
      '      string r = s ?? "";',
      '      while (r.Length > 3 && (r[r.Length - 1] == \'\\\\\' || r[r.Length - 1] == \'/\')) r = r.Substring(0, r.Length - 1);',
      '      return r;',
      '    }',
      '    static List<string> DecodeBlock(byte[] bytes) {',
      '      if (bytes == null || bytes.Length < 8 || (bytes.Length % 2) != 0) return null;',
      '      int len = bytes.Length;',
      '      if (bytes[len - 4] != 0 || bytes[len - 3] != 0 || bytes[len - 2] != 0 || bytes[len - 1] != 0) return null;',
      '      if (bytes[len - 6] == 0 && bytes[len - 5] == 0) return null;',
      '      string all = Encoding.Unicode.GetString(bytes);',
      '      if (!all.EndsWith("\\0\\0")) return null;',
      '      string trimmed = all.Substring(0, all.Length - 2);',
      '      string[] parts = trimmed.Split(\'\\0\');',
      '      return new List<string>(parts);',
      '    }',
      '    static void MakeTestStdio(out IntPtr inR, out IntPtr outR, out IntPtr outW, out IntPtr errR, out IntPtr errW) {',
      '      int inErr; inR = Program.Win32OpenNullStdinReadOnly(out inErr);',
      '      if (inR == IntPtr.Zero || inR == new IntPtr(-1)) throw new InvalidOperationException("Win32OpenNullStdinReadOnly failed: " + inErr);',
      '      var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = 0 };',
      '      CreatePipe(out outR, out outW, ref sa, 0); CreatePipe(out errR, out errW, ref sa, 0);',
      '      SetHandleInformation(outW, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);',
      '      SetHandleInformation(errW, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);',
      '    }',
      '    static void SpawnParentInheritEnv(string exe, string argsLine, string cwd, out int exitCode, out string stdout, out string stderr) {',
      '      int inErr; IntPtr inR = Program.Win32OpenNullStdinReadOnly(out inErr);',
      '      var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = 1 };',
      '      IntPtr outR, outW, errR, errW;',
      '      CreatePipe(out outR, out outW, ref sa, 0); CreatePipe(out errR, out errW, ref sa, 0);',
      '      SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0);',
      '      var si = new STARTUPINFOW(); si.cb = Marshal.SizeOf(typeof(STARTUPINFOW)); si.dwFlags = (int)STARTF_USESTDHANDLES;',
      '      si.hStdInput = inR; si.hStdOutput = outW; si.hStdError = errW;',
      '      Program.PROCESS_INFORMATION pi;',
      '      var cmd = new StringBuilder("\\"" + exe + "\\" " + argsLine);',
      '      bool ok = CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, true, CREATE_NO_WINDOW, IntPtr.Zero, cwd, ref si, out pi);',
      '      CloseHandle(inR); CloseHandle(outW); CloseHandle(errW);',
      '      if (!ok) { int e = Marshal.GetLastWin32Error(); CloseHandle(outR); CloseHandle(errR); throw new InvalidOperationException("CreateProcessW failed: " + e); }',
      '      string errBuf = "";',
      '      var errT = System.Threading.Tasks.Task.Run(() => { using (var srErr = new StreamReader(new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(errR, true), FileAccess.Read), Encoding.UTF8)) { errBuf = srErr.ReadToEnd(); } });',
      '      using (var srOut = new StreamReader(new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(outR, true), FileAccess.Read), Encoding.UTF8)) { stdout = srOut.ReadToEnd(); }',
      '      errT.Wait(5000); stderr = errBuf;',
      '      WaitForSingleObject(pi.hProcess, 10000); uint rc; GetExitCodeProcess(pi.hProcess, out rc); exitCode = (int)rc;',
      '      CloseHandle(pi.hThread); CloseHandle(pi.hProcess);',
      '    }',
      '    static int RunEnvProbe(string expectedCwd) {',
      '      IntPtr pStrings = GetEnvironmentStringsW();',
      '      if (pStrings == IntPtr.Zero) return 40;',
      '      var rawNames = new List<string>();',
      '      var envMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);',
      '      int hiddenDriveCount = 0;',
      '      int duplicateCount = 0;',
      '      try {',
      '        IntPtr cur = pStrings;',
      '        while (true) {',
      '          string entry = Marshal.PtrToStringUni(cur);',
      '          if (string.IsNullOrEmpty(entry)) break;',
      '          cur = IntPtr.Add(cur, (entry.Length + 1) * 2);',
      '          if (entry.StartsWith("=")) { hiddenDriveCount++; continue; }',
      '          int eq = entry.IndexOf(\'=\');',
      '          if (eq <= 0) return 41;',
      '          string k = entry.Substring(0, eq);',
      '          string v = entry.Substring(eq + 1);',
      '          rawNames.Add(k);',
      '          if (envMap.ContainsKey(k)) duplicateCount++;',
      '          else envMap[k] = v;',
      '        }',
      '      } finally { FreeEnvironmentStringsW(pStrings); }',
      '      bool sorted = true;',
      '      for (int i = 1; i < rawNames.Count; i++) {',
      '        if (StringComparer.OrdinalIgnoreCase.Compare(rawNames[i - 1], rawNames[i]) > 0) { sorted = false; break; }',
      '      }',
      '      var wb = new StringBuilder(32768); GetWindowsDirectoryW(wb, 32768); string expWin = TrimDir(wb.ToString());',
      '      var sb = new StringBuilder(32768); GetSystemDirectoryW(sb, 32768); string expSys = TrimDir(sb.ToString());',
      '      string expDrive = expWin.Substring(0, 2);',
      '      string vPath, vDrive, vRoot;',
      '      bool hasPath = envMap.TryGetValue("PATH", out vPath) && string.Equals(vPath, expSys, StringComparison.Ordinal);',
      '      bool hasDrive = envMap.TryGetValue("SystemDrive", out vDrive) && string.Equals(vDrive, expDrive, StringComparison.Ordinal);',
      '      bool hasRoot = envMap.TryGetValue("SystemRoot", out vRoot) && string.Equals(vRoot, expWin, StringComparison.Ordinal);',
      '      bool valuesMatch = hasPath && hasDrive && hasRoot;',
      '      string[] forbiddenKeys = new string[] {',
      '        "SENTINELAUDIT_ENV_CANARY", "HTTP_PROXY", "HTTPS_PROXY", "AWS_ACCESS_KEY_ID",',
      '        "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOMEDRIVE", "HOMEPATH",',
      '        "TEMP", "TMP", "ComSpec", "windir"',
      '      };',
      '      int sentinelLeaks = 0;',
      '      for (int i = 0; i < forbiddenKeys.Length; i++) {',
      '        string fk = forbiddenKeys[i];',
      '        if (envMap.ContainsKey(fk) || Environment.GetEnvironmentVariable(fk) != null) sentinelLeaks++;',
      '      }',
      '      var cwdBuf = new StringBuilder(32768);',
      '      uint cwdLen = GetCurrentDirectoryW(32768, cwdBuf);',
      '      string actualCwd = (cwdLen > 0) ? TrimDir(cwdBuf.ToString()) : "";',
      '      bool cwdMatch = string.Equals(actualCwd, TrimDir(expectedCwd), StringComparison.OrdinalIgnoreCase);',
      '      Console.Out.WriteLine(string.Format("ENVPROBE_OK|COUNT={0}|NAMES={1}|HIDDEN={2}|DUPS={3}|SORTED={4}|VALUES_MATCH={5}|SENTINEL_LEAKS={6}|CWD_MATCH={7}", rawNames.Count, string.Join(",", rawNames.ToArray()), hiddenDriveCount, duplicateCount, sorted, valuesMatch, sentinelLeaks, cwdMatch));',
      '      return 0;',
      '    }',
      '    static int RunUnicodeProbe() {',
      '      string val = Environment.GetEnvironmentVariable("Z_UNICODE_VAR") ?? "";',
      '      var hex = new List<string>();',
      '      for (int i = 0; i < val.Length; i++) hex.Add(((int)val[i]).ToString("X4"));',
      '      Console.Out.WriteLine("UNICODE_PROBE_HEX=" + string.Join("-", hex.ToArray()));',
      '      return 0;',
      '    }',
      '    static int RunUnitChecks(string existingDir, string missingDir) {',
      '      int qErr; string qWin, qSys;',
      '      if (!Program.Win32QuerySystemDirectories(out qWin, out qSys, out qErr)) return 50;',
      '      int eErr; string eDet;',
      '      KeyValuePair<string, string>[] entries = Program.BuildMinimalScannerEnvironmentEntries(Program.Win32QuerySystemDirectories, out eErr, out eDet);',
      '      if (entries == null || entries.Length != 3) return 51;',
      '      string bErr; byte[] block = Program.BuildUnicodeEnvironmentBlock(entries, out bErr);',
      '      List<string> parsed = DecodeBlock(block);',
      '      if (parsed == null || parsed.Count != 3) return 52;',
      '      if (!string.Equals(parsed[0], "PATH=" + qSys, StringComparison.Ordinal) || !string.Equals(parsed[1], "SystemDrive=" + qWin.Substring(0, 2), StringComparison.Ordinal) || !string.Equals(parsed[2], "SystemRoot=" + qWin, StringComparison.Ordinal)) return 53;',
      '      // Unsorted mixed-case sorting check',
      '      string sortErr;',
      '      byte[] sortedBlock = Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("zeta", "3"), new KeyValuePair<string, string>("Alpha", "1"), new KeyValuePair<string, string>("beta", "2") }, out sortErr);',
      '      List<string> sortedParsed = DecodeBlock(sortedBlock);',
      '      if (sortedParsed == null || sortedParsed.Count != 3 || sortedParsed[0] != "Alpha=1" || sortedParsed[1] != "beta=2" || sortedParsed[2] != "zeta=3") return 54;',
      '      // Unicode survival in serialized UTF-16LE block',
      '      string uniVal = "C:\\\\Audit_\\u03A9_\\u30C6\\u30B9\\u30C8_\\u0411\\u0435\\u0437";',
      '      string uniErr;',
      '      byte[] uniBlock = Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("Z_UNI", uniVal) }, out uniErr);',
      '      List<string> uniParsed = DecodeBlock(uniBlock);',
      '      if (uniParsed == null || uniParsed.Count != 1 || uniParsed[0] != "Z_UNI=" + uniVal) return 55;',
      '      // Malformed / duplicate / alias rejection checks',
      '      string tmpErr;',
      '      if (Program.BuildUnicodeEnvironmentBlock(null, out tmpErr) != null) return 56;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[0], out tmpErr) != null) return 57;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("", "v") }, out tmpErr) != null) return 58;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("BAD KEY", "v") }, out tmpErr) != null) return 59;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>(" PATH", "v") }, out tmpErr) != null) return 60;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("A=B", "v") }, out tmpErr) != null) return 61;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("=C:", "C:\\\\") }, out tmpErr) != null) return 62;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("A\\0B", "v") }, out tmpErr) != null) return 63;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("K", "v\\0x") }, out tmpErr) != null) return 64;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("K", "") }, out tmpErr) != null) return 65;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("K", null) }, out tmpErr) != null) return 66;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("PATH", "a"), new KeyValuePair<string, string>("PATH", "b") }, out tmpErr) != null) return 67;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("SystemRoot", "C:\\\\Windows"), new KeyValuePair<string, string>("systemroot", "C:\\\\Windows") }, out tmpErr) != null) return 68;',
      '      if (Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] { new KeyValuePair<string, string>("SystemRoot", "C:\\\\Windows"), new KeyValuePair<string, string>("windir", "C:\\\\Windows") }, out tmpErr) != null) return 69;',
      '      int cwdErr;',
      '      if (!Program.ValidateExplicitWorkingDirectory(existingDir, out cwdErr)) return 70;',
      '      if (Program.ValidateExplicitWorkingDirectory(null, out cwdErr) || Program.ValidateExplicitWorkingDirectory("", out cwdErr) || Program.ValidateExplicitWorkingDirectory("   ", out cwdErr)) return 71;',
      '      if (Program.ValidateExplicitWorkingDirectory("relative\\\\path", out cwdErr) || Program.ValidateExplicitWorkingDirectory("C:rel", out cwdErr) || Program.ValidateExplicitWorkingDirectory(missingDir, out cwdErr)) return 72;',
      '      Console.WriteLine("UNIT_ENV_CHECKS_OK=True|BLOCK_BYTES=" + block.Length);',
      '      return 0;',
      '    }',
      '    [MethodImpl(MethodImplOptions.NoInlining)]',
      '    static int RunAllocAndFailClosedChecks(string selfExe, string existingDir, string missingDir) {',
      '      IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null); SetHandleInformation(hJob, HANDLE_FLAG_INHERIT, 0);',
      '      try {',
      '        int freeCount = 0;',
      '        Program.FreeEnvBufferDelegate trackFree = delegate(IntPtr p) { if (p != IntPtr.Zero) { freeCount++; Program.Win32FreeEnvBuffer(p); } };',
      '        // Warmup once so lazy runtime/Win32 subsystem handles stabilize before baseline',
      '        IntPtr ir, or, ow, er, ew; Program.PROCESS_INFORMATION pi;',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        var warmCmd = new StringBuilder("\\"" + selfExe + "\\" --noop");',
      '        int rWarm = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, warmCmd, existingDir, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, Program.Win32BuildMinimalEnvironmentBytes, trackFree);',
      '        if (rWarm != 0) return 79;',
      '        ResumeThread(pi.hThread); WaitForSingleObject(pi.hProcess, 10000);',
      '        CleanupIfOpen(ref or); CleanupIfOpen(ref er); CleanupIfOpen(ref pi.hThread); CleanupIfOpen(ref pi.hProcess);',
      '        freeCount = 0;',
      '        uint beforeHandles; GetProcessHandleCount(GetCurrentProcess(), out beforeHandles);',
      '        var badCmd = new StringBuilder("C:\\\\NonExistent_F312_Target_99999.exe");',
      '        // 1: Null env block fails closed (106)',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        Program.BuildEnvironmentBytesDelegate failNullEnv = delegate(out int err, out string det) { err = 87; det = "forced_null"; return null; };',
      '        int r1 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, badCmd, existingDir, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, failNullEnv, trackFree);',
      '        if (r1 != 106 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero || freeCount != 0) return 80;',
      '        // 2: Malformed non-double-NUL env block fails closed (106)',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        Program.BuildEnvironmentBytesDelegate failBadBytes = delegate(out int err, out string det) { err = 0; det = "bad"; return new byte[] { 65, 0, 61, 0, 66, 0, 0, 0 }; };',
      '        int r2 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, badCmd, existingDir, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, failBadBytes, trackFree);',
      '        if (r2 != 106 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero || freeCount != 0) return 81;',
      '        // 3: Invalid relative/missing cwd fails closed (106)',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        int r3 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, badCmd, "relative\\\\dir", Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, Program.Win32BuildMinimalEnvironmentBytes, trackFree);',
      '        if (r3 != 106 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero || freeCount != 0) return 82;',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        int r4 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, badCmd, missingDir, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, Program.Win32BuildMinimalEnvironmentBytes, trackFree);',
      '        if (r4 != 106 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero || freeCount != 0) return 83;',
      '        // 4: initAttr fail frees env block (freeCount=1)',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        Program.InitAttrListDelegate failInit = delegate(IntPtr list, int cnt, int fl, ref IntPtr sz, out int err) { if (list == IntPtr.Zero) { sz = (IntPtr)48; err = 122; return false; } err = 14; return false; };',
      '        int r5 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, badCmd, existingDir, failInit, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, Program.Win32BuildMinimalEnvironmentBytes, trackFree);',
      '        if (r5 != 106 || freeCount != 1 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 84;',
      '        // 5: updateAttr fail frees env block (freeCount=2)',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        Program.UpdateAttrDelegate failUpd = delegate(IntPtr list, uint fl, IntPtr attr, IntPtr val, IntPtr cb, out int err) { err = 87; return false; };',
      '        int r6 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, badCmd, existingDir, Program.Win32InitAttrList, failUpd, Program.Win32DeleteAttrList, out pi, 0, Program.Win32BuildMinimalEnvironmentBytes, trackFree);',
      '        if (r6 != 106 || freeCount != 2 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 85;',
      '        // 6: CreateProcessW fail frees env block (freeCount=3)',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        int r7 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, badCmd, existingDir, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, Program.Win32BuildMinimalEnvironmentBytes, trackFree);',
      '        if (r7 != 105 || freeCount != 3 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 86;',
      '        // 7: Runtime Unicode survival through CreateProcessW (CREATE_UNICODE_ENVIRONMENT) + freeCount=4',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        Program.BuildEnvironmentBytesDelegate customUniEnv = delegate(out int err, out string det) {',
      '          int qErr; string qWin, qSys;',
      '          if (!Program.Win32QuerySystemDirectories(out qWin, out qSys, out qErr)) { err = qErr; det = "q"; return null; }',
      '          err = 0;',
      '          return Program.BuildUnicodeEnvironmentBlock(new KeyValuePair<string, string>[] {',
      '            new KeyValuePair<string, string>("PATH", qSys),',
      '            new KeyValuePair<string, string>("SystemDrive", qWin.Substring(0, 2)),',
      '            new KeyValuePair<string, string>("SystemRoot", qWin),',
      '            new KeyValuePair<string, string>("Z_UNICODE_VAR", "\\u03A9_\\u30C6\\u30B9\\u30C8_\\u0411\\u0435\\u0437"),',
      '          }, out det);',
      '        };',
      '        var uniCmd = new StringBuilder("\\"" + selfExe + "\\" --unicode-probe");',
      '        int r8 = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, uniCmd, existingDir, Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, customUniEnv, trackFree);',
      '        if (r8 != 0 || freeCount != 4 || ir != IntPtr.Zero || ow != IntPtr.Zero || ew != IntPtr.Zero) return 87;',
      '        ResumeThread(pi.hThread); WaitForSingleObject(pi.hProcess, 10000);',
      '        uint uExit; GetExitCodeProcess(pi.hProcess, out uExit);',
      '        string uniOut = "";',
      '        using (var srOut = new StreamReader(new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(or, true), FileAccess.Read), Encoding.UTF8)) { uniOut = srOut.ReadToEnd(); }',
      '        CleanupIfOpen(ref er); CleanupIfOpen(ref pi.hThread); CleanupIfOpen(ref pi.hProcess);',
      '        if (uExit != 0 || !uniOut.Contains("UNICODE_PROBE_HEX=03A9-005F-30C6-30B9-30C8-005F-0411-0435-0437")) return 88;',
      '        uint afterHandles; GetProcessHandleCount(GetCurrentProcess(), out afterHandles);',
      '        Console.WriteLine(string.Format("ALLOC_FAILCLOSED_OK|RC={0},{1},{2},{3},{4},{5},{6},{7}|ENV_FREES={8}|HANDLES={9}->{10}|{11}", r1, r2, r3, r4, r5, r6, r7, r8, freeCount, beforeHandles, afterHandles, uniOut.Trim()));',
      '        return (afterHandles == beforeHandles) ? 0 : 89;',
      '      } finally { CloseHandle(hJob); }',
      '    }',
      '    static int RunDriver(string launcherPath, string testLauncherPath, string parentCwd, string explicitCwd, string missingCwd) {',
      '      int unitRc = RunUnitChecks(explicitCwd, missingCwd);',
      '      if (unitRc != 0) return unitRc;',
      '      Environment.CurrentDirectory = parentCwd;',
      '      var sentinels = new Dictionary<string, string> {',
      '        { "SENTINELAUDIT_ENV_CANARY", "fake-sentinel-canary-value" },',
      '        { "HTTP_PROXY", "http://127.0.0.1:9998" },',
      '        { "HTTPS_PROXY", "https://127.0.0.1:9999" },',
      '        { "AWS_ACCESS_KEY_ID", "AKIAFAKECANARYKEY12345" },',
      '        { "USERPROFILE", "C:\\\\FakeUsers\\\\SensitiveTestUser" },',
      '        { "LOCALAPPDATA", "C:\\\\FakeUsers\\\\SensitiveTestUser\\\\AppData\\\\Local" },',
      '        { "APPDATA", "C:\\\\FakeUsers\\\\SensitiveTestUser\\\\AppData\\\\Roaming" },',
      '        { "HOMEDRIVE", "Z:" },',
      '        { "HOMEPATH", "\\\\FakeUsers\\\\SensitiveTestUser" },',
      '        { "TEMP", "C:\\\\FakeTemp" },',
      '        { "TMP", "C:\\\\FakeTemp" },',
      '        { "ComSpec", "C:\\\\Windows\\\\system32\\\\cmd.exe" },',
      '        { "windir", "C:\\\\Windows" },',
      '      };',
      '      foreach (var kv in sentinels) Environment.SetEnvironmentVariable(kv.Key, kv.Value);',
      '      bool allSet = true;',
      '      foreach (var kv in sentinels) { if (Environment.GetEnvironmentVariable(kv.Key) != kv.Value) allSet = false; }',
      '      Console.WriteLine("PARENT_SENTINELS_SET=" + allSet);',
      '      if (!allSet) return 90;',
      '      string selfExe = Process.GetCurrentProcess().MainModule.FileName;',
      '      int allocRc = RunAllocAndFailClosedChecks(selfExe, explicitCwd, missingCwd);',
      '      if (allocRc != 0) return allocRc;',
      '      int prodRc; string prodOut, prodErr;',
      '      string launcherArgs = string.Format("--cwd \\"{0}\\" --memory-mb 512 --cpu-percent 50 --timeout-ms 10000 -- \\"{1}\\" --env-probe \\"{0}\\"", explicitCwd, selfExe);',
      '      SpawnParentInheritEnv(testLauncherPath, launcherArgs, parentCwd, out prodRc, out prodOut, out prodErr);',
      '      Console.WriteLine("PROD_ENV_RC=" + prodRc + "|" + prodOut.Trim().Replace("\\r", "").Replace("\\n", " "));',
      '      return (prodRc == 0) ? 0 : 91;',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length >= 1 && args[0] == "--noop") return 0;',
      '      if (args.Length >= 1 && args[0] == "--unicode-probe") return RunUnicodeProbe();',
      '      if (args.Length >= 2 && args[0] == "--env-probe") return RunEnvProbe(args[1]);',
      '      if (args.Length >= 5 && args[0] == "--drive") {',
      '        string pinnedLauncher = args[1];',
      '        AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '          if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(pinnedLauncher);',
      '          return null;',
      '        };',
      '        return RunDriver(pinnedLauncher, args.Length >= 6 ? args[5] : pinnedLauncher, args[2], args[3], args[4]);',
      '      }',
      '      return 1;',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(csPath, envHelperLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${exePath}`, csPath], { stdio: 'pipe' });

      const testLauncherExe = ensureTestIsolationLauncher();
      let out = '';
      try {
        out = execFileSync(exePath, ['--drive', launcherExe, workDir, explicitCwd, missingCwd, testLauncherExe], { encoding: 'utf8' });
      } catch (execErr: unknown) {
        const e = execErr as { status?: number; stdout?: string; stderr?: string };
        throw new Error(`f312-env-helper failed (status=${e.status})\nSTDOUT:\n${e.stdout || ''}\nSTDERR:\n${e.stderr || ''}`);
      }
      console.info('[F.3.12 Part E Env]', out.trim());
      expect(out).toContain('UNIT_ENV_CHECKS_OK=True|');
      expect(out).toContain('PARENT_SENTINELS_SET=True');
      expect(out).toContain('ALLOC_FAILCLOSED_OK|RC=106,106,106,106,106,106,105,0|ENV_FREES=4|');
      expect(out).toContain('UNICODE_PROBE_HEX=03A9-005F-30C6-30B9-30C8-005F-0411-0435-0437');
      expect(out).toContain('PROD_ENV_RC=0|ENVPROBE_OK|COUNT=3|NAMES=PATH,SystemDrive,SystemRoot|HIDDEN=0|DUPS=0|SORTED=True|VALUES_MATCH=True|SENTINEL_LEAKS=0|CWD_MATCH=True');

      // Also verify CLI missing/non-existent --cwd fails closed with 106 (no inherited fallback)
      const { spawnSync } = require('node:child_process');
      const cliBadCwd = spawnSync(
        testLauncherExe,
        ['--cwd', missingCwd, '--memory-mb', '512', '--cpu-percent', '50', '--timeout-ms', '5000', '--', exePath, '--noop'],
        { encoding: 'utf8' }
      );
      expect(cliBadCwd.status).toBe(106);
      expect(cliBadCwd.stderr).toMatch(/working directory/i);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
    }
  });

  it('31. Part F — Executes verified pinned Gitleaks 8.21.2 under minimal Unicode environment with --redact=100, synthetic detection, clean benign file, and zero sentinel leakage', async () => {
    const adapter = new GitleaksAdapter();
    const binPath = adapter.getBinaryPath();
    expect(fs.existsSync(binPath)).toBe(true);
    expect(computeFileSha256(binPath)).toBe(TRUSTED_HASHES.GITLEAKS_EXE);
    expect(checkFileIntegrity(TRUSTED_HASHES.GITLEAKS_CONFIG_PATH, TRUSTED_HASHES.GITLEAKS_CONFIG_HASH)).toBe('valid');
    expect(checkFileIntegrity(TRUSTED_HASHES.GITLEAKS_IGNORE_PATH, TRUSTED_HASHES.GITLEAKS_IGNORE_HASH)).toBe('valid');

    const runId = crypto.randomUUID();
    const fixtureRoot = path.resolve(config.uploads.workspacesDir, `f312-gitleaks-${runId}`);
    const sourceDir = path.resolve(fixtureRoot, 'source');
    const scratchDir = path.resolve(fixtureRoot, 'scratch');
    fs.mkdirSync(sourceDir, { recursive: true });
    fs.mkdirSync(scratchDir, { recursive: true });

    const syntheticSecret = 'AKIA7Q2M9X4R8K5W3P6Z';
    fs.writeFileSync(
      path.join(sourceDir, 'synthetic-secret.ts'),
      `// synthetic test fixture\nexport const fakeAws = "${syntheticSecret}";\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(sourceDir, 'benign.ts'),
      'export const cleanNote = "benign-clean-file";\n',
      'utf8'
    );

    const sentinelEntries: Array<[string, string]> = [
      ['SENTINELAUDIT_ENV_CANARY', 'SENTINEL_CANARY_FAKE_TOKEN_F312'],
      ['HTTP_PROXY', 'http://127.0.0.1:9998'],
      ['HTTPS_PROXY', 'https://127.0.0.1:9999'],
      ['AWS_ACCESS_KEY_ID', 'AKIAFAKEENVSENTINELF312'],
      ['USERPROFILE', 'C:\\FakeUsers\\F312SentinelUser'],
    ];
    const prevEnv = new Map<string, string | undefined>();
    for (const [k, v] of sentinelEntries) {
      prevEnv.set(k, process.env[k]);
      process.env[k] = v;
    }

    let capturedAcResult: isolationRunner.GitleaksAppContainerScanResult | null = null;
    let capturedRawReportJson = '';

    const origAcExec = isolationRunner.executeGitleaksAppContainerScan;
    const origParseOutput = adapter.parseOutput.bind(adapter);

    const legacyExecSpy = vi.spyOn(isolationRunner, 'executeIsolatedProcess');
    const acExecSpy = vi
      .spyOn(isolationRunner, 'executeGitleaksAppContainerScan')
      .mockImplementation(async (options) => {
        const result = await origAcExec(options);
        capturedAcResult = result;
        return result;
      });

    const parseSpy = vi
      .spyOn(adapter, 'parseOutput')
      .mockImplementation(async (ctx, stdoutOrJson, stderr, exitCode) => {
        capturedRawReportJson = stdoutOrJson;
        return origParseOutput(ctx, stdoutOrJson, stderr, exitCode);
      });

    try {
      const res = await adapter.scan({
        auditId: `audit-f312-${runId}`,
        scanId: `scan-f312-${runId}`,
        workspacePath: sourceDir,
        scratchPath: scratchDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 15000,
        networkAllowed: false,
      });

      expect(legacyExecSpy).not.toHaveBeenCalled();
      expect(acExecSpy).toHaveBeenCalledTimes(1);
      expect(capturedAcResult).not.toBeNull();
      expect(capturedAcResult!.status).toBe('completed');
      expect(capturedAcResult!.exitCode).toBe(0);
      expect(capturedAcResult!.isolationMode).toBe('regular_appcontainer');
      expect(capturedAcResult!.tokenVerified).toBe(true);
      expect(capturedAcResult!.zeroCapabilities).toBe(true);
      expect(capturedAcResult!.stageDaclVerified).toBe(true);
      expect(capturedAcResult!.reportHandleValidated).toBe(true);
      expect(capturedAcResult!.activeProcsAtCollect).toBe(0);

      const stagedRunRoot = path.dirname(capturedAcResult!.stagedSourceDir);
      expect(capturedAcResult!.gitleaksArgs).toEqual(
        buildGitleaksScanArgs(
          capturedAcResult!.stagedSourceDir,
          capturedAcResult!.reportPath,
          path.join(stagedRunRoot, 'tools', 'gitleaks.toml'),
          path.join(stagedRunRoot, 'tools', '.gitleaksignore')
        )
      );
      expect(
        capturedAcResult!.gitleaksArgs.filter((a) => a === '--redact=100')
      ).toHaveLength(1);

      const rawParsed = JSON.parse(capturedRawReportJson) as Array<Record<string, unknown>>;
      expect(Array.isArray(rawParsed)).toBe(true);
      expect(rawParsed).toHaveLength(1);
      expect(rawParsed[0].RuleID).toBe('aws-access-token');
      expect(String(rawParsed[0].File)).toContain('synthetic-secret.ts');
      expect(String(rawParsed[0].File)).not.toContain('benign.ts');
      expect(rawParsed[0].Secret).toBe('REDACTED');
      expect(capturedRawReportJson).not.toContain(syntheticSecret);

      expect(res.status).toBe('completed');
      expect(res.findings).toHaveLength(1);
      expect(res.findings[0].rule_id).toBe('aws-access-token');
      expect(res.findings[0].file_path).toBe('synthetic-secret.ts');
      expect(res.findings[0].evidence).toContain('[REDACTED_SECRET]');
      expect(res.findings[0].evidence).not.toContain(syntheticSecret);

      const combinedSerialized = `${capturedAcResult!.stdout}\n${capturedAcResult!.stderr}\n${capturedRawReportJson}\n${JSON.stringify(res)}`;
      expect(combinedSerialized).not.toContain(syntheticSecret);
      for (const [, sentinelVal] of sentinelEntries) {
        expect(combinedSerialized).not.toContain(sentinelVal);
      }
    } finally {
      parseSpy.mockRestore();
      acExecSpy.mockRestore();
      legacyExecSpy.mockRestore();
      for (const [k, prevVal] of prevEnv.entries()) {
        if (prevVal === undefined) delete process.env[k];
        else process.env[k] = prevVal;
      }
      try { fs.rmSync(fixtureRoot, { recursive: true, force: true }); } catch { }
    }
  });

  // ============================================================
  // BATCH F.3.13: STAGE F-2A REGULAR APPCONTAINER PROCESS CREATION
  // ============================================================

  it('32. Part E — Regular AppContainer identity, zero-capability SECURITY_CAPABILITIES, token verification, suspended gating, and fail-closed cleanup', () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const launcherExe = ensureIsolationLauncher();
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f313-ac-'));
    const csPath = path.join(tempDir, 'f313-ac-helper.cs');
    const exePath = path.join(tempDir, 'f313-ac-helper.exe');

    const acHelperLines = [
      'using System;',
      'using System.Collections.Generic;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.CompilerServices;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace AppContainerStageTest {',
      '  class Helper {',
      '    const uint HANDLE_FLAG_INHERIT = 0x00000001;',
      '    const uint STARTF_USESTDHANDLES = 0x00000100;',
      '    const uint CREATE_SUSPENDED = 0x00000004;',
      '    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;',
      '    const uint CREATE_NO_WINDOW = 0x08000000;',
      '    [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }',
      '    [StructLayout(LayoutKind.Sequential)] struct SID_AND_ATTRIBUTES { public IntPtr Sid; public uint Attributes; }',
      '    [DllImport("kernelbase.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool DeriveCapabilitySidsFromName(string capName, out IntPtr groupSids, out uint groupCount, out IntPtr capSids, out uint capCount);',
      '    [DllImport("advapi32.dll")] static extern bool EqualSid(IntPtr s1, IntPtr s2);',
      '    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr hProc, uint access, out IntPtr hTok);',
      '    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr hTok, int cls, IntPtr buf, int len, out int req);',
      '    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr hMem);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, uint sz);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);',
      '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr attr, string name);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr val, IntPtr cb, IntPtr prev, IntPtr ret);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern void DeleteProcThreadAttributeList(IntPtr list);',
      '    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inh, uint flags, IntPtr env, string cwd, ref Program.STARTUPINFOEX si, out Program.PROCESS_INFORMATION pi);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint code);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetCurrentProcess();',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessHandleCount(IntPtr h, out uint count);',
      '    static void CleanupIfOpen(ref IntPtr h) { if (h != IntPtr.Zero && h != new IntPtr(-1)) { CloseHandle(h); } h = IntPtr.Zero; }',
      '    static void MakeTestStdio(out IntPtr inR, out IntPtr outR, out IntPtr outW, out IntPtr errR, out IntPtr errW) {',
      '      int inErr; inR = Program.Win32OpenNullStdinReadOnly(out inErr);',
      '      if (inR == IntPtr.Zero || inR == new IntPtr(-1)) throw new InvalidOperationException("Win32OpenNullStdinReadOnly failed: " + inErr);',
      '      var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = 0 };',
      '      CreatePipe(out outR, out outW, ref sa, 0); CreatePipe(out errR, out errW, ref sa, 0);',
      '      SetHandleInformation(outW, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);',
      '      SetHandleInformation(errW, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);',
      '    }',
      '    static void FreeSidList(IntPtr pArr, uint count) {',
      '      if (pArr == IntPtr.Zero) return;',
      '      for (int i = 0; i < (int)count; i++) {',
      '        IntPtr item = Marshal.ReadIntPtr(pArr, i * IntPtr.Size);',
      '        if (item != IntPtr.Zero) LocalFree(item);',
      '      }',
      '      LocalFree(pArr);',
      '    }',
      '    static int RunIdentityAndAttributeChecks(out IntPtr realSid) {',
      '      realSid = IntPtr.Zero;',
      '      bool createdReal; string acReason;',
      '      if (!Program.AcquireAppContainerIdentity(Program.GITLEAKS_APPCONTAINER_PROFILE_NAME, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out realSid, out createdReal, out acReason) || realSid == IntPtr.Zero) return 10;',
      '      // 1: Mock create success (hr=0 -> createdNew=true)',
      '      IntPtr mockSid; bool mockCreated; string r1;',
      '      Program.CreateProfileDelegate mockCreateOk = delegate(string pName, out IntPtr sOut) { return Program.Win32DeriveAppContainerSid(pName, out sOut); };',
      '      if (!Program.AcquireAppContainerIdentity("SentinelAudit.Test.MockCreate.v1", mockCreateOk, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out mockSid, out mockCreated, out r1) || !mockCreated || mockSid == IntPtr.Zero) return 11;',
      '      Program.Win32FreeSid(mockSid);',
      '      // 2: Existing profile retrieval (0x800700B7 -> DeriveAppContainerSidFromAppContainerName -> createdNew=false)',
      '      IntPtr exSid; bool exCreated; string r2;',
      '      Program.CreateProfileDelegate mockExists = delegate(string pName, out IntPtr sOut) { sOut = IntPtr.Zero; return unchecked((int)0x800700B7); };',
      '      if (!Program.AcquireAppContainerIdentity(Program.GITLEAKS_APPCONTAINER_PROFILE_NAME, mockExists, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out exSid, out exCreated, out r2) || exCreated || exSid == IntPtr.Zero || !EqualSid(exSid, realSid)) return 12;',
      '      Program.Win32FreeSid(exSid);',
      '      // 3: Invalid SID rejections (Zero, malformed bytes, current interactive user SID, mismatched SID, unapproved profile name)',
      '      string tmpR;',
      '      if (Program.ValidateAppContainerSid(IntPtr.Zero, out tmpR)) return 13;',
      '      IntPtr badSidMem = Marshal.AllocHGlobal(16);',
      '      try {',
      '        Marshal.WriteInt64(badSidMem, 0, 0); Marshal.WriteInt64(badSidMem, 8, 0);',
      '        if (Program.ValidateAppContainerSid(badSidMem, out tmpR)) return 14;',
      '      } finally { Marshal.FreeHGlobal(badSidMem); }',
      '      IntPtr curTok; if (!OpenProcessToken(GetCurrentProcess(), 0x0008, out curTok)) return 15;',
      '      try {',
      '        int uLen = 0; GetTokenInformation(curTok, 1, IntPtr.Zero, 0, out uLen);',
      '        if (uLen <= 0) return 16;',
      '        IntPtr uBuf = Marshal.AllocHGlobal(uLen);',
      '        try {',
      '          if (!GetTokenInformation(curTok, 1, uBuf, uLen, out uLen)) return 17;',
      '          IntPtr userSid = Marshal.ReadIntPtr(uBuf);',
      '          if (Program.ValidateAppContainerSid(userSid, out tmpR)) return 18;',
      '        } finally { Marshal.FreeHGlobal(uBuf); }',
      '      } finally { CloseHandle(curTok); }',
      '      IntPtr mismatchSid; bool mmCreated; string mmReason;',
      '      Program.CreateProfileDelegate mockMismatch = delegate(string pName, out IntPtr sOut) { return Program.Win32DeriveAppContainerSid("SentinelAudit.Test.OtherProfile.v1", out sOut); };',
      '      if (Program.AcquireAppContainerIdentity(Program.GITLEAKS_APPCONTAINER_PROFILE_NAME, mockMismatch, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out mismatchSid, out mmCreated, out mmReason) || mismatchSid != IntPtr.Zero) return 19;',
      '      if (Program.AcquireAppContainerIdentity("Unrelated.AppContainer.v1", mockCreateOk, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out mismatchSid, out mmCreated, out mmReason) || mismatchSid != IntPtr.Zero) return 20;',
      '      // 4: Profile creation failure (0x80070005 -> fail closed)',
      '      IntPtr failSid; bool fCreated; string fReason;',
      '      Program.CreateProfileDelegate mockFail = delegate(string pName, out IntPtr sOut) { sOut = IntPtr.Zero; return unchecked((int)0x80070005); };',
      '      if (Program.AcquireAppContainerIdentity(Program.GITLEAKS_APPCONTAINER_PROFILE_NAME, mockFail, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out failSid, out fCreated, out fReason) || failSid != IntPtr.Zero) return 21;',
      '      // 5 & 6: SECURITY_CAPABILITIES construction with zero capabilities',
      '      IntPtr pSc = Program.AllocZeroCapabilitySecurityCapabilities(realSid);',
      '      try {',
      '        var sc = (Program.SECURITY_CAPABILITIES)Marshal.PtrToStructure(pSc, typeof(Program.SECURITY_CAPABILITIES));',
      '        if (sc.AppContainerSid != realSid || sc.Capabilities != IntPtr.Zero || sc.CapabilityCount != 0 || sc.Reserved != 0) return 22;',
      '      } finally { Marshal.FreeHGlobal(pSc); }',
      '      // 8a: VerifyAppContainerToken rejects non-AppContainer host token',
      '      if (Program.VerifyAppContainerToken(GetCurrentProcess(), realSid, out tmpR)) return 23;',
      '      Console.WriteLine(string.Format("AC_IDENTITY_OK=True|CREATED_NEW={0}|ZERO_CAPS=True|HOST_REJECTED=True", createdReal));',
      '      return 0;',
      '    }',
      '    static int TestUnexpectedCapabilityRejected(IntPtr realSid) {',
      '      IntPtr grpSids = IntPtr.Zero; IntPtr capSids = IntPtr.Zero; uint grpCnt = 0; uint capCnt = 0;',
      '      if (!DeriveCapabilitySidsFromName("internetClient", out grpSids, out grpCnt, out capSids, out capCnt) || capCnt == 0) return 30;',
      '      IntPtr pCapArray = IntPtr.Zero; IntPtr pSc = IntPtr.Zero; IntPtr pAttrList = IntPtr.Zero; IntPtr pEnv = IntPtr.Zero;',
      '      Program.PROCESS_INFORMATION badPi = new Program.PROCESS_INFORMATION();',
      '      bool procCreated = false; bool attrInit = false;',
      '      try {',
      '        int saSize = Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES));',
      '        pCapArray = Marshal.AllocHGlobal((int)capCnt * saSize);',
      '        for (int i = 0; i < (int)capCnt; i++) {',
      '          SID_AND_ATTRIBUTES saItem = new SID_AND_ATTRIBUTES();',
      '          saItem.Sid = Marshal.ReadIntPtr(capSids, i * IntPtr.Size);',
      '          saItem.Attributes = 4;',
      '          Marshal.StructureToPtr(saItem, IntPtr.Add(pCapArray, i * saSize), false);',
      '        }',
      '        var sc = new Program.SECURITY_CAPABILITIES { AppContainerSid = realSid, Capabilities = pCapArray, CapabilityCount = capCnt, Reserved = 0 };',
      '        pSc = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Program.SECURITY_CAPABILITIES)));',
      '        Marshal.StructureToPtr(sc, pSc, false);',
      '        int eErr; string eDet; byte[] envBytes = Program.Win32BuildAppContainerEnvironmentBytes(realSid, out eErr, out eDet);',
      '        if (envBytes == null) return 31;',
      '        pEnv = Marshal.AllocHGlobal(envBytes.Length); Marshal.Copy(envBytes, 0, pEnv, envBytes.Length);',
      '        IntPtr attrSz = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSz);',
      '        pAttrList = Marshal.AllocHGlobal(attrSz);',
      '        if (!InitializeProcThreadAttributeList(pAttrList, 1, 0, ref attrSz)) return 32;',
      '        attrInit = true;',
      '        if (!UpdateProcThreadAttribute(pAttrList, 0, Program.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, pSc, (IntPtr)Marshal.SizeOf(typeof(Program.SECURITY_CAPABILITIES)), IntPtr.Zero, IntPtr.Zero)) return 33;',
      '        var si = new Program.STARTUPINFOEX(); si.StartupInfo.cb = Marshal.SizeOf(typeof(Program.STARTUPINFOEX)); si.lpAttributeList = pAttrList;',
      '        var cmd = new StringBuilder("C:\\\\Windows\\\\System32\\\\cmd.exe /c echo NEVER_RESUME");',
      '        procCreated = CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | Program.CREATE_UNICODE_ENVIRONMENT, pEnv, "C:\\\\Windows\\\\System32", ref si, out badPi);',
      '        if (!procCreated) return 34;',
      '        string rejectReason;',
      '        bool ok = Program.VerifyAppContainerToken(badPi.hProcess, realSid, out rejectReason);',
      '        if (ok || string.IsNullOrEmpty(rejectReason) || !rejectReason.Contains("unexpected capabilities")) return 35;',
      '        Console.WriteLine("UNEXPECTED_CAP_REJECTED=True");',
      '        return 0;',
      '      } finally {',
      '        if (procCreated) {',
      '          TerminateProcess(badPi.hProcess, 106); WaitForSingleObject(badPi.hProcess, 2000);',
      '          CloseHandle(badPi.hThread); CloseHandle(badPi.hProcess);',
      '        }',
      '        if (attrInit) DeleteProcThreadAttributeList(pAttrList);',
      '        if (pAttrList != IntPtr.Zero) Marshal.FreeHGlobal(pAttrList);',
      '        if (pEnv != IntPtr.Zero) Marshal.FreeHGlobal(pEnv);',
      '        if (pSc != IntPtr.Zero) Marshal.FreeHGlobal(pSc);',
      '        if (pCapArray != IntPtr.Zero) Marshal.FreeHGlobal(pCapArray);',
      '        FreeSidList(grpSids, grpCnt); FreeSidList(capSids, capCnt);',
      '      }',
      '    }',
      '    static int RunOneAcGateCycle(IntPtr hJob, IntPtr realSid, Program.BuildEnvironmentBytesDelegate acEnvFn, out List<IntPtr> recordedAttrs, out List<string> gateOrder, out string acOut) {',
      '      var localAttrs = new List<IntPtr>();',
      '      var localOrder = new List<string>();',
      '      recordedAttrs = localAttrs; gateOrder = localOrder; acOut = "";',
      '      IntPtr ir, or, ow, er, ew; Program.PROCESS_INFORMATION pi;',
      '      MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '      Program.UpdateAttrDelegate trackUpdate = delegate(IntPtr list, uint fl, IntPtr attr, IntPtr val, IntPtr cb, out int err) {',
      '        localAttrs.Add(attr);',
      '        return Program.Win32UpdateAttr(list, fl, attr, val, cb, out err);',
      '      };',
      '      var echoCmd = new StringBuilder("C:\\\\Windows\\\\System32\\\\cmd.exe /c echo AC_GATE_OK");',
      '      int rSpawn = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, echoCmd, "C:\\\\Windows\\\\System32", Program.Win32InitAttrList, trackUpdate, Program.Win32DeleteAttrList, out pi, 0, acEnvFn, null, realSid);',
      '      if (rSpawn != 0 || ir != IntPtr.Zero || ow != IntPtr.Zero || ew != IntPtr.Zero) return 42;',
      '      if (localAttrs.Count != 2 || localAttrs[0] != Program.PROC_THREAD_ATTRIBUTE_HANDLE_LIST || localAttrs[1] != Program.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES || localAttrs.IndexOf((IntPtr)0x0002000F) >= 0) return 43;',
      '      IntPtr wrongSid = IntPtr.Zero;',
      '      if (Program.Win32DeriveAppContainerSid("SentinelAudit.Test.OtherProfile.v1", out wrongSid) != 0 || wrongSid == IntPtr.Zero) return 44;',
      '      try {',
      '        string wrongReason;',
      '        if (Program.VerifyAppContainerToken(pi.hProcess, wrongSid, out wrongReason)) return 45;',
      '      } finally { Program.Win32FreeSid(wrongSid); }',
      '      Program.AssignJobDelegate ordAssign = delegate(IntPtr j, IntPtr p, out int err) { localOrder.Add("ASSIGN"); return Program.Win32AssignJob(j, p, out err); };',
      '      Program.VerifyTokenDelegate ordVerify = delegate(IntPtr p, out string vr) { localOrder.Add("VERIFY"); return Program.VerifyAppContainerToken(p, realSid, out vr); };',
      '      Program.ResumeDelegate ordResume = delegate(IntPtr th) { localOrder.Add("RESUME"); return Win32ResumeThread(th); };',
      '      int rGate = Program.GateSuspendedProcess(hJob, pi, ordAssign, ordVerify, ordResume);',
      '      if (rGate != 0 || localOrder.Count != 3 || localOrder[0] != "ASSIGN" || localOrder[1] != "VERIFY" || localOrder[2] != "RESUME") return 46;',
      '      using (var srOut = new StreamReader(new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(or, true), FileAccess.Read), Encoding.UTF8)) { acOut = srOut.ReadToEnd(); }',
      '      WaitForSingleObject(pi.hProcess, 10000); uint acExit; GetExitCodeProcess(pi.hProcess, out acExit);',
      '      CleanupIfOpen(ref er); CleanupIfOpen(ref pi.hThread); CleanupIfOpen(ref pi.hProcess);',
      '      if (acExit != 0 || !acOut.Contains("AC_GATE_OK")) return 47;',
      '      return 0;',
      '    }',
      '    [MethodImpl(MethodImplOptions.NoInlining)]',
      '    static int RunLiveAppContainerChecks(IntPtr realSid) {',
      '      IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null); SetHandleInformation(hJob, HANDLE_FLAG_INHERIT, 0);',
      '      Program.BuildEnvironmentBytesDelegate acEnvFn = delegate(out int envE, out string envD) { return Program.Win32BuildAppContainerEnvironmentBytes(realSid, out envE, out envD); };',
      '      try {',
      '        // Warmup full AppContainer launch + FileStream + DeriveSid + unexpected-cap rejection before handle baseline',
      '        List<IntPtr> wAttrs; List<string> wOrder; string wOut;',
      '        int wRc = RunOneAcGateCycle(hJob, realSid, acEnvFn, out wAttrs, out wOrder, out wOut);',
      '        if (wRc != 0) return wRc;',
      '        int capRc = TestUnexpectedCapabilityRejected(realSid);',
      '        if (capRc != 0) return capRc;',
      '        uint beforeHandles; GetProcessHandleCount(GetCurrentProcess(), out beforeHandles);',
      '        // 7, 8, 9, 11: Run two full verified cycles after baseline to prove zero per-cycle handle leak',
      '        List<IntPtr> recordedAttrs = null; List<string> gateOrder = null; string acOut = "";',
      '        for (int iter = 0; iter < 2; iter++) {',
      '          int cRc = RunOneAcGateCycle(hJob, realSid, acEnvFn, out recordedAttrs, out gateOrder, out acOut);',
      '          if (cRc != 0) return cRc;',
      '        }',
      '        IntPtr ir, or, ow, er, ew; Program.PROCESS_INFORMATION pi;',
      '        // 12a: GateSuspendedProcess fail on Job assignment terminates suspended process and skips verify/resume',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        var failCmd1 = new StringBuilder("C:\\\\Windows\\\\System32\\\\cmd.exe /c echo NOPE1");',
      '        if (Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, failCmd1, "C:\\\\Windows\\\\System32", Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, acEnvFn, null, realSid) != 0) return 48;',
      '        bool vCalled1 = false; bool resCalled1 = false;',
      '        Program.AssignJobDelegate failAssign = delegate(IntPtr j, IntPtr p, out int err) { err = 5; return false; };',
      '        Program.VerifyTokenDelegate trackV1 = delegate(IntPtr p, out string vr) { vCalled1 = true; vr = null; return true; };',
      '        Program.ResumeDelegate trackR1 = delegate(IntPtr th) { resCalled1 = true; return 0; };',
      '        int gFail1 = Program.GateSuspendedProcess(hJob, pi, failAssign, trackV1, trackR1);',
      '        uint fExit1 = 0; GetExitCodeProcess(pi.hProcess, out fExit1);',
      '        CleanupIfOpen(ref or); CleanupIfOpen(ref er); CleanupIfOpen(ref pi.hThread); CleanupIfOpen(ref pi.hProcess);',
      '        if (gFail1 != 106 || vCalled1 || resCalled1 || fExit1 != 106) return 49;',
      '        // 12b: GateSuspendedProcess fail on Token verification terminates suspended process and never resumes',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        var failCmd2 = new StringBuilder("C:\\\\Windows\\\\System32\\\\cmd.exe /c echo NOPE2");',
      '        if (Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, failCmd2, "C:\\\\Windows\\\\System32", Program.Win32InitAttrList, Program.Win32UpdateAttr, Program.Win32DeleteAttrList, out pi, 0, acEnvFn, null, realSid) != 0) return 50;',
      '        bool resCalled2 = false;',
      '        Program.VerifyTokenDelegate failVerify = delegate(IntPtr p, out string vr) { vr = "forced_token_failure"; return false; };',
      '        Program.ResumeDelegate trackR2 = delegate(IntPtr th) { resCalled2 = true; return 0; };',
      '        int gFail2 = Program.GateSuspendedProcess(hJob, pi, Program.Win32AssignJob, failVerify, trackR2);',
      '        uint fExit2 = 0; GetExitCodeProcess(pi.hProcess, out fExit2);',
      '        CleanupIfOpen(ref or); CleanupIfOpen(ref er); CleanupIfOpen(ref pi.hThread); CleanupIfOpen(ref pi.hProcess);',
      '        if (gFail2 != 106 || resCalled2 || fExit2 != 106) return 51;',
      '        // 12c: Fail on UpdateProcThreadAttribute(SECURITY_CAPABILITIES) -> 106 + stdio handles closed',
      '        MakeTestStdio(out ir, out or, out ow, out er, out ew);',
      '        Program.UpdateAttrDelegate failSecAttr = delegate(IntPtr list, uint fl, IntPtr attr, IntPtr val, IntPtr cb, out int err) {',
      '          if (attr == Program.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES) { err = 87; return false; }',
      '          return Program.Win32UpdateAttr(list, fl, attr, val, cb, out err);',
      '        };',
      '        int rSecFail = Program.SpawnSuspendedWithExplicitHandleList(hJob, ref ir, ref or, ref ow, ref er, ref ew, failCmd2, "C:\\\\Windows\\\\System32", Program.Win32InitAttrList, failSecAttr, Program.Win32DeleteAttrList, out pi, 0, acEnvFn, null, realSid);',
      '        if (rSecFail != 106 || ir != IntPtr.Zero || or != IntPtr.Zero || ow != IntPtr.Zero || er != IntPtr.Zero || ew != IntPtr.Zero) return 52;',
      '        uint afterHandles; GetProcessHandleCount(GetCurrentProcess(), out afterHandles);',
      '        Console.WriteLine(string.Format("AC_LIVE_OK|ATTRS={0}|ORDER={1}|GFAIL={2},{3}|SECFAIL={4}|HANDLES={5}->{6}|OUT={7}", recordedAttrs.Count, string.Join(",", gateOrder.ToArray()), gFail1, gFail2, rSecFail, beforeHandles, afterHandles, acOut.Trim()));',
      '        return (afterHandles == beforeHandles) ? 0 : 53;',
      '      } finally { CloseHandle(hJob); }',
      '    }',
      '    [DllImport("kernel32.dll", EntryPoint = "ResumeThread", SetLastError = true)] static extern uint Win32ResumeThread(IntPtr hThread);',
      '    static int Main(string[] args) {',
      '      if (args.Length < 1) return 1;',
      '      string pinnedLauncher = args[0];',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(pinnedLauncher);',
      '        return null;',
      '      };',
      '      return RunAll();',
      '    }',
      '    [MethodImpl(MethodImplOptions.NoInlining)]',
      '    static int RunAll() {',
      '      IntPtr realSid = IntPtr.Zero;',
      '      try {',
      '        int idRc = RunIdentityAndAttributeChecks(out realSid);',
      '        if (idRc != 0) return idRc;',
      '        return RunLiveAppContainerChecks(realSid);',
      '      } finally { Program.Win32FreeSid(realSid); }',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(csPath, acHelperLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${exePath}`, csPath], { stdio: 'pipe' });

      let out = '';
      try {
        out = execFileSync(exePath, [launcherExe], { encoding: 'utf8' });
      } catch (execErr: unknown) {
        const e = execErr as { status?: number; stdout?: string; stderr?: string };
        throw new Error(`f313-ac-helper failed (status=${e.status})\nSTDOUT:\n${e.stdout || ''}\nSTDERR:\n${e.stderr || ''}`);
      }
      console.info('[F.3.13 Part E AppContainer]', out.trim());
      expect(out).toContain('AC_IDENTITY_OK=True|');
      expect(out).toContain('ZERO_CAPS=True|HOST_REJECTED=True');
      expect(out).toContain('UNEXPECTED_CAP_REJECTED=True');
      expect(out).toContain('AC_LIVE_OK|ATTRS=2|ORDER=ASSIGN,VERIFY,RESUME|GFAIL=106,106|SECFAIL=106|');
      expect(out).toContain('OUT=AC_GATE_OK');

      // CLI checks: LPAC mode must be rejected (101); regular_appcontainer runs cmd.exe /c echo AC_HELLO cleanly (0)
      const { spawnSync } = require('node:child_process');
      const testLauncherExe = ensureTestIsolationLauncher();
      const lpacRejected = spawnSync(
        testLauncherExe,
        ['--cwd', 'C:\\Windows\\System32', '--memory-mb', '512', '--cpu-percent', '50', '--timeout-ms', '5000', '--isolation-mode', 'lpac', '--', 'C:\\Windows\\System32\\cmd.exe', '/c', 'echo', 'NO'],
        { encoding: 'utf8' }
      );
      expect(lpacRejected.status).toBe(101);
      expect(lpacRejected.stderr).toMatch(/LPAC is not supported/i);

      const cliAcOk = spawnSync(
        testLauncherExe,
        ['--cwd', 'C:\\Windows\\System32', '--memory-mb', '512', '--cpu-percent', '50', '--timeout-ms', '10000', '--isolation-mode', 'regular_appcontainer', '--', 'C:\\Windows\\System32\\cmd.exe', '/c', 'echo', 'AC_HELLO'],
        { encoding: 'utf8' }
      );
      expect(cliAcOk.status).toBe(0);
      expect(cliAcOk.stdout).toContain('AC_HELLO');
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
    }
  });

  it('33. Part F — Runtime qualification of pinned Gitleaks 8.21.2 under regular_appcontainer: startup, Job/timeout enforcement, and exact missing NTFS DACL boundary', () => {
    const launcherExe = ensureTestIsolationLauncher();
    const gitleaksExe = path.resolve(process.cwd(), '..', '..', 'tools', 'bin', 'gitleaks.exe');
    expect(fs.existsSync(gitleaksExe)).toBe(true);
    expect(computeFileSha256(gitleaksExe)).toBe(TRUSTED_HASHES.GITLEAKS_EXE);

    const { spawnSync } = require('node:child_process');

    // 1. Pinned Gitleaks 8.21.2 starts cleanly under regular_appcontainer with zero capabilities
    const verRun = spawnSync(
      launcherExe,
      ['--cwd', 'C:\\Windows\\System32', '--memory-mb', '512', '--cpu-percent', '50', '--timeout-ms', '10000', '--isolation-mode', 'regular_appcontainer', '--', gitleaksExe, 'version'],
      { encoding: 'utf8' }
    );
    expect(verRun.status).toBe(0);
    expect(`${verRun.stdout}\n${verRun.stderr}`).toContain('8.21.2');

    // 2. Existing filesystem ACL qualification stop condition: without Stage F-2B DACLs, Gitleaks dir scan fails closed with Access is denied on tools\config\gitleaks.toml
    const runId = crypto.randomUUID();
    const fixtureDir = path.resolve(config.uploads.workspacesDir, `f313-gl-${runId}`);
    const reportPath = path.resolve(fixtureDir, 'gitleaks-report.json');
    fs.mkdirSync(fixtureDir, { recursive: true });
    fs.writeFileSync(path.join(fixtureDir, 'synthetic-secret.ts'), 'export const k = "AKIA7Q2M9X4R8K5W3P6Z";\n', 'utf8');
    fs.writeFileSync(path.join(fixtureDir, 'benign.ts'), 'export const clean = 1;\n', 'utf8');
    try {
      const scanRun = spawnSync(
        launcherExe,
        [
          '--cwd',
          fixtureDir,
          '--memory-mb',
          '512',
          '--cpu-percent',
          '50',
          '--timeout-ms',
          '10000',
          '--isolation-mode',
          'regular_appcontainer',
          '--',
          gitleaksExe,
          ...buildGitleaksScanArgs(fixtureDir, reportPath),
        ],
        { encoding: 'utf8' }
      );
      expect(scanRun.status).toBe(1);
      expect(`${scanRun.stdout}\n${scanRun.stderr}`).toMatch(/gitleaks\.toml.*Access is denied/i);
      expect(fs.existsSync(reportPath)).toBe(false);
    } finally {
      try { fs.rmSync(fixtureDir, { recursive: true, force: true }); } catch { }
    }

    // 3. Job Object timeout enforcement (107) works under regular_appcontainer
    const timeoutRun = spawnSync(
      launcherExe,
      [
        '--cwd',
        'C:\\Windows\\System32',
        '--memory-mb',
        '512',
        '--cpu-percent',
        '50',
        '--timeout-ms',
        '1200',
        '--isolation-mode',
        'regular_appcontainer',
        '--',
        'C:\\Windows\\System32\\cmd.exe',
        '/c',
        'for /L %i in (1,1,50000000) do @rem',
      ],
      { encoding: 'utf8' }
    );
    expect(timeoutRun.status).toBe(107);
    expect(timeoutRun.stderr).toMatch(/Terminate.*confirmed.*ActiveProcesses=0|Terminating Job Object/i);
  });

  it('34. Part E — 14 positive and negative Windows AccessCheck and live AppContainer protected-DACL permission tests', () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const launcherExe = ensureIsolationLauncher();
    const gitleaksExe = path.resolve(process.cwd(), '..', '..', 'tools', 'bin', 'gitleaks.exe');
    const gitleaksToml = path.resolve(process.cwd(), '..', '..', 'tools', 'config', 'gitleaks.toml');
    const gitleaksIgnore = path.resolve(process.cwd(), '..', '..', 'tools', 'config', '.gitleaksignore');
    expect(fs.existsSync(gitleaksExe)).toBe(true);
    expect(fs.existsSync(gitleaksToml)).toBe(true);
    expect(fs.existsSync(gitleaksIgnore)).toBe(true);

    const hex = crypto.randomBytes(6).toString('hex');
    const profA = `SentinelAudit.F314.RunA.${hex}`;
    const profB = `SentinelAudit.F314.RunB.${hex}`;
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f314-dacl-'));
    const workBase = path.resolve(config.uploads.workspacesDir, `f314-e-${hex}`);
    fs.mkdirSync(workBase, { recursive: true });

    const helperCs = path.join(tempDir, 'f314-dacl-helper.cs');
    const helperExe = path.join(tempDir, 'f314-dacl-helper.exe');

    const helperLines = [
      'using System;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.InteropServices;',
      'using System.Security.AccessControl;',
      'using System.Security.Principal;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace DaclStageTest {',
      '  class Helper {',
      '    const uint STARTF_USESTDHANDLES = 0x00000100;',
      '    const uint CREATE_SUSPENDED = 0x00000004;',
      '    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;',
      '    const uint CREATE_NO_WINDOW = 0x08000000;',
      '    const uint HANDLE_FLAG_INHERIT = 0x00000001;',
      '    const uint FILE_READ_DATA = 0x00000001;',
      '    const uint FILE_WRITE_DATA = 0x00000002;',
      '    const uint FILE_ADD_SUBDIR = 0x00000004;',
      '    const uint FILE_EXECUTE = 0x00000020;',
      '    const uint DELETE_RIGHT = 0x00010000;',
      '    [StructLayout(LayoutKind.Sequential)] struct GENERIC_MAPPING { public uint GenericRead; public uint GenericWrite; public uint GenericExecute; public uint GenericAll; }',
      '    [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }',
      '    [DllImport("advapi32.dll", EntryPoint = "GetNamedSecurityInfoW", CharSet = CharSet.Unicode)]',
      '    static extern uint GetNamedSecurityInfoW(string name, int objType, uint secInfo, out IntPtr pOwner, out IntPtr pGroup, out IntPtr pDacl, out IntPtr pSacl, out IntPtr pSd);',
      '    [DllImport("advapi32.dll", SetLastError = true)]',
      '    static extern bool AccessCheck(IntPtr pSd, IntPtr clientTok, uint desiredAccess, ref GENERIC_MAPPING gm, IntPtr privSet, ref uint privLen, out uint granted, out bool status);',
      '    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr hProc, uint acc, out IntPtr hTok);',
      '    [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr hExisting, uint acc, IntPtr sa, int impLevel, int tokType, out IntPtr hNew);',
      '    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr h);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint code);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);',
      '    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateHardLinkW(string dst, string src, IntPtr res);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr val, IntPtr cb, IntPtr prev, IntPtr ret);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern void DeleteProcThreadAttributeList(IntPtr list);',
      '    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inh, uint flags, IntPtr env, string cwd, ref Program.STARTUPINFOEX si, out Program.PROCESS_INFORMATION pi);',
      '    static IntPtr SpawnAcImpersonationToken(IntPtr acSid) {',
      '      int envE; string envD; byte[] envBytes = Program.Win32BuildAppContainerEnvironmentBytes(acSid, out envE, out envD);',
      '      if (envBytes == null) throw new InvalidOperationException("Env failed: " + envD);',
      '      IntPtr pEnv = Marshal.AllocHGlobal(envBytes.Length); Marshal.Copy(envBytes, 0, pEnv, envBytes.Length);',
      '      IntPtr pSc = Program.AllocZeroCapabilitySecurityCapabilities(acSid);',
      '      IntPtr attrSz = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSz);',
      '      IntPtr pAttr = Marshal.AllocHGlobal(attrSz); bool attrInit = false;',
      '      Program.PROCESS_INFORMATION pi = new Program.PROCESS_INFORMATION(); bool created = false;',
      '      try {',
      '        if (!InitializeProcThreadAttributeList(pAttr, 1, 0, ref attrSz)) throw new InvalidOperationException("InitAttr failed");',
      '        attrInit = true;',
      '        if (!UpdateProcThreadAttribute(pAttr, 0, Program.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, pSc, (IntPtr)Marshal.SizeOf(typeof(Program.SECURITY_CAPABILITIES)), IntPtr.Zero, IntPtr.Zero)) throw new InvalidOperationException("UpdateAttr failed");',
      '        var si = new Program.STARTUPINFOEX(); si.StartupInfo.cb = Marshal.SizeOf(typeof(Program.STARTUPINFOEX)); si.lpAttributeList = pAttr;',
      '        var cmd = new StringBuilder("C:\\\\Windows\\\\System32\\\\cmd.exe /c exit 0");',
      '        created = CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | Program.CREATE_UNICODE_ENVIRONMENT, pEnv, "C:\\\\Windows\\\\System32", ref si, out pi);',
      '        if (!created) throw new InvalidOperationException("CreateProcessW failed: " + Marshal.GetLastWin32Error());',
      '        IntPtr hTok; if (!OpenProcessToken(pi.hProcess, 0x000A, out hTok)) throw new InvalidOperationException("OpenProcessToken failed");',
      '        try {',
      '          IntPtr hImp; if (!DuplicateTokenEx(hTok, 0x000E, IntPtr.Zero, 2, 2, out hImp)) throw new InvalidOperationException("DuplicateTokenEx failed");',
      '          return hImp;',
      '        } finally { CloseHandle(hTok); }',
      '      } finally {',
      '        if (created) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 2000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }',
      '        if (attrInit) DeleteProcThreadAttributeList(pAttr);',
      '        Marshal.FreeHGlobal(pAttr); Marshal.FreeHGlobal(pSc); Marshal.FreeHGlobal(pEnv);',
      '      }',
      '    }',
      '    static bool KernelAccessCheck(string path, IntPtr impTok, uint desiredMask, out int err) {',
      '      err = 0; IntPtr pOwner, pGroup, pDacl, pSacl, pSd;',
      '      uint rc = GetNamedSecurityInfoW(path, 1, 7, out pOwner, out pGroup, out pDacl, out pSacl, out pSd);',
      '      if (rc != 0 || pSd == IntPtr.Zero) throw new InvalidOperationException("GetNamedSecurityInfoW failed: " + rc + " for " + path);',
      '      uint privLen = 256; IntPtr pPriv = Marshal.AllocHGlobal((int)privLen);',
      '      try {',
      '        var gm = new GENERIC_MAPPING { GenericRead = 0x00120089, GenericWrite = 0x00120116, GenericExecute = 0x001200A0, GenericAll = 0x001F01FF };',
      '        uint granted; bool allowed;',
      '        if (!AccessCheck(pSd, impTok, desiredMask, ref gm, pPriv, ref privLen, out granted, out allowed)) throw new InvalidOperationException("AccessCheck call failed: " + Marshal.GetLastWin32Error());',
      '        err = allowed ? 0 : Marshal.GetLastWin32Error();',
      '        return allowed;',
      '      } finally { Marshal.FreeHGlobal(pPriv); LocalFree(pSd); }',
      '    }',
      '    static void AssertCheck(string tag, bool actual, bool expected) {',
      '      if (actual != expected) throw new InvalidOperationException("Check failed [" + tag + "]: actual=" + actual + ", expected=" + expected);',
      '      Console.WriteLine("AC_CHK:" + tag + "=" + (actual ? "ALLOWED" : "DENIED"));',
      '    }',
      '    static void RunLiveLauncherProbe(string launcherExe, string cwd, string profName, string label, string targetArgs) {',
      '      var psi = new ProcessStartInfo();',
      '      psi.FileName = launcherExe;',
      '      psi.UseShellExecute = false;',
      '      psi.RedirectStandardOutput = true;',
      '      psi.RedirectStandardError = true;',
      '      psi.Arguments = string.Format("--cwd \\"{0}\\" --memory-mb 512 --cpu-percent 50 --timeout-ms 10000 --isolation-mode regular_appcontainer --ac-profile {1} -- {2}", cwd, profName, targetArgs);',
      '      using (var p = Process.Start(psi)) {',
      '        string po = p.StandardOutput.ReadToEnd(); string pe = p.StandardError.ReadToEnd(); p.WaitForExit();',
      '        Console.WriteLine("LIVE:" + label + "|RC=" + p.ExitCode + "|OUT=" + po.Replace("\\r", "").Replace("\\n", " ").Trim() + "|ERR=" + pe.Replace("\\r", "").Replace("\\n", " ").Trim());',
      '      }',
      '    }',
      '    static void RunLiveCmdProbe(string launcherExe, string cwd, string profName, string label, string cmdExpr) {',
      '      RunLiveLauncherProbe(launcherExe, cwd, profName, label, string.Format("C:\\\\Windows\\\\System32\\\\cmd.exe /c \\"{0}\\"", cmdExpr));',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length < 7) return 1;',
      '      string launcherExe = args[0], profA = args[1], profB = args[2], workBase = args[3], gExe = args[4], gToml = args[5], gIgn = args[6];',
      '      string testLauncherExe = args.Length >= 8 ? args[7] : launcherExe;',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(launcherExe);',
      '        return null;',
      '      };',
      '      return RunTests(testLauncherExe, profA, profB, workBase, gExe, gToml, gIgn);',
      '    }',
      '    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]',
      '    static int RunTests(string launcherExe, string profA, string profB, string workBase, string gExe, string gToml, string gIgn) {',
      '      IntPtr sidA = IntPtr.Zero, sidB = IntPtr.Zero, tokA = IntPtr.Zero, tokB = IntPtr.Zero;',
      '      try {',
      '        bool crA, crB; string reason;',
      '        if (!Program.AcquireAppContainerIdentity(profA, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sidA, out crA, out reason)) throw new InvalidOperationException("AcqA: " + reason);',
      '        if (!Program.AcquireAppContainerIdentity(profB, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sidB, out crB, out reason)) throw new InvalidOperationException("AcqB: " + reason);',
      '        string rootA = Path.Combine(workBase, "auditA"); string toolsA = Path.Combine(rootA, "tools");',
      '        string srcA = Path.Combine(rootA, "source"); string subSrcA = Path.Combine(srcA, "sub");',
      '        string scrRootA = Path.Combine(rootA, "scratch"); string scrRunA = Path.Combine(scrRootA, "runA");',
      '        string rootB = Path.Combine(workBase, "auditB"); string srcB = Path.Combine(rootB, "source");',
      '        string scrRootB = Path.Combine(rootB, "scratch"); string scrRunB = Path.Combine(scrRootB, "runB");',
      '        if (!Program.CreateProtectedDirectoryWithDacl(rootA, sidA, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(toolsA, sidA, Program.AC_MASK_SOURCE_DIR, 0, false, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrRootA, sidA, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrRunA, sidA, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, false, out reason)) throw new InvalidOperationException(reason);',
      '        Directory.CreateDirectory(subSrcA);',
      '        string srcFileA = Path.Combine(srcA, "app.ts"); File.WriteAllText(srcFileA, "export const a = 1;\\n", new UTF8Encoding(false));',
      '        string subFileA = Path.Combine(subSrcA, "nested.ts"); File.WriteAllText(subFileA, "export const b = 2;\\n", new UTF8Encoding(false));',
      '        if (!Program.ApplyProtectedDaclToSourceTree(srcA, sidA, out reason)) throw new InvalidOperationException("SrcTreeA: " + reason);',
      '        string stExe = Path.Combine(toolsA, "gitleaks.exe");',
      '        string stToml = Path.Combine(toolsA, "gitleaks.toml");',
      '        string stIgn = Path.Combine(toolsA, ".gitleaksignore");',
      '        if (!Program.StageProtectedScannerResource(gExe, stExe, sidA, Program.AC_MASK_TOOL_EXE, out reason)) throw new InvalidOperationException("StExe: " + reason);',
      '        if (!Program.StageProtectedScannerResource(gToml, stToml, sidA, Program.AC_MASK_TOOL_CONFIG, out reason)) throw new InvalidOperationException("StToml: " + reason);',
      '        if (!Program.StageProtectedScannerResource(gIgn, stIgn, sidA, Program.AC_MASK_TOOL_CONFIG, out reason)) throw new InvalidOperationException("StIgn: " + reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(rootB, sidB, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrRootB, sidB, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrRunB, sidB, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, false, out reason)) throw new InvalidOperationException(reason);',
      '        Directory.CreateDirectory(srcB); string srcFileB = Path.Combine(srcB, "other.ts"); File.WriteAllText(srcFileB, "export const other = 1;\\n", new UTF8Encoding(false));',
      '        if (!Program.ApplyProtectedDaclToSourceTree(srcB, sidB, out reason)) throw new InvalidOperationException("SrcTreeB: " + reason);',
      '        string scrReportA = Path.Combine(scrRunA, "report-seeded.json"); File.WriteAllText(scrReportA, "[]", new UTF8Encoding(false));',
      '        tokA = SpawnAcImpersonationToken(sidA);',
      '        tokB = SpawnAcImpersonationToken(sidB);',
      '        int e;',
      '        // 1..14 Kernel AccessCheck suite',
      '        AssertCheck("01_READ_EXE", KernelAccessCheck(stExe, tokA, FILE_READ_DATA | FILE_EXECUTE, out e), true);',
      '        AssertCheck("02_READ_TOML", KernelAccessCheck(stToml, tokA, FILE_READ_DATA, out e), true);',
      '        AssertCheck("03_READ_IGNORE", KernelAccessCheck(stIgn, tokA, FILE_READ_DATA, out e), true);',
      '        AssertCheck("04A_READ_SRC", KernelAccessCheck(srcFileA, tokA, FILE_READ_DATA, out e), true);',
      '        AssertCheck("04B_READ_SUBSRC", KernelAccessCheck(subFileA, tokA, FILE_READ_DATA, out e), true);',
      '        AssertCheck("04C_EXEC_SRC", KernelAccessCheck(srcFileA, tokA, FILE_EXECUTE, out e), false);',
      '        AssertCheck("05_WRITE_SRC", KernelAccessCheck(srcFileA, tokA, FILE_WRITE_DATA, out e), false);',
      '        AssertCheck("06_WRITE_TOML", KernelAccessCheck(stToml, tokA, FILE_WRITE_DATA, out e), false);',
      '        AssertCheck("07_WRITE_IGNORE", KernelAccessCheck(stIgn, tokA, FILE_WRITE_DATA, out e), false);',
      '        AssertCheck("08_WRITE_EXE", KernelAccessCheck(stExe, tokA, FILE_WRITE_DATA, out e), false);',
      '        AssertCheck("09_CREATE_ROOTA", KernelAccessCheck(rootA, tokA, FILE_WRITE_DATA, out e), false);',
      '        AssertCheck("10_READ_AUDITB", KernelAccessCheck(srcFileB, tokA, FILE_READ_DATA, out e), false);',
      '        AssertCheck("11_WRITE_SCRATCHB", KernelAccessCheck(scrRunB, tokA, FILE_WRITE_DATA, out e), false);',
      '        AssertCheck("12A_CREATE_SCRATCHA", KernelAccessCheck(scrRunA, tokA, FILE_WRITE_DATA, out e), true);',
      '        AssertCheck("12B_EXEC_SCRATCHA", KernelAccessCheck(scrReportA, tokA, FILE_EXECUTE, out e), false);',
      '        AssertCheck("12C_SUBDIR_SCRATCHA", KernelAccessCheck(scrRunA, tokA, FILE_ADD_SUBDIR, out e), false);',
      '        AssertCheck("13_CROSS_TOKEN_B_ON_A", KernelAccessCheck(srcFileA, tokB, FILE_READ_DATA, out e), false);',
      '        AssertCheck("13B_CROSS_TOKEN_B_ON_EXE_A", KernelAccessCheck(stExe, tokB, FILE_READ_DATA, out e), false);',
      '        // VerifyProtectedDacl confirms zero Everyone/Users/AuthenticatedUsers/S-1-15-2-1/S-1-15-2-2 and SYSTEM+Admins FullControl (13, 14)',
      '        foreach (string f in new[] { stExe }) { if (!Program.VerifyProtectedDacl(f, false, sidA, 0, Program.AC_MASK_TOOL_EXE, true, out reason)) throw new InvalidOperationException(reason); }',
      '        foreach (string f in new[] { stToml, stIgn, srcFileA, subFileA }) { if (!Program.VerifyProtectedDacl(f, false, sidA, 0, Program.AC_MASK_TOOL_CONFIG, true, out reason)) throw new InvalidOperationException(reason); }',
      '        if (!Program.VerifyProtectedDacl(scrRunA, true, sidA, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, true, out reason)) throw new InvalidOperationException(reason);',
      '        Console.WriteLine("AC_CHK:14_SYS_ADMIN_NO_BROAD=VERIFIED");',
      '        // Live in-AppContainer cmd.exe runtime probes inside RunA',
      '        string probeNewScr = Path.Combine(scrRunA, "probe-written.json");',
      '        string probeRootAttempt = Path.Combine(rootA, "escape.txt");',
      '        RunLiveLauncherProbe(launcherExe, srcA, profA, "R_EXE", "\\"" + stExe + "\\" version");',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "CHILD_SPAWN_BLOCKED", "C:\\\\Windows\\\\System32\\\\findstr.exe /?");',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "R_TOML", "type " + stToml + " >nul");',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "R_IGN", "type " + stIgn + " >nul");',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "R_SRCA", "type " + srcFileA + " >nul");',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "W_SRCA", "echo x>>" + srcFileA);',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "W_TOML", "echo x>>" + stToml);',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "W_IGN", "echo x>>" + stIgn);',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "W_EXE", "echo x>>" + stExe);',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "C_ROOTA", "echo x>" + probeRootAttempt);',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "R_SRCB", "type " + srcFileB + " >nul");',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "C_SCRB", "echo x>" + Path.Combine(scrRunB, "b-escape.json"));',
      '        RunLiveCmdProbe(launcherExe, srcA, profA, "C_SCRA", "echo OK_SCRATCH>" + probeNewScr);',
      '        // ValidateReportFileHandlePostExit positive & negative security checks',
      '        byte[] rBytes;',
      '        if (!Program.ValidateReportFileHandlePostExit(probeNewScr, scrRunA, sidA, 1048576, out rBytes, out reason)) throw new InvalidOperationException("ValidReportFailed: " + reason);',
      '        if (Encoding.UTF8.GetString(rBytes).Trim() != "OK_SCRATCH") throw new InvalidOperationException("Unexpected report bytes");',
      '        // Reject outside-scratch file',
      '        byte[] badBytes;',
      '        if (Program.ValidateReportFileHandlePostExit(srcFileA, scrRunA, sidA, 1048576, out badBytes, out reason)) throw new InvalidOperationException("Failed to reject outside file");',
      '        // Reject device NUL',
      '        if (Program.ValidateReportFileHandlePostExit("\\\\\\\\.\\\\NUL", scrRunA, sidA, 1048576, out badBytes, out reason)) throw new InvalidOperationException("Failed to reject NUL device");',
      '        // Reject hardlink pointing to external file (nNumberOfLinks == 2)',
      '        string hlTarget = Path.Combine(scrRunA, "hardlink-escape.json");',
      '        if (CreateHardLinkW(hlTarget, srcFileA, IntPtr.Zero)) {',
      '          if (Program.ValidateReportFileHandlePostExit(hlTarget, scrRunA, sidA, 1048576, out badBytes, out reason)) throw new InvalidOperationException("Failed to reject hardlink");',
      '          Console.WriteLine("POSTEXIT_HARDLINK_REJECTED=True");',
      '        }',
      '        // Reject junction directory reparse point',
      '        string juncDir = Path.Combine(workBase, "scratchJunc");',
      '        var jPsi = new ProcessStartInfo("C:\\\\Windows\\\\System32\\\\cmd.exe", string.Format("/c mklink /J \\"{0}\\" \\"{1}\\"", juncDir, scrRunA));',
      '        jPsi.UseShellExecute = false; jPsi.RedirectStandardOutput = true; jPsi.RedirectStandardError = true;',
      '        using (var jp = Process.Start(jPsi)) { jp.WaitForExit(); }',
      '        if (Directory.Exists(juncDir)) {',
      '          if (Program.ValidateReportFileHandlePostExit(Path.Combine(juncDir, "probe-written.json"), juncDir, sidA, 1048576, out badBytes, out reason)) throw new InvalidOperationException("Failed to reject junction scratch dir");',
      '          Console.WriteLine("POSTEXIT_REPARSE_REJECTED=True");',
      '        }',
      '        Console.WriteLine("PART_E_ALL_14_PASSED=True");',
      '        return 0;',
      '      } finally {',
      '        if (tokA != IntPtr.Zero) CloseHandle(tokA);',
      '        if (tokB != IntPtr.Zero) CloseHandle(tokB);',
      '        Program.Win32FreeSid(sidA); Program.Win32FreeSid(sidB);',
      '        int d1, d2;',
      '        Program.DeleteAppContainerProfileByName(profA, out d1);',
      '        Program.DeleteAppContainerProfileByName(profB, out d2);',
      '      }',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(helperCs, helperLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${helperExe}`, helperCs], { stdio: 'pipe' });

      let out = '';
      try {
        out = execFileSync(
          helperExe,
          [launcherExe, profA, profB, workBase, gitleaksExe, gitleaksToml, gitleaksIgnore, ensureTestIsolationLauncher()],
          { encoding: 'utf8' }
        );
      } catch (execErr: unknown) {
        const e = execErr as { status?: number; stdout?: string; stderr?: string };
        throw new Error(`f314-dacl-helper failed (status=${e.status})\nSTDOUT:\n${e.stdout || ''}\nSTDERR:\n${e.stderr || ''}`);
      }

      console.info('[F.3.14 Part E DACL & AccessCheck]\n' + out.trim());
      expect(out).toContain('AC_CHK:01_READ_EXE=ALLOWED');
      expect(out).toContain('AC_CHK:02_READ_TOML=ALLOWED');
      expect(out).toContain('AC_CHK:03_READ_IGNORE=ALLOWED');
      expect(out).toContain('AC_CHK:04A_READ_SRC=ALLOWED');
      expect(out).toContain('AC_CHK:04B_READ_SUBSRC=ALLOWED');
      expect(out).toContain('AC_CHK:04C_EXEC_SRC=DENIED');
      expect(out).toContain('AC_CHK:05_WRITE_SRC=DENIED');
      expect(out).toContain('AC_CHK:06_WRITE_TOML=DENIED');
      expect(out).toContain('AC_CHK:07_WRITE_IGNORE=DENIED');
      expect(out).toContain('AC_CHK:08_WRITE_EXE=DENIED');
      expect(out).toContain('AC_CHK:09_CREATE_ROOTA=DENIED');
      expect(out).toContain('AC_CHK:10_READ_AUDITB=DENIED');
      expect(out).toContain('AC_CHK:11_WRITE_SCRATCHB=DENIED');
      expect(out).toContain('AC_CHK:12A_CREATE_SCRATCHA=ALLOWED');
      expect(out).toContain('AC_CHK:12B_EXEC_SCRATCHA=DENIED');
      expect(out).toContain('AC_CHK:12C_SUBDIR_SCRATCHA=DENIED');
      expect(out).toContain('AC_CHK:13_CROSS_TOKEN_B_ON_A=DENIED');
      expect(out).toContain('AC_CHK:13B_CROSS_TOKEN_B_ON_EXE_A=DENIED');
      expect(out).toContain('AC_CHK:14_SYS_ADMIN_NO_BROAD=VERIFIED');

      // Live in-AppContainer probes
      expect(out).toContain('LIVE:R_EXE|RC=0|OUT=8.21.2|');
      expect(out).toMatch(/LIVE:CHILD_SPAWN_BLOCKED\|RC=1\|.*Access is denied/i);
      expect(out).toContain('LIVE:R_TOML|RC=0|');
      expect(out).toContain('LIVE:R_IGN|RC=0|');
      expect(out).toContain('LIVE:R_SRCA|RC=0|');
      expect(out).toMatch(/LIVE:W_SRCA\|RC=1\|.*Access is denied/i);
      expect(out).toMatch(/LIVE:W_TOML\|RC=1\|.*Access is denied/i);
      expect(out).toMatch(/LIVE:W_IGN\|RC=1\|.*Access is denied/i);
      expect(out).toMatch(/LIVE:W_EXE\|RC=1\|.*Access is denied/i);
      expect(out).toMatch(/LIVE:C_ROOTA\|RC=1\|.*Access is denied/i);
      expect(out).toMatch(/LIVE:R_SRCB\|RC=1\|.*Access is denied/i);
      expect(out).toMatch(/LIVE:C_SCRB\|RC=1\|.*Access is denied/i);
      expect(out).toContain('LIVE:C_SCRA|RC=0|');
      expect(out).toContain('POSTEXIT_HARDLINK_REJECTED=True');
      expect(out).toContain('POSTEXIT_REPARSE_REJECTED=True');
      expect(out).toContain('PART_E_ALL_14_PASSED=True');
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(workBase, { recursive: true, force: true }); } catch { }
    }
  });

  it('35. Part F — Runtime qualification of pinned Gitleaks 8.21.2 under regular_appcontainer with protected NTFS DACLs and post-exit report validation', () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const launcherExe = ensureIsolationLauncher();
    const gitleaksExe = path.resolve(process.cwd(), '..', '..', 'tools', 'bin', 'gitleaks.exe');
    const gitleaksToml = path.resolve(process.cwd(), '..', '..', 'tools', 'config', 'gitleaks.toml');
    const gitleaksIgnore = path.resolve(process.cwd(), '..', '..', 'tools', 'config', '.gitleaksignore');
    expect(computeFileSha256(gitleaksExe)).toBe(TRUSTED_HASHES.GITLEAKS_EXE);
    expect(computeFileSha256(gitleaksToml)).toBe(TRUSTED_HASHES.GITLEAKS_CONFIG_HASH);
    expect(computeFileSha256(gitleaksIgnore)).toBe(TRUSTED_HASHES.GITLEAKS_IGNORE_HASH);

    const hex = crypto.randomBytes(6).toString('hex');
    const profName = `SentinelAudit.F314.Gl.${hex}`;
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f314-gl-'));
    const workBase = path.resolve(config.uploads.workspacesDir, `f314-f-${hex}`);
    fs.mkdirSync(workBase, { recursive: true });

    const stageCs = path.join(tempDir, 'f314-gitleaks-runner.cs');
    const stageExe = path.join(tempDir, 'f314-gitleaks-runner.exe');
    const synthSecret = 'AKIA7Q2M9X4R8K5W3P6Z';

    const stageLines = [
      'using System;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace GitleaksQualifiedTest {',
      '  class Runner {',
      '    static int Main(string[] args) {',
      '      if (args.Length < 6) return 1;',
      '      string launcherExe = args[0];',
      '      string testLauncherExe = args.Length >= 7 ? args[6] : launcherExe;',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(launcherExe);',
      '        return null;',
      '      };',
      '      return Execute(testLauncherExe, args[1], args[2], args[3], args[4], args[5]);',
      '    }',
      '    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]',
      '    static int Execute(string launcherExe, string profName, string workBase, string gExe, string gToml, string gIgn) {',
      '      IntPtr acSid = IntPtr.Zero;',
      '      try {',
      '        bool cr; string reason;',
      '        if (!Program.AcquireAppContainerIdentity(profName, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out acSid, out cr, out reason)) throw new InvalidOperationException(reason);',
      '        string auditRoot = Path.Combine(workBase, "audit");',
      '        string toolsDir = Path.Combine(auditRoot, "tools");',
      '        string srcDir = Path.Combine(auditRoot, "source");',
      '        string scrRoot = Path.Combine(auditRoot, "scratch");',
      '        string scrRun = Path.Combine(scrRoot, "run1");',
      '        if (!Program.CreateProtectedDirectoryWithDacl(auditRoot, acSid, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(toolsDir, acSid, Program.AC_MASK_SOURCE_DIR, 0, false, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrRoot, acSid, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrRun, acSid, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, false, out reason)) throw new InvalidOperationException(reason);',
      '        Directory.CreateDirectory(srcDir);',
      '        string secFile = Path.Combine(srcDir, "synthetic-secret.ts");',
      '        string benignFile = Path.Combine(srcDir, "benign.ts");',
      '        File.WriteAllText(secFile, "export const awsKey = \\"' + synthSecret + '\\";\\n", new UTF8Encoding(false));',
      '        File.WriteAllText(benignFile, "export const safe = 42;\\n", new UTF8Encoding(false));',
      '        if (!Program.ApplyProtectedDaclToSourceTree(srcDir, acSid, out reason)) throw new InvalidOperationException(reason);',
      '        string stExe = Path.Combine(toolsDir, "gitleaks.exe");',
      '        string stToml = Path.Combine(toolsDir, "gitleaks.toml");',
      '        string stIgn = Path.Combine(toolsDir, ".gitleaksignore");',
      '        if (!Program.StageProtectedScannerResource(gExe, stExe, acSid, Program.AC_MASK_TOOL_EXE, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.StageProtectedScannerResource(gToml, stToml, acSid, Program.AC_MASK_TOOL_CONFIG, out reason)) throw new InvalidOperationException(reason);',
      '        if (!Program.StageProtectedScannerResource(gIgn, stIgn, acSid, Program.AC_MASK_TOOL_CONFIG, out reason)) throw new InvalidOperationException(reason);',
      '        string reportPath = Path.Combine(scrRun, "gitleaks-report.json");',
      '        var psi = new ProcessStartInfo();',
      '        psi.FileName = launcherExe;',
      '        psi.UseShellExecute = false;',
      '        psi.RedirectStandardOutput = true;',
      '        psi.RedirectStandardError = true;',
      '        psi.Arguments = string.Format("--cwd \\"{0}\\" --memory-mb 512 --cpu-percent 50 --timeout-ms 15000 --isolation-mode regular_appcontainer --ac-profile {1} -- \\"{2}\\" dir \\"{0}\\" --report-format json --report-path \\"{3}\\" --redact=100 --no-banner --no-color --log-level error --exit-code 0 --config \\"{4}\\" --gitleaks-ignore-path \\"{5}\\"", srcDir, profName, stExe, reportPath, stToml, stIgn);',
      '        string glOut, glErr; int glExit;',
      '        using (var p = Process.Start(psi)) {',
      '          glOut = p.StandardOutput.ReadToEnd(); glErr = p.StandardError.ReadToEnd(); p.WaitForExit(); glExit = p.ExitCode;',
      '        }',
      '        Console.WriteLine("GL_EXIT=" + glExit);',
      '        Console.WriteLine("GL_STDOUT=" + glOut.Replace("\\r", "").Replace("\\n", " "));',
      '        Console.WriteLine("GL_STDERR=" + glErr.Replace("\\r", "").Replace("\\n", " "));',
      '        if (glExit != 0) return 20;',
      '        byte[] rBytes;',
      '        if (!Program.ValidateReportFileHandlePostExit(reportPath, scrRun, acSid, 1048576, out rBytes, out reason)) {',
      '          Console.Error.WriteLine("POST_EXIT_FAIL=" + reason); return 21;',
      '        }',
      '        Console.WriteLine("POST_EXIT_VALIDATED=True");',
      '        Console.WriteLine("REPORT_JSON_B64=" + Convert.ToBase64String(rBytes));',
      '        var toPsi = new ProcessStartInfo();',
      '        toPsi.FileName = launcherExe;',
      '        toPsi.UseShellExecute = false;',
      '        toPsi.RedirectStandardOutput = true;',
      '        toPsi.RedirectStandardError = true;',
      '        toPsi.Arguments = string.Format("--cwd \\"{0}\\" --memory-mb 512 --cpu-percent 50 --timeout-ms 1200 --isolation-mode regular_appcontainer --ac-profile {1} -- C:\\\\Windows\\\\System32\\\\cmd.exe /c \\"for /L %i in (1,1,50000000) do @rem\\"", srcDir, profName);',
      '        string toErr; int toExit;',
      '        using (var tp = Process.Start(toPsi)) {',
      '          tp.StandardOutput.ReadToEnd(); toErr = tp.StandardError.ReadToEnd(); tp.WaitForExit(); toExit = tp.ExitCode;',
      '        }',
      '        Console.WriteLine("AC_PROFILE_TIMEOUT_EXIT=" + toExit);',
      '        if (toExit != 107) { Console.Error.WriteLine("TIMEOUT_ERR=" + toErr); return 22; }',
      '        return 0;',
      '      } finally {',
      '        Program.Win32FreeSid(acSid);',
      '        int delHr; Program.DeleteAppContainerProfileByName(profName, out delHr);',
      '      }',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(stageCs, stageLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${stageExe}`, stageCs], { stdio: 'pipe' });

      let out = '';
      try {
        out = execFileSync(
          stageExe,
          [launcherExe, profName, workBase, gitleaksExe, gitleaksToml, gitleaksIgnore, ensureTestIsolationLauncher()],
          { encoding: 'utf8' }
        );
      } catch (execErr: unknown) {
        const e = execErr as { status?: number; stdout?: string; stderr?: string };
        throw new Error(`f314-gitleaks-runner failed (status=${e.status})\nSTDOUT:\n${e.stdout || ''}\nSTDERR:\n${e.stderr || ''}`);
      }

      console.info('[F.3.14 Part F Gitleaks AppContainer Runtime]\n' + out.replace(/REPORT_JSON_B64=.*/g, 'REPORT_JSON_B64=<omitted-from-log>').trim());
      expect(out).toContain('GL_EXIT=0');
      expect(out).toContain('POST_EXIT_VALIDATED=True');
      expect(out).toContain('AC_PROFILE_TIMEOUT_EXIT=107');
      expect(out).not.toContain(synthSecret);

      const b64Match = out.match(/REPORT_JSON_B64=([A-Za-z0-9+/=]+)/);
      expect(b64Match).not.toBeNull();
      const reportText = Buffer.from(b64Match![1], 'base64').toString('utf8');
      expect(reportText).not.toContain(synthSecret);

      const findings = JSON.parse(reportText) as Array<{
        RuleID: string;
        File: string;
        Secret: string;
      }>;
      expect(Array.isArray(findings)).toBe(true);
      expect(findings.length).toBe(1);
      expect(findings[0].RuleID).toBe('aws-access-token');
      expect(findings[0].File.replace(/\\/g, '/')).toMatch(/synthetic-secret\.ts$/);
      expect(findings[0].Secret).toBe('REDACTED');
      expect(reportText).not.toContain('benign.ts');

      // Verify staged tools and source hashes are strictly unchanged after execution
      const auditDir = path.join(workBase, 'audit');
      expect(computeFileSha256(path.join(auditDir, 'tools', 'gitleaks.exe'))).toBe(TRUSTED_HASHES.GITLEAKS_EXE);
      expect(computeFileSha256(path.join(auditDir, 'tools', 'gitleaks.toml'))).toBe(TRUSTED_HASHES.GITLEAKS_CONFIG_HASH);
      expect(computeFileSha256(path.join(auditDir, 'tools', '.gitleaksignore'))).toBe(TRUSTED_HASHES.GITLEAKS_IGNORE_HASH);
      expect(fs.readFileSync(path.join(auditDir, 'source', 'synthetic-secret.ts'), 'utf8')).toBe(`export const awsKey = "${synthSecret}";\n`);
      expect(fs.readFileSync(path.join(auditDir, 'source', 'benign.ts'), 'utf8')).toBe('export const safe = 42;\n');
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(workBase, { recursive: true, force: true }); } catch { }
    }
  });

  // ============================================================
  // BATCH F.3.17 — KERNEL PROCESS-TREE TERMINATION PROOF & CONCURRENT CLEANUP ISOLATION
  // ============================================================

  it('36. [Windows-Native] Batch F.3.17 (F-01) — --cleanup-ac-run refuses cleanup while AppContainer processes live (including closed Job handle), enforces cross-run ownership, and cleans after kernel termination proof', () => {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const launcherExe = ensureIsolationLauncher();
    const gitleaksExe = path.resolve(process.cwd(), '..', '..', 'tools', 'bin', 'gitleaks.exe');
    const gitleaksToml = path.resolve(process.cwd(), '..', '..', 'tools', 'config', 'gitleaks.toml');
    const gitleaksIgnore = path.resolve(process.cwd(), '..', '..', 'tools', 'config', '.gitleaksignore');
    const hex = crypto.randomBytes(5).toString('hex');
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f317-infra-'));
    const workBase = path.resolve(config.uploads.workspacesDir, `f317-f01-${hex}`);
    fs.mkdirSync(workBase, { recursive: true });

    const helperCs = path.join(tempDir, 'f317-f01-helper.cs');
    const helperExe = path.join(tempDir, 'f317-f01-helper.exe');

    const helperLines = [
      'using System;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace BatchF317Infra {',
      '  class Helper {',
      '    const uint CREATE_SUSPENDED = 0x00000004;',
      '    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;',
      '    const uint CREATE_NO_WINDOW = 0x08000000;',
      '    const uint WAIT_OBJECT_0 = 0x00000000;',
      '    const uint WAIT_TIMEOUT = 0x00000102;',
      '    const uint PROCESS_TERMINATE = 0x0001;',
      '    const uint PROCESS_SYNCHRONIZE = 0x00100000;',
      '    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000;',
      '    [DllImport("kernel32.dll", EntryPoint = "CreateJobObjectW", SetLastError = true, CharSet = CharSet.Unicode)]',
      '    static extern IntPtr CreatePlainJobW(IntPtr sa, string name);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr t);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr p, uint c);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acc, bool inh, int pid);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetProcessTimes(IntPtr p, out long c, out long e, out long k, out long u);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr val, IntPtr cb, IntPtr prev, IntPtr ret);',
      '    [DllImport("kernel32.dll", SetLastError = true)] static extern void DeleteProcThreadAttributeList(IntPtr list);',
      '    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inh, uint flags, IntPtr env, string cwd, ref Program.STARTUPINFOEX si, out Program.PROCESS_INFORMATION pi);',
      '    static void SpawnLiveAcCmd(IntPtr acSid, IntPtr hJob, out int pid, out long createFt, out IntPtr hObs) {',
      '      int envE; string envD; byte[] envBytes = Program.Win32BuildAppContainerEnvironmentBytes(acSid, out envE, out envD);',
      '      if (envBytes == null) throw new InvalidOperationException("Env failed: " + envD);',
      '      IntPtr pEnv = Marshal.AllocHGlobal(envBytes.Length); Marshal.Copy(envBytes, 0, pEnv, envBytes.Length);',
      '      IntPtr pSc = Program.AllocZeroCapabilitySecurityCapabilities(acSid);',
      '      IntPtr attrSz = IntPtr.Zero; InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSz);',
      '      IntPtr pAttr = Marshal.AllocHGlobal(attrSz); bool attrInit = false;',
      '      Program.PROCESS_INFORMATION pi = new Program.PROCESS_INFORMATION();',
      '      try {',
      '        if (!InitializeProcThreadAttributeList(pAttr, 1, 0, ref attrSz)) throw new InvalidOperationException("InitAttr");',
      '        attrInit = true;',
      '        if (!UpdateProcThreadAttribute(pAttr, 0, Program.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, pSc, (IntPtr)Marshal.SizeOf(typeof(Program.SECURITY_CAPABILITIES)), IntPtr.Zero, IntPtr.Zero)) throw new InvalidOperationException("UpdateAttr");',
      '        var si = new Program.STARTUPINFOEX(); si.StartupInfo.cb = Marshal.SizeOf(typeof(Program.STARTUPINFOEX)); si.lpAttributeList = pAttr;',
      '        var cmd = new StringBuilder("C:\\\\Windows\\\\System32\\\\cmd.exe /c \\"for /L %i in (1,1,90000000) do @rem\\"");',
      '        if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | Program.CREATE_UNICODE_ENVIRONMENT, pEnv, "C:\\\\Windows\\\\System32", ref si, out pi)) throw new InvalidOperationException("CreateProcessW failed: " + Marshal.GetLastWin32Error());',
      '        if (!AssignProcessToJobObject(hJob, pi.hProcess)) throw new InvalidOperationException("AssignJob failed");',
      '        long eT, kT, uT; if (!GetProcessTimes(pi.hProcess, out createFt, out eT, out kT, out uT)) throw new InvalidOperationException("GetProcessTimes failed");',
      '        pid = pi.dwProcessId;',
      '        hObs = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, pid);',
      '        ResumeThread(pi.hThread);',
      '        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);',
      '      } finally {',
      '        if (attrInit) DeleteProcThreadAttributeList(pAttr);',
      '        Marshal.FreeHGlobal(pAttr); Marshal.FreeHGlobal(pSc); Marshal.FreeHGlobal(pEnv);',
      '      }',
      '    }',
      '    static int InvokeCleanupCli(string launcherExe, string prof, string rootDir, string scrDir, uint waitMs, out string stderr) {',
      '      var psi = new ProcessStartInfo();',
      '      psi.FileName = launcherExe;',
      '      psi.UseShellExecute = false;',
      '      psi.RedirectStandardOutput = true;',
      '      psi.RedirectStandardError = true;',
      '      psi.Arguments = string.Format("--cleanup-ac-run --ac-profile {0} --run-root \\"{1}\\" --scratch-dir \\"{2}\\" --wait-ms {3}", prof, rootDir, scrDir, waitMs);',
      '      using (var p = Process.Start(psi)) {',
      '        p.StandardOutput.ReadToEnd(); stderr = p.StandardError.ReadToEnd(); p.WaitForExit(); return p.ExitCode;',
      '      }',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length < 6) return 1;',
      '      string launcherExe = args[0];',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(launcherExe);',
      '        return null;',
      '      };',
      '      return RunSuite(launcherExe, args[1], args[2], args[3], args[4], args[5]);',
      '    }',
      '    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]',
      '    static int RunSuite(string launcherExe, string hex, string workBase, string gExe, string gToml, string gIgn) {',
      '      string profA = "SentinelAudit.F317.A." + hex;',
      '      string profB = "SentinelAudit.F317.B." + hex;',
      '      string profC = "SentinelAudit.F317.C." + hex;',
      '      string rootA = Path.Combine(workBase, "runA"); string scrA = Path.Combine(workBase, "scrA");',
      '      string rootB = Path.Combine(workBase, "runB"); string scrB = Path.Combine(workBase, "scrB");',
      '      string rootC = Path.Combine(workBase, "runC"); string scrC = Path.Combine(workBase, "scrC");',
      '      IntPtr sidA = IntPtr.Zero, sidB = IntPtr.Zero, sidC = IntPtr.Zero;',
      '      IntPtr hJobA = IntPtr.Zero, hJobC = IntPtr.Zero;',
      '      IntPtr hObsA = IntPtr.Zero, hObsC = IntPtr.Zero;',
      '      try {',
      '        bool cr; string r;',
      '        if (!Program.AcquireAppContainerIdentity(profA, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sidA, out cr, out r)) throw new InvalidOperationException(r);',
      '        if (!Program.AcquireAppContainerIdentity(profB, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sidB, out cr, out r)) throw new InvalidOperationException(r);',
      '        if (!Program.AcquireAppContainerIdentity(profC, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sidC, out cr, out r)) throw new InvalidOperationException(r);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(rootA, sidA, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out r)) throw new InvalidOperationException(r);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrA, sidA, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, false, out r)) throw new InvalidOperationException(r);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(rootB, sidB, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out r)) throw new InvalidOperationException(r);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrB, sidB, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, false, out r)) throw new InvalidOperationException(r);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(rootC, sidC, Program.AC_MASK_AUDIT_ROOT_TRAVERSE, 0, false, out r)) throw new InvalidOperationException(r);',
      '        if (!Program.CreateProtectedDirectoryWithDacl(scrC, sidC, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, false, out r)) throw new InvalidOperationException(r);',
      '        string errJob; if (Program.CreateAndConfigureNamedJobObject(Program.GetDefaultJobNameForProfile(profA), 512, 50, out hJobA, out errJob) != 0) throw new InvalidOperationException(errJob);',
      '        int pidA; long cftA; SpawnLiveAcCmd(sidA, hJobA, out pidA, out cftA, out hObsA);',
      '        if (!Program.WriteProtectedRunStateFile(rootA, sidA, profA, Program.GetDefaultJobNameForProfile(profA), scrA, "RUNNING", pidA, cftA, out r)) throw new InvalidOperationException(r);',
      '        string ce1; int rc1 = InvokeCleanupCli(launcherExe, profA, rootA, scrA, 150, out ce1);',
      '        Console.WriteLine("LIVE_REFUSED_RC=" + rc1 + "|DIRS_INTACT=" + (Directory.Exists(rootA) && Directory.Exists(scrA)) + "|ERR=" + ce1.Replace("\\r", "").Replace("\\n", " ").Trim());',
      '        string ceCross; int rcCross = InvokeCleanupCli(launcherExe, profA, rootB, scrB, 150, out ceCross);',
      '        Console.WriteLine("CROSS_REFUSED_RC=" + rcCross + "|B_INTACT=" + (Directory.Exists(rootB) && Directory.Exists(scrB)) + "|ERR=" + ceCross.Replace("\\r", "").Replace("\\n", " ").Trim());',
      '        var wsB = Path.Combine(workBase, "wsB"); Directory.CreateDirectory(wsB); File.WriteAllText(Path.Combine(wsB, "a.ts"), "export const a = 1;");',
      '        var dupCfg = new Program.GitleaksWorkflowConfig { ProfileName = profB, SourceWorkspacePath = wsB, RunRootDir = rootB, ScratchRunDir = scrB, GitleaksExePath = gExe, GitleaksConfigPath = gToml, GitleaksIgnorePath = gIgn, TimeoutMs = 5000 };',
      '        var dupRes = Program.ExecuteGitleaksAppContainerWorkflow(dupCfg);',
      '        Console.WriteLine("DUP_REUSE_STATUS=" + dupRes.Status + "|EXIT=" + dupRes.ExitCode + "|B_STILL_INTACT=" + (Directory.Exists(rootB) && Directory.Exists(scrB)));',
      '        hJobC = CreatePlainJobW(IntPtr.Zero, Program.GetDefaultJobNameForProfile(profC));',
      '        int pidC; long cftC; SpawnLiveAcCmd(sidC, hJobC, out pidC, out cftC, out hObsC);',
      '        if (!Program.WriteProtectedRunStateFile(rootC, sidC, profC, Program.GetDefaultJobNameForProfile(profC), scrC, "RUNNING", pidC, cftC, out r)) throw new InvalidOperationException(r);',
      '        CloseHandle(hJobC); hJobC = IntPtr.Zero;',
      '        bool stillAliveAfterJobClose = (WaitForSingleObject(hObsC, 0) == WAIT_TIMEOUT);',
      '        string ceClosed; int rcClosed = InvokeCleanupCli(launcherExe, profC, rootC, scrC, 150, out ceClosed);',
      '        Console.WriteLine("CLOSED_JOB_ALIVE=" + stillAliveAfterJobClose + "|CLOSED_JOB_REFUSED_RC=" + rcClosed + "|C_INTACT=" + (Directory.Exists(rootC) && Directory.Exists(scrC)));',
      '        TerminateProcess(hObsA, 107); bool exitedA = (WaitForSingleObject(hObsA, 3000) == WAIT_OBJECT_0);',
      '        TerminateProcess(hObsC, 107); bool exitedC = (WaitForSingleObject(hObsC, 3000) == WAIT_OBJECT_0);',
      '        CloseHandle(hJobA); hJobA = IntPtr.Zero;',
      '        string ceDoneA; int rcDoneA = InvokeCleanupCli(launcherExe, profA, rootA, scrA, 3000, out ceDoneA);',
      '        string ceDoneC; int rcDoneC = InvokeCleanupCli(launcherExe, profC, rootC, scrC, 3000, out ceDoneC);',
      '        Console.WriteLine("POST_EXIT_RC=" + rcDoneA + "," + rcDoneC + "|EXITED=" + (exitedA && exitedC) + "|REMOVED=" + (!Directory.Exists(rootA) && !Directory.Exists(scrA) && !Directory.Exists(rootC) && !Directory.Exists(scrC)));',
      '        string ceDoneB; int rcDoneB = InvokeCleanupCli(launcherExe, profB, rootB, scrB, 1000, out ceDoneB);',
      '        Console.WriteLine("CLEAN_B_RC=" + rcDoneB);',
      '        return 0;',
      '      } finally {',
      '        if (hObsA != IntPtr.Zero) { TerminateProcess(hObsA, 107); WaitForSingleObject(hObsA, 1000); CloseHandle(hObsA); }',
      '        if (hObsC != IntPtr.Zero) { TerminateProcess(hObsC, 107); WaitForSingleObject(hObsC, 1000); CloseHandle(hObsC); }',
      '        if (hJobA != IntPtr.Zero) CloseHandle(hJobA);',
      '        if (hJobC != IntPtr.Zero) CloseHandle(hJobC);',
      '        Program.Win32FreeSid(sidA); Program.Win32FreeSid(sidB); Program.Win32FreeSid(sidC);',
      '        int d; Program.DeleteAppContainerProfileByName(profA, out d); Program.DeleteAppContainerProfileByName(profB, out d); Program.DeleteAppContainerProfileByName(profC, out d);',
      '      }',
      '    }',
      '  }',
      '}',
    ];

    try {
      fs.writeFileSync(helperCs, helperLines.join('\r\n'), 'utf8');
      execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${helperExe}`, helperCs], { stdio: 'pipe' });

      const out = execFileSync(
        helperExe,
        [launcherExe, hex, workBase, gitleaksExe, gitleaksToml, gitleaksIgnore],
        { encoding: 'utf8' }
      );
      expect(out).toContain('LIVE_REFUSED_RC=110|DIRS_INTACT=True|');
      expect(out).toContain('CROSS_REFUSED_RC=110|B_INTACT=True|');
      expect(out).toContain('DUP_REUSE_STATUS=isolation_failed|EXIT=106|B_STILL_INTACT=True');
      expect(out).toContain('CLOSED_JOB_ALIVE=True|CLOSED_JOB_REFUSED_RC=110|C_INTACT=True');
      expect(out).toContain('POST_EXIT_RC=0,0|EXITED=True|REMOVED=True');
      expect(out).toContain('CLEAN_B_RC=0');
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(workBase, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  it('37. [Windows-Native] Batch F.3.17 (F-01) — Concurrent scan cancellation does not interfere with sibling concurrent scan completion or cleanup', async () => {
    const adapter = new GitleaksAdapter();
    const hex = crypto.randomBytes(5).toString('hex');
    const baseDir = path.resolve(config.uploads.workspacesDir, `f317-conc-${hex}`);
    const cancelSrc = path.join(baseDir, 'cancel', 'source');
    const cancelScr = path.join(baseDir, 'cancel', 'scratch');
    const goodSrc = path.join(baseDir, 'good', 'source');
    const goodScr = path.join(baseDir, 'good', 'scratch');

    fs.mkdirSync(cancelSrc, { recursive: true });
    fs.mkdirSync(cancelScr, { recursive: true });
    const block = Array.from({ length: 128 }, (_, idx) => `export const clean_${idx} = "safe_text_${idx}";`).join('\n');
    const bigBody = Array.from({ length: 18 }, () => block).join('\n');
    for (let i = 0; i < 150; i++) {
      fs.writeFileSync(path.join(cancelSrc, `m_${i}.ts`), bigBody, 'utf8');
    }

    fs.mkdirSync(goodSrc, { recursive: true });
    fs.mkdirSync(goodScr, { recursive: true });
    fs.writeFileSync(path.join(goodSrc, 'secret.ts'), 'export const k = "AKIA7Q2M9X4R8K5W3P6Z";\n', 'utf8');

    const ac = new AbortController();
    let capturedCancelRunDir = '';
    try {
      const cancelPromise = (async () => {
        const p = isolationRunner.executeGitleaksAppContainerScan({
          gitleaksExePath: adapter.getBinaryPath(),
          configPath: TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
          ignorePath: TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
          workspacePath: cancelSrc,
          scratchPath: cancelScr,
          timeoutMs: 30000,
          signal: ac.signal,
        });
        const deadline = Date.now() + 15000;
        while (Date.now() < deadline) {
          if (fs.existsSync(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR)) {
            for (const entry of fs.readdirSync(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR)) {
              const st = path.join(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, entry, '.sa-run-state.txt');
              try {
                if (fs.existsSync(st)) {
                  const txt = fs.readFileSync(st, 'utf8');
                  if (txt.includes(cancelScr) && txt.includes('STAGE=RUNNING')) {
                    capturedCancelRunDir = path.join(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, entry);
                    ac.abort();
                    break;
                  }
                }
              } catch { }
            }
          }
          if (capturedCancelRunDir) break;
          await new Promise((r) => setTimeout(r, 15));
        }
        return p;
      })();

      const goodPromise = adapter.scan({
        auditId: `conc-good-${hex}`,
        scanId: crypto.randomUUID(),
        workspacePath: goodSrc,
        scratchPath: goodScr,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 30000,
        networkAllowed: false,
      });

      const [cancelOutcome, goodOutcome] = await Promise.allSettled([cancelPromise, goodPromise]);
      expect(cancelOutcome.status).toBe('rejected');
      if (cancelOutcome.status === 'rejected') {
        expect(String(cancelOutcome.reason)).toMatch(/SCANNER_CANCELLED/);
      }
      expect(goodOutcome.status).toBe('fulfilled');
      if (goodOutcome.status === 'fulfilled') {
        expect(goodOutcome.value.status).toBe('completed');
        expect(goodOutcome.value.findings).toHaveLength(1);
        expect(goodOutcome.value.findings[0].file_path).toBe('secret.ts');
      }
      expect(fs.readdirSync(cancelScr)).toEqual([]);
      expect(fs.readdirSync(goodScr)).toEqual([]);
      if (capturedCancelRunDir) {
        expect(fs.existsSync(capturedCancelRunDir)).toBe(false);
      }
    } finally {
      try { fs.rmSync(baseDir, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  // ============================================================
  // BATCH F.3.18 — F-06 PATH NORMALIZATION, CMDLINE QUOTING, WORKSPACE STAGING
  // ============================================================

  it('38. [Mocked / Unit] Batch F.3.18 (F-06.A) — normalizeGitleaksFilePath and GitleaksAdapter.parseOutput reject sibling prefixes, UNC/device paths, ADS, and traversal', async () => {
    const ws = 'D:\\SentinelAudit\\workspaces\\AuditRun1';
    const stagedSrc = 'D:\\SentinelAudit\\data\\workspaces\\.gitleaks-runs\\abcdef0123456789\\source';

    // Valid mappings
    expect(normalizeGitleaksFilePath('d:\\sentinelaudit\\workspaces\\auditrun1\\src\\app.ts', ws)).toBe('src/app.ts');
    expect(normalizeGitleaksFilePath(`${stagedSrc}\\nested\\key.env`, ws, stagedSrc)).toBe('nested/key.env');
    expect(
      normalizeGitleaksFilePath(
        `${isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR}\\0123456789abcdef\\source\\deep\\token.js`,
        ws
      )
    ).toBe('deep/token.js');
    expect(normalizeGitleaksFilePath('relative/config.ts', ws)).toBe('relative/config.ts');

    // Rejected unsafe paths
    const unsafePaths = [
      '',
      '   ',
      'a\0b.ts',
      '\\\\server\\share\\secret.ts',
      '//server/share/secret.ts',
      '\\\\?\\C:\\secret.ts',
      '/etc/passwd',
      'D:\\SentinelAudit\\workspaces\\AuditRun10\\secret.ts', // Sibling-prefix bypass
      'E:\\outside\\secret.ts',
      'D:\\SentinelAudit\\workspaces\\AuditRun1\\secret.ts:ads',
      '../outside.ts',
      'sub/../../outside.ts',
      `${isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR}\\0123456789abcdef\\tools\\gitleaks.toml`,
    ];
    for (const badPath of unsafePaths) {
      expect(() => normalizeGitleaksFilePath(badPath, ws, stagedSrc)).toThrow();
    }

    // GitleaksAdapter.parseOutput enforces path safety and structural types
    const adapter = new GitleaksAdapter();
    const ctx: ScannerExecutionContext = {
      auditId: 'f06-parse',
      scanId: 'f06-parse',
      workspacePath: ws,
      scratchPath: 'D:\\SentinelAudit\\tmp\\scr',
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 10000,
      networkAllowed: false,
    };

    const makeFindingJson = (overrides: Record<string, unknown>) =>
      JSON.stringify([
        {
          Description: 'AWS Access Key',
          StartLine: 3,
          EndLine: 3,
          Match: 'AKIA...',
          Secret: 'AKIA...',
          File: `${stagedSrc}\\ok.ts`,
          RuleID: 'aws-access-token',
          Entropy: 3.5,
          ...overrides,
        },
      ]);

    const okFindings = await adapter.parseOutput(ctx, makeFindingJson({}), '', 0, stagedSrc);
    expect(okFindings).toHaveLength(1);
    expect(okFindings[0].file_path).toBe('ok.ts');

    await expect(adapter.parseOutput(ctx, makeFindingJson({ File: '\\\\?\\C:\\evil.ts' }), '', 0, stagedSrc)).rejects.toThrow();
    await expect(adapter.parseOutput(ctx, makeFindingJson({ StartLine: 0 }), '', 0, stagedSrc)).rejects.toThrow();
    await expect(adapter.parseOutput(ctx, makeFindingJson({ EndLine: 2, StartLine: 5 }), '', 0, stagedSrc)).rejects.toThrow();
    await expect(adapter.parseOutput(ctx, makeFindingJson({ Description: 123 }), '', 0, stagedSrc)).rejects.toThrow();
    await expect(adapter.parseOutput(ctx, makeFindingJson({ Entropy: 'high' }), '', 0, stagedSrc)).rejects.toThrow();
  });

  function buildBatchF318InfraHelper(launcherExe: string): { tempDir: string; helperExe: string } {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f318-infra-helper-'));
    const helperCs = path.join(tempDir, 'f318-infra-helper.cs');
    const helperExe = path.join(tempDir, 'f318-infra-helper.exe');

    const lines = [
      'using System;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace BatchF318InfraTest {',
      '  class F06Helper {',
      '    [DllImport("shell32.dll", SetLastError = true)]',
      '    static extern IntPtr CommandLineToArgvW([MarshalAs(UnmanagedType.LPWStr)] string lpCmdLine, out int pNumArgs);',
      '    [DllImport("kernel32.dll", SetLastError = true)]',
      '    static extern IntPtr LocalFree(IntPtr hMem);',
      '    static string[] SplitWindowsCmdLine(string cmdLine) {',
      '      int num;',
      '      IntPtr ptr = CommandLineToArgvW(cmdLine, out num);',
      '      if (ptr == IntPtr.Zero) throw new InvalidOperationException("CommandLineToArgvW failed");',
      '      try {',
      '        var arr = new string[num];',
      '        for (int i = 0; i < num; i++) {',
      '          arr[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(ptr, i * IntPtr.Size));',
      '        }',
      '        return arr;',
      '      } finally { LocalFree(ptr); }',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length < 2) return 1;',
      '      string launcherExe = args[0];',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(launcherExe);',
      '        return null;',
      '      };',
      '      return RunMode(args);',
      '    }',
      '    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]',
      '    static int RunMode(string[] args) {',
      '      string mode = args[1];',
      '      if (mode == "f06-cmd") {',
      '        StringBuilder built = Program.BuildCommandLineFromArgs(args, 2);',
      '        string[] parsed = SplitWindowsCmdLine("dummy.exe " + built.ToString());',
      '        if (parsed.Length - 1 != args.Length - 2) { Console.WriteLine("COUNT_MISMATCH"); return 2; }',
      '        for (int i = 2; i < args.Length; i++) {',
      '          if (!string.Equals(args[i], parsed[i - 1], StringComparison.Ordinal)) {',
      '            Console.WriteLine("ARG_MISMATCH@" + (i - 2));',
      '            return 3;',
      '          }',
      '        }',
      '        Console.WriteLine("CMD_ROUNDTRIP_OK=" + (parsed.Length - 1));',
      '        return 0;',
      '      }',
      '      if (mode == "f06-copy") {',
      '        string prof = args[2], srcOk = args[3], dstOk = args[4], srcJunc = args[5], dstJunc = args[6], srcRootJunc = args[7], dstRootJunc = args[8];',
      '        IntPtr sid = IntPtr.Zero; bool acCreated = false; string reason;',
      '        if (!Program.AcquireAppContainerIdentity(prof, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sid, out acCreated, out reason)) return 2;',
      '        try {',
      '          bool okCopy = Program.CopyAndProtectWorkspaceTree(srcOk, dstOk, sid, out reason);',
      '          string copyErr = reason ?? "";',
      '          string dReason;',
      '          bool rootDacl = Program.VerifyProtectedDacl(dstOk, true, sid, Program.AC_MASK_SOURCE_DIR, Program.AC_MASK_SOURCE_FILE, true, out dReason);',
      '          bool fileDacl = Program.VerifyProtectedDacl(Path.Combine(dstOk, "sub", "nested.txt"), false, sid, 0, Program.AC_MASK_SOURCE_FILE, true, out dReason);',
      '          bool noExecMask = (Program.AC_MASK_SOURCE_FILE & 0x20u) == 0;',
      '          bool juncRes = Program.CopyAndProtectWorkspaceTree(srcJunc, dstJunc, sid, out reason);',
      '          string juncErr = reason ?? "";',
      '          bool rootJuncRes = Program.CopyAndProtectWorkspaceTree(srcRootJunc, dstRootJunc, sid, out reason);',
      '          string rootJuncErr = reason ?? "";',
      '          Console.WriteLine("COPY_OK=" + okCopy + "|ROOT_DACL=" + rootDacl + "|FILE_DACL=" + fileDacl + "|NO_EXEC=" + noExecMask + "|JUNC_OK=" + juncRes + "|JUNC_ERR=" + juncErr + "|RJUNC_OK=" + rootJuncRes + "|RJUNC_ERR=" + rootJuncErr + "|COPY_ERR=" + copyErr);',
      '        } finally {',
      '          Program.Win32FreeSid(sid);',
      '          int hr; Program.DeleteAppContainerProfileByName(prof, out hr);',
      '        }',
      '        return 0;',
      '      }',
      '      return 9;',
      '    }',
      '  }',
      '}',
    ];

    fs.writeFileSync(helperCs, lines.join('\r\n'), 'utf8');
    execFileSync(
      cscPath,
      ['/nologo', '/optimize+', `/reference:${launcherExe}`, `/out:${helperExe}`, helperCs],
      { encoding: 'utf8' }
    );
    return { tempDir, helperExe };
  }

  it('39. [Windows-Native] Batch F.3.18 (F-06.B) — QuoteWindowsCommandLineArg and BuildCommandLineFromArgs preserve adversarial arguments verbatim', () => {
    const launcherExe = ensureIsolationLauncher();
    const { tempDir, helperExe } = buildBatchF318InfraHelper(launcherExe);
    const hex = crypto.randomBytes(4).toString('hex');
    const adversarialArgs = [
      '',
      'simple',
      'with spaces',
      'has "quotes" inside',
      'trailing backslash\\',
      'backslashes_before_quote\\\\\\"end',
      'tab\there',
      'shell & | < > ^ %TEMP% !VAR! chars',
    ];

    try {
      const cmdOut = execFileSync(helperExe, [launcherExe, 'f06-cmd', ...adversarialArgs], { encoding: 'utf8' });
      expect(cmdOut).toContain(`CMD_ROUNDTRIP_OK=${adversarialArgs.length}`);

      // Verify live isolated child spawned by win-job-launcher (TEST_BUILD) receives all adversarial arguments verbatim
      const testLauncherExe = ensureTestIsolationLauncher();
      const liveOut = execFileSync(
        testLauncherExe,
        [
          '--job-name',
          `SentinelAudit_F318_Cmd_${hex}`,
          '--timeout-ms',
          '10000',
          '--cwd',
          tempDir,
          '--',
          process.execPath,
          '-e',
          'process.stdout.write(JSON.stringify(process.argv.slice(1)))',
          ...adversarialArgs,
        ],
        { encoding: 'utf8' }
      );
      const parsedArgv = JSON.parse(liveOut.trim()) as string[];
      expect(parsedArgv).toEqual(adversarialArgs);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  it('40. [Windows-Native] Batch F.3.18 (F-06.C) — CopyAndProtectWorkspaceTree enforces handle containment, non-reparse, and non-exec read-only DACLs', () => {
    const launcherExe = ensureIsolationLauncher();
    const { tempDir, helperExe } = buildBatchF318InfraHelper(launcherExe);
    const hex = crypto.randomBytes(5).toString('hex');
    const baseDir = path.resolve(config.uploads.workspacesDir, `f318-f06-copy-${hex}`);
    const srcOk = path.join(baseDir, 'src-ok');
    const dstOk = path.join(baseDir, 'dst-ok');
    const srcJunc = path.join(baseDir, 'src-junc');
    const dstJunc = path.join(baseDir, 'dst-junc');
    const outsideTarget = path.join(baseDir, 'outside-target');
    const srcRootJunc = path.join(baseDir, 'src-root-junc');
    const dstRootJunc = path.join(baseDir, 'dst-root-junc');

    try {
      fs.mkdirSync(path.join(srcOk, 'sub'), { recursive: true });
      fs.writeFileSync(path.join(srcOk, 'root.txt'), 'root-content', 'utf8');
      fs.writeFileSync(path.join(srcOk, 'sub', 'nested.txt'), 'nested-secret-placeholder', 'utf8');

      fs.mkdirSync(outsideTarget, { recursive: true });
      fs.writeFileSync(path.join(outsideTarget, 'outside.txt'), 'outside', 'utf8');
      fs.mkdirSync(srcJunc, { recursive: true });
      execFileSync('cmd.exe', ['/c', 'mklink', '/J', path.join(srcJunc, 'escape'), outsideTarget], { encoding: 'utf8' });
      execFileSync('cmd.exe', ['/c', 'mklink', '/J', srcRootJunc, outsideTarget], { encoding: 'utf8' });

      const out = execFileSync(
        helperExe,
        [
          launcherExe,
          'f06-copy',
          `SentinelAudit.F318.Copy.${hex}`,
          srcOk,
          dstOk,
          srcJunc,
          dstJunc,
          srcRootJunc,
          dstRootJunc,
        ],
        { encoding: 'utf8' }
      );
      expect(out).toContain('COPY_OK=True|ROOT_DACL=True|FILE_DACL=True|NO_EXEC=True|');
      expect(out).toContain('|JUNC_OK=False|JUNC_ERR=Reparse point / symlink / junction rejected');
      expect(out).toContain('|RJUNC_OK=False|RJUNC_ERR=Source workspace root rejected');
      expect(fs.readFileSync(path.join(dstOk, 'root.txt'), 'utf8')).toBe('root-content');
      expect(fs.readFileSync(path.join(dstOk, 'sub', 'nested.txt'), 'utf8')).toBe('nested-secret-placeholder');
    } finally {
      try { execFileSync('cmd.exe', ['/c', 'rmdir', path.join(srcJunc, 'escape')]); } catch { }
      try { execFileSync('cmd.exe', ['/c', 'rmdir', srcRootJunc]); } catch { }
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(baseDir, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  // ============================================================
  // BATCH 4.0A — SCA FINGERPRINTING, IAC & HONEST SCAN OUTCOMES
  // ============================================================

  it('41. (Batch 4.0A Scope B) normalizes CVE, GHSA, and OSV SCA findings, distinguishes packages, deduplicates equivalent Trivy/OSV findings, and rejects malformed/hostile metadata', () => {
    // 1. CVE-based SCA finding with packageName
    const cveFinding = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'CVE-2021-23337',
      category: 'sca',
      severity: FindingNormalizer.normalizeSeverity('HIGH'),
      title: 'Command Injection in lodash',
      description: 'lodash vulnerable to command injection.',
      filePath: 'package-lock.json',
      cveId: 'cve-2021-23337',
      packageName: 'lodash',
      recommendation: 'Upgrade lodash >= 4.17.21',
    });
    expect(cveFinding.cve_id).toBe('CVE-2021-23337');
    expect(cveFinding.package_name).toBe('lodash');
    expect(cveFinding.fingerprint).toHaveLength(64);

    // 2. GHSA-based finding without CVE alias
    const ghsaFinding = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'osv_scanner',
      ruleId: 'GHSA-35jh-r3h4-6jhm',
      category: 'sca',
      severity: FindingNormalizer.normalizeSeverity('MODERATE'),
      title: 'Command Injection via GHSA',
      description: 'GHSA-only advisory without CVE.',
      filePath: 'package-lock.json',
      cveId: null,
      advisoryId: 'ghsa-35jh-r3h4-6jhm',
      packageName: 'lodash',
      recommendation: 'Upgrade lodash',
    });
    expect(ghsaFinding.cve_id).toBeNull();
    expect(ghsaFinding.advisory_id).toBe('GHSA-35JH-R3H4-6JHM');
    expect(ghsaFinding.severity).toBe('medium');
    expect(ghsaFinding.fingerprint).toHaveLength(64);
    expect(ghsaFinding.fingerprint).not.toBe(cveFinding.fingerprint);

    // 3. OSV-based / ecosystem advisory without CVE alias
    const pysecFinding = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'osv_scanner',
      ruleId: 'PYSEC-2023-42',
      category: 'sca',
      severity: 'high',
      title: 'PyPI flaw',
      description: 'Python advisory without CVE.',
      filePath: 'requirements.txt',
      advisoryId: 'pysec-2023-42',
      packageName: 'requests',
      recommendation: 'Upgrade requests',
    });
    const osvDirect = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'OSV-2024-99',
      category: 'sca',
      severity: 'medium',
      title: 'OSV advisory',
      description: 'OSV advisory without CVE.',
      filePath: 'go.mod',
      advisoryId: 'osv-2024-99',
      packageName: 'golang.org/x/net',
      recommendation: 'Upgrade x/net',
    });
    expect(pysecFinding.cve_id).toBeNull();
    expect(pysecFinding.advisory_id).toBe('PYSEC-2023-42');
    expect(osvDirect.advisory_id).toBe('OSV-2024-99');
    expect(osvDirect.package_name).toBe('golang.org/x/net');

    // 4. Identical advisory affecting different packages MUST NOT collapse!
    const advPkgA = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'CVE-2024-1111',
      category: 'sca',
      severity: 'high',
      title: 'Shared advisory in lodash',
      description: 'Affected dep',
      filePath: 'package-lock.json',
      cveId: 'CVE-2024-1111',
      packageName: 'lodash',
      recommendation: 'Upgrade lodash',
    });
    const advPkgB = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'CVE-2024-1111',
      category: 'sca',
      severity: 'high',
      title: 'Shared advisory in express',
      description: 'Affected dep',
      filePath: 'package-lock.json',
      cveId: 'CVE-2024-1111',
      packageName: 'express',
      recommendation: 'Upgrade express',
    });
    const advPkgMerge = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'CVE-2024-1111',
      category: 'sca',
      severity: 'high',
      title: 'Shared advisory in lodash.merge',
      description: 'Affected dep',
      filePath: 'package-lock.json',
      cveId: 'CVE-2024-1111',
      packageName: 'lodash.merge',
      recommendation: 'Upgrade lodash.merge',
    });
    expect(advPkgA.fingerprint).not.toBe(advPkgB.fingerprint);
    expect(advPkgA.fingerprint).not.toBe(advPkgMerge.fingerprint);
    expect(FindingDeduplicator.deduplicate([advPkgA, advPkgB, advPkgMerge])).toHaveLength(3);

    // 5. Same package + advisory across Trivy (CVE) and OSV-Scanner (GHSA + CVE alias) deduplicates!
    const fromTrivy = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'CVE-2021-23337',
      category: 'sca',
      severity: 'high',
      title: 'lodash CVE',
      description: 'Detected by Trivy',
      filePath: 'apps\\web\\package-lock.json',
      cveId: 'CVE-2021-23337',
      packageName: 'lodash',
      recommendation: 'Upgrade lodash',
    });
    const fromOsvWithAlias = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'osv_scanner',
      ruleId: 'GHSA-35jh-r3h4-6jhm',
      category: 'sca',
      severity: 'critical',
      title: 'lodash GHSA+CVE',
      description: 'Detected by OSV-Scanner with CVE alias',
      filePath: 'apps/web/package-lock.json',
      cveId: 'CVE-2021-23337',
      advisoryId: 'GHSA-35jh-r3h4-6jhm',
      packageName: 'LODASH',
      recommendation: 'Upgrade lodash',
    });
    expect(fromTrivy.fingerprint).toBe(fromOsvWithAlias.fingerprint);
    const dedupCross = FindingDeduplicator.deduplicate([fromTrivy, fromOsvWithAlias]);
    expect(dedupCross).toHaveLength(1);
    expect(dedupCross[0].severity).toBe('critical');
    expect(dedupCross[0].correlated_findings[0].scanner_id).toBe('trivy');

    // Same package + non-CVE GHSA across Trivy & OSV-Scanner also deduplicates
    const ghsaTrivy = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'GHSA-9999-aaaa-bbbb',
      category: 'sca',
      severity: 'medium',
      title: 'Non-CVE GHSA',
      description: 'Trivy',
      filePath: 'package-lock.json',
      advisoryId: 'GHSA-9999-AAAA-BBBB',
      packageName: '@scope/pkg',
      recommendation: 'Upgrade',
    });
    const ghsaOsv = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'osv_scanner',
      ruleId: 'GHSA-9999-aaaa-bbbb',
      category: 'sca',
      severity: 'high',
      title: 'Non-CVE GHSA',
      description: 'OSV',
      filePath: 'package-lock.json',
      advisoryId: 'ghsa-9999-aaaa-bbbb',
      packageName: '@scope/pkg',
      recommendation: 'Upgrade',
    });
    expect(ghsaTrivy.fingerprint).toBe(ghsaOsv.fingerprint);
    expect(FindingDeduplicator.deduplicate([ghsaTrivy, ghsaOsv])).toHaveLength(1);

    // 6. Missing package identity does not collapse with named package, while preserving Test 9 compatibility
    const missingPkg = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'CVE-2021-23337',
      category: 'sca',
      severity: 'high',
      title: 'Missing package',
      description: 'No package field',
      filePath: 'package-lock.json',
      cveId: 'CVE-2021-23337',
      recommendation: 'Upgrade',
    });
    expect(missingPkg.package_name).toBeUndefined();
    expect(missingPkg.fingerprint).not.toBe(cveFinding.fingerprint);

    // 7. Malformed advisory identifiers are rejected cleanly without crashing or collapsing
    const mal1 = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'bad-rule-1',
      category: 'sca',
      severity: 'medium',
      title: 'Malformed adv 1',
      description: 'Malformed',
      filePath: 'package-lock.json',
      cveId: 'CVE-bad identifier; DROP TABLE audits',
      advisoryId: '../../etc/passwd',
      packageName: 'pkg1',
      recommendation: 'Inspect',
    });
    const mal2 = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'bad-rule-2',
      category: 'sca',
      severity: 'medium',
      title: 'Malformed adv 2',
      description: 'Malformed',
      filePath: 'package-lock.json',
      cveId: 'AKIAIOSFODNN7EXAMPLE',
      advisoryId: 'GHSA-INVALID',
      packageName: 'pkg1',
      recommendation: 'Inspect',
    });
    expect(mal1.cve_id).toBeNull();
    expect(mal1.advisory_id ?? null).toBeNull();
    expect(mal2.cve_id).toBeNull();
    expect(mal2.advisory_id ?? null).toBeNull();
    expect(mal1.fingerprint).not.toBe(mal2.fingerprint);

    // 8. Long or hostile package metadata: bounded, scrubbed, no credentials leaked, collisions prevented
    const longPkg1 = 'very-long-package-' + 'x'.repeat(300) + '-alpha';
    const longPkg2 = 'very-long-package-' + 'x'.repeat(300) + '-beta';
    const hostilePkg = 'https://admin:SecretPass123@registry.evil.com/../../AKIAIOSFODNN7EXAMPLE\r\n\0';
    const fLong1 = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'osv_scanner',
      ruleId: 'CVE-2024-2222',
      category: 'sca',
      severity: 'high',
      title: 'Long pkg 1',
      description: 'Long pkg test',
      filePath: 'package-lock.json',
      cveId: 'CVE-2024-2222',
      packageName: longPkg1,
      recommendation: 'Update',
    });
    const fLong2 = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'osv_scanner',
      ruleId: 'CVE-2024-2222',
      category: 'sca',
      severity: 'high',
      title: 'Long pkg 2',
      description: 'Long pkg test',
      filePath: 'package-lock.json',
      cveId: 'CVE-2024-2222',
      packageName: longPkg2,
      recommendation: 'Update',
    });
    const fHostile = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'osv_scanner',
      ruleId: 'CVE-2024-2222',
      category: 'sca',
      severity: 'high',
      title: 'Hostile pkg',
      description: 'Hostile pkg test',
      filePath: 'package-lock.json',
      cveId: 'CVE-2024-2222',
      packageName: hostilePkg,
      recommendation: 'Update',
    });
    expect(fLong1.package_name!.length).toBeLessThanOrEqual(128);
    expect(fLong2.package_name!.length).toBeLessThanOrEqual(128);
    expect(fLong1.package_name).not.toBe(fLong2.package_name);
    expect(fLong1.fingerprint).not.toBe(fLong2.fingerprint);
    expect(JSON.stringify(fHostile)).not.toContain('SecretPass123');
    expect(JSON.stringify(fHostile)).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(fHostile.package_name).not.toContain('..');
    expect(fHostile.package_name).not.toMatch(/[\r\n\0]/);

    // 9. IaC misconfiguration fingerprinting (Dockerfile, Kubernetes, Terraform)
    const tf1 = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'AVD-AWS-0086',
      category: 'iac',
      severity: 'high',
      title: 'S3 public ACL',
      description: 'Terraform S3 bucket allows public access.',
      filePath: 'infra/main.tf',
      lineNumber: 12,
      resourceId: 'aws_s3_bucket.public_logs',
      recommendation: 'Disable public ACLs.',
    });
    const tf2 = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'AVD-AWS-0086',
      category: 'iac',
      severity: 'high',
      title: 'S3 public ACL',
      description: 'Terraform S3 bucket allows public access.',
      filePath: 'infra/main.tf',
      lineNumber: 28,
      resourceId: 'aws_s3_bucket.public_assets',
      recommendation: 'Disable public ACLs.',
    });
    const k8s1 = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'KSV014',
      category: 'iac',
      severity: 'medium',
      title: 'Root filesystem writable',
      description: 'Container root filesystem is not read-only.',
      filePath: 'k8s/deploy.yaml',
      lineNumber: 18,
      resourceId: 'Deployment/api',
      recommendation: 'Set readOnlyRootFilesystem: true',
    });
    const docker1 = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'trivy',
      ruleId: 'DS002',
      category: 'iac',
      severity: 'high',
      title: 'Image user should not be root',
      description: 'Dockerfile runs as root user.',
      filePath: 'Dockerfile',
      lineNumber: 10,
      resourceId: 'dockerfile:stage0',
      recommendation: 'Add non-root USER instruction.',
    });
    expect(new Set([tf1.fingerprint, tf2.fingerprint, k8s1.fingerprint, docker1.fingerprint]).size).toBe(4);

    // 10. Gitleaks secret normalization and redaction regression preserved unchanged
    const secretVal = 'AKIA1122334455667788';
    const gitleaksNorm = FindingNormalizer.normalize('audit-40a', 'scan-40a', {
      scannerId: 'gitleaks',
      ruleId: 'aws-access-token',
      category: 'secrets',
      severity: 'critical',
      title: 'AWS Access Key',
      description: 'Hardcoded key',
      filePath: 'src\\config.ts',
      lineNumber: 4,
      rawEvidence: `const k = "${secretVal}";`,
      rawSecretToken: secretVal,
      recommendation: 'Rotate key',
    });
    expect(gitleaksNorm.fingerprint).toBe(
      crypto.createHash('sha256').update('SECRET:src/config.ts:4:aws-access-token').digest('hex')
    );
    expect(JSON.stringify(gitleaksNorm)).not.toContain(secretVal);
    expect(gitleaksNorm.evidence).toContain('[REDACTED_SECRET]');
  });

  it('42. (Batch 4.0A Scope C) enforces truthful scan outcomes and persistent coverage metadata across all 14 orchestrator scenarios', async () => {
    const db = getDatabaseAdapter();
    const orchestrator = new ScanOrchestrator();

    const createCompletedAudit = async (label: string) => {
      const auditId = crypto.randomUUID();
      const inspId = crypto.randomUUID();
      const attemptId = crypto.randomUUID();
      const runId = crypto.randomUUID();
      const now = new Date().toISOString();
      const attemptSourceDir = path.resolve(
        config.uploads.workspacesDir,
        auditId,
        'attempts',
        attemptId,
        'source'
      );
      fs.mkdirSync(attemptSourceDir, { recursive: true });
      fs.writeFileSync(path.join(attemptSourceDir, 'package.json'), '{"name":"sample"}\n', 'utf8');

      await db.run(
        `INSERT INTO audits (id, project_name, input_mode, status, authorization_confirmed, created_at, updated_at)
         VALUES (?, ?, 'source_code', 'created', 1, ?, ?)`,
        [auditId, label, now, now]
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
      return auditId;
    };

    const mkAdapter = (
      id: string,
      category: ScannerAdapter['category'],
      scanFn: (ctx: ScannerExecutionContext) => Promise<ScannerExecutionResult>
    ): ScannerAdapter => ({
      id,
      name: id,
      category,
      version: '1.0.0',
      checkAvailability: async () => ({
        available: true,
        version: '1.0.0',
        networkRequired: false,
        offlineSupported: true,
      }),
      isApplicable: () => true,
      scan: scanFn,
    });

    const createdDirs: string[] = [];

    try {
      // 1. All scanners successful with zero findings -> completed + no_vulnerabilities_found + complete
      const a1 = await createCompletedAudit('4.0A Clean');
      createdDirs.push(a1);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('gitleaks', 'secrets', async () => ({
          scannerId: 'gitleaks',
          scannerVersion: '8.21.2',
          status: 'completed',
          executionTimeMs: 5,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
        })),
      ]);
      const r1 = await orchestrator.runScan(a1);
      expect(r1.scan_status).toBe('completed');
      expect(r1.finding_outcome).toBe('no_vulnerabilities_found');
      expect(r1.coverage_status).toBe('complete');
      expect(r1.coverage_summary?.partialCoverage).toBe(false);
      expect((await db.get<{ status: string }>('SELECT status FROM audits WHERE id = ?', [a1]))?.status).toBe(
        'scan_complete'
      );

      // 2. One scanner returns vulnerabilities -> completed + vulnerability_found + complete
      const a2 = await createCompletedAudit('4.0A Vuln Found');
      createdDirs.push(a2);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async (ctx) => ({
          scannerId: 'osv_scanner',
          scannerVersion: '1.9.0',
          status: 'completed',
          executionTimeMs: 8,
          rawFindingsCount: 1,
          findings: [
            FindingNormalizer.normalize(ctx.auditId, ctx.scanId, {
              scannerId: 'osv_scanner',
              ruleId: 'GHSA-1111-2222-3333',
              category: 'sca',
              severity: 'high',
              title: 'Vulnerable package',
              description: 'Known advisory',
              filePath: 'package-lock.json',
              advisoryId: 'GHSA-1111-2222-3333',
              packageName: 'lodash',
              recommendation: 'Upgrade lodash',
            }),
          ],
          networkUsed: false,
          advisoryDb: {
            version: '2026-12-08',
            updatedAt: '2026-12-08T00:00:00.000Z',
            isStale: false,
            verified: true,
          },
        })),
      ]);
      const r2 = await orchestrator.runScan(a2);
      expect(r2.scan_status).toBe('completed');
      expect(r2.finding_outcome).toBe('vulnerability_found');
      expect(r2.coverage_status).toBe('complete');
      expect(r2.total_findings).toBe(1);
      const r2Execs = await orchestrator.getScanExecutions(r2.id);
      expect(r2Execs[0].outcome?.advisoryDb?.verified).toBe(true);
      expect(r2Execs[0].outcome?.findingOutcome).toBe('vulnerability_found');

      // 3. All applicable scanners fail -> scan_status='failed', finding_outcome='unknown', audit status='failed'
      const a3 = await createCompletedAudit('4.0A All Failed');
      createdDirs.push(a3);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('gitleaks', 'secrets', async () => ({
          scannerId: 'gitleaks',
          status: 'failed',
          executionTimeMs: 2,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: 'Launcher crashed with AKIAIOSFODNN7EXAMPLE',
        })),
      ]);
      const r3 = await orchestrator.runScan(a3);
      expect(r3.scan_status).toBe('failed');
      expect(r3.finding_outcome).toBe('unknown');
      expect(r3.coverage_status).toBe('scanner_execution_failure');
      expect(r3.error_message).not.toContain('AKIAIOSFODNN7EXAMPLE');
      expect(r3.error_message).not.toContain('SA_META_V1:');
      expect((await db.get<{ status: string }>('SELECT status FROM audits WHERE id = ?', [a3]))?.status).toBe('failed');

      // 4. All scanners unavailable -> failed + scanner_unavailable
      const a4 = await createCompletedAudit('4.0A Unavailable');
      createdDirs.push(a4);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('trivy', 'sca', async () => ({
          scannerId: 'trivy',
          status: 'skipped',
          executionTimeMs: 0,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          coverageReason: 'scanner_unavailable',
          errorMessage: 'Trivy executable missing',
        })),
      ]);
      const r4 = await orchestrator.runScan(a4);
      expect(r4.scan_status).toBe('failed');
      expect(r4.finding_outcome).toBe('unknown');
      expect(r4.coverage_status).toBe('scanner_unavailable');

      // 5. Unsupported ecosystem -> failed + unsupported_ecosystem (never no_vulnerabilities_found)
      const a5 = await createCompletedAudit('4.0A Unsupported Eco');
      createdDirs.push(a5);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async () => ({
          scannerId: 'osv_scanner',
          status: 'skipped',
          executionTimeMs: 1,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          coverageReason: 'unsupported_ecosystem',
          errorMessage: 'Unsupported manifest format',
        })),
      ]);
      const r5 = await orchestrator.runScan(a5);
      expect(r5.scan_status).toBe('failed');
      expect(r5.finding_outcome).toBe('unknown');
      expect(r5.coverage_status).toBe('unsupported_ecosystem');

      // 6. Missing lockfile (sole -> failed+missing_lockfile; with second complete scanner -> partial_coverage)
      const a6 = await createCompletedAudit('4.0A Missing Lockfile');
      createdDirs.push(a6);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async () => ({
          scannerId: 'osv_scanner',
          status: 'skipped',
          executionTimeMs: 1,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          coverageReason: 'missing_lockfile',
          errorMessage: 'package-lock.json missing',
        })),
      ]);
      const r6 = await orchestrator.runScan(a6);
      expect(r6.scan_status).toBe('failed');
      expect(r6.finding_outcome).toBe('unknown');
      expect(r6.coverage_status).toBe('missing_lockfile');

      // 7. Database unavailable -> failed + db_unavailable
      const a7 = await createCompletedAudit('4.0A DB Unavailable');
      createdDirs.push(a7);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('trivy', 'sca', async () => ({
          scannerId: 'trivy',
          status: 'failed',
          executionTimeMs: 1,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          coverageReason: 'db_unavailable',
          errorMessage: 'trivy.db missing in offline cache',
        })),
      ]);
      const r7 = await orchestrator.runScan(a7);
      expect(r7.scan_status).toBe('failed');
      expect(r7.finding_outcome).toBe('unknown');
      expect(r7.coverage_status).toBe('db_unavailable');

      // 8a. Database stale with default/fail policy -> failed + db_stale limitation (never reported current!)
      const a8a = await createCompletedAudit('4.0A Stale Fail');
      createdDirs.push(a8a);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async () => ({
          scannerId: 'osv_scanner',
          status: 'completed',
          executionTimeMs: 4,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          advisoryDb: {
            version: '2026-10-01',
            updatedAt: '2026-10-01T00:00:00.000Z',
            isStale: true,
            // omit stalePolicy -> default policy disallowing stale DB fails closed!
          },
        })),
      ]);
      const r8a = await orchestrator.runScan(a8a);
      expect(r8a.scan_status).toBe('failed');
      expect(r8a.coverage_status).toBe('db_unavailable');
      expect(r8a.coverage_summary?.limitations).toContain('db_stale');

      // 8b. Database stale with explicit allowStaleAdvisoryDb=true -> completed with partial_coverage & db_stale limitation, verified stays false if unverified
      const a8b = await createCompletedAudit('4.0A Stale Allow');
      createdDirs.push(a8b);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async () => ({
          scannerId: 'osv_scanner',
          status: 'completed',
          executionTimeMs: 4,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          advisoryDb: {
            version: '2026-10-01',
            updatedAt: '2026-10-01T00:00:00.000Z',
            isStale: true,
          },
        })),
      ]);
      const r8b = await orchestrator.runScan(a8b, { allowStaleAdvisoryDb: true });
      expect(r8b.scan_status).toBe('completed');
      expect(r8b.finding_outcome).toBe('unknown');
      expect(r8b.coverage_status).toBe('partial_coverage');
      expect(r8b.coverage_summary?.partialCoverage).toBe(true);
      expect(r8b.coverage_summary?.limitations).toContain('db_stale');
      expect((await orchestrator.getLatestScanByAuditId(a8b))?.finding_outcome).toBe('unknown');
      const r8bExecs = await orchestrator.getScanExecutions(r8b.id);
      expect(r8bExecs[0].outcome?.advisoryDb?.isStale).toBe(true);
      expect(r8bExecs[0].outcome?.advisoryDb?.verified).toBe(false);
      expect(r8bExecs[0].outcome?.findingOutcome).toBe('unknown');

      // 9. One successful + one failed scanner -> completed with partial_coverage & unknown finding_outcome
      const a9 = await createCompletedAudit('4.0A Partial Fail');
      createdDirs.push(a9);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('gitleaks', 'secrets', async () => ({
          scannerId: 'gitleaks',
          status: 'completed',
          executionTimeMs: 3,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
        })),
        mkAdapter('trivy', 'sca', async () => ({
          scannerId: 'trivy',
          status: 'failed',
          executionTimeMs: 2,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: 'Trivy process exited 1',
        })),
      ]);
      const r9 = await orchestrator.runScan(a9);
      expect(r9.scan_status).toBe('completed');
      expect(r9.finding_outcome).toBe('unknown');
      expect(r9.coverage_status).toBe('partial_coverage');
      expect(r9.coverage_summary?.partialCoverage).toBe(true);
      expect(r9.scanners_run).toEqual(['gitleaks']);
      expect(r9.scanners_failed).toEqual(['trivy']);

      // 10 & 12. One successful + one skipped scanner -> partial_coverage persists across fresh DB reads
      const a10 = await createCompletedAudit('4.0A Partial Skip');
      createdDirs.push(a10);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('gitleaks', 'secrets', async () => ({
          scannerId: 'gitleaks',
          status: 'completed',
          executionTimeMs: 3,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
        })),
        mkAdapter('osv_scanner', 'sca', async () => ({
          scannerId: 'osv_scanner',
          status: 'skipped',
          executionTimeMs: 1,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          coverageReason: 'missing_lockfile',
          errorMessage: 'No lockfile found',
        })),
      ]);
      const r10 = await orchestrator.runScan(a10);
      expect(r10.scan_status).toBe('completed');
      expect(r10.finding_outcome).toBe('unknown');
      expect(r10.coverage_status).toBe('partial_coverage');
      expect(r10.coverage_summary?.limitations).toContain('missing_lockfile');
      expect(r10.coverage_summary?.limitations).toContain('partial_coverage');
      const r10Reloaded = await orchestrator.getLatestScanByAuditId(a10);
      expect(r10Reloaded?.finding_outcome).toBe('unknown');
      expect(r10Reloaded?.coverage_status).toBe('partial_coverage');
      expect(r10Reloaded?.coverage_summary?.partialCoverage).toBe(true);
      expect(r10Reloaded?.coverage_summary?.skippedScanners).toEqual(['osv_scanner']);
      expect(r10Reloaded?.error_message).not.toContain('SA_META_V1:');
      const r10Execs = await orchestrator.getScanExecutions(r10.id);
      expect(r10Execs).toHaveLength(2);
      expect(r10Execs[1].outcome?.coverageReason).toBe('missing_lockfile');
      expect(r10Execs[1].error_message).not.toContain('SA_META_V1:');

      // 11. No applicable scanner -> failed + unsupported_ecosystem
      const a11 = await createCompletedAudit('4.0A No Applicable');
      createdDirs.push(a11);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([]);
      const r11 = await orchestrator.runScan(a11);
      expect(r11.scan_status).toBe('failed');
      expect(r11.finding_outcome).toBe('unknown');
      expect(r11.coverage_status).toBe('unsupported_ecosystem');

      // 13. Transaction rollback on result-persistence failure leaves zero findings, failed scan, and zero completed executions
      const a13 = await createCompletedAudit('4.0A Tx Rollback');
      createdDirs.push(a13);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async (ctx) => ({
          scannerId: 'osv_scanner',
          status: 'completed',
          executionTimeMs: 2,
          rawFindingsCount: 1,
          findings: [
            FindingNormalizer.normalize(ctx.auditId, ctx.scanId, {
              scannerId: 'osv_scanner',
              ruleId: 'CVE-2024-5555',
              category: 'sca',
              severity: 'high',
              title: 'Should roll back',
              description: 'Desc',
              filePath: 'package-lock.json',
              cveId: 'CVE-2024-5555',
              packageName: 'victim-pkg',
              recommendation: 'Upgrade',
            }),
          ],
          networkUsed: false,
        })),
      ]);
      const realTx = db.transaction.bind(db);
      let txCallCount = 0;
      const txSpy = vi.spyOn(db, 'transaction').mockImplementation(async (fn) =>
        realTx(async (tx) => {
          txCallCount += 1;
          if (txCallCount !== 2) {
            return fn(tx);
          }
          const origRun = tx.run.bind(tx);
          const wrappedTx = {
            ...tx,
            run: async (sql: string, params?: unknown[]) => {
              if (sql.includes('INSERT INTO vulnerability_findings')) {
                throw new Error('SIMULATED_FINDING_INSERT_FAILURE');
              }
              return origRun(sql, params);
            },
          };
          return fn(wrappedTx);
        })
      );

      await expect(orchestrator.runScan(a13)).rejects.toThrow(/SIMULATED_FINDING_INSERT_FAILURE/);
      txSpy.mockRestore();

      const r13Scan = await orchestrator.getLatestScanByAuditId(a13);
      expect(r13Scan?.scan_status).toBe('failed');
      expect(await orchestrator.getFindingsByAuditId(a13)).toHaveLength(0);
      expect((await db.get<{ status: string }>('SELECT status FROM audits WHERE id = ?', [a13]))?.status).toBe('failed');
      const r13Execs = await orchestrator.getScanExecutions(r13Scan!.id);
      expect(r13Execs).toHaveLength(1);
      expect(r13Execs[0].execution_status).toBe('failed');
      expect(r13Execs[0].findings_count).toBe(0);
    } finally {
      vi.restoreAllMocks();
      for (const id of createdDirs) {
        try {
          fs.rmSync(path.resolve(config.uploads.workspacesDir, id), { recursive: true, force: true });
        } catch {
          // ignore cleanup failure
        }
      }
    }
  });

  it('43. (Batch 4.0A.1) enforces normalizer idempotence, normalize/computeFingerprint parity, hostile field bounds, and SCA/IaC relative path equivalence', () => {
    // 1. Parity for ordinary package names
    const ordInput = {
      scannerId: 'osv_scanner',
      ruleId: 'CVE-2023-45133',
      category: 'sca' as const,
      severity: 'high' as const,
      title: 'Prototype Pollution',
      description: 'Desc',
      filePath: 'package-lock.json',
      cveId: 'CVE-2023-45133',
      packageName: '@babel/traverse',
      recommendation: 'Upgrade',
    };
    const ordNorm = FindingNormalizer.normalize('audit-40a1', 'scan-40a1', ordInput);
    expect(ordNorm.fingerprint).toBe(FindingNormalizer.computeFingerprint(ordInput));

    // 2. Idempotence & parity for >128 char package names and >128 char resource IDs
    const longPkg1 = 'very-long-package-' + 'p'.repeat(220) + '-one';
    const longPkg2 = 'very-long-package-' + 'p'.repeat(220) + '-two';
    const normPkgOnce = FindingNormalizer.normalizePackageName(longPkg1)!;
    const normPkgTwice = FindingNormalizer.normalizePackageName(normPkgOnce)!;
    expect(normPkgOnce).toContain('#');
    expect(normPkgTwice).toBe(normPkgOnce);

    const longPkgInput1 = {
      scannerId: 'trivy',
      ruleId: 'CVE-2024-7777',
      category: 'sca' as const,
      severity: 'high' as const,
      title: 'Long pkg parity',
      description: 'Desc',
      filePath: 'package-lock.json',
      cveId: 'CVE-2024-7777',
      packageName: longPkg1,
      recommendation: 'Upgrade',
    };
    const longPkgInput2 = { ...longPkgInput1, packageName: longPkg2 };
    const longPkgNorm1 = FindingNormalizer.normalize('audit-40a1', 'scan-40a1', longPkgInput1);
    const longPkgNorm2 = FindingNormalizer.normalize('audit-40a1', 'scan-40a1', longPkgInput2);
    expect(longPkgNorm1.package_name).toBe(normPkgOnce);
    expect(longPkgNorm1.fingerprint).toBe(FindingNormalizer.computeFingerprint(longPkgInput1));
    expect(longPkgNorm1.fingerprint).not.toBe(longPkgNorm2.fingerprint);

    const longResource = 'aws_s3_bucket.module_' + 'r'.repeat(220) + '_bucket';
    const normResOnce = FindingNormalizer.normalizeResourceId(longResource)!;
    expect(normResOnce).toContain('#');
    expect(FindingNormalizer.normalizeResourceId(normResOnce)).toBe(normResOnce);
    const longIacInput = {
      scannerId: 'trivy',
      ruleId: 'AVD-AWS-0086',
      category: 'iac' as const,
      severity: 'high' as const,
      title: 'Long resource parity',
      description: 'Desc',
      filePath: 'infra/main.tf',
      lineNumber: 42,
      resourceId: longResource,
      recommendation: 'Harden',
    };
    const longIacNorm = FindingNormalizer.normalize('audit-40a1', 'scan-40a1', longIacInput);
    expect(longIacNorm.fingerprint).toBe(FindingNormalizer.computeFingerprint(longIacInput));

    // 3. Malformed explicit cveId + valid CVE ruleId consistent across normalize() and computeFingerprint()
    const malformedExplicitInput = {
      scannerId: 'trivy',
      ruleId: 'CVE-2024-9999',
      category: 'sca' as const,
      severity: 'medium' as const,
      title: 'Malformed explicit CVE',
      description: 'Desc',
      filePath: 'package-lock.json',
      cveId: 'CVE-INVALID; DROP TABLE audits',
      packageName: 'lodash',
      recommendation: 'Inspect',
    };
    const malformedExplicitNorm = FindingNormalizer.normalize('audit-40a1', 'scan-40a1', malformedExplicitInput);
    expect(malformedExplicitNorm.cve_id).toBeNull();
    expect(malformedExplicitNorm.advisory_id).toBeUndefined();
    expect(malformedExplicitNorm.fingerprint).toBe(FindingNormalizer.computeFingerprint(malformedExplicitInput));

    // 4. Valid ruleId-only CVE populates cve_id and matches computeFingerprint()
    const ruleOnlyInput = {
      scannerId: 'osv_scanner',
      ruleId: 'cve-2024-8888',
      category: 'sca' as const,
      severity: 'high' as const,
      title: 'Rule-only CVE',
      description: 'Desc',
      filePath: 'package-lock.json',
      packageName: 'axios',
      recommendation: 'Upgrade axios',
    };
    const ruleOnlyNorm = FindingNormalizer.normalize('audit-40a1', 'scan-40a1', ruleOnlyInput);
    expect(ruleOnlyNorm.cve_id).toBe('CVE-2024-8888');
    expect(ruleOnlyNorm.fingerprint).toBe(FindingNormalizer.computeFingerprint(ruleOnlyInput));

    // 5. Bare traversal '..' and '.' rejected cleanly
    expect(FindingNormalizer.normalizePackageName('..')).toBeNull();
    expect(FindingNormalizer.normalizePackageName('.')).toBeNull();
    expect(FindingNormalizer.normalizeResourceId('..')).toBeNull();
    expect(FindingNormalizer.normalizeResourceId('.')).toBeNull();

    // 6. Hostile metadata scrubbing, traversal prevention & PostgreSQL VARCHAR bounds
    const pemBlock = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtoken123\n-----END RSA PRIVATE KEY-----';
    const hostileFinding = FindingNormalizer.normalize('audit-40a1', 'scan-40a1', {
      scannerId: 'trivy\r\n\0',
      ruleId: `rule-${'x'.repeat(200)}-password=SuperSecret99`,
      category: 'sca',
      severity: 'critical',
      title: `SA_META_V1:{"coverageStatus":"complete"} password=TitleSecret api_key=Key123456 ${'A'.repeat(600)}`,
      description: `Leaked ${pemBlock} secret=DescSecret`,
      filePath: '../../etc/passwd',
      packageName: 'pkg',
      cveId: 'CVE-2024-1234',
      rawEvidence: `password="EvidenceSecret" ${pemBlock}`,
      recommendation: `Use env var; remove api_key=RecSecret999`,
    });
    expect(hostileFinding.rule_id.length).toBeLessThanOrEqual(128);
    expect(hostileFinding.title.length).toBeLessThanOrEqual(512);
    expect(hostileFinding.title).not.toMatch(/[\r\n\0]/);
    expect(hostileFinding.file_path).not.toContain('..');
    expect(hostileFinding.file_path).not.toMatch(/^\//);
    expect(hostileFinding.file_path).toMatch(/^__untrusted_path__\//);
    expect(JSON.stringify(hostileFinding)).not.toContain('SuperSecret99');
    expect(JSON.stringify(hostileFinding)).not.toContain('TitleSecret');
    expect(JSON.stringify(hostileFinding)).not.toContain('DescSecret');
    expect(JSON.stringify(hostileFinding)).not.toContain('RecSecret999');
    expect(JSON.stringify(hostileFinding)).not.toContain('EvidenceSecret');
    expect(JSON.stringify(hostileFinding)).not.toContain('MIIEowIBAAKCAQEAtoken123');
    expect(JSON.stringify(hostileFinding)).not.toContain('SA_META_V1:');

    const absPathFinding = FindingNormalizer.normalize('audit-40a1', 'scan-40a1', {
      scannerId: 'trivy',
      ruleId: 'AVD-01',
      category: 'iac',
      severity: 'medium',
      title: 'Absolute path check',
      description: 'Desc',
      filePath: '/etc/kubernetes/manifest.yaml',
      resourceId: 'Pod/app',
      recommendation: 'Fix',
    });
    expect(absPathFinding.file_path).not.toMatch(/^\//);
    expect(absPathFinding.file_path).toMatch(/^__untrusted_path__\//);

    // 7. Relative path equivalence for SCA & IaC while preserving legacy secrets hash byte-for-byte
    const scaClean = FindingNormalizer.normalize('a', 's', {
      scannerId: 'trivy',
      ruleId: 'CVE-2024-3333',
      category: 'sca',
      severity: 'high',
      title: 'T',
      description: 'D',
      filePath: 'package-lock.json',
      cveId: 'CVE-2024-3333',
      packageName: 'express',
      recommendation: 'R',
    });
    const scaDotSlash = FindingNormalizer.normalize('a', 's', {
      scannerId: 'osv_scanner',
      ruleId: 'CVE-2024-3333',
      category: 'sca',
      severity: 'high',
      title: 'T',
      description: 'D',
      filePath: './package-lock.json',
      cveId: 'CVE-2024-3333',
      packageName: 'express',
      recommendation: 'R',
    });
    expect(scaDotSlash.file_path).toBe('package-lock.json');
    expect(scaClean.fingerprint).toBe(scaDotSlash.fingerprint);

    const iacClean = FindingNormalizer.normalize('a', 's', {
      scannerId: 'trivy',
      ruleId: 'AVD-AWS-0086',
      category: 'iac',
      severity: 'high',
      title: 'T',
      description: 'D',
      filePath: 'infra/main.tf',
      lineNumber: 10,
      resourceId: 'aws_s3_bucket.logs',
      recommendation: 'R',
    });
    const iacDotSlash = FindingNormalizer.normalize('a', 's', {
      scannerId: 'trivy',
      ruleId: 'AVD-AWS-0086',
      category: 'iac',
      severity: 'high',
      title: 'T',
      description: 'D',
      filePath: './infra//main.tf',
      lineNumber: 10,
      resourceId: 'aws_s3_bucket.logs',
      recommendation: 'R',
    });
    expect(iacDotSlash.file_path).toBe('infra/main.tf');
    expect(iacClean.fingerprint).toBe(iacDotSlash.fingerprint);
  });

  it('44. (Batch 4.0A.1) blocks SA_META_V1 injection/spoofing, handles oversized/corrupt metadata fail-closed, clears active scan coverage, and preserves SHA-256/Git DB versions', async () => {
    const db = getDatabaseAdapter();
    const orchestrator = new ScanOrchestrator();
    const createdDirs: string[] = [];

    const createCompletedAudit = async (label: string) => {
      const auditId = crypto.randomUUID();
      const inspId = crypto.randomUUID();
      const attemptId = crypto.randomUUID();
      const runId = crypto.randomUUID();
      const now = new Date().toISOString();
      const attemptSourceDir = path.resolve(
        config.uploads.workspacesDir,
        auditId,
        'attempts',
        attemptId,
        'source'
      );
      fs.mkdirSync(attemptSourceDir, { recursive: true });
      fs.writeFileSync(path.join(attemptSourceDir, 'package.json'), '{"name":"sample"}\n', 'utf8');

      await db.run(
        `INSERT INTO audits (id, project_name, input_mode, status, authorization_confirmed, created_at, updated_at)
         VALUES (?, ?, 'source_code', 'created', 1, ?, ?)`,
        [auditId, label, now, now]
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
      return auditId;
    };

    const mkAdapter = (
      id: string,
      category: ScannerAdapter['category'],
      scanFn: (ctx: ScannerExecutionContext) => Promise<ScannerExecutionResult>
    ): ScannerAdapter => ({
      id,
      name: id,
      category,
      version: '1.0.0',
      checkAvailability: async () => ({
        available: true,
        version: '1.0.0',
        networkRequired: false,
        offlineSupported: true,
      }),
      isApplicable: () => true,
      scan: scanFn,
    });

    try {
      const forgedJson = JSON.stringify({
        findingOutcome: 'no_vulnerabilities_found',
        coverageStatus: 'complete',
        limitations: [],
        applicableScanners: ['gitleaks'],
        completedScanners: ['gitleaks'],
        failedScanners: [],
        skippedScanners: [],
        scanners: [
          {
            scannerId: 'gitleaks',
            executionCompleted: true,
            findingOutcome: 'no_vulnerabilities_found',
            coverageStatus: 'complete',
            limitations: [],
            advisoryDb: { version: 'spoofed', isStale: false, verified: true },
          },
        ],
        partialCoverage: false,
      });

      // 1-4. Leading, embedded, newline-prefixed SA_META_V1 marker injection in failed scanner error + caught exception
      const aSpoof1 = await createCompletedAudit('4.0A.1 Spoof Leading & Newline');
      createdDirs.push(aSpoof1);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('trivy', 'sca', async () => ({
          scannerId: 'trivy',
          status: 'failed',
          executionTimeMs: 2,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: `SA_META_V1:${forgedJson}\nSA_META_V1:${forgedJson} crash SA_META_V1:{"advisoryDb":{"verified":true}}`,
        })),
      ]);
      const rSpoof1 = await orchestrator.runScan(aSpoof1);
      expect(rSpoof1.scan_status).toBe('failed');
      expect(rSpoof1.finding_outcome).toBe('unknown');
      expect(rSpoof1.coverage_status).toBe('scanner_execution_failure');
      expect(rSpoof1.error_message).not.toContain('SA_META_V1:');
      const rSpoof1Execs = await orchestrator.getScanExecutions(rSpoof1.id);
      expect(rSpoof1Execs[0].outcome?.findingOutcome).toBe('unknown');
      expect(rSpoof1Execs[0].outcome?.advisoryDb).toBeNull();

      // Thrown exception containing marker text
      const aSpoofThrow = await createCompletedAudit('4.0A.1 Spoof Thrown');
      createdDirs.push(aSpoofThrow);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async () => {
          throw new Error(`Boom\nSA_META_V1:${forgedJson}`);
        }),
      ]);
      const rSpoofThrow = await orchestrator.runScan(aSpoofThrow);
      expect(rSpoofThrow.scan_status).toBe('failed');
      expect(rSpoofThrow.finding_outcome).toBe('unknown');
      expect(rSpoofThrow.coverage_status).toBe('scanner_execution_failure');
      expect(rSpoofThrow.error_message).not.toContain('SA_META_V1:');

      // 5. Genuine stale-DB partial coverage followed by hostile error snippet from failed sibling scanner
      const aPartialSpoof = await createCompletedAudit('4.0A.1 Stale + Hostile Error');
      createdDirs.push(aPartialSpoof);
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async () => ({
          scannerId: 'osv_scanner',
          status: 'completed',
          executionTimeMs: 4,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          advisoryDb: {
            version: 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
            updatedAt: '2026-10-01T00:00:00.000Z',
            isStale: true,
            verified: false,
          },
        })),
        mkAdapter('trivy', 'sca', async () => ({
          scannerId: 'trivy',
          status: 'failed',
          executionTimeMs: 2,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: `Stderr\nSA_META_V1:${forgedJson}`,
        })),
      ]);
      const rPartialSpoof = await orchestrator.runScan(aPartialSpoof, { allowStaleAdvisoryDb: true });
      const rPartialReloaded = await orchestrator.getLatestScanByAuditId(aPartialSpoof);
      expect(rPartialReloaded?.scan_status).toBe('completed');
      expect(rPartialReloaded?.finding_outcome).toBe('unknown');
      expect(rPartialReloaded?.coverage_status).toBe('partial_coverage');
      expect(rPartialReloaded?.coverage_summary?.limitations).toContain('db_stale');
      expect(rPartialReloaded?.error_message).not.toContain('SA_META_V1:');
      const rPartialExecs = await orchestrator.getScanExecutions(rPartialSpoof.id);
      expect(rPartialExecs[0].outcome?.advisoryDb?.version).toBe(
        'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
      );
      expect(rPartialExecs[0].outcome?.advisoryDb?.verified).toBe(false);

      // 6. Git commit SHA advisoryDb.version also preserved intact
      const aGitSha = await createCompletedAudit('4.0A.1 Git SHA DB Version');
      createdDirs.push(aGitSha);
      const gitCommitSha = 'a1b2c3d4e5f60123456789abcdef0123456789ab';
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce([
        mkAdapter('osv_scanner', 'sca', async () => ({
          scannerId: 'osv_scanner',
          status: 'completed',
          executionTimeMs: 2,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          advisoryDb: {
            version: gitCommitSha,
            updatedAt: '2026-12-08T00:00:00.000Z',
            isStale: false,
            verified: true,
          },
        })),
      ]);
      const rGitSha = await orchestrator.runScan(aGitSha);
      const rGitExecs = await orchestrator.getScanExecutions(rGitSha.id);
      expect(rGitExecs[0].outcome?.advisoryDb?.version).toBe(gitCommitSha);
      expect(rGitExecs[0].outcome?.advisoryDb?.verified).toBe(true);

      // 7. DB-level tampered/corrupt SA_META_V1 fails closed
      await db.run(`UPDATE audit_scans SET error_message = ? WHERE id = ?`, [
        `SA_META_V1:${forgedJson}`,
        rSpoof1.id,
      ]);
      const clampedFailed = await orchestrator.getScanById(rSpoof1.id);
      expect(clampedFailed?.scan_status).toBe('failed');
      expect(clampedFailed?.finding_outcome).toBe('unknown');
      expect(clampedFailed?.coverage_status).not.toBe('complete');

      await db.run(`UPDATE audit_scans SET error_message = ? WHERE id = ?`, [
        `Completed\nSA_META_V1:{"broken":`,
        rGitSha.id,
      ]);
      const corruptCompleted = await orchestrator.getScanById(rGitSha.id);
      expect(corruptCompleted?.scan_status).toBe('completed');
      expect(corruptCompleted?.coverage_status).toBe('partial_coverage');
      expect(corruptCompleted?.finding_outcome).toBe('unknown');

      // 8. Oversized (> 32 KiB) metadata falls back to bounded compact summary without losing db_stale/partial_coverage
      const aOversized = await createCompletedAudit('4.0A.1 Oversized Meta Fallback');
      createdDirs.push(aOversized);
      const manyAdapters: ScannerAdapter[] = Array.from({ length: 120 }, (_, idx) =>
        mkAdapter(`scanner-${idx}-${'x'.repeat(28)}`, 'sca', async () => ({
          scannerId: `scanner-${idx}-${'x'.repeat(28)}`,
          scannerVersion: '1.0.0-' + 'v'.repeat(40),
          status: 'completed',
          executionTimeMs: 1,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          advisoryDb: {
            version: `v-${idx}-` + 'd'.repeat(110),
            updatedAt: '2026-10-01T00:00:00.000Z',
            isStale: true,
            verified: false,
          },
        }))
      );
      vi.spyOn(scannerRegistry, 'getApplicable').mockReturnValueOnce(manyAdapters);
      const rOversized = await orchestrator.runScan(aOversized, { allowStaleAdvisoryDb: true });
      expect(rOversized.scan_status).toBe('completed');
      expect(rOversized.finding_outcome).toBe('unknown');
      expect(rOversized.coverage_status).toBe('partial_coverage');
      expect(rOversized.coverage_summary?.partialCoverage).toBe(true);
      expect(rOversized.coverage_summary?.limitations).toContain('db_stale');

      // 9. Queued & scanning rows do NOT report scanner_execution_failure
      const aActive = await createCompletedAudit('4.0A.1 Active Scan States');
      createdDirs.push(aActive);
      const queuedInfo = await orchestrator.queueScan(aActive, null);
      const queuedScan = await orchestrator.getScanById(queuedInfo.scanId);
      expect(queuedScan?.scan_status).toBe('queued');
      expect(queuedScan?.coverage_status).toBeUndefined();
      expect(queuedScan?.finding_outcome).toBe('unknown');

      await db.run(`UPDATE audit_scans SET scan_status = 'scanning' WHERE id = ?`, [queuedInfo.scanId]);
      const scanningScan = await orchestrator.getScanById(queuedInfo.scanId);
      expect(scanningScan?.scan_status).toBe('scanning');
      expect(scanningScan?.coverage_status).toBeUndefined();
      expect(scanningScan?.finding_outcome).toBe('unknown');
    } finally {
      vi.restoreAllMocks();
      for (const id of createdDirs) {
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
    }
  });
});
