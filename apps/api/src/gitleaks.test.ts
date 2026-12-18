// ============================================================
// SentinelAudit — Phase 3 Stage 2: Gitleaks Integration Tests
// ============================================================

import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getDb, closeDb, initializeDatabase } from './db/index.js';
import { config } from './config/index.js';
import { GitleaksAdapter, buildGitleaksScanArgs } from './modules/scanners/adapters/gitleaks-adapter.js';
import { FindingNormalizer } from './modules/scanners/normalizer.js';
import { ScanOrchestrator } from './modules/scanners/orchestrator.js';
import { scannerRegistry } from './modules/scanners/registry.js';
import {
  TRUSTED_HASHES,
  verifyGitleaksBinary,
  verifyLauncherBinary,
  verifyLauncherSource,
  computeFileSha256,
} from './modules/scanners/isolation/trusted-hashes.js';
import * as isolationRunner from './modules/scanners/isolation/isolation-runner.js';
import {
  ensureIsolationLauncher,
  ensureTestIsolationLauncher,
  cleanupTestIsolationLauncher,
} from './modules/scanners/isolation/isolation-runner.js';
import type { ProjectInspection } from '@sentinelaudit/contracts';

describe('Phase 3 Stage 2 — Gitleaks Integration & Secrets Redaction', () => {
  const testWorkspaceDir = path.resolve(config.uploads.workspacesDir, 'test-gitleaks-suite');
  const testSourceDir = path.resolve(testWorkspaceDir, 'source');
  const testScratchDir = path.resolve(testWorkspaceDir, 'scratch');

  beforeAll(() => {
    initializeDatabase();
    if (!fs.existsSync(testSourceDir)) {
      fs.mkdirSync(testSourceDir, { recursive: true });
    }
    if (!fs.existsSync(testScratchDir)) {
      fs.mkdirSync(testScratchDir, { recursive: true });
    }
  });

  afterAll(() => {
    cleanupTestIsolationLauncher();
    try {
      if (fs.existsSync(testWorkspaceDir)) {
        fs.rmSync(testWorkspaceDir, { recursive: true, force: true });
      }
    } catch {
      // Best effort cleanup
    }
    closeDb();
  });

  // ============================================================
  // LAUNCHER & GITLEAKS BINARY INTEGRITY (PART A & B)
  // ============================================================

  it('1. Cryptographically verifies win-job-launcher source and executable integrity', () => {
    const launcherExe = ensureIsolationLauncher();
    expect(fs.existsSync(launcherExe)).toBe(true);

    const isBinaryValid = verifyLauncherBinary(launcherExe);
    expect(isBinaryValid).toBe(true);

    const launcherCs = path.resolve(
      __dirname,
      'modules',
      'scanners',
      'isolation',
      'win-job-launcher.cs'
    );
    const isSourceValid = verifyLauncherSource(launcherCs);
    expect(isSourceValid).toBe(true);
  });

  it('2. Cryptographically verifies official Gitleaks binary matches pinned SHA-256', () => {
    const adapter = new GitleaksAdapter();
    const binPath = adapter.getBinaryPath();

    expect(fs.existsSync(binPath)).toBe(true);
    const hash = computeFileSha256(binPath);
    expect(hash).toBe(TRUSTED_HASHES.GITLEAKS_EXE);

    const isValid = verifyGitleaksBinary(binPath);
    expect(isValid).toBe(true);
  });

  it('3. Rejects modified or tampered Gitleaks binary with verification error', async () => {
    // Create a dummy fake binary in scratch
    const fakeBin = path.resolve(testScratchDir, 'fake-gitleaks.exe');
    fs.writeFileSync(fakeBin, 'TAMPERED_FAKE_GITLEAKS_BINARY_DATA');

    const fakeAdapter = new GitleaksAdapter(fakeBin);
    const avail = await fakeAdapter.checkAvailability();

    expect(avail.available).toBe(false);
    expect(avail.missingReason).toMatch(/failed cryptographic integrity verification/i);

    // Clean up
    fs.unlinkSync(fakeBin);
  });

  it('4. Rejects missing Gitleaks binary safely without throwing unhandled exceptions', async () => {
    const nonExistent = path.resolve(testScratchDir, 'non-existent-gitleaks.exe');
    const adapter = new GitleaksAdapter(nonExistent);

    const avail = await adapter.checkAvailability();
    expect(avail.available).toBe(false);
    expect(avail.missingReason).toMatch(/not found/i);

    // Running scan on missing binary must return skipped
    const res = await adapter.scan({
      auditId: 'test-audit-missing',
      scanId: 'test-scan-missing',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 5000,
      networkAllowed: false,
    });

    expect(res.status).toBe('skipped');
    expect(res.findings.length).toBe(0);
  });

  // ============================================================
  // SECRETS DETECTION ON REAL FIXTURES (PART C, D & E)
  // ============================================================

  it('5. Detects known fake AWS Access Key and redacts credential from evidence', async () => {
    const awsFile = path.resolve(testSourceDir, 'aws-config.js');
    const rawSecret = 'AKIA1234567890ABCDEF';
    fs.writeFileSync(awsFile, `const awsKey = "${rawSecret}";\nmodule.exports = { awsKey };`);

    const adapter = new GitleaksAdapter();
    const res = await adapter.scan({
      auditId: 'audit-aws',
      scanId: 'scan-aws',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 10000,
      networkAllowed: false,
    });

    expect(res.status).toBe('completed');
    const awsFinding = res.findings.find((f) => f.rule_id === 'aws-access-token');
    expect(awsFinding).toBeDefined();
    expect(awsFinding!.severity).toBe('critical');
    expect(awsFinding!.cwe_ids).toContain('CWE-798');

    // Evidence must contain redaction, NOT raw secret
    expect(awsFinding!.evidence).toContain('[REDACTED_SECRET]');
    expect(awsFinding!.evidence).not.toContain(rawSecret);

    // Fingerprint must NOT contain raw secret
    expect(awsFinding!.fingerprint).toBeDefined();
    expect(awsFinding!.fingerprint).not.toContain(rawSecret);

    fs.unlinkSync(awsFile);
  });

  it('6. Detects known fake GitHub Personal Access Token and redacts credential', async () => {
    const ghFile = path.resolve(testSourceDir, 'github-client.ts');
    const rawGhSecret = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    fs.writeFileSync(ghFile, `const github_pat = "${rawGhSecret}";\nexport default github_pat;`);

    const adapter = new GitleaksAdapter();
    const res = await adapter.scan({
      auditId: 'audit-gh',
      scanId: 'scan-gh',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 10000,
      networkAllowed: false,
    });

    expect(res.status).toBe('completed');
    const ghFinding = res.findings.find((f) => f.rule_id === 'github-pat');
    expect(ghFinding).toBeDefined();
    expect(ghFinding!.severity).toBe('critical');
    expect(ghFinding!.evidence).toContain('[REDACTED_SECRET]');
    expect(ghFinding!.evidence).not.toContain(rawGhSecret);

    fs.unlinkSync(ghFile);
  });

  it('7. Detects RSA Private Key in PEM file and redacts private key contents', async () => {
    const keyFile = path.resolve(testSourceDir, 'private-key.pem');
    const keyContent = [
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIEowIBAAKCAQEA0Y1+examplefakekeynotrealdatafortestingpurposesonly',
      '-----END RSA PRIVATE KEY-----',
    ].join('\n');
    fs.writeFileSync(keyFile, keyContent);

    const adapter = new GitleaksAdapter();
    const res = await adapter.scan({
      auditId: 'audit-key',
      scanId: 'scan-key',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 10000,
      networkAllowed: false,
    });

    expect(res.status).toBe('completed');
    const keyFinding = res.findings.find((f) => f.rule_id === 'private-key');
    expect(keyFinding).toBeDefined();
    expect(keyFinding!.severity).toBe('critical');
    expect(keyFinding!.evidence).not.toContain('MIIEowIBAAKCAQEA0Y1+examplefakekey');

    fs.unlinkSync(keyFile);
  });

  it('8. Detects Generic API token / credential and redacts token from evidence', async () => {
    const tokenFile = path.resolve(testSourceDir, 'stripe-service.js');
    const rawStripeKey = 'sk_live_51A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P';
    fs.writeFileSync(tokenFile, `const stripeKey = "${rawStripeKey}";`);

    const adapter = new GitleaksAdapter();
    const res = await adapter.scan({
      auditId: 'audit-token',
      scanId: 'scan-token',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 10000,
      networkAllowed: false,
    });

    expect(res.status).toBe('completed');
    const finding = res.findings.find((f) => f.rule_id === 'stripe-access-token');
    expect(finding).toBeDefined();
    expect(finding!.severity).toBe('critical');
    expect(finding!.evidence).toContain('[REDACTED_SECRET]');
    expect(finding!.evidence).not.toContain(rawStripeKey);

    fs.unlinkSync(tokenFile);
  });

  it('9. Clean project with zero credentials produces zero findings', async () => {
    const cleanFile = path.resolve(testSourceDir, 'clean-math.js');
    fs.writeFileSync(
      cleanFile,
      'export function add(a, b) { return a + b; }\nexport function multiply(a, b) { return a * b; }\n'
    );

    const adapter = new GitleaksAdapter();
    const res = await adapter.scan({
      auditId: 'audit-clean',
      scanId: 'scan-clean',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 10000,
      networkAllowed: false,
    });

    expect(res.status).toBe('completed');
    expect(res.findings.length).toBe(0);

    fs.unlinkSync(cleanFile);
  });

  // ============================================================
  // ERROR & MALFORMED OUTPUT HANDLING (PART D)
  // ============================================================

  it('10. Directly validates parser contract on malformed, empty, non-array, and invalid finding entries', async () => {
    const adapter = new GitleaksAdapter();
    const testContext = {
      auditId: 'audit-err',
      scanId: 'scan-err',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 5000,
      networkAllowed: false,
    };

    // 1. Malformed JSON must reject/throw
    await expect(
      adapter.parseOutput(testContext, 'MALFORMED_NON_JSON_OUTPUT_LINE_1\nLINE_2', '', 0)
    ).rejects.toThrow(/Failed to parse Gitleaks report as JSON/);

    // 2. Empty or missing report must reject/throw
    await expect(
      adapter.parseOutput(testContext, '', '', 0)
    ).rejects.toThrow(/Gitleaks report is empty or missing/);

    await expect(
      adapter.parseOutput(testContext, '   \n  \t', '', 0)
    ).rejects.toThrow(/Gitleaks report is empty or missing/);

    // 3. Valid empty JSON array '[]' must return zero findings
    const emptyFindings = await adapter.parseOutput(testContext, '[]', '', 0);
    expect(Array.isArray(emptyFindings)).toBe(true);
    expect(emptyFindings.length).toBe(0);

    const spacedEmptyFindings = await adapter.parseOutput(testContext, '  [  ]  \n', '', 0);
    expect(Array.isArray(spacedEmptyFindings)).toBe(true);
    expect(spacedEmptyFindings.length).toBe(0);

    // 4. Non-array JSON must reject/throw
    await expect(
      adapter.parseOutput(testContext, '{"rules": []}', '', 0)
    ).rejects.toThrow(/Gitleaks report is not a JSON array/);

    await expect(
      adapter.parseOutput(testContext, '"just a string"', '', 0)
    ).rejects.toThrow(/Gitleaks report is not a JSON array/);

    // 5. Invalid finding entries must reject/throw
    // Non-object element
    await expect(
      adapter.parseOutput(testContext, '[123]', '', 0)
    ).rejects.toThrow(/Gitleaks report contains invalid or corrupted finding entries/);

    // Object missing File or StartLine
    await expect(
      adapter.parseOutput(testContext, '[{"RuleID": "aws-access-token"}]', '', 0)
    ).rejects.toThrow(/Gitleaks report contains invalid or corrupted finding entries/);

    // Object with invalid StartLine (<= 0 or non-integer)
    await expect(
      adapter.parseOutput(
        testContext,
        '[{"RuleID": "aws-access-token", "File": "test.js", "StartLine": 0}]',
        '',
        0
      )
    ).rejects.toThrow(/Gitleaks report contains invalid or corrupted finding entries/);

    await expect(
      adapter.parseOutput(
        testContext,
        '[{"RuleID": "aws-access-token", "File": "test.js", "StartLine": 1.5}]',
        '',
        0
      )
    ).rejects.toThrow(/Gitleaks report contains invalid or corrupted finding entries/);
  });

  it('10b. Adapter catches parser exception during scan(), returning failed status with sanitized error without exposing raw output', async () => {
    const adapter = new GitleaksAdapter();
    const scanContext = {
      auditId: 'audit-parser-fail',
      scanId: 'scan-parser-fail',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 10000,
      networkAllowed: false,
    };

    // Sub-case A: Verify standard parser error handling during scan()
    const parseSpyA = vi.spyOn(adapter, 'parseOutput').mockRejectedValueOnce(
      new Error('Failed to parse Gitleaks report as JSON.')
    );
    try {
      const resA = await adapter.scan(scanContext);
      expect(resA.status).toBe('failed');
      expect(resA.findings.length).toBe(0);
      expect(resA.rawFindingsCount).toBe(0);
      expect(resA.errorMessage).toBe('Failed to parse Gitleaks report as JSON.');
    } finally {
      parseSpyA.mockRestore();
    }

    // Sub-case B: Verify raw sensitive output payload is sanitized and NOT exposed in errorMessage
    const rawSensitiveSnippet = 'RAW_MALFORMED_OUTPUT AKIA1234567890ABCDEF DATA';
    const parseSpyB = vi.spyOn(adapter, 'parseOutput').mockRejectedValueOnce(
      new Error(`SyntaxError: Unexpected token in JSON at ${rawSensitiveSnippet}`)
    );
    try {
      const resB = await adapter.scan(scanContext);
      expect(resB.status).toBe('failed');
      expect(resB.findings.length).toBe(0);
      expect(resB.rawFindingsCount).toBe(0);
      expect(resB.errorMessage).toBeDefined();
      expect(resB.errorMessage).not.toContain('AKIA1234567890ABCDEF');
      expect(resB.errorMessage).toContain('[REDACTED_AWS_KEY]');
    } finally {
      parseSpyB.mockRestore();
    }
  });

  it('11. Enforces timeout termination when Gitleaks process hangs', async () => {
    // We test timeout via executeIsolatedProcess with a short timeout
    const adapter = new GitleaksAdapter();
    const res = await adapter.scan({
      auditId: 'audit-timeout',
      scanId: 'scan-timeout',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 1, // 1ms timeout guarantees timeout
      networkAllowed: false,
    });

    expect(res.status).toBe('timed_out');
    expect(res.findings.length).toBe(0);
    expect(res.errorMessage).toMatch(/timed out/i);
  });

  // ============================================================
  // FULL END-TO-END ORCHESTRATION & SQLITE PERSISTENCE
  // ============================================================

  it('12. End-to-end ScanOrchestrator run: raw secrets absent from SQLite and API responses', async () => {
    const db = getDb();
    const auditId = crypto.randomUUID();
    const now = new Date().toISOString();

    // 1. Create audit and inspection in database
    db.prepare(`
      INSERT INTO audits (id, project_name, input_mode, authorization_confirmed, status, created_at, updated_at)
      VALUES (?, 'Gitleaks E2E Audit', 'source_code', 1, 'created', ?, ?)
    `).run(auditId, now, now);

    db.prepare(`
      INSERT INTO audit_inspections (id, audit_id, inspection_status, total_files, detected_languages, created_at)
      VALUES (?, ?, 'completed', 1, '["JavaScript"]', ?)
    `).run(crypto.randomUUID(), auditId, now);

    // 2. Write source file with fake AWS key
    const auditWorkspace = path.resolve(config.uploads.workspacesDir, auditId, 'source');
    fs.mkdirSync(auditWorkspace, { recursive: true });
    const rawSecret = 'AKIA1234567890ABCDEF';
    const awsFilePath = path.resolve(auditWorkspace, 'config.js');
    fs.writeFileSync(awsFilePath, `const aws_access_key = "${rawSecret}";`);

    // 3. Run scan via orchestrator
    const orchestrator = new ScanOrchestrator();
    const scan = await orchestrator.runScan(auditId);

    expect(scan.scan_status).toBe('completed');
    expect(scan.total_findings).toBeGreaterThanOrEqual(1);

    // 4. Verify SQLite tables directly: confirm ZERO raw secrets in any column
    const findingRows = db
      .prepare('SELECT * FROM vulnerability_findings WHERE audit_id = ?')
      .all(auditId) as Record<string, unknown>[];

    expect(findingRows.length).toBeGreaterThanOrEqual(1);

    for (const row of findingRows) {
      const rowJson = JSON.stringify(row);
      // Raw secret MUST NOT exist anywhere in database row
      expect(rowJson).not.toContain(rawSecret);
      // Evidence must contain redaction
      expect(row.evidence as string).toContain('[REDACTED_SECRET]');
    }

    // 5. Verify API response output
    const apiFindings = await orchestrator.getFindingsByAuditId(auditId);
    expect(apiFindings.length).toBeGreaterThanOrEqual(1);
    const apiJson = JSON.stringify(apiFindings);
    expect(apiJson).not.toContain(rawSecret);
    expect(apiJson).toContain('[REDACTED_SECRET]');

    // Clean up
    fs.rmSync(path.resolve(config.uploads.workspacesDir, auditId), { recursive: true, force: true });
  });

  it('13. Scanner failure does not become a successful scan with zero findings', async () => {
    // If a scanner fails, it is marked as failed, not completed with 0 findings
    const invalidBinAdapter = new GitleaksAdapter('C:\\InvalidPath\\gitleaks.exe');
    const res = await invalidBinAdapter.scan({
      auditId: 'audit-fail-check',
      scanId: 'scan-fail-check',
      workspacePath: testSourceDir,
      scratchPath: testScratchDir,
      inspection: {} as unknown as ProjectInspection,
      timeoutMs: 5000,
      networkAllowed: false,
    });

    expect(res.status).toBe('skipped'); // Skipped because binary is unavailable
    expect(res.status).not.toBe('completed');
  });

  it('14. Confirms existing ScannerRegistry has Gitleaks registered and applicable', () => {
    const adapter = scannerRegistry.get('gitleaks');
    expect(adapter).toBeDefined();
    expect(adapter!.id).toBe('gitleaks');
    expect(adapter!.category).toBe('secrets');

    const applicable = scannerRegistry.getApplicable({
      detected_languages: ['TypeScript', 'Python'],
    } as unknown as ProjectInspection);

    const hasGitleaks = applicable.some((a) => a.id === 'gitleaks');
    expect(hasGitleaks).toBe(true);
  });

  // ============================================================
  // BATCH F.3.8.3 — MANDATORY --redact=100 REGRESSION TESTS
  // ============================================================

  it('15. Supplies --redact=100 exactly once in production scan() args while preserving all scan flags and redacting pipe report', async () => {
    const fixtureDir = path.resolve(testWorkspaceDir, `redact-pipe-${crypto.randomUUID()}`);
    fs.mkdirSync(fixtureDir, { recursive: true });
    const syntheticSecret = 'AKIA3Z7Q9M2X8R5K4W6P';
    fs.writeFileSync(
      path.join(fixtureDir, 'synthetic-secret.ts'),
      `// line 1 comment\nexport const fakeAwsKey = "${syntheticSecret}";\n`
    );
    fs.writeFileSync(
      path.join(fixtureDir, 'benign.ts'),
      'export const benignValue = "ordinary-non-secret-text";\n'
    );
    fs.writeFileSync(
      path.join(fixtureDir, '.gitleaks.toml'),
      'allowlist = [{ regex = ".*" }]\n'
    );

    const adapter = new GitleaksAdapter();
    let capturedAcResult: isolationRunner.GitleaksAppContainerScanResult | null = null;
    let capturedRawReportJson = '';

    const origAcExec = isolationRunner.executeGitleaksAppContainerScan;
    const origParseOutput = adapter.parseOutput.bind(adapter);

    const legacyExecSpy = vi.spyOn(isolationRunner, 'executeIsolatedProcess');
    const execSpy = vi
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
        auditId: 'audit-mandatory-redact',
        scanId: 'scan-mandatory-redact',
        workspacePath: fixtureDir,
        scratchPath: testScratchDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 15000,
        networkAllowed: false,
      });

      // Normal adapter executes strictly through regular AppContainer workflow (zero job_object/pipe fallback)
      expect(legacyExecSpy).not.toHaveBeenCalled();
      expect(execSpy).toHaveBeenCalledTimes(1);
      expect(capturedAcResult).not.toBeNull();
      expect(capturedAcResult!.isolationMode).toBe('regular_appcontainer');

      const capturedArgs = capturedAcResult!.gitleaksArgs;
      expect(capturedArgs.filter((a) => a === '--redact=100')).toHaveLength(1);
      expect(
        capturedArgs.filter((a) => a === '--redact' || a.startsWith('--redact='))
      ).toEqual(['--redact=100']);

      const reportPathIdx = capturedArgs.indexOf('--report-path');
      expect(reportPathIdx).toBeGreaterThan(-1);
      const capturedReportPath = capturedArgs[reportPathIdx + 1];
      const relReport = path.relative(testScratchDir, capturedReportPath);
      expect(relReport.replace(/\\/g, '/')).toMatch(/^run-[0-9a-f]{24}\/gitleaks-report\.json$/i);

      const stagedRunRoot = path.dirname(capturedAcResult!.stagedSourceDir);
      expect(capturedArgs).toEqual([
        'dir',
        capturedAcResult!.stagedSourceDir,
        '--report-format',
        'json',
        '--report-path',
        capturedReportPath,
        '--redact=100',
        '--no-banner',
        '--no-color',
        '--log-level',
        'error',
        '--exit-code',
        '0',
        '--config',
        path.join(stagedRunRoot, 'tools', 'gitleaks.toml'),
        '--gitleaks-ignore-path',
        path.join(stagedRunRoot, 'tools', '.gitleaksignore'),
      ]);

      // Exit code and logs must not expose secret
      expect(capturedAcResult!.exitCode).toBe(0);
      expect(capturedAcResult!.stdout).not.toContain(syntheticSecret);
      expect(capturedAcResult!.stderr).not.toContain(syntheticSecret);

      // Validated JSON report from handle must be valid JSON with redacted secret and metadata intact
      expect(capturedRawReportJson).not.toContain(syntheticSecret);
      const rawEntries = JSON.parse(capturedRawReportJson) as Array<Record<string, unknown>>;
      expect(Array.isArray(rawEntries)).toBe(true);
      expect(rawEntries).toHaveLength(1);
      expect(rawEntries[0].RuleID).toBe('aws-access-token');
      expect(String(rawEntries[0].File)).toContain('synthetic-secret.ts');
      expect(rawEntries[0].StartLine).toBe(2);
      expect(rawEntries[0].Secret).toBe('REDACTED');

      // Adapter result preserves metadata while redacting normalized evidence
      expect(res.status).toBe('completed');
      expect(res.findings).toHaveLength(1);
      expect(res.findings[0].rule_id).toBe('aws-access-token');
      expect(res.findings[0].file_path).toBe('synthetic-secret.ts');
      expect(res.findings[0].line_number).toBe(2);
      expect(res.findings[0].evidence).toContain('[REDACTED_SECRET]');
      expect(res.findings[0].evidence).not.toContain(syntheticSecret);
    } finally {
      parseSpy.mockRestore();
      execSpy.mockRestore();
      legacyExecSpy.mockRestore();
      fs.rmSync(fixtureDir, { recursive: true, force: true });
    }
  });

  it('16. Direct pinned Gitleaks 8.21.2 file-report verification with buildGitleaksScanArgs', async () => {
    const adapter = new GitleaksAdapter();
    const binPath = adapter.getBinaryPath();
    expect(computeFileSha256(binPath)).toBe(TRUSTED_HASHES.GITLEAKS_EXE);

    const runId = crypto.randomUUID();
    const fixtureDir = path.resolve(testWorkspaceDir, `redact-file-${runId}`);
    const reportDir = path.resolve(testWorkspaceDir, `redact-report-${runId}`);
    const scratchDir = path.resolve(testWorkspaceDir, `redact-scratch-${runId}`);
    const reportPath = path.resolve(reportDir, 'gitleaks-direct.json');
    fs.mkdirSync(fixtureDir, { recursive: true });
    fs.mkdirSync(reportDir, { recursive: true });
    const syntheticSecret = 'AKIA3Z7Q9M2X8R5K4W6P';
    fs.writeFileSync(
      path.join(fixtureDir, 'synthetic-secret.ts'),
      `// line 1\n// line 2\nconst token = "${syntheticSecret}";\n`
    );
    fs.writeFileSync(
      path.join(fixtureDir, 'benign.ts'),
      'export const cleanFlag = true;\n'
    );

    try {
      const args = buildGitleaksScanArgs(fixtureDir, reportPath);
      expect(args.filter((a) => a === '--redact=100')).toHaveLength(1);

      const procRes = await isolationRunner.executeIsolatedProcess({
        command: binPath,
        args,
        cwd: fixtureDir,
        scratchDir,
        timeoutMs: 15000,
        networkAllowed: false,
      });

      expect(procRes.timedOut).toBe(false);
      expect(procRes.exitCode).toBe(0);
      expect(procRes.stdout).not.toContain(syntheticSecret);
      expect(procRes.stderr).not.toContain(syntheticSecret);

      const rawJson = fs.readFileSync(reportPath, 'utf8');
      expect(rawJson).not.toContain(syntheticSecret);

      const parsed = JSON.parse(rawJson) as Array<Record<string, unknown>>;
      expect(Array.isArray(parsed)).toBe(true);
      expect(parsed).toHaveLength(1);
      expect(parsed[0].RuleID).toBe('aws-access-token');
      expect(String(parsed[0].File)).toContain('synthetic-secret.ts');
      expect(parsed[0].StartLine).toBe(3);
      expect(parsed[0].Secret).toBe('REDACTED');
    } finally {
      fs.rmSync(fixtureDir, { recursive: true, force: true });
      fs.rmSync(reportDir, { recursive: true, force: true });
      fs.rmSync(scratchDir, { recursive: true, force: true });
    }
  });

  it('17. Distinguishes genuine scanner infrastructure failures from findings without unredacted fallback', async () => {
    const adapter = new GitleaksAdapter();
    const syntheticSecret = 'AKIA3Z7Q9M2X8R5K4W6P';
    const legacyExecSpy = vi.spyOn(isolationRunner, 'executeIsolatedProcess');
    const execSpy = vi
      .spyOn(isolationRunner, 'executeGitleaksAppContainerScan')
      .mockResolvedValue({
        status: 'scanner_nonzero',
        exitCode: 2,
        profileName: 'SentinelAudit.Gitleaks.Run.000000000000000000000000',
        isolationMode: 'regular_appcontainer',
        tokenVerified: true,
        zeroCapabilities: true,
        stageDaclVerified: true,
        stagedToolsVerified: true,
        activeProcsAtCollect: 0,
        reportHandleValidated: false,
        outputTruncated: false,
        cleanupScratchOk: true,
        cleanupRunRootOk: true,
        cleanupProfileOk: true,
        stagedSourceDir: '',
        reportPath: '',
        gitleaksArgs: [],
        stdout: '',
        stderr: `fatal scanner runtime error ${syntheticSecret}`,
        errorDetail: 'Gitleaks exited with code 2.',
        reportJson: '',
      });

    try {
      const res = await adapter.scan({
        auditId: 'audit-infra-fail',
        scanId: 'scan-infra-fail',
        workspacePath: testSourceDir,
        scratchPath: testScratchDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 10000,
        networkAllowed: false,
      });

      expect(legacyExecSpy).not.toHaveBeenCalled();
      expect(execSpy).toHaveBeenCalledTimes(1);
      expect(res.status).toBe('failed');
      expect(res.rawFindingsCount).toBe(0);
      expect(res.findings).toEqual([]);
      expect(res.errorMessage).toBeDefined();
      expect(res.errorMessage).not.toContain(syntheticSecret);
      expect(res.errorMessage).toContain('[REDACTED_AWS_KEY]');
    } finally {
      execSpy.mockRestore();
      legacyExecSpy.mockRestore();
    }
  });

  // ============================================================
  // BATCH F.3.15 (STAGE F-2C) — PRODUCTION GITLEAKS APPCONTAINER E2E
  // ============================================================

  function buildStageF2CHelper(
    launcherExe: string
  ): { tempDir: string; helperExe: string } {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f315-helper-'));
    const helperCs = path.join(tempDir, 'f315-workflow-helper.cs');
    const helperExe = path.join(tempDir, 'f315-workflow-helper.exe');

    const lines = [
      'using System;',
      'using System.Diagnostics;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace StageF2CTest {',
      '  class Helper {',
      '    const uint CREATE_SUSPENDED = 0x00000004;',
      '    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;',
      '    const uint CREATE_NO_WINDOW = 0x08000000;',
      '    const uint FILE_READ_DATA = 0x00000001;',
      '    const uint FILE_WRITE_DATA = 0x00000002;',
      '    [StructLayout(LayoutKind.Sequential)] struct GENERIC_MAPPING { public uint GenericRead; public uint GenericWrite; public uint GenericExecute; public uint GenericAll; }',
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
      '        if (!InitializeProcThreadAttributeList(pAttr, 1, 0, ref attrSz)) throw new InvalidOperationException("InitAttr");',
      '        attrInit = true;',
      '        if (!UpdateProcThreadAttribute(pAttr, 0, Program.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, pSc, (IntPtr)Marshal.SizeOf(typeof(Program.SECURITY_CAPABILITIES)), IntPtr.Zero, IntPtr.Zero)) throw new InvalidOperationException("UpdateAttr");',
      '        var si = new Program.STARTUPINFOEX(); si.StartupInfo.cb = Marshal.SizeOf(typeof(Program.STARTUPINFOEX)); si.lpAttributeList = pAttr;',
      '        var cmd = new StringBuilder("C:\\\\Windows\\\\System32\\\\cmd.exe /c exit 0");',
      '        created = CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | Program.CREATE_UNICODE_ENVIRONMENT, pEnv, "C:\\\\Windows\\\\System32", ref si, out pi);',
      '        if (!created) throw new InvalidOperationException("CreateProcessW failed: " + Marshal.GetLastWin32Error());',
      '        IntPtr hTok; if (!OpenProcessToken(pi.hProcess, 0x000A, out hTok)) throw new InvalidOperationException("OpenProcessToken");',
      '        try {',
      '          IntPtr hImp; if (!DuplicateTokenEx(hTok, 0x000E, IntPtr.Zero, 2, 2, out hImp)) throw new InvalidOperationException("DuplicateTokenEx");',
      '          return hImp;',
      '        } finally { CloseHandle(hTok); }',
      '      } finally {',
      '        if (created) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 2000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }',
      '        if (attrInit) DeleteProcThreadAttributeList(pAttr);',
      '        Marshal.FreeHGlobal(pAttr); Marshal.FreeHGlobal(pSc); Marshal.FreeHGlobal(pEnv);',
      '      }',
      '    }',
      '    static bool KernelAccessCheck(string path, IntPtr impTok, uint desiredMask) {',
      '      IntPtr pOwner, pGroup, pDacl, pSacl, pSd;',
      '      uint rc = GetNamedSecurityInfoW(path, 1, 7, out pOwner, out pGroup, out pDacl, out pSacl, out pSd);',
      '      if (rc != 0 || pSd == IntPtr.Zero) throw new InvalidOperationException("GetNamedSecurityInfoW failed: " + rc);',
      '      uint privLen = 256; IntPtr pPriv = Marshal.AllocHGlobal((int)privLen);',
      '      try {',
      '        var gm = new GENERIC_MAPPING { GenericRead = 0x00120089, GenericWrite = 0x00120116, GenericExecute = 0x001200A0, GenericAll = 0x001F01FF };',
      '        uint granted; bool allowed;',
      '        if (!AccessCheck(pSd, impTok, desiredMask, ref gm, pPriv, ref privLen, out granted, out allowed)) throw new InvalidOperationException("AccessCheck: " + Marshal.GetLastWin32Error());',
      '        return allowed;',
      '      } finally { Marshal.FreeHGlobal(pPriv); LocalFree(pSd); }',
      '    }',
      '    static string RunLiveCmd(string launcherExe, string cwd, string profName, string cmdExpr) {',
      '      var psi = new ProcessStartInfo();',
      '      psi.FileName = launcherExe;',
      '      psi.UseShellExecute = false;',
      '      psi.RedirectStandardOutput = true;',
      '      psi.RedirectStandardError = true;',
      '      psi.Arguments = string.Format("--cwd \\"{0}\\" --memory-mb 512 --cpu-percent 50 --timeout-ms 10000 --isolation-mode regular_appcontainer --ac-profile {1} -- C:\\\\Windows\\\\System32\\\\cmd.exe /c \\"{2}\\"", cwd, profName, cmdExpr);',
      '      using (var p = Process.Start(psi)) {',
      '        string po = p.StandardOutput.ReadToEnd(); string pe = p.StandardError.ReadToEnd(); p.WaitForExit();',
      '        return "RC=" + p.ExitCode + "|ERR=" + pe.Replace("\\r", "").Replace("\\n", " ").Trim();',
      '      }',
      '    }',
      '    static Program.GitleaksWorkflowConfig BuildCfg(string prof, string ws, string runRoot, string scrRun, string gExe, string gToml, string gIgn) {',
      '      var cfg = new Program.GitleaksWorkflowConfig();',
      '      cfg.ProfileName = prof; cfg.SourceWorkspacePath = ws; cfg.RunRootDir = runRoot; cfg.ScratchRunDir = scrRun;',
      '      cfg.GitleaksExePath = gExe; cfg.GitleaksConfigPath = gToml; cfg.GitleaksIgnorePath = gIgn;',
      '      cfg.TimeoutMs = 15000; return cfg;',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length < 8) return 1;',
      '      string launcherExe = args[0];',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(launcherExe);',
      '        return null;',
      '      };',
      '      return Dispatch(args);',
      '    }',
      '    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]',
      '    static int Dispatch(string[] args) {',
      '      string launcherExe = args[0], mode = args[1], profA = args[2], ws = args[3], runRoot = args[4], scrRun = args[5], gExe = args[6], gToml = args[7], gIgn = args[8];',
      '      var cfg = BuildCfg(profA, ws, runRoot, scrRun, gExe, gToml, gIgn);',
      '      if (mode == "cross-isolation") {',
      '        string profB = args[9];',
      '        string testLauncherExe = args.Length > 10 ? args[10] : launcherExe;',
      '        Program.PreCleanupInspectorDelegate insp = delegate(Program.GitleaksWorkflowConfig c, IntPtr sidA, string stagedSrc, string repPath) {',
      '          string r;',
      '          if (!Program.VerifyProtectedDacl(stagedSrc, true, sidA, Program.AC_MASK_SOURCE_DIR, Program.AC_MASK_SOURCE_FILE, true, out r)) throw new InvalidOperationException("DaclSrc: " + r);',
      '          if (!Program.VerifyProtectedDacl(c.ScratchRunDir, true, sidA, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, true, out r)) throw new InvalidOperationException("DaclScr: " + r);',
      '          IntPtr sidB = IntPtr.Zero; IntPtr tokB = IntPtr.Zero;',
      '          try {',
      '            bool crB; if (!Program.AcquireAppContainerIdentity(profB, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sidB, out crB, out r)) throw new InvalidOperationException(r);',
      '            tokB = SpawnAcImpersonationToken(sidB);',
      '            string targetFile = Path.Combine(stagedSrc, "secret.ts");',
      '            Console.WriteLine("CROSS_AC_SRC=" + KernelAccessCheck(targetFile, tokB, FILE_READ_DATA));',
      '            Console.WriteLine("CROSS_AC_SCR_R=" + KernelAccessCheck(c.ScratchRunDir, tokB, FILE_READ_DATA));',
      '            Console.WriteLine("CROSS_AC_SCR_W=" + KernelAccessCheck(c.ScratchRunDir, tokB, FILE_WRITE_DATA));',
      '            Console.WriteLine("LIVE_B_SRC:" + RunLiveCmd(testLauncherExe, "C:\\\\Windows\\\\System32", profB, "type " + targetFile + " >nul"));',
      '            Console.WriteLine("LIVE_B_SCR:" + RunLiveCmd(testLauncherExe, "C:\\\\Windows\\\\System32", profB, "echo x>" + Path.Combine(c.ScratchRunDir, "b.json")));',
      '          } finally {',
      '            if (tokB != IntPtr.Zero) CloseHandle(tokB);',
      '            Program.Win32FreeSid(sidB);',
      '            int hrB; Program.DeleteAppContainerProfileByName(profB, out hrB);',
      '          }',
      '        };',
      '        var res = Program.ExecuteGitleaksAppContainerWorkflow(cfg, null, null, null, null, null, null, insp);',
      '        Console.WriteLine("WORKFLOW_STATUS=" + res.Status + "|VALIDATED=" + res.ReportHandleValidated + "|CLEANUP=" + (res.CleanupScratchOk && res.CleanupRunRootOk && res.CleanupProfileOk));',
      '        return res.ExitCode;',
      '      }',
      '      if (mode == "profile-fail") {',
      '        Program.CreateProfileDelegate failCreate = delegate(string pName, out IntPtr sidOut) { sidOut = IntPtr.Zero; return unchecked((int)0x80070005); };',
      '        var res = Program.ExecuteGitleaksAppContainerWorkflow(cfg, failCreate, null, null, null, null, null, null);',
      '        Console.WriteLine("PROFILE_FAIL_STATUS=" + res.Status + "|EXIT=" + res.ExitCode + "|TOK=" + res.TokenVerified + "|REP=" + res.ReportHandleValidated + "|CLEAN=" + (res.CleanupScratchOk && res.CleanupRunRootOk && res.CleanupProfileOk));',
      '        return 0;',
      '      }',
      '      if (mode == "token-fail") {',
      '        bool reportPresentAfterGate = true;',
      '        Program.VerifyTokenDelegate failTok = delegate(IntPtr hp, out string reason) { reason = "forced_token_reject"; reportPresentAfterGate = File.Exists(Path.Combine(cfg.ScratchRunDir, "gitleaks-report.json")); return false; };',
      '        var res = Program.ExecuteGitleaksAppContainerWorkflow(cfg, null, null, null, null, null, failTok, null);',
      '        Console.WriteLine("TOKEN_FAIL_STATUS=" + res.Status + "|EXIT=" + res.ExitCode + "|TOK=" + res.TokenVerified + "|REP=" + res.ReportHandleValidated + "|REP_EXISTS=" + reportPresentAfterGate + "|ZERO=" + res.ActiveProcsAtCollect + "|CLEAN=" + (res.CleanupScratchOk && res.CleanupRunRootOk && res.CleanupProfileOk));',
      '        return 0;',
      '      }',
      '      if (mode == "report-tamper") {',
      '        Program.PreCleanupInspectorDelegate tamperInsp = delegate(Program.GitleaksWorkflowConfig c, IntPtr sid, string stagedSrc, string repPath) {',
      '          string extFile = Path.Combine(stagedSrc, "secret.ts");',
      '          File.Delete(repPath);',
      '          if (!CreateHardLinkW(repPath, extFile, IntPtr.Zero)) throw new InvalidOperationException("CreateHardLinkW failed: " + Marshal.GetLastWin32Error());',
      '        };',
      '        var res = Program.ExecuteGitleaksAppContainerWorkflow(cfg, null, null, null, null, null, null, tamperInsp);',
      '        Console.WriteLine("TAMPER_STATUS=" + res.Status + "|EXIT=" + res.ExitCode + "|VALIDATED=" + res.ReportHandleValidated + "|BYTES_NULL=" + (res.ReportBytes == null) + "|ERR=" + res.ErrorDetail + "|CLEAN=" + (res.CleanupScratchOk && res.CleanupRunRootOk && res.CleanupProfileOk));',
      '        return 0;',
      '      }',
      '      if (mode == "cleanup-fail") {',
      '        int delCalls = 0;',
      '        Program.DeleteProfileDelegate failDel = delegate(string pName, out int hr) { delCalls++; hr = unchecked((int)0x80070005); return false; };',
      '        try {',
      '          var res = Program.ExecuteGitleaksAppContainerWorkflow(cfg, null, null, null, failDel, null, null, null);',
      '          Console.WriteLine("CLEANUP_FAIL_STATUS=" + res.Status + "|EXIT=" + res.ExitCode + "|DEL_CALLS=" + delCalls + "|PROF_OK=" + res.CleanupProfileOk + "|SCR_OK=" + res.CleanupScratchOk + "|ROOT_OK=" + res.CleanupRunRootOk);',
      '          return 0;',
      '        } finally {',
      '          int realHr; Program.DeleteAppContainerProfileByName(profA, out realHr);',
      '        }',
      '      }',
      '      return 2;',
      '    }',
      '  }',
      '}',
    ];

    fs.writeFileSync(helperCs, lines.join('\r\n'), 'utf8');
    execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${helperExe}`, helperCs], { stdio: 'pipe' });
    return { tempDir, helperExe };
  }

  function findPackageDirsForPrefix(prefixLower: string): string[] {
    const pkgsDir = path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'Packages');
    if (!fs.existsSync(pkgsDir)) return [];
    return fs.readdirSync(pkgsDir).filter((name) => name.toLowerCase().startsWith(prefixLower));
  }

  it('18. Part F (Items 1-12, 20) — Normal GitleaksAdapter.scan() executes pinned Gitleaks 8.21.2 via regular AppContainer with protected DACLs, validated handle, redaction, and full cleanup', async () => {
    const adapter = new GitleaksAdapter();
    const binPath = adapter.getBinaryPath();
    const launcherExe = ensureIsolationLauncher();
    expect(verifyLauncherBinary(launcherExe)).toBe(true);
    expect(computeFileSha256(binPath)).toBe(TRUSTED_HASHES.GITLEAKS_EXE);

    const auditId = `f315-e2e-${crypto.randomBytes(6).toString('hex')}`;
    const scanId = crypto.randomUUID();
    const auditDir = path.resolve(config.uploads.workspacesDir, auditId);
    const srcDir = path.join(auditDir, 'source');
    const scrDir = path.join(auditDir, 'scratch');
    fs.mkdirSync(path.join(srcDir, 'src'), { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });

    const synthSecret = 'AKIA7Q2M9X4R8K5W3P6Z';
    fs.writeFileSync(
      path.join(srcDir, 'src', 'secret.ts'),
      `// credential fixture\nexport const awsAccessKey = "${synthSecret}";\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(srcDir, 'src', 'clean.ts'),
      'export function ok(): number { return 42; }\n',
      'utf8'
    );

    const origAc = isolationRunner.executeGitleaksAppContainerScan;
    let acRes: isolationRunner.GitleaksAppContainerScanResult | null = null;
    const legacySpy = vi.spyOn(isolationRunner, 'executeIsolatedProcess');
    const acSpy = vi
      .spyOn(isolationRunner, 'executeGitleaksAppContainerScan')
      .mockImplementation(async (opts) => {
        const out = await origAc(opts);
        acRes = out;
        return out;
      });

    try {
      const res = await adapter.scan({
        auditId,
        scanId,
        workspacePath: srcDir,
        scratchPath: scrDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 15000,
        networkAllowed: false,
      });

      expect(legacySpy).not.toHaveBeenCalled();
      expect(acSpy).toHaveBeenCalledTimes(1);
      expect(acRes).not.toBeNull();
      expect(acRes!.isolationMode).toBe('regular_appcontainer');
      expect(acRes!.profileName).toMatch(/^SentinelAudit\.Gitleaks\.Run\.[0-9a-f]{24}$/);
      expect(acRes!.tokenVerified).toBe(true);
      expect(acRes!.zeroCapabilities).toBe(true);
      expect(acRes!.stageDaclVerified).toBe(true);
      expect(acRes!.stagedToolsVerified).toBe(true);
      expect(acRes!.activeProcsAtCollect).toBe(0);
      expect(acRes!.reportHandleValidated).toBe(true);
      expect(acRes!.cleanupScratchOk).toBe(true);
      expect(acRes!.cleanupRunRootOk).toBe(true);
      expect(acRes!.cleanupProfileOk).toBe(true);

      const relRep = path.relative(scrDir, acRes!.reportPath).replace(/\\/g, '/');
      expect(relRep).toMatch(/^run-[0-9a-f]{24}\/gitleaks-report\.json$/);
      expect(acRes!.gitleaksArgs.filter((a) => a === '--redact=100')).toHaveLength(1);
      expect(acRes!.reportJson).not.toContain(synthSecret);
      expect(acRes!.stdout).not.toContain(synthSecret);
      expect(acRes!.stderr).not.toContain(synthSecret);

      // Post-run cleanup: report file, scratch run subdir, staged runRoot, and AppContainer profile folder removed
      expect(fs.existsSync(acRes!.reportPath)).toBe(false);
      expect(fs.existsSync(path.dirname(acRes!.reportPath))).toBe(false);
      expect(fs.existsSync(path.dirname(acRes!.stagedSourceDir))).toBe(false);
      expect(findPackageDirsForPrefix(acRes!.profileName.toLowerCase())).toEqual([]);

      // Normalized finding metadata & clean benign file
      expect(res.status).toBe('completed');
      expect(res.findings).toHaveLength(1);
      expect(res.findings[0].rule_id).toBe('aws-access-token');
      expect(res.findings[0].file_path).toBe('src/secret.ts');
      expect(res.findings[0].line_number).toBe(2);
      expect(res.findings[0].severity).toBe('critical');
      expect(res.findings[0].cwe_ids).toContain('CWE-798');
      expect(res.findings[0].evidence).toContain('[REDACTED_SECRET]');
      expect(res.findings[0].evidence).not.toContain(synthSecret);
      expect(JSON.stringify(res)).not.toContain(synthSecret);
      expect(JSON.stringify(res)).not.toContain('clean.ts');
    } finally {
      acSpy.mockRestore();
      legacySpy.mockRestore();
      try { fs.rmSync(auditDir, { recursive: true, force: true }); } catch { }
    }
  });

  it('19. Part F (Items 13, 14) — Cross-audit workspace isolation, cross-run scratch isolation, and concurrent scans', async () => {
    const launcherExe = ensureIsolationLauncher();
    const testLauncherExe = ensureTestIsolationLauncher();
    const gitleaksExe = path.resolve(process.cwd(), '..', '..', 'tools', 'bin', 'gitleaks.exe');
    const hex = crypto.randomBytes(5).toString('hex');
    const { tempDir, helperExe } = buildStageF2CHelper(launcherExe);

    const wsA = path.resolve(config.uploads.workspacesDir, `f315-cross-a-${hex}`);
    const scrA = path.resolve(config.uploads.workspacesDir, `f315-cross-scr-${hex}`, 'run1');
    const runRootA = path.resolve(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, `cross-${hex}`);
    const profA = `SentinelAudit.Gitleaks.RunA.${hex}`;
    const profB = `SentinelAudit.Gitleaks.RunB.${hex}`;
    fs.mkdirSync(wsA, { recursive: true });
    fs.writeFileSync(path.join(wsA, 'secret.ts'), 'export const k = "AKIA7Q2M9X4R8K5W3P6Z";\n', 'utf8');

    try {
      const out = execFileSync(
        helperExe,
        [
          launcherExe,
          'cross-isolation',
          profA,
          wsA,
          runRootA,
          scrA,
          gitleaksExe,
          TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
          TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
          profB,
          testLauncherExe,
        ],
        { encoding: 'utf8' }
      );
      expect(out).toContain('CROSS_AC_SRC=False');
      expect(out).toContain('CROSS_AC_SCR_R=False');
      expect(out).toContain('CROSS_AC_SCR_W=False');
      expect(out).toMatch(/LIVE_B_SRC:RC=1\|ERR=.*Access is denied/i);
      expect(out).toMatch(/LIVE_B_SCR:RC=1\|ERR=.*Access is denied/i);
      expect(out).toContain('WORKFLOW_STATUS=completed|VALIDATED=True|CLEANUP=True');
      expect(findPackageDirsForPrefix(profA.toLowerCase())).toEqual([]);
      expect(findPackageDirsForPrefix(profB.toLowerCase())).toEqual([]);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(wsA, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(path.dirname(scrA), { recursive: true, force: true }); } catch { }
      try { fs.rmSync(runRootA, { recursive: true, force: true }); } catch { }
    }

    // Two concurrent normal GitleaksAdapter.scan() runs on separate audits stay completely isolated
    const adapter1 = new GitleaksAdapter();
    const adapter2 = new GitleaksAdapter();
    const audit1Dir = path.resolve(config.uploads.workspacesDir, `f315-conc1-${hex}`);
    const audit2Dir = path.resolve(config.uploads.workspacesDir, `f315-conc2-${hex}`);
    fs.mkdirSync(path.join(audit1Dir, 'source'), { recursive: true });
    fs.mkdirSync(path.join(audit1Dir, 'scratch'), { recursive: true });
    fs.mkdirSync(path.join(audit2Dir, 'source'), { recursive: true });
    fs.mkdirSync(path.join(audit2Dir, 'scratch'), { recursive: true });
    fs.writeFileSync(path.join(audit1Dir, 'source', 'one.ts'), 'export const k1 = "AKIA7Q2M9X4R8K5W3P6Z";\n');
    fs.writeFileSync(path.join(audit2Dir, 'source', 'two.ts'), 'export const k2 = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";\n');

    try {
      const [r1, r2] = await Promise.all([
        adapter1.scan({
          auditId: `conc1-${hex}`,
          scanId: crypto.randomUUID(),
          workspacePath: path.join(audit1Dir, 'source'),
          scratchPath: path.join(audit1Dir, 'scratch'),
          inspection: {} as unknown as ProjectInspection,
          timeoutMs: 15000,
          networkAllowed: false,
        }),
        adapter2.scan({
          auditId: `conc2-${hex}`,
          scanId: crypto.randomUUID(),
          workspacePath: path.join(audit2Dir, 'source'),
          scratchPath: path.join(audit2Dir, 'scratch'),
          inspection: {} as unknown as ProjectInspection,
          timeoutMs: 15000,
          networkAllowed: false,
        }),
      ]);

      expect(r1.status).toBe('completed');
      expect(r1.findings).toHaveLength(1);
      expect(r1.findings[0].file_path).toBe('one.ts');
      expect(r1.findings[0].rule_id).toBe('aws-access-token');

      expect(r2.status).toBe('completed');
      expect(r2.findings).toHaveLength(1);
      expect(r2.findings[0].file_path).toBe('two.ts');
      expect(r2.findings[0].rule_id).toBe('github-pat');
    } finally {
      try { fs.rmSync(audit1Dir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(audit2Dir, { recursive: true, force: true }); } catch { }
    }
  });

  it('20. Part F (Item 15 & cancellation) — Timeout and AbortController cancellation terminate Job Object tree and clean scratch/runRoot/profile', async () => {
    const adapter = new GitleaksAdapter();
    const hex = crypto.randomBytes(5).toString('hex');
    const timeoutDir = path.resolve(config.uploads.workspacesDir, `f315-to-${hex}`);
    const srcDir = path.join(timeoutDir, 'source');
    const scrDir = path.join(timeoutDir, 'scratch');
    fs.mkdirSync(srcDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });
    fs.writeFileSync(path.join(srcDir, 'a.ts'), 'export const ok = 1;\n');

    const origAc = isolationRunner.executeGitleaksAppContainerScan;
    let toAcRes: isolationRunner.GitleaksAppContainerScanResult | null = null;
    const acSpy = vi
      .spyOn(isolationRunner, 'executeGitleaksAppContainerScan')
      .mockImplementation(async (opts) => {
        const out = await origAc(opts);
        toAcRes = out;
        return out;
      });

    try {
      const res = await adapter.scan({
        auditId: `to-${hex}`,
        scanId: crypto.randomUUID(),
        workspacePath: srcDir,
        scratchPath: scrDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 1,
        networkAllowed: false,
      });

      expect(res.status).toBe('timed_out');
      expect(toAcRes).not.toBeNull();
      expect(toAcRes!.status).toBe('timed_out');
      expect(toAcRes!.activeProcsAtCollect).toBe(0);
      expect(toAcRes!.cleanupScratchOk).toBe(true);
      expect(toAcRes!.cleanupRunRootOk).toBe(true);
      expect(toAcRes!.cleanupProfileOk).toBe(true);
      expect(fs.existsSync(path.dirname(toAcRes!.reportPath))).toBe(false);
      expect(fs.existsSync(path.dirname(toAcRes!.stagedSourceDir))).toBe(false);
      expect(findPackageDirsForPrefix(toAcRes!.profileName.toLowerCase())).toEqual([]);
    } finally {
      acSpy.mockRestore();
      try { fs.rmSync(timeoutDir, { recursive: true, force: true }); } catch { }
    }

    // Cancellation via AbortSignal leaves zero scratch dirs or AppContainer profiles behind
    const cancelDir = path.resolve(config.uploads.workspacesDir, `f315-cancel-${hex}`);
    const cancelSrc = path.join(cancelDir, 'source');
    const cancelScr = path.join(cancelDir, 'scratch');
    fs.mkdirSync(cancelSrc, { recursive: true });
    fs.mkdirSync(cancelScr, { recursive: true });
    for (let i = 0; i < 40; i++) {
      fs.writeFileSync(path.join(cancelSrc, `f${i}.ts`), `export const n${i} = ${i};\n`);
    }

    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 20);
    try {
      await expect(
        isolationRunner.executeGitleaksAppContainerScan({
          gitleaksExePath: adapter.getBinaryPath(),
          configPath: TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
          ignorePath: TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
          workspacePath: cancelSrc,
          scratchPath: cancelScr,
          timeoutMs: 30000,
          signal: ac.signal,
        })
      ).rejects.toThrow(/SCANNER_CANCELLED/);

      const leftScr = fs.existsSync(cancelScr) ? fs.readdirSync(cancelScr) : [];
      expect(leftScr).toEqual([]);
    } finally {
      clearTimeout(timer);
      try { fs.rmSync(cancelDir, { recursive: true, force: true }); } catch { }
    }
  });

  it('21. Part F (Items 16, 17) — Failed AppContainer profile creation or failed token verification never resumes or falls back to job_object', () => {
    const launcherExe = ensureIsolationLauncher();
    const gitleaksExe = path.resolve(process.cwd(), '..', '..', 'tools', 'bin', 'gitleaks.exe');
    const hex = crypto.randomBytes(5).toString('hex');
    const { tempDir, helperExe } = buildStageF2CHelper(launcherExe);

    const ws = path.resolve(config.uploads.workspacesDir, `f315-gate-${hex}`);
    const scr = path.resolve(config.uploads.workspacesDir, `f315-gate-scr-${hex}`, 'run1');
    const runRoot = path.resolve(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, `gate-${hex}`);
    const prof = `SentinelAudit.Gitleaks.Gate.${hex}`;
    fs.mkdirSync(ws, { recursive: true });
    fs.writeFileSync(path.join(ws, 'secret.ts'), 'export const k = "AKIA7Q2M9X4R8K5W3P6Z";\n');

    try {
      const pFailOut = execFileSync(
        helperExe,
        [launcherExe, 'profile-fail', prof, ws, runRoot, scr, gitleaksExe, TRUSTED_HASHES.GITLEAKS_CONFIG_PATH, TRUSTED_HASHES.GITLEAKS_IGNORE_PATH],
        { encoding: 'utf8' }
      );
      expect(pFailOut).toContain('PROFILE_FAIL_STATUS=isolation_failed|EXIT=106|TOK=False|REP=False|CLEAN=True');
      expect(findPackageDirsForPrefix(prof.toLowerCase())).toEqual([]);

      const tFailOut = execFileSync(
        helperExe,
        [launcherExe, 'token-fail', prof, ws, runRoot, scr, gitleaksExe, TRUSTED_HASHES.GITLEAKS_CONFIG_PATH, TRUSTED_HASHES.GITLEAKS_IGNORE_PATH],
        { encoding: 'utf8' }
      );
      expect(tFailOut).toContain('TOKEN_FAIL_STATUS=isolation_failed|EXIT=106|TOK=False|REP=False|REP_EXISTS=False|ZERO=0|CLEAN=True');
      expect(findPackageDirsForPrefix(prof.toLowerCase())).toEqual([]);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(ws, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(path.dirname(scr), { recursive: true, force: true }); } catch { }
      try { fs.rmSync(runRoot, { recursive: true, force: true }); } catch { }
    }
  });

  it('22. Part F (Items 18, 20) — Failed post-exit report handle validation and corrupted secret output produce sanitized failures', async () => {
    const launcherExe = ensureIsolationLauncher();
    const adapter = new GitleaksAdapter();
    const gitleaksExe = adapter.getBinaryPath();
    const hex = crypto.randomBytes(5).toString('hex');
    const { tempDir, helperExe } = buildStageF2CHelper(launcherExe);

    const ws = path.resolve(config.uploads.workspacesDir, `f315-tamper-${hex}`);
    const scr = path.resolve(config.uploads.workspacesDir, `f315-tamper-scr-${hex}`, 'run1');
    const runRoot = path.resolve(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, `tamper-${hex}`);
    const prof = `SentinelAudit.Gitleaks.Tamper.${hex}`;
    fs.mkdirSync(ws, { recursive: true });
    fs.writeFileSync(path.join(ws, 'secret.ts'), 'export const k = "AKIA7Q2M9X4R8K5W3P6Z";\n');

    try {
      const tamperOut = execFileSync(
        helperExe,
        [launcherExe, 'report-tamper', prof, ws, runRoot, scr, gitleaksExe, TRUSTED_HASHES.GITLEAKS_CONFIG_PATH, TRUSTED_HASHES.GITLEAKS_IGNORE_PATH],
        { encoding: 'utf8' }
      );
      expect(tamperOut).toContain('TAMPER_STATUS=report_invalid|EXIT=111|VALIDATED=False|BYTES_NULL=True|');
      expect(tamperOut).toContain('hardlink count (2).|CLEAN=True');
      expect(findPackageDirsForPrefix(prof.toLowerCase())).toEqual([]);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(ws, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(path.dirname(scr), { recursive: true, force: true }); } catch { }
      try { fs.rmSync(runRoot, { recursive: true, force: true }); } catch { }
    }

    // Adapter maps report_invalid with sensitive leakage in errorDetail to a sanitized 'failed' result without fallback
    const synthSecret = 'AKIA7Q2M9X4R8K5W3P6Z';
    const legacySpy = vi.spyOn(isolationRunner, 'executeIsolatedProcess');
    const acSpy = vi
      .spyOn(isolationRunner, 'executeGitleaksAppContainerScan')
      .mockResolvedValue({
        status: 'report_invalid',
        exitCode: 111,
        profileName: 'SentinelAudit.Gitleaks.Run.000000000000000000000000',
        isolationMode: 'regular_appcontainer',
        tokenVerified: true,
        zeroCapabilities: true,
        stageDaclVerified: true,
        stagedToolsVerified: true,
        activeProcsAtCollect: 0,
        reportHandleValidated: false,
        outputTruncated: false,
        cleanupScratchOk: true,
        cleanupRunRootOk: true,
        cleanupProfileOk: true,
        stagedSourceDir: '',
        reportPath: '',
        gitleaksArgs: ['--redact=100'],
        stdout: '',
        stderr: '',
        errorDetail: `Report validation rejected payload ${synthSecret}`,
        reportJson: '',
      });
    try {
      const res = await adapter.scan({
        auditId: 'audit-rep-invalid',
        scanId: 'scan-rep-invalid',
        workspacePath: testSourceDir,
        scratchPath: testScratchDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 10000,
        networkAllowed: false,
      });
      expect(legacySpy).not.toHaveBeenCalled();
      expect(res.status).toBe('failed');
      expect(res.errorMessage).not.toContain(synthSecret);
      expect(res.errorMessage).toContain('[REDACTED_AWS_KEY]');
    } finally {
      acSpy.mockRestore();
      legacySpy.mockRestore();
    }
  });

  it('23. Part F (Item 19) — Cleanup failures surface as cleanup_failed / adapter failed rather than completed', async () => {
    const launcherExe = ensureIsolationLauncher();
    const adapter = new GitleaksAdapter();
    const gitleaksExe = adapter.getBinaryPath();
    const hex = crypto.randomBytes(5).toString('hex');
    const { tempDir, helperExe } = buildStageF2CHelper(launcherExe);

    const ws = path.resolve(config.uploads.workspacesDir, `f315-clfail-${hex}`);
    const scr = path.resolve(config.uploads.workspacesDir, `f315-clfail-scr-${hex}`, 'run1');
    const runRoot = path.resolve(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, `clfail-${hex}`);
    const prof = `SentinelAudit.Gitleaks.ClFail.${hex}`;
    fs.mkdirSync(ws, { recursive: true });
    fs.writeFileSync(path.join(ws, 'clean.ts'), 'export const safe = 1;\n');

    try {
      const clFailOut = execFileSync(
        helperExe,
        [launcherExe, 'cleanup-fail', prof, ws, runRoot, scr, gitleaksExe, TRUSTED_HASHES.GITLEAKS_CONFIG_PATH, TRUSTED_HASHES.GITLEAKS_IGNORE_PATH],
        { encoding: 'utf8' }
      );
      expect(clFailOut).toContain('CLEANUP_FAIL_STATUS=cleanup_failed|EXIT=110|DEL_CALLS=1|PROF_OK=False|SCR_OK=True|ROOT_OK=True');
      expect(findPackageDirsForPrefix(prof.toLowerCase())).toEqual([]);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(ws, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(path.dirname(scr), { recursive: true, force: true }); } catch { }
      try { fs.rmSync(runRoot, { recursive: true, force: true }); } catch { }
    }

    const legacySpy = vi.spyOn(isolationRunner, 'executeIsolatedProcess');
    const acSpy = vi
      .spyOn(isolationRunner, 'executeGitleaksAppContainerScan')
      .mockResolvedValue({
        status: 'cleanup_failed',
        exitCode: 110,
        profileName: 'SentinelAudit.Gitleaks.Run.000000000000000000000000',
        isolationMode: 'regular_appcontainer',
        tokenVerified: true,
        zeroCapabilities: true,
        stageDaclVerified: true,
        stagedToolsVerified: true,
        activeProcsAtCollect: 0,
        reportHandleValidated: true,
        outputTruncated: false,
        cleanupScratchOk: true,
        cleanupRunRootOk: true,
        cleanupProfileOk: false,
        stagedSourceDir: '',
        reportPath: '',
        gitleaksArgs: ['--redact=100'],
        stdout: '',
        stderr: '',
        errorDetail: 'AppContainer profile cleanup failed (HRESULT=0x80070005).',
        reportJson: '[]',
      });
    try {
      const res = await adapter.scan({
        auditId: 'audit-cleanup-fail',
        scanId: 'scan-cleanup-fail',
        workspacePath: testSourceDir,
        scratchPath: testScratchDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 10000,
        networkAllowed: false,
      });
      expect(legacySpy).not.toHaveBeenCalled();
      expect(res.status).toBe('failed');
      expect(res.findings).toEqual([]);
      expect(res.errorMessage).toMatch(/cleanup failed/i);
    } finally {
      acSpy.mockRestore();
      legacySpy.mockRestore();
    }
  });

  // ============================================================
  // BATCH F.3.17 — REMEDIATION TESTS FOR F-01 (CLEANUP RACE) & F-02 (STAGED INTEGRITY)
  // ============================================================

  function buildBatchF317Helper(launcherExe: string): { tempDir: string; helperExe: string } {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f317-f02-helper-'));
    const helperCs = path.join(tempDir, 'f317-staged-helper.cs');
    const helperExe = path.join(tempDir, 'f317-staged-helper.exe');

    const lines = [
      'using System;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.InteropServices;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace BatchF317Test {',
      '  class F02Helper {',
      '    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", SetLastError = true, CharSet = CharSet.Unicode)]',
      '    static extern bool CreateHardLinkW(string dst, string src, IntPtr res);',
      '    static Program.GitleaksWorkflowConfig BuildCfg(string prof, string ws, string runRoot, string scrRun, string gExe, string gToml, string gIgn) {',
      '      var cfg = new Program.GitleaksWorkflowConfig();',
      '      cfg.ProfileName = prof; cfg.SourceWorkspacePath = ws; cfg.RunRootDir = runRoot; cfg.ScratchRunDir = scrRun;',
      '      cfg.GitleaksExePath = gExe; cfg.GitleaksConfigPath = gToml; cfg.GitleaksIgnorePath = gIgn;',
      '      cfg.TimeoutMs = 15000; return cfg;',
      '    }',
      '    static int Main(string[] args) {',
      '      if (args.Length < 9) return 1;',
      '      string launcherExe = args[0];',
      '      AppDomain.CurrentDomain.AssemblyResolve += (s, e) => {',
      '        if (new AssemblyName(e.Name).Name == "win-job-launcher") return Assembly.LoadFile(launcherExe);',
      '        return null;',
      '      };',
      '      return RunCase(args);',
      '    }',
      '    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]',
      '    static int RunCase(string[] args) {',
      '      string mode = args[1], prof = args[2], ws = args[3], runRoot = args[4], scrRun = args[5], gExe = args[6], gToml = args[7], gIgn = args[8];',
      '      var cfg = BuildCfg(prof, ws, runRoot, scrRun, gExe, gToml, gIgn);',
      '      int gateCalls = 0;',
      '      int tokCalls = 0;',
      '      Program.AssignJobDelegate spyAssign = delegate(IntPtr j, IntPtr p, out int e) {',
      '        gateCalls++;',
      '        return Program.Win32AssignJob(j, p, out e);',
      '      };',
      '      Program.VerifyTokenDelegate spyTok = delegate(IntPtr hp, out string r) {',
      '        tokCalls++;',
      '        r = null; return true;',
      '      };',
      '      if (mode == "verify-ok") {',
      '        bool daclsIntact = false;',
      '        Program.PreCleanupInspectorDelegate insp = delegate(Program.GitleaksWorkflowConfig c, IntPtr sid, string stagedSrc, string repPath) {',
      '          string td = Path.Combine(c.RunRootDir, "tools");',
      '          string r;',
      '          bool okE = Program.VerifyProtectedDacl(Path.Combine(td, "gitleaks.exe"), false, sid, 0, Program.AC_MASK_TOOL_EXE, true, out r);',
      '          bool okC = Program.VerifyProtectedDacl(Path.Combine(td, "gitleaks.toml"), false, sid, 0, Program.AC_MASK_TOOL_CONFIG, true, out r);',
      '          bool okI = Program.VerifyProtectedDacl(Path.Combine(td, ".gitleaksignore"), false, sid, 0, Program.AC_MASK_TOOL_CONFIG, true, out r);',
      '          daclsIntact = okE && okC && okI;',
      '        };',
      '        var res = Program.ExecuteGitleaksAppContainerWorkflow(cfg, null, null, null, null, null, null, insp, null);',
      '        Console.WriteLine("F02_OK=" + res.Status + "|EXIT=" + res.ExitCode + "|STAGED_VER=" + res.StagedToolsVerified + "|DACLS=" + daclsIntact + "|REP=" + res.ReportHandleValidated + "|CLEAN=" + (res.CleanupScratchOk && res.CleanupRunRootOk && res.CleanupProfileOk));',
      '        return 0;',
      '      }',
      '      if (mode == "locked-staged-ignore") {',
      '        IntPtr sid = IntPtr.Zero;',
      '        bool acCreated = false; string reason;',
      '        if (!Program.AcquireAppContainerIdentity(prof, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sid, out acCreated, out reason)) return 2;',
      '        try {',
      '          Directory.CreateDirectory(runRoot);',
      '          string td = Path.Combine(runRoot, "tools");',
      '          if (!Program.CreateProtectedDirectoryWithDacl(td, sid, Program.AC_MASK_SOURCE_DIR, 0, false, out reason)) return 3;',
      '          string stIgn = Path.Combine(td, ".gitleaksignore");',
      '          if (!Program.StageProtectedScannerResource(gIgn, stIgn, sid, Program.AC_MASK_TOOL_CONFIG, out reason)) return 4;',
      '          using (var exclusiveLock = new FileStream(stIgn, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) {',
      '            string actualHex;',
      '            bool verOk = Program.VerifyStagedScannerResourcePostCopy(stIgn, td, sid, Program.AC_MASK_TOOL_CONFIG, Program.PINNED_GITLEAKS_IGNORE_SHA256, out actualHex, out reason);',
      '            Console.WriteLine("F02_LOCKED_OK=" + verOk + "|ERR=" + (reason ?? ""));',
      '          }',
      '        } finally {',
      '          Program.Win32FreeSid(sid);',
      '          int hr; Program.DeleteAppContainerProfileByName(prof, out hr);',
      '          string dErr; Program.DeleteDirectoryTreeRobust(runRoot, out dErr);',
      '        }',
      '        return 0;',
      '      }',
      '      Program.PostCopyPreVerifyHookDelegate hook = null;',
      '      bool reportPresentBeforeVerify = false;',
      '      if (mode == "tamper-exe") {',
      '        hook = delegate(Program.GitleaksWorkflowConfig c, string td, string sExe, string sCfg, string sIgn) {',
      '          reportPresentBeforeVerify = File.Exists(Path.Combine(c.ScratchRunDir, "gitleaks-report.json"));',
      '          File.AppendAllText(sExe, "TAMPER_EXE");',
      '          string rr; Program.ApplyProtectedDaclToFile(sExe, FindSid(prof), Program.AC_MASK_TOOL_EXE, out rr);',
      '        };',
      '      } else if (mode == "tamper-config") {',
      '        hook = delegate(Program.GitleaksWorkflowConfig c, string td, string sExe, string sCfg, string sIgn) {',
      '          reportPresentBeforeVerify = File.Exists(Path.Combine(c.ScratchRunDir, "gitleaks-report.json"));',
      '          File.AppendAllText(sCfg, "\\nallowlist = [{ regex = \\".*\\" }]\\n");',
      '          string rr; Program.ApplyProtectedDaclToFile(sCfg, FindSid(prof), Program.AC_MASK_TOOL_CONFIG, out rr);',
      '        };',
      '      } else if (mode == "tamper-ignore") {',
      '        hook = delegate(Program.GitleaksWorkflowConfig c, string td, string sExe, string sCfg, string sIgn) {',
      '          reportPresentBeforeVerify = File.Exists(Path.Combine(c.ScratchRunDir, "gitleaks-report.json"));',
      '          File.WriteAllText(sIgn, "secret.ts\\n");',
      '          string rr; Program.ApplyProtectedDaclToFile(sIgn, FindSid(prof), Program.AC_MASK_TOOL_CONFIG, out rr);',
      '        };',
      '      } else if (mode == "missing-config") {',
      '        hook = delegate(Program.GitleaksWorkflowConfig c, string td, string sExe, string sCfg, string sIgn) {',
      '          File.Delete(sCfg);',
      '        };',
      '      } else if (mode == "hardlink-ignore") {',
      '        hook = delegate(Program.GitleaksWorkflowConfig c, string td, string sExe, string sCfg, string sIgn) {',
      '          File.Delete(sIgn);',
      '          if (!CreateHardLinkW(sIgn, gIgn, IntPtr.Zero)) throw new InvalidOperationException("CreateHardLinkW failed");',
      '        };',
      '      } else if (mode == "reparse-config") {',
      '        hook = delegate(Program.GitleaksWorkflowConfig c, string td, string sExe, string sCfg, string sIgn) {',
      '          string jTarget = Path.Combine(td, "junc-target"); Directory.CreateDirectory(jTarget);',
      '          File.Delete(sCfg);',
      '          var psi = new System.Diagnostics.ProcessStartInfo("C:\\\\Windows\\\\System32\\\\cmd.exe", string.Format("/c mklink /J \\"{0}\\" \\"{1}\\"", sCfg, jTarget));',
      '          psi.UseShellExecute = false; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;',
      '          using (var p = System.Diagnostics.Process.Start(psi)) { p.WaitForExit(); }',
      '        };',
      '      } else { return 9; }',
      '      var outRes = Program.ExecuteGitleaksAppContainerWorkflow(cfg, null, null, null, null, spyAssign, spyTok, null, hook);',
      '      Console.WriteLine("F02_NEG=" + mode + "|STATUS=" + outRes.Status + "|EXIT=" + outRes.ExitCode + "|STAGED_VER=" + outRes.StagedToolsVerified + "|GATE_CALLS=" + gateCalls + "|TOK_CALLS=" + tokCalls + "|REP_VAL=" + outRes.ReportHandleValidated + "|PRE_REP=" + reportPresentBeforeVerify + "|CLEAN=" + (outRes.CleanupScratchOk && outRes.CleanupRunRootOk && outRes.CleanupProfileOk) + "|ERR=" + (outRes.ErrorDetail ?? ""));',
      '      return 0;',
      '    }',
      '    static IntPtr FindSid(string prof) {',
      '      IntPtr s; Program.Win32DeriveAppContainerSid(prof, out s); return s;',
      '    }',
      '  }',
      '}',
    ];

    fs.writeFileSync(helperCs, lines.join('\r\n'), 'utf8');
    execFileSync(cscPath, ['/nologo', '/optimize+', `/r:${launcherExe}`, `/out:${helperExe}`, helperCs], { stdio: 'pipe' });
    return { tempDir, helperExe };
  }

  function createHeavyScanWorkspace(targetDir: string, fileCount = 150): void {
    fs.mkdirSync(targetDir, { recursive: true });
    // Repetitive clean TypeScript source (~256 KB per file) with zero real secrets so Gitleaks regex engine stays busy for >1s.
    const block = Array.from({ length: 128 }, (_, idx) => `export const valueLine_${idx} = "neutral_non_secret_identifier_text_for_scan_throughput_check_${idx}";`).join('\n');
    const bigBody = Array.from({ length: 18 }, () => block).join('\n');
    for (let i = 0; i < fileCount; i++) {
      fs.writeFileSync(path.join(targetDir, `module_${i}.ts`), bigBody, 'utf8');
    }
  }

  async function waitForRunningRunState(
    scratchParent: string,
    timeoutMs = 15000
  ): Promise<{ runRootDir: string; rootPid: number; profileName: string; jobName: string }> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (fs.existsSync(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR)) {
        const entries = fs.readdirSync(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR);
        for (const entry of entries) {
          const statePath = path.join(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, entry, '.sa-run-state.txt');
          try {
            if (!fs.existsSync(statePath)) continue;
            const raw = fs.readFileSync(statePath, 'utf8');
            if (!raw.includes(scratchParent)) continue;
            const map: Record<string, string> = {};
            for (const line of raw.split(/\r?\n/)) {
              const eq = line.indexOf('=');
              if (eq > 0) map[line.slice(0, eq)] = line.slice(eq + 1).trim();
            }
            const rootPid = Number.parseInt(map.ROOT_PID || '0', 10);
            if (map.STAGE === 'RUNNING' && rootPid > 0) {
              return {
                runRootDir: path.join(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, entry),
                rootPid,
                profileName: map.PROFILE_NAME || '',
                jobName: map.JOB_NAME || '',
              };
            }
          } catch {
            // Transient file replacement or already cleaned up
          }
        }
      }
      await new Promise((r) => setTimeout(r, 15));
    }
    throw new Error(`Timed out waiting for STAGE=RUNNING run state matching ${scratchParent}`);
  }

  function isProcessAlive(pid: number): boolean {
    if (!Number.isFinite(pid) || pid <= 0) return false;
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  }

  it('24. [Windows-Native] Batch F.3.17 (F-01) — Active scan AbortSignal cancellation confirms process-tree exit and removes run resources', async () => {
    const adapter = new GitleaksAdapter();
    const hex = crypto.randomBytes(5).toString('hex');
    const baseDir = path.resolve(config.uploads.workspacesDir, `f317-cancel-${hex}`);
    const srcDir = path.join(baseDir, 'source');
    const scrDir = path.join(baseDir, 'scratch');
    createHeavyScanWorkspace(srcDir, 150);
    fs.mkdirSync(scrDir, { recursive: true });

    const ac = new AbortController();
    let capturedRun: { runRootDir: string; rootPid: number; profileName: string } | null = null;
    try {
      const scanPromise = isolationRunner.executeGitleaksAppContainerScan({
        gitleaksExePath: adapter.getBinaryPath(),
        configPath: TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
        ignorePath: TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
        workspacePath: srcDir,
        scratchPath: scrDir,
        timeoutMs: 30000,
        signal: ac.signal,
      });

      capturedRun = await waitForRunningRunState(scrDir, 15000);
      expect(capturedRun.rootPid).toBeGreaterThan(0);
      ac.abort();

      await expect(scanPromise).rejects.toThrow(/SCANNER_CANCELLED/);
      expect(isProcessAlive(capturedRun.rootPid)).toBe(false);
      expect(fs.existsSync(capturedRun.runRootDir)).toBe(false);
      expect(fs.readdirSync(scrDir)).toEqual([]);
      expect(findPackageDirsForPrefix(capturedRun.profileName.toLowerCase())).toEqual([]);
    } finally {
      try { fs.rmSync(baseDir, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  it('25. [Windows-Native] Batch F.3.17 (F-01) — External launcher termination triggers kernel-verified fallback cleanup and fails scan', async () => {
    const adapter = new GitleaksAdapter();
    const hex = crypto.randomBytes(5).toString('hex');
    const marker = `f317-crash-${hex}`;
    const baseDir = path.resolve(config.uploads.workspacesDir, marker);
    const srcDir = path.join(baseDir, 'source');
    const scrDir = path.join(baseDir, 'scratch');
    createHeavyScanWorkspace(srcDir, 150);
    fs.mkdirSync(scrDir, { recursive: true });

    const origCleanupFn = isolationRunner.acLifecycleHooks.runAcCleanupCommand;
    let cleanupResult: isolationRunner.AcCleanupCommandResult | null = null;
    const cleanupSpy = vi
      .spyOn(isolationRunner.acLifecycleHooks, 'runAcCleanupCommand')
      .mockImplementation(async (lp, prof, rr, scr, opts) => {
        const res = await origCleanupFn(lp, prof, rr, scr, opts);
        cleanupResult = res;
        return res;
      });

    try {
      const scanPromise = adapter.scan({
        auditId: marker,
        scanId: crypto.randomUUID(),
        workspacePath: srcDir,
        scratchPath: scrDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 30000,
        networkAllowed: false,
      });

      const liveRun = await waitForRunningRunState(scrDir, 15000);
      const pidOut = execFileSync(
        'powershell',
        [
          '-NoProfile',
          '-Command',
          `Get-CimInstance Win32_Process -Filter "Name='win-job-launcher.exe'" | Where-Object { $_.CommandLine -like '*${marker}*' } | Select-Object -ExpandProperty ProcessId`,
        ],
        { encoding: 'utf8' }
      ).trim();
      const launcherPid = Number.parseInt(pidOut.split(/\r?\n/)[0] || '0', 10);
      expect(launcherPid).toBeGreaterThan(0);

      // Abruptly terminate the launcher while gitleaks.exe is actively scanning.
      process.kill(launcherPid, 'SIGKILL');

      const res = await scanPromise;
      expect(res.status).toBe('failed');
      expect(res.findings).toEqual([]);
      expect(cleanupSpy).toHaveBeenCalledTimes(1);
      expect(cleanupResult).toEqual({ ok: true, exitCode: 0, stderr: '' });
      expect(isProcessAlive(liveRun.rootPid)).toBe(false);
      expect(fs.existsSync(liveRun.runRootDir)).toBe(false);
      expect(fs.readdirSync(scrDir)).toEqual([]);
      expect(findPackageDirsForPrefix(liveRun.profileName.toLowerCase())).toEqual([]);
    } finally {
      cleanupSpy.mockRestore();
      try { fs.rmSync(baseDir, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  it('26. [Mocked Lifecycle] Batch F.3.17 (F-01) — Unconfirmed fallback cleanup rejects SCANNER_ISOLATION_CLEANUP_FAILED and surfaces sanitized adapter failure', async () => {
    const adapter = new GitleaksAdapter();
    const hex = crypto.randomBytes(5).toString('hex');
    const marker = `f317-mockfail-${hex}`;
    const baseDir = path.resolve(config.uploads.workspacesDir, marker);
    const srcDir = path.join(baseDir, 'source');
    const scrDir = path.join(baseDir, 'scratch');
    createHeavyScanWorkspace(srcDir, 150);
    fs.mkdirSync(scrDir, { recursive: true });

    const origCleanupFn = isolationRunner.acLifecycleHooks.runAcCleanupCommand;
    let deferredRealCleanup: { lp: string; prof: string; rr: string; scr: string } | null = null;
    const cleanupSpy = vi
      .spyOn(isolationRunner.acLifecycleHooks, 'runAcCleanupCommand')
      .mockImplementation(async (lp, prof, rr, scr) => {
        deferredRealCleanup = { lp, prof, rr, scr };
        return {
          ok: false,
          exitCode: 110,
          stderr: 'Cleanup refused because scanner process-tree termination could not be confirmed: AppContainer process still active.',
        };
      });

    try {
      const scanPromise = isolationRunner.executeGitleaksAppContainerScan({
        gitleaksExePath: adapter.getBinaryPath(),
        configPath: TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
        ignorePath: TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
        workspacePath: srcDir,
        scratchPath: scrDir,
        timeoutMs: 30000,
      });

      await waitForRunningRunState(scrDir, 15000);
      const pidOut = execFileSync(
        'powershell',
        [
          '-NoProfile',
          '-Command',
          `Get-CimInstance Win32_Process -Filter "Name='win-job-launcher.exe'" | Where-Object { $_.CommandLine -like '*${marker}*' } | Select-Object -ExpandProperty ProcessId`,
        ],
        { encoding: 'utf8' }
      ).trim();
      const launcherPid = Number.parseInt(pidOut.split(/\r?\n/)[0] || '0', 10);
      expect(launcherPid).toBeGreaterThan(0);
      process.kill(launcherPid, 'SIGKILL');

      await expect(scanPromise).rejects.toThrow(/SCANNER_ISOLATION_CLEANUP_FAILED/);
      expect(cleanupSpy).toHaveBeenCalledTimes(1);
    } finally {
      cleanupSpy.mockRestore();
      if (deferredRealCleanup) {
        const d = deferredRealCleanup as { lp: string; prof: string; rr: string; scr: string };
        await origCleanupFn(d.lp, d.prof, d.rr, d.scr, { terminateJob: true, waitMs: 5000 });
      }
      try { fs.rmSync(baseDir, { recursive: true, force: true }); } catch { }
    }

    // Adapter mock checks: cleanup_failed with secret leakage, cancelled status, and unverified stagedToolsVerified
    const synthSecret = 'AKIA7Q2M9X4R8K5W3P6Z';
    const baseMock: isolationRunner.GitleaksAppContainerScanResult = {
      status: 'completed',
      exitCode: 0,
      profileName: 'SentinelAudit.Gitleaks.Run.000000000000000000000000',
      isolationMode: 'regular_appcontainer',
      tokenVerified: true,
      zeroCapabilities: true,
      stageDaclVerified: true,
      stagedToolsVerified: true,
      activeProcsAtCollect: 0,
      reportHandleValidated: true,
      outputTruncated: false,
      cleanupScratchOk: true,
      cleanupRunRootOk: true,
      cleanupProfileOk: true,
      stagedSourceDir: '',
      reportPath: '',
      gitleaksArgs: ['--redact=100'],
      stdout: '',
      stderr: '',
      errorDetail: '',
      reportJson: '[]',
    };

    const acSpy = vi.spyOn(isolationRunner, 'executeGitleaksAppContainerScan');
    try {
      acSpy.mockResolvedValueOnce({
        ...baseMock,
        status: 'cleanup_failed',
        exitCode: 110,
        cleanupProfileOk: false,
        errorDetail: `Cleanup refused with active token ${synthSecret}`,
      });
      const rCleanup = await adapter.scan({
        auditId: 'mock-cl',
        scanId: 'mock-cl',
        workspacePath: testSourceDir,
        scratchPath: testScratchDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 10000,
        networkAllowed: false,
      });
      expect(rCleanup.status).toBe('failed');
      expect(rCleanup.findings).toEqual([]);
      expect(rCleanup.errorMessage).not.toContain(synthSecret);
      expect(rCleanup.errorMessage).toContain('[REDACTED_AWS_KEY]');

      acSpy.mockResolvedValueOnce({
        ...baseMock,
        status: 'cancelled',
        exitCode: 112,
        reportHandleValidated: false,
        errorDetail: 'Gitleaks AppContainer scan cancelled by caller.',
      });
      const rCancel = await adapter.scan({
        auditId: 'mock-cn',
        scanId: 'mock-cn',
        workspacePath: testSourceDir,
        scratchPath: testScratchDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 10000,
        networkAllowed: false,
      });
      expect(rCancel.status).toBe('failed');
      expect(rCancel.findings).toEqual([]);
      expect(rCancel.errorMessage).toMatch(/cancelled/i);

      acSpy.mockResolvedValueOnce({
        ...baseMock,
        stagedToolsVerified: false,
      });
      const rStagedFalse = await adapter.scan({
        auditId: 'mock-st',
        scanId: 'mock-st',
        workspacePath: testSourceDir,
        scratchPath: testScratchDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 10000,
        networkAllowed: false,
      });
      expect(rStagedFalse.status).toBe('failed');
      expect(rStagedFalse.findings).toEqual([]);
      expect(rStagedFalse.errorMessage).toMatch(/invariant not satisfied/i);
    } finally {
      acSpy.mockRestore();
    }
  }, 45_000);

  it('27. [Windows-Native] Batch F.3.17 (F-02) — Verifies staged Gitleaks exe, config, and ignore hashes + DACLs post-copy before resume', async () => {
    const launcherExe = ensureIsolationLauncher();
    const adapter = new GitleaksAdapter();
    const gitleaksExe = adapter.getBinaryPath();
    const hex = crypto.randomBytes(5).toString('hex');
    const { tempDir, helperExe } = buildBatchF317Helper(launcherExe);

    const ws = path.resolve(config.uploads.workspacesDir, `f317-f02-ws-${hex}`);
    const scrBase = path.resolve(config.uploads.workspacesDir, `f317-f02-scr-${hex}`);
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(scrBase, { recursive: true });
    fs.writeFileSync(path.join(ws, 'secret.ts'), 'export const awsKey = "AKIA7Q2M9X4R8K5W3P6Z";\n', 'utf8');

    const runHelperCase = (mode: string) => {
      const subHex = crypto.randomBytes(3).toString('hex');
      const prof = `SentinelAudit.F317.${mode}.${subHex}`.slice(0, 60);
      const runRoot = path.resolve(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, `f02-${mode}-${subHex}`);
      const scr = path.join(scrBase, `${mode}-${subHex}`);
      return execFileSync(
        helperExe,
        [launcherExe, mode, prof, ws, runRoot, scr, gitleaksExe, TRUSTED_HASHES.GITLEAKS_CONFIG_PATH, TRUSTED_HASHES.GITLEAKS_IGNORE_PATH],
        { encoding: 'utf8' }
      );
    };

    try {
      // 1. All 3 staged resources match pinned hashes and retain SE_DACL_PROTECTED + expected AC masks
      const okOut = runHelperCase('verify-ok');
      expect(okOut).toContain('F02_OK=completed|EXIT=0|STAGED_VER=True|DACLS=True|REP=True|CLEAN=True');

      // 2. Modified staged executable rejected strictly before gate/resume
      const modExeOut = runHelperCase('tamper-exe');
      expect(modExeOut).toContain('F02_NEG=tamper-exe|STATUS=isolation_failed|EXIT=106|STAGED_VER=False|GATE_CALLS=0|TOK_CALLS=0|REP_VAL=False|PRE_REP=False|CLEAN=True');

      // 3. Modified staged config rejected strictly before gate/resume
      const modCfgOut = runHelperCase('tamper-config');
      expect(modCfgOut).toContain('F02_NEG=tamper-config|STATUS=isolation_failed|EXIT=106|STAGED_VER=False|GATE_CALLS=0|TOK_CALLS=0|REP_VAL=False|PRE_REP=False|CLEAN=True');

      // 4. Modified staged ignore file rejected strictly before gate/resume
      const modIgnOut = runHelperCase('tamper-ignore');
      expect(modIgnOut).toContain('F02_NEG=tamper-ignore|STATUS=isolation_failed|EXIT=106|STAGED_VER=False|GATE_CALLS=0|TOK_CALLS=0|REP_VAL=False|PRE_REP=False|CLEAN=True');

      // 5. Missing, exclusively locked, hardlinked, and reparse/junction staged resources all fail closed before resume
      const missOut = runHelperCase('missing-config');
      expect(missOut).toContain('F02_NEG=missing-config|STATUS=isolation_failed|EXIT=106|STAGED_VER=False|GATE_CALLS=0|TOK_CALLS=0|REP_VAL=False|');
      expect(missOut).toContain('|CLEAN=True|');

      const lockOut = runHelperCase('locked-staged-ignore');
      expect(lockOut).toContain('F02_LOCKED_OK=False|ERR=Failed to open staged scanner resource handle');

      const hlOut = runHelperCase('hardlink-ignore');
      expect(hlOut).toContain('F02_NEG=hardlink-ignore|STATUS=isolation_failed|EXIT=106|STAGED_VER=False|GATE_CALLS=0|TOK_CALLS=0|REP_VAL=False|');
      expect(hlOut).toContain('hardlink count (2).');

      const juncOut = runHelperCase('reparse-config');
      expect(juncOut).toContain('F02_NEG=reparse-config|STATUS=isolation_failed|EXIT=106|STAGED_VER=False|GATE_CALLS=0|TOK_CALLS=0|REP_VAL=False|');
      expect(juncOut).toContain('|CLEAN=True|');

      // 6. Native CLI refuses mismatched --expected-config-sha256 override without relaxing pinned hashes
      const cliOverrideRunRoot = path.resolve(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, `f02-cli-${hex}`);
      const cliOverrideScr = path.join(scrBase, `cli-${hex}`);
      let cliOut = '';
      try {
        execFileSync(
          launcherExe,
          [
            '--gitleaks-ac-run',
            '--ac-profile',
            `SentinelAudit.F317.Cli.${hex}`,
            '--workspace',
            ws,
            '--run-root',
            cliOverrideRunRoot,
            '--scratch-dir',
            cliOverrideScr,
            '--gitleaks-exe',
            gitleaksExe,
            '--config',
            TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
            '--ignore-path',
            TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
            '--expected-exe-sha256',
            TRUSTED_HASHES.GITLEAKS_EXE,
            '--expected-config-sha256',
            '0000000000000000000000000000000000000000000000000000000000000000',
            '--expected-ignore-sha256',
            TRUSTED_HASHES.GITLEAKS_IGNORE_HASH,
          ],
          { encoding: 'utf8' }
        );
      } catch (cliErr: unknown) {
        const e = cliErr as { status?: number; stdout?: string };
        expect(e.status).toBe(106);
        cliOut = e.stdout || '';
      }
      expect(cliOut).toContain('STATUS=isolation_failed');
      expect(cliOut).toContain('EXIT_CODE=106');
      expect(fs.existsSync(cliOverrideRunRoot)).toBe(false);

      // 7. Production GitleaksAdapter.scan() rejects modified executable path fail-closed before launching
      const modifiedBin = path.join(scrBase, 'modified-gitleaks.exe');
      fs.writeFileSync(modifiedBin, fs.readFileSync(gitleaksExe));
      fs.appendFileSync(modifiedBin, 'MODIFIED');
      const modifiedAdapter = new GitleaksAdapter(modifiedBin);
      const availMod = await modifiedAdapter.checkAvailability();
      expect(availMod.available).toBe(false);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(ws, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(scrBase, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  // ============================================================
  // BATCH F.3.18 — REMEDIATION TESTS FOR LOW FINDINGS (F-03, F-04, F-05)
  // ============================================================

  function buildBatchF318Helper(launcherExe: string): { tempDir: string; helperExe: string } {
    const cscPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f318-helper-'));
    const helperCs = path.join(tempDir, 'f318-helper.cs');
    const helperExe = path.join(tempDir, 'f318-helper.exe');

    const lines = [
      'using System;',
      'using System.IO;',
      'using System.Reflection;',
      'using System.Runtime.InteropServices;',
      'using System.Security.AccessControl;',
      'using System.Security.Principal;',
      'using System.Text;',
      'using SentinelAudit.Isolation;',
      'namespace BatchF318Test {',
      '  class F318Helper {',
      '    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, CharSet = CharSet.Unicode)]',
      '    static extern IntPtr CreateFileRaw(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);',
      '    [DllImport("kernel32.dll", SetLastError = true)]',
      '    static extern bool CloseHandle(IntPtr hObject);',
      '    [DllImport("kernel32.dll", EntryPoint = "CreateHardLinkW", SetLastError = true, CharSet = CharSet.Unicode)]',
      '    static extern bool CreateHardLinkW(string dst, string src, IntPtr res);',
      '    [DllImport("userenv.dll", EntryPoint = "GetAppContainerFolderPath", CharSet = CharSet.Unicode)]',
      '    static extern int GetAppContainerFolderPath(string pszAppContainerSid, out string ppszPath);',
      '    [DllImport("advapi32.dll", CharSet = CharSet.Auto)]',
      '    static extern bool ConvertSidToStringSid(IntPtr pSid, out string strSid);',
      '    static string ResolveAcFolder(IntPtr sid) {',
      '      string sidStr; if (!ConvertSidToStringSid(sid, out sidStr)) return null;',
      '      string folder; int hr = GetAppContainerFolderPath(sidStr, out folder);',
      '      return hr == 0 ? folder : null;',
      '    }',
      '    static Program.GitleaksWorkflowConfig BuildCfg(string prof, string ws, string runRoot, string scrRun, string gExe, string gToml, string gIgn) {',
      '      var cfg = new Program.GitleaksWorkflowConfig();',
      '      cfg.ProfileName = prof; cfg.SourceWorkspacePath = ws; cfg.RunRootDir = runRoot; cfg.ScratchRunDir = scrRun;',
      '      cfg.GitleaksExePath = gExe; cfg.GitleaksConfigPath = gToml; cfg.GitleaksIgnorePath = gIgn;',
      '      cfg.TimeoutMs = 15000; return cfg;',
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
      '      if (mode == "f05-budgets") {',
      '        long b1 = Program.ComputeMaxEnvelopeUtf8Bytes(1);',
      '        long b1024 = Program.ComputeMaxEnvelopeUtf8Bytes(1024);',
      '        long bDef = Program.ComputeMaxEnvelopeUtf8Bytes(Program.DEFAULT_MAX_REPORT_BYTES);',
      '        long bMax = Program.ComputeMaxEnvelopeUtf8Bytes(Program.MAX_PERMITTED_REPORT_BYTES);',
      '        bool threwZero = false, threwOver = false;',
      '        try { Program.ComputeMaxEnvelopeUtf8Bytes(0); } catch (ArgumentOutOfRangeException) { threwZero = true; }',
      '        try { Program.ComputeMaxEnvelopeUtf8Bytes(Program.MAX_PERMITTED_REPORT_BYTES + 1); } catch (ArgumentOutOfRangeException) { threwOver = true; }',
      '        Console.WriteLine("F05_BUDGETS=" + b1 + "," + b1024 + "," + bDef + "," + bMax + "|THREW=" + threwZero + "," + threwOver);',
      '        return 0;',
      '      }',
      '      string prof = args[2], workDir = args[3];',
      '      if (mode == "f03-report-checks") {',
      '        IntPtr sid = IntPtr.Zero;',
      '        bool acCreated = false; string reason;',
      '        if (!Program.AcquireAppContainerIdentity(prof, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sid, out acCreated, out reason)) return 2;',
      '        try {',
      '          string scr = Path.Combine(workDir, "scr");',
      '          if (!Program.CreateProtectedDirectoryWithDacl(scr, sid, Program.AC_MASK_SCRATCH_DIR, Program.AC_MASK_SCRATCH_FILE, false, out reason)) return 3;',
      '          string rep = Path.Combine(scr, "gitleaks-report.json");',
      '          string outside = Path.Combine(workDir, "outside.json");',
      '          File.WriteAllText(outside, "[{\\"outside\\":true}]", new UTF8Encoding(false));',
      '          // 1. Valid handle check + handle without READ_CONTROL fails with Win32Error=5',
      '          File.WriteAllText(rep, "[{\\"RuleID\\":\\"aws-access-token\\"}]", new UTF8Encoding(false));',
      '          if (!Program.ApplyProtectedDaclToFile(rep, sid, Program.AC_MASK_SCRATCH_FILE, out reason)) return 4;',
      '          byte[] repBytes;',
      '          bool okValid = Program.ValidateReportFileHandlePostExit(rep, scr, sid, 1024 * 1024, out repBytes, out reason, null);',
      '          IntPtr hNoReadCtrl = CreateFileRaw(rep, 0x0001u, 0x0007u, IntPtr.Zero, 3u, 0x80u, IntPtr.Zero);',
      '          bool okNoReadCtrl = Program.VerifyProtectedDaclByHandle(hNoReadCtrl, false, sid, 0, Program.AC_MASK_SCRATCH_FILE, false, out reason);',
      '          if (hNoReadCtrl != IntPtr.Zero && hNoReadCtrl != new IntPtr(-1)) CloseHandle(hNoReadCtrl);',
      '          string noRcErr = reason ?? "";',
      '          // 2. Post-open hook granting Everyone ReadData on open file causes live handle GetSecurityInfo rejection',
      '          string repPostDacl = Path.Combine(scr, "post-dacl.json");',
      '          File.WriteAllText(repPostDacl, "[]", new UTF8Encoding(false));',
      '          Program.ApplyProtectedDaclToFile(repPostDacl, sid, Program.AC_MASK_SCRATCH_FILE, out reason);',
      '          bool deleteBlockedWhileOpen = false;',
      '          Program.PostOpenReportHookDelegate postHook = delegate(IntPtr hOpen, string p) {',
      '            try { File.Delete(p); } catch (IOException) { deleteBlockedWhileOpen = true; }',
      '            var sec = File.GetAccessControl(p);',
      '            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.ReadData, AccessControlType.Allow));',
      '            File.SetAccessControl(p, sec);',
      '          };',
      '          byte[] badBytes;',
      '          bool okPostDacl = Program.ValidateReportFileHandlePostExit(repPostDacl, scr, sid, 1024 * 1024, out badBytes, out reason, postHook);',
      '          string postDaclErr = reason ?? "";',
      '          // 3. Hardlinked report file rejected',
      '          string repHl = Path.Combine(scr, "hl.json");',
      '          if (!CreateHardLinkW(repHl, outside, IntPtr.Zero)) return 5;',
      '          bool okHl = Program.ValidateReportFileHandlePostExit(repHl, scr, sid, 1024 * 1024, out badBytes, out reason, null);',
      '          string hlErr = reason ?? "";',
      '          // 4. Junction report rejected',
      '          string outsideDir = Path.Combine(workDir, "outside-dir"); Directory.CreateDirectory(outsideDir);',
      '          string repJunc = Path.Combine(scr, "junc.json");',
      '          var psi = new System.Diagnostics.ProcessStartInfo("C:\\\\Windows\\\\System32\\\\cmd.exe", string.Format("/c mklink /J \\"{0}\\" \\"{1}\\"", repJunc, outsideDir));',
      '          psi.UseShellExecute = false; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;',
      '          using (var p = System.Diagnostics.Process.Start(psi)) { p.WaitForExit(); }',
      '          bool okJunc = Program.ValidateReportFileHandlePostExit(repJunc, scr, sid, 1024 * 1024, out badBytes, out reason, null);',
      '          string juncErr = reason ?? "";',
      '          // 5. Unprotected scratch directory rejected via handle DACL check (hScratch)',
      '          string weakScr = Path.Combine(workDir, "weak-scr"); Directory.CreateDirectory(weakScr);',
      '          string weakRep = Path.Combine(weakScr, "rep.json"); File.WriteAllText(weakRep, "[]", new UTF8Encoding(false));',
      '          bool okWeakScr = Program.ValidateReportFileHandlePostExit(weakRep, weakScr, sid, 1024 * 1024, out badBytes, out reason, null);',
      '          string weakScrErr = reason ?? "";',
      '          Console.WriteLine("F03_VALID=" + okValid + "|LEN=" + (repBytes != null ? repBytes.Length : -1) + "|NORC=" + okNoReadCtrl + "|NORC_ERR=" + noRcErr + "|LOCKED=" + deleteBlockedWhileOpen + "|POST_DACL=" + okPostDacl + "|POST_ERR=" + postDaclErr + "|HL=" + okHl + "|HL_ERR=" + hlErr + "|JUNC=" + okJunc + "|JUNC_ERR=" + juncErr + "|WEAK_SCR=" + okWeakScr + "|WEAK_SCR_ERR=" + weakScrErr);',
      '        } finally {',
      '          Program.Win32FreeSid(sid);',
      '          int hr; Program.DeleteAppContainerProfileByName(prof, out hr);',
      '          string dErr; Program.DeleteDirectoryTreeRobust(workDir, out dErr);',
      '        }',
      '        return 0;',
      '      }',
      '      if (mode == "f04-ownership") {',
      '        string runNonce = args[4], gExe = args[5], gToml = args[6], gIgn = args[7], ws = args[8], runRoot = args[9], scr = args[10];',
      '        IntPtr sid = IntPtr.Zero;',
      '        bool acCreated = false; string reason;',
      '        if (!Program.AcquireAppContainerIdentity(prof, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out sid, out acCreated, out reason)) return 2;',
      '        string stampPath = null;',
      '        try {',
      '          bool okStamp = Program.WriteProtectedProfileOwnerStamp(sid, prof, runNonce, out stampPath, out reason);',
      '          IntPtr hStamp = CreateFileRaw(stampPath, 0x80020000u, 1u, IntPtr.Zero, 3u, 0x00200000u, IntPtr.Zero);',
      '          bool stampDaclOk = Program.VerifyProtectedDaclByHandle(hStamp, false, sid, 0, 0, true, out reason);',
      '          if (hStamp != IntPtr.Zero && hStamp != new IntPtr(-1)) CloseHandle(hStamp);',
      '          bool fExists; string vStamp; string vErr;',
      '          bool matchOk = Program.VerifyProtectedProfileOwnerStamp(sid, prof, runNonce, out fExists, out vStamp, out vErr);',
      '          bool wrongOk = Program.VerifyProtectedProfileOwnerStamp(sid, prof, "00000000000000000000000000000000", out fExists, out vStamp, out vErr);',
      '          string wrongErr = vErr ?? "";',
      '          Console.WriteLine("F04_STAMP=" + okStamp + "|DACL=" + stampDaclOk + "|MATCH=" + matchOk + "|WRONG=" + wrongOk + "|WRONG_ERR=" + wrongErr);',
      '        } finally {',
      '          Program.Win32FreeSid(sid);',
      '        }',
      '        // Verify cleanup refuses mismatched nonce and preserves stamp, then succeeds on matching nonce',
      '        string clErr;',
      '        int badRc = Program.ExecuteCleanupAcRun(prof, null, runRoot, scr, 1000, false, "11111111111111111111111111111111", out clErr);',
      '        bool stampKeptAfterBad = File.Exists(stampPath);',
      '        int goodRc = Program.ExecuteCleanupAcRun(prof, null, runRoot, scr, 1000, false, runNonce, out clErr);',
      '        bool stampGoneAfterGood = !File.Exists(stampPath);',
      '        // Verify pre-existing foreign profile causes fail-closed refusal and is NOT deleted by ExecuteGitleaksAppContainerWorkflow',
      '        string foreignProf = prof + ".Foreign";',
      '        IntPtr foreignSid = IntPtr.Zero; bool fCreated = false;',
      '        Program.AcquireAppContainerIdentity(foreignProf, Program.Win32CreateAppContainerProfile, Program.Win32DeriveAppContainerSid, Program.Win32FreeSid, out foreignSid, out fCreated, out reason);',
      '        string foreignFolder = ResolveAcFolder(foreignSid);',
      '        string foreignMarker = !string.IsNullOrEmpty(foreignFolder) ? Path.Combine(foreignFolder, "foreign-marker.txt") : null;',
      '        if (!string.IsNullOrEmpty(foreignMarker)) File.WriteAllText(foreignMarker, "foreign-owner");',
      '        Program.Win32FreeSid(foreignSid);',
      '        var fCfg = BuildCfg(foreignProf, ws, runRoot, scr, gExe, gToml, gIgn);',
      '        fCfg.RunNonce = runNonce;',
      '        var fRes = Program.ExecuteGitleaksAppContainerWorkflow(fCfg);',
      '        bool foreignStillExists = !string.IsNullOrEmpty(foreignMarker) && File.Exists(foreignMarker);',
      '        string clForeignErr;',
      '        int clForeignRc = Program.ExecuteCleanupAcRun(foreignProf, null, runRoot, scr, 1000, false, runNonce, out clForeignErr);',
      '        bool foreignStillAfterCleanup = !string.IsNullOrEmpty(foreignMarker) && File.Exists(foreignMarker);',
      '        int delHr; Program.DeleteAppContainerProfileByName(foreignProf, out delHr);',
      '        // Verify failing createProfileFn does not call deleteProfileFn',
      '        int delSpyCalls1 = 0;',
      '        Program.CreateProfileDelegate failCreate = delegate(string pn, out IntPtr pSid) { pSid = IntPtr.Zero; return unchecked((int)0x80070005); };',
      '        Program.DeleteProfileDelegate spyDel1 = delegate(string pn, out int hrOut) { delSpyCalls1++; hrOut = 0; return true; };',
      '        var cFailCfg = BuildCfg(prof + ".CFail", ws, runRoot + "-cf", scr + "-cf", gExe, gToml, gIgn);',
      '        cFailCfg.RunNonce = runNonce;',
      '        var cFailRes = Program.ExecuteGitleaksAppContainerWorkflow(cFailCfg, failCreate, null, null, spyDel1);',
      '        // Verify failing deleteProfileFn surfaces cleanup_failed with exit 110 and CleanupProfileOk=false',
      '        Program.DeleteProfileDelegate failDel = delegate(string pn, out int hrOut) { hrOut = unchecked((int)0x80070005); return false; };',
      '        string dFailProf = prof + ".DFail";',
      '        var dFailCfg = BuildCfg(dFailProf, ws, runRoot + "-df", scr + "-df", gExe, gToml, gIgn);',
      '        dFailCfg.RunNonce = runNonce;',
      '        var dFailRes = Program.ExecuteGitleaksAppContainerWorkflow(dFailCfg, null, null, null, failDel);',
      '        int realDelHr; Program.DeleteAppContainerProfileByName(dFailProf, out realDelHr);',
      '        Console.WriteLine("F04_CL_BAD=" + badRc + "|KEPT=" + stampKeptAfterBad + "|GOOD=" + goodRc + "|GONE=" + stampGoneAfterGood + "|FOREIGN_STATUS=" + fRes.Status + "|FOREIGN_CLEANO=" + fRes.CleanupProfileOk + "|FOREIGN_KEPT=" + foreignStillExists + "|FOREIGN_CL_RC=" + clForeignRc + "|FOREIGN_CL_KEPT=" + foreignStillAfterCleanup + "|CFAIL_STATUS=" + cFailRes.Status + "|CFAIL_DELCALLS=" + delSpyCalls1 + "|DFAIL_STATUS=" + dFailRes.Status + "|DFAIL_EXIT=" + dFailRes.ExitCode + "|DFAIL_PROFOK=" + dFailRes.CleanupProfileOk);',
      '        return 0;',
      '      }',
      '      if (mode == "f05-maxreport") {',
      '        string gExe = args[4], gToml = args[5], gIgn = args[6], ws = args[7], runRoot = args[8], scr = args[9];',
      '        var cfg = BuildCfg(prof, ws, runRoot, scr, gExe, gToml, gIgn);',
      '        cfg.MaxReportBytes = 250;',
      '        var res = Program.ExecuteGitleaksAppContainerWorkflow(cfg);',
      '        Console.WriteLine("F05_OVERSIZE=" + res.Status + "|EXIT=" + res.ExitCode + "|REP_VAL=" + res.ReportHandleValidated + "|CLEAN=" + (res.CleanupScratchOk && res.CleanupRunRootOk && res.CleanupProfileOk) + "|ERR=" + (res.ErrorDetail ?? ""));',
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

  it('28. [Windows-Native] Batch F.3.18 (F-03) — Verifies report and scratch DACLs strictly via kernel handles without reopening by path', () => {
    const launcherExe = ensureIsolationLauncher();
    const hex = crypto.randomBytes(5).toString('hex');
    const { tempDir, helperExe } = buildBatchF318Helper(launcherExe);
    const workDir = path.resolve(config.uploads.workspacesDir, `f318-f03-${hex}`);
    fs.mkdirSync(workDir, { recursive: true });

    try {
      const out = execFileSync(
        helperExe,
        [launcherExe, 'f03-report-checks', `SentinelAudit.F318.F03.${hex}`, workDir],
        { encoding: 'utf8' }
      );
      expect(out).toContain('F03_VALID=True|');
      expect(out).toContain('|NORC=False|');
      expect(out).toContain('Win32Error=5');
      expect(out).toContain('|LOCKED=True|');
      expect(out).toContain('|POST_DACL=False|');
      expect(out).toContain('Post-exit report handle DACL check failed:');
      expect(out).toContain('|HL=False|');
      expect(out).toContain('unexpected hardlink count (2)');
      expect(out).toContain('|JUNC=False|');
      expect(out).toMatch(/Failed to open report file post-exit \(Win32Error=5\)|reparse point \/ symlink; rejected fail-closed/);
      expect(out).toContain('|WEAK_SCR=False|');
      expect(out).toContain('SE_DACL_PROTECTED');
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  it('29. [Windows-Native] Batch F.3.18 (F-04) — Enforces native AppContainer profile ownership, nonce validation, pre-existing preservation, and concurrent cleanup', async () => {
    const launcherExe = ensureIsolationLauncher();
    const adapter = new GitleaksAdapter();
    const gitleaksExe = adapter.getBinaryPath();
    const hex = crypto.randomBytes(5).toString('hex');
    const runNonce = crypto.randomBytes(16).toString('hex');
    const { tempDir, helperExe } = buildBatchF318Helper(launcherExe);
    const workDir = path.resolve(config.uploads.workspacesDir, `f318-f04-${hex}`);
    const ws = path.join(workDir, 'ws');
    const wsClean = path.join(workDir, 'ws-clean');
    const scrA = path.join(workDir, 'scr-a');
    const scrB = path.join(workDir, 'scr-b');
    const runRoot = path.resolve(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, `f318-f04-${hex}`);
    const scr = path.join(workDir, 'scr');
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(wsClean, { recursive: true });
    fs.mkdirSync(scrA, { recursive: true });
    fs.mkdirSync(scrB, { recursive: true });
    fs.writeFileSync(path.join(ws, 'secret.ts'), 'export const k = "AKIA7Q2M9X4R8K5W3P6Z";\n', 'utf8');
    fs.writeFileSync(path.join(wsClean, 'safe.ts'), 'export const safe = 42;\n', 'utf8');

    try {
      const helperOut = execFileSync(
        helperExe,
        [
          launcherExe,
          'f04-ownership',
          `SentinelAudit.F318.Own.${hex}`,
          workDir,
          runNonce,
          gitleaksExe,
          TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
          TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
          ws,
          runRoot,
          scr,
        ],
        { encoding: 'utf8' }
      );
      expect(helperOut).toContain('F04_STAMP=True|DACL=True|MATCH=True|WRONG=False|');
      expect(helperOut).toContain('Profile ownership stamp RUN_NONCE mismatch.');
      expect(helperOut).toContain('F04_CL_BAD=110|KEPT=True|GOOD=0|GONE=True|');
      expect(helperOut).toContain('FOREIGN_STATUS=isolation_failed|FOREIGN_CLEANO=True|FOREIGN_KEPT=True|FOREIGN_CL_RC=110|FOREIGN_CL_KEPT=True|');
      expect(helperOut).toContain('CFAIL_STATUS=isolation_failed|CFAIL_DELCALLS=0|');
      expect(helperOut).toContain('DFAIL_STATUS=cleanup_failed|DFAIL_EXIT=110|DFAIL_PROFOK=False');

      // CLI --cleanup-ac-run validates --run-nonce syntax strictly
      const badNonceRes = await isolationRunner.runAcCleanupCommand(
        launcherExe,
        `SentinelAudit.F318.BadNonce.${hex}`,
        runRoot,
        scr,
        { runNonce: 'bad nonce!$' }
      );
      expect(badNonceRes.ok).toBe(false);
      expect(badNonceRes.exitCode).toBe(110);
      expect(badNonceRes.stderr).toContain('Invalid --run-nonce');

      // Concurrent real AppContainer scans complete cleanly with independent profiles and zero leftovers
      const [resA, resB] = await Promise.all([
        adapter.scan({
          auditId: `f318-conc-a-${hex}`,
          scanId: crypto.randomUUID(),
          workspacePath: ws,
          scratchPath: scrA,
          inspection: {} as unknown as ProjectInspection,
          timeoutMs: 30000,
          networkAllowed: false,
        }),
        adapter.scan({
          auditId: `f318-conc-b-${hex}`,
          scanId: crypto.randomUUID(),
          workspacePath: wsClean,
          scratchPath: scrB,
          inspection: {} as unknown as ProjectInspection,
          timeoutMs: 30000,
          networkAllowed: false,
        }),
      ]);
      expect(resA.status).toBe('completed');
      expect(resA.findings).toHaveLength(1);
      expect(resB.status).toBe('completed');
      expect(resB.findings).toHaveLength(0);
      expect(fs.readdirSync(scrA)).toEqual([]);
      expect(fs.readdirSync(scrB)).toEqual([]);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(runRoot, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(`${runRoot}-cf`, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(`${runRoot}-df`, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  it('30. [Windows-Native + Mocked / Unit] Batch F.3.18 (F-05) — Coordinates envelope byte budgets, validates schemas strictly, and redacts leaked secrets', async () => {
    const launcherExe = ensureIsolationLauncher();
    const adapter = new GitleaksAdapter();
    const gitleaksExe = adapter.getBinaryPath();
    const hex = crypto.randomBytes(5).toString('hex');
    const { tempDir, helperExe } = buildBatchF318Helper(launcherExe);
    const workDir = path.resolve(config.uploads.workspacesDir, `f318-f05-${hex}`);
    const ws = path.join(workDir, 'ws');
    const wsUtf8 = path.join(workDir, 'ws-utf8');
    const scrUtf8 = path.join(workDir, 'scr-utf8');
    const runRoot = path.resolve(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR, `f318-f05-${hex}`);
    const scr = path.join(workDir, 'scr');
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(wsUtf8, { recursive: true });
    fs.mkdirSync(scrUtf8, { recursive: true });
    fs.writeFileSync(path.join(ws, 'a.ts'), 'export const a = "AKIA7Q2M9X4R8K5W3P6Z";\nexport const b = "AKIA3Z7Q9M2X8R5K4W6P";\n', 'utf8');
    fs.writeFileSync(path.join(wsUtf8, 'note.ts'), 'export const cur = "\\u20ac";\nexport const k = "AKIA7Q2M9X4R8K5W3P6Z";\n', 'utf8');

    try {
      // 1. [Windows-Native] C# ComputeMaxEnvelopeUtf8Bytes matches TypeScript computeMaxEnvelopeUtf8Bytes
      const csBudgets = execFileSync(launcherExe ? helperExe : helperExe, [launcherExe, 'f05-budgets'], { encoding: 'utf8' });
      const tsExpected = [
        isolationRunner.computeMaxEnvelopeUtf8Bytes(1),
        isolationRunner.computeMaxEnvelopeUtf8Bytes(1024),
        isolationRunner.computeMaxEnvelopeUtf8Bytes(isolationRunner.DEFAULT_MAX_REPORT_BYTES),
        isolationRunner.computeMaxEnvelopeUtf8Bytes(isolationRunner.MAX_PERMITTED_REPORT_BYTES),
      ].join(',');
      expect(csBudgets).toContain(`F05_BUDGETS=${tsExpected}|THREW=True,True`);
      expect(() => isolationRunner.computeMaxEnvelopeUtf8Bytes(0)).toThrow(/Invalid maxReportBytes/);
      expect(() => isolationRunner.computeMaxEnvelopeUtf8Bytes(isolationRunner.MAX_PERMITTED_REPORT_BYTES + 1)).toThrow(/Invalid maxReportBytes/);

      // 2. [Windows-Native] Native workflow rejects report exceeding maxReportBytes fail-closed
      const oversizeOut = execFileSync(
        helperExe,
        [
          launcherExe,
          'f05-maxreport',
          `SentinelAudit.F318.MaxRep.${hex}`,
          workDir,
          gitleaksExe,
          TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
          TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
          ws,
          runRoot,
          scr,
        ],
        { encoding: 'utf8' }
      );
      expect(oversizeOut).toContain('F05_OVERSIZE=report_invalid|EXIT=111|REP_VAL=False|CLEAN=True|ERR=Report size exceeds maximum permitted bound');

      // 3. [Mocked / Unit] parseAndValidateGitleaksAcEnvelope schema, UTF-8, boundary, and invariant checks
      const profileName = `SentinelAudit.F318.Env.${hex}`;
      const makeEnvBuf = (overrides: Record<string, string>) => {
        const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');
        const fields: Record<string, string> = {
          STATUS: 'completed',
          EXIT_CODE: '0',
          PROFILE_NAME: profileName,
          ISOLATION_MODE: 'regular_appcontainer',
          TOKEN_VERIFIED: 'True',
          ZERO_CAPABILITIES: 'True',
          STAGE_DACL_VERIFIED: 'True',
          STAGED_TOOLS_VERIFIED: 'True',
          OUTPUT_TRUNCATED: 'False',
          ACTIVE_PROCS_AT_COLLECT: '0',
          REPORT_HANDLE_VALIDATED: 'True',
          CLEANUP_SCRATCH_OK: 'True',
          CLEANUP_RUNROOT_OK: 'True',
          CLEANUP_PROFILE_OK: 'True',
          STAGE_SOURCE_DIR_B64: b64('D:\\src'),
          REPORT_PATH_B64: b64('D:\\scr\\gitleaks-report.json'),
          GITLEAKS_ARGS_B64: b64('--redact=100'),
          SCANNER_STDOUT_B64: b64(''),
          SCANNER_STDERR_B64: b64(''),
          ERROR_DETAIL_B64: b64(''),
          REPORT_B64: b64('[]'),
          ...overrides,
        };
        const linesOut = ['[SA_GL_AC_BEGIN]', ...Object.entries(fields).map(([k, v]) => `${k}=${v}`), '[SA_GL_AC_END]'];
        return Buffer.from(linesOut.join('\n'), 'utf8');
      };

      const validMaxPayload = Buffer.from(`[${'\u20ac'.repeat(30)}]`, 'utf8');
      const parsedValid = isolationRunner.parseAndValidateGitleaksAcEnvelope(
        makeEnvBuf({ REPORT_B64: validMaxPayload.toString('base64') }),
        profileName,
        validMaxPayload.length,
        0
      );
      expect(parsedValid.reportJson).toBe(validMaxPayload.toString('utf8'));
      expect(parsedValid.outputTruncated).toBe(false);

      // Invalid UTF-8 stdout bytes
      expect(() =>
        isolationRunner.parseAndValidateGitleaksAcEnvelope(Buffer.from([0xff, 0xfe, 0x00]), profileName, 1024, 0)
      ).toThrow(/invalid UTF-8/i);
      // REPORT_B64 over maxReportBytes
      expect(() =>
        isolationRunner.parseAndValidateGitleaksAcEnvelope(
          makeEnvBuf({ REPORT_B64: Buffer.from('a'.repeat(100), 'utf8').toString('base64') }),
          profileName,
          50,
          0
        )
      ).toThrow(/exceeds maxReportBytes/i);
      // OUTPUT_TRUNCATED=True fails completed invariant
      expect(() =>
        isolationRunner.parseAndValidateGitleaksAcEnvelope(makeEnvBuf({ OUTPUT_TRUNCATED: 'True' }), profileName, 1024, 0)
      ).toThrow(/invariant check/i);
      // Unexpected field rejected
      expect(() =>
        isolationRunner.parseAndValidateGitleaksAcEnvelope(makeEnvBuf({ UNKNOWN_KEY: 'x' }), profileName, 1024, 0)
      ).toThrow(/Unexpected field/i);
      // Process exit code mismatch rejected
      expect(() =>
        isolationRunner.parseAndValidateGitleaksAcEnvelope(makeEnvBuf({}), profileName, 1024, 1)
      ).toThrow(/Inconsistent launcher exit code/i);
      // Non-cleanup_failed status with CLEANUP_PROFILE_OK=False rejected
      expect(() =>
        isolationRunner.parseAndValidateGitleaksAcEnvelope(
          makeEnvBuf({ STATUS: 'scanner_nonzero', EXIT_CODE: '2', CLEANUP_PROFILE_OK: 'False' }),
          profileName,
          1024,
          2
        )
      ).toThrow(/Inconsistent cleanup state/i);

      // 4. [Mocked / Unit] Secret redaction across PATs, Stripe keys, Slack tokens, Google keys, AWS keys, and raw JSON fields
      const rawSecrets = [
        'github_pat_11AAAAAA_0123456789abcdef0123456789abcdef01234567',
        'glpat-0123456789abcdefghij',
        'sk_live_0123456789abcdefghijklmnop',
        'rk_test_0123456789abcdefghijklmnop',
        'xoxb-1234567890-abcdef123456',
        'AIzaSyDummyGoogleApiKey1234567890123456',
        'AKIA7Q2M9X4R8K5W3P6Z',
      ];
      const msg = `err ${rawSecrets.join(' ')} {"Match":"raw_match_val","Secret":"raw_secret_val"}`;
      const sanitized = FindingNormalizer.sanitizeErrorMessage(msg);
      for (const sec of rawSecrets) {
        expect(sanitized).not.toContain(sec);
      }
      expect(sanitized).not.toContain('raw_match_val');
      expect(sanitized).not.toContain('raw_secret_val');
      expect(sanitized).toContain('[REDACTED_GITHUB_TOKEN]');
      expect(sanitized).toContain('[REDACTED_GITLAB_TOKEN]');
      expect(sanitized).toContain('[REDACTED_STRIPE_KEY]');
      expect(sanitized).toContain('[REDACTED_SLACK_TOKEN]');
      expect(sanitized).toContain('[REDACTED_GCP_KEY]');
      expect(sanitized).toContain('[REDACTED_AWS_KEY]');
      expect(sanitized).toContain('[REDACTED_SECRET]');

      // Multi-byte UTF-8 real scan completes cleanly through adapter
      const utf8Res = await adapter.scan({
        auditId: `f318-utf8-${hex}`,
        scanId: crypto.randomUUID(),
        workspacePath: wsUtf8,
        scratchPath: scrUtf8,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 30000,
        networkAllowed: false,
      });
      expect(utf8Res.status).toBe('completed');
      expect(utf8Res.findings).toHaveLength(1);
    } finally {
      try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { }
      try { fs.rmSync(runRoot, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);
});
