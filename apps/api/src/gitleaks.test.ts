// ============================================================
// SentinelAudit — Phase 3 Stage 2: Gitleaks Integration Tests
// ============================================================

import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getDb, closeDb, initializeDatabase } from './db/index.js';
import { config } from './config/index.js';
import { GitleaksAdapter } from './modules/scanners/adapters/gitleaks-adapter.js';
import { ScanOrchestrator } from './modules/scanners/orchestrator.js';
import { scannerRegistry } from './modules/scanners/registry.js';
import {
  TRUSTED_HASHES,
  verifyGitleaksBinary,
  verifyLauncherBinary,
  verifyLauncherSource,
  computeFileSha256,
} from './modules/scanners/isolation/trusted-hashes.js';
import { ensureIsolationLauncher } from './modules/scanners/isolation/isolation-runner.js';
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
    const apiFindings = orchestrator.getFindingsByAuditId(auditId);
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
});
