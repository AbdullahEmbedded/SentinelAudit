// pdf-report.test.mjs — Integrity, uniqueness, multi-page, escaping, and zero-finding tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildPdfReportBytes, computeCanonicalReportIntegrity, sha256Hex } from './pdf-report.ts';

function toAscii(bytes) {
  return Buffer.from(bytes).toString('latin1');
}

test('SHA-256 matches FIPS 180-4 test vector for "abc"', () => {
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('individual zero-finding report and combined report NEVER share Report ID or SHA-256 hash', () => {
  const trivyClean = {
    schema: 'sentinelaudit.unified-report.v1',
    capability: 'docker_trivy',
    origin: 'local_worker_trivy_config',
    originLabel: 'Docker Worker - Trivy Config (IaC)',
    unverified: false,
    syntheticDemo: false,
    generatedAt: '2026-12-24T13:00:00.000Z',
    inputBytes: 64,
    integritySha256: '6bb1d86bfe6c0000000000000000000000000000000000000000000000000000',
    summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    findings: [],
  };
  const gitleaksPos = {
    schema: 'sentinelaudit.unified-report.v1',
    capability: 'docker_gitleaks',
    origin: 'local_worker_gitleaks',
    originLabel: 'Docker Worker - Gitleaks',
    unverified: false,
    syntheticDemo: false,
    generatedAt: '2026-12-24T13:05:00.000Z',
    inputBytes: 58,
    integritySha256: '92d82ba600000000000000000000000000000000000000000000000000000000',
    summary: { total: 1, critical: 0, high: 1, medium: 0, low: 0, info: 0 },
    findings: [
      { index: 1, ruleId: 'github-pat', severity: 'high', state: 'flagged', title: 'Detected GitHub PAT', evidence: 'fake-secret.env:1 (redacted)', remediation: 'Rotate token', origin: 'local_worker_gitleaks', originLabel: 'Docker Worker - Gitleaks', unverified: false },
    ],
  };

  const singleInfo = computeCanonicalReportIntegrity(trivyClean);
  const combinedInfo = computeCanonicalReportIntegrity([trivyClean, gitleaksPos]);

  assert.ok(singleInfo.reportId.startsWith('SA-RPT-'));
  assert.ok(combinedInfo.reportId.startsWith('SA-CMB-'));
  assert.notEqual(singleInfo.reportId, combinedInfo.reportId);
  assert.notEqual(singleInfo.integritySha256, combinedInfo.integritySha256);
  assert.ok(!combinedInfo.integritySha256.startsWith('6bb1d86bfe6c'));

  // Modifying a finding MUST change the canonical combined SHA-256
  const altered = { ...gitleaksPos, findings: [{ ...gitleaksPos.findings[0], severity: 'critical' }] };
  const alteredInfo = computeCanonicalReportIntegrity([trivyClean, altered]);
  assert.notEqual(combinedInfo.integritySha256, alteredInfo.integritySha256);

  const combinedPdf = toAscii(buildPdfReportBytes([trivyClean, gitleaksPos]));
  assert.ok(combinedPdf.includes(combinedInfo.reportId));
  assert.ok(combinedPdf.includes('Included Assessments \\(2\\)'));
  assert.ok(combinedPdf.includes('Trivy Configuration'));
  assert.ok(combinedPdf.includes('Payload SHA-256 covers the canonical JSON assessment data'));
});

test('generates valid multi-page PDF with exact escaping and zero-findings caveat', () => {
  const clean = {
    schema: 'sentinelaudit.unified-report.v1',
    capability: 'docker_gitleaks',
    origin: 'local_worker_gitleaks',
    originLabel: 'Docker Worker - Gitleaks',
    unverified: false,
    syntheticDemo: false,
    generatedAt: '2026-12-24T13:05:00.000Z',
    inputBytes: 64,
    integritySha256: 'b'.repeat(64),
    summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    findings: [],
  };
  const pdf = toAscii(buildPdfReportBytes(clean, { targetName: 'clean (test)' }));
  assert.ok(pdf.startsWith('%PDF-1.4\n'));
  assert.ok(pdf.includes('%%EOF'));
  assert.ok(pdf.includes('\\(test\\)'));
  assert.ok(pdf.includes('does not establish that the target is free of vulnerabilities'));
});

test('countUniqueIssues conservatively deduplicates exact file:line same-category overlaps without dropping findings', async () => {
  const { countUniqueIssues, friendlyScannerName } = await import('./pdf-report.ts');
  const findings = [
    { index: 1, ruleId: 'SA-SEC-03', severity: 'high', title: 'Hardcoded token', location: 'app.env:1', evidence: '[redacted]', origin: 'native_secret_scanner' },
    { index: 2, ruleId: 'github-pat', severity: 'high', title: 'GitHub PAT', location: 'app.env:1', evidence: '[redacted]', origin: 'local_worker_gitleaks' },
    { index: 3, ruleId: 'SA-SEC-04', severity: 'high', title: 'Another secret same origin', location: 'app.env:1', evidence: '[redacted]', origin: 'native_secret_scanner' },
    { index: 4, ruleId: 'PATH-01', severity: 'medium', title: 'File path traversal', location: 'app.env:1', evidence: '../x', origin: 'static_config' },
    { index: 5, ruleId: 'DS002', severity: 'high', title: 'Root user', location: 'Dockerfile:1', evidence: 'root', origin: 'local_worker_trivy_config' },
    { index: 6, ruleId: 'DS026', severity: 'low', title: 'No healthcheck', location: 'Dockerfile:1', evidence: 'missing', origin: 'local_worker_trivy_config' },
  ];
  const res = countUniqueIssues(findings);
  assert.equal(res.rawCount, 6);
  assert.equal(res.uniqueCount, 5);
  assert.equal(res.overlapCount, 1);
  assert.equal(friendlyScannerName('docker_trivy_config'), 'Trivy Configuration — IaC (Docker)');
  assert.equal(friendlyScannerName('native_secret_scanner'), 'Native Secret Pattern Scanner');
});
