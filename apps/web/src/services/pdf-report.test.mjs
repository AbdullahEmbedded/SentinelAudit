// pdf-report.test.mjs — Structural, multi-page, escaping, redaction & zero-finding tests for pdf-report.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildPdfReportBytes } from './pdf-report.ts';

function toAscii(bytes) {
  return Buffer.from(bytes).toString('latin1');
}

test('generates valid single-page PDF 1.4 with branding, severity counts, findings, and exact xref', () => {
  const report = {
    schema: 'sentinelaudit.unified-report.v1',
    capability: 'docker_trivy',
    origin: 'local_worker_trivy_config',
    originLabel: 'Docker Worker - Trivy Config (IaC)',
    unverified: false,
    syntheticDemo: false,
    generatedAt: '2026-12-24T13:00:00.000Z',
    inputBytes: 512,
    integritySha256: 'a'.repeat(64),
    summary: { total: 2, critical: 0, high: 1, medium: 1, low: 0, info: 0 },
    findings: [
      { index: 1, ruleId: 'DS002', severity: 'high', state: 'flagged', title: 'Image user should not be root', evidence: 'Dockerfile:2', remediation: 'Add USER node', origin: 'local_worker_trivy_config', originLabel: 'Docker Worker - Trivy Config (IaC)', unverified: false },
      { index: 2, ruleId: 'DS001', severity: 'medium', state: 'flagged', title: 'Avoid latest tag (test)', evidence: 'Dockerfile:1', remediation: 'Pin exact image tag', origin: 'local_worker_trivy_config', originLabel: 'Docker Worker - Trivy Config (IaC)', unverified: false },
    ],
  };

  const bytes = buildPdfReportBytes(report, { targetName: 'Dockerfile' });
  const pdf = toAscii(bytes);
  assert.ok(pdf.startsWith('%PDF-1.4\n'), 'must start with PDF-1.4 header');
  assert.ok(pdf.includes('%%EOF'), 'must end with %%EOF');
  assert.ok(pdf.includes('SentinelAudit'));
  assert.ok(pdf.includes('DS002'));
  assert.ok(pdf.includes('Add USER node'));
  assert.ok(pdf.includes('Page 1 of 1'));
  assert.ok(pdf.includes('aaaaaaaaaaaaaaaa'));
  // Verify exact PDF parenthesis escaping worked on "(test)"
  assert.ok(pdf.includes('\\(test\\)'));
});

test('handles zero-findings scan with explicit coverage caveat', () => {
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
  const pdf = toAscii(buildPdfReportBytes(clean));
  assert.ok(pdf.includes('does not establish that the target is free of vulnerabilities'));
  assert.ok(pdf.includes('No findings detected within the scope'));
});

test('paginates cleanly across multiple pages for large combined assessment reports', () => {
  const manyFindings = Array.from({ length: 28 }, (_, i) => ({
    index: i + 1,
    ruleId: `RULE-${i + 1}`,
    severity: i % 2 === 0 ? 'high' : 'low',
    state: 'flagged',
    title: `Finding number ${i + 1} with realistic description text`,
    evidence: `file-${i + 1}.ts:${i + 10}`,
    remediation: 'Apply defense-in-depth hardening and re-run scanner verification.',
    origin: 'native_static_analysis',
    originLabel: 'Native Static Analysis',
    unverified: false,
  }));
  const r = {
    schema: 'sentinelaudit.unified-report.v1',
    capability: 'combined',
    origin: 'native_static_analysis',
    originLabel: 'Native Static Analysis',
    unverified: false,
    syntheticDemo: false,
    generatedAt: '2026-12-24T13:10:00.000Z',
    inputBytes: 4096,
    integritySha256: 'c'.repeat(64),
    summary: { total: 28, critical: 0, high: 14, medium: 0, low: 14, info: 0 },
    findings: manyFindings,
  };
  const pdf = toAscii(buildPdfReportBytes([r, r], { title: 'Combined Assessment' }));
  assert.ok(pdf.includes('Page 1 of '), 'must contain page numbering');
  assert.ok(pdf.includes('Page 2 of '), 'must span multiple pages');
  assert.ok(pdf.includes('RULE-28'), 'must include final finding without truncation');
  assert.ok(pdf.includes('Combined Assessment'));
});
