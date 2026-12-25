// scanner-coverage.test.mjs — Verifies unified analyzer inventory, status semantics,
// batch/retry deduplication, local-http classification, privacy inclusion, and import separation.
import assert from 'node:assert/strict';
import test from 'node:test';
import { buildScannerCoverageModel, formatExecutionMethod } from './scanner-coverage.ts';

function baseResult(overrides = {}) {
  return {
    assessmentId: 'SA-TEST-01',
    integritySha256: 'abc',
    integrityScope: 'test',
    schema: 'sentinelaudit.automated-assessment.v1',
    mode: 'combined',
    projectName: 'MFA Test',
    targetUrl: 'http://127.0.0.1:5000/',
    generatedAt: '2026-12-26T00:00:00Z',
    dockerDependency: false,
    technologyDetection: { source: null, website: null },
    scannerPlan: [],
    executionStatus: { completed: [], failed: [], skipped: [], restricted: [] },
    summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    findings: [],
    subReports: [],
    limitations: [],
    optionalJobs: [],
    ...overrides,
  };
}

test('inventory contains 10 routes representing 9 distinct technologies and separates report imports', () => {
  const model = buildScannerCoverageModel(baseResult(), { hasSource: true, isLocalUrl: true });
  assert.equal(model.rows.length, 10);
  assert.equal(model.summary.distinctTechnologies, 9);
  assert.equal(model.importAdapters.length, 1);
  assert.equal(model.importAdapters[0].statusLabel, 'Import only');
  assert.equal(model.rows.some((r) => r.id === 'import_reports'), false);
});

test('local-http is classified as Docker-independent local agent, never optional Docker scanner', () => {
  const model = buildScannerCoverageModel(
    baseResult({ optionalJobs: [{ scannerId: 'local-http', jobId: 'job-local-1', status: 'queued' }] }),
    { hasSource: true, isLocalUrl: true }
  );
  const local = model.rows.find((r) => r.id === 'local_http');
  assert.ok(local);
  assert.equal(local.optionalDocker, false);
  assert.equal(local.category, 'website_local');
  assert.equal(local.executionMethod, 'Docker-Independent Local Agent');
  assert.equal(local.status, 'waiting');
  assert.deepEqual(local.jobIds, ['job-local-1']);
});

test('deduplicates repeated batch/retry jobs by scannerId without inflating counts', () => {
  const model = buildScannerCoverageModel(
    baseResult({
      optionalJobs: [
        { scannerId: 'gitleaks', jobId: 'g-1', status: 'failed', summary: 'Retry needed' },
        { scannerId: 'gitleaks', jobId: 'g-2', status: 'completed', summary: '1 finding' },
      ],
      subReports: [
        {
          schema: 'sentinelaudit.unified-report.v1',
          inputBytes: 100,
          capability: 'docker_gitleaks',
          origin: 'local_worker_gitleaks',
          originLabel: 'Gitleaks',
          syntheticDemo: false,
          unverified: false,
          generatedAt: '2026-12-26T00:00:00Z',
          integritySha256: 'x',
          summary: { total: 1, critical: 0, high: 1, medium: 0, low: 0, info: 0 },
          findings: [{ ruleId: 'github-pat', title: 'Secret', severity: 'high', location: 'a.py:1' }],
        },
      ],
    }),
    { hasSource: true, isLocalUrl: true }
  );
  const gl = model.rows.find((r) => r.id === 'docker_gitleaks');
  assert.equal(gl.status, 'completed');
  assert.equal(gl.findingCount, 1);
  assert.deepEqual(gl.jobIds, ['g-1', 'g-2']);
  assert.equal(model.rows.filter((r) => r.id === 'docker_gitleaks').length, 1);
});

test('Docker OFF keeps core privacy/native completed and marks Docker scanners unavailable honestly', () => {
  const model = buildScannerCoverageModel(
    baseResult({
      executionStatus: {
        completed: [{ scannerId: 'native_secret_detection', executionMethod: 'native_secret_detection' }],
        failed: [],
        skipped: [
          { scannerId: 'docker_gitleaks', state: 'unavailable', reason: 'Docker Engine offline.' },
          { scannerId: 'docker_trivy_config', state: 'unavailable', reason: 'Docker Engine offline.' },
        ],
        restricted: [],
      },
    }),
    { hasSource: true, privacyRan: true, privacyExcludedCount: 5, privacyFindingCount: 12 }
  );
  assert.equal(model.rows.find((r) => r.id === 'local_privacy_inspection').status, 'completed');
  assert.equal(model.rows.find((r) => r.id === 'local_privacy_inspection').findingCount, 12);
  assert.equal(model.rows.find((r) => r.id === 'native_secret_detection').status, 'completed');
  assert.equal(model.rows.find((r) => r.id === 'docker_gitleaks').status, 'unavailable');
  assert.equal(model.rows.find((r) => r.id === 'docker_trivy_config').status, 'unavailable');
  assert.equal(model.summary.selectedCompleted, 2);
  assert.equal(model.summary.unavailable, 2);
});

test('formatExecutionMethod returns readable labels', () => {
  assert.equal(formatExecutionMethod('local_agent_passive'), 'Docker-Independent Local Agent');
  assert.equal(formatExecutionMethod('docker_isolated_worker'), 'Optional Docker Worker');
});
