// assessment-orchestrator.mjs — Phase E/F: Docker-Independent Automated Assessment Orchestrator.
// Supports 3 modes: source_code, url_only, combined.
// Runs entirely in native JS without Docker, a local worker, or the owner's laptop.
// Partial-failure isolated: a failed or unavailable scanner never discards unrelated results.
import { createHash } from 'node:crypto';
import { detectSourceTechnologies, detectUrlTechnologies, validateSourceFiles } from './tech-detector.mjs';
import { buildScannerPlan, DECISION_STATES } from './scanner-selector.mjs';
import { runStaticAnalysis } from './static-runner.mjs';
import { scanNativeSecrets } from './native-secret-scanner.mjs';
import { executePassiveHttpTlsCheck, parseAllowlist } from './c5-transport.mjs';
import { normalizeUnifiedFindings } from './unified-report.mjs';

const VALID_MODES = new Set(['source_code', 'url_only', 'combined']);
const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);

/**
 * Deterministic key-sorted canonical JSON serialization.
 * Rejects undefined (in arrays), non-finite numbers (NaN/Infinity), functions, symbols, and circular references.
 * Preserves array ordering. Note: not claimed as full RFC 8785 JCS (ECMAScript float formatting edge cases).
 */
export function canonicalJson(value, seen = new WeakSet()) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Non-finite number rejected by canonicalJson');
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (t !== 'object') {
    throw new TypeError(`Unsupported value type "${t}" rejected by canonicalJson`);
  }
  if (seen.has(value)) throw new TypeError('Circular reference rejected by canonicalJson');
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const items = value.map((item) => {
        if (item === undefined) throw new TypeError('undefined array element rejected by canonicalJson');
        return canonicalJson(item, seen);
      });
      return `[${items.join(',')}]`;
    }
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k], seen)}`);
    return `{${pairs.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

export async function runAutomatedAssessment({
  mode,
  projectName = 'Untitled Assessment',
  files = [],
  targetUrl = '',
  env = process.env,
  isOwner = false,
  isAuthenticated = isOwner === true,
  dockerWorkerOnline = false,
  workerStatus = null,
  customDockerQualified = false,
  qualifiedScanners = null,
  passiveCheckFn = executePassiveHttpTlsCheck,
} = {}) {
  if (!VALID_MODES.has(mode)) {
    const err = new Error('mode must be "source_code", "url_only", or "combined"');
    err.statusCode = 400;
    throw err;
  }

  const hasSource = mode === 'source_code' || mode === 'combined';
  const hasUrl = mode === 'url_only' || mode === 'combined';
  const trimmedUrl = typeof targetUrl === 'string' ? targetUrl.trim() : '';

  // 1. Validate source files (never executes code or installs deps)
  const validated = hasSource ? validateSourceFiles(files) : { accepted: [], rejected: [], totalBytes: 0 };

  // 2. Deterministic technology detection
  const sourceDetection = hasSource ? detectSourceTechnologies(validated.accepted) : null;
  let urlAuthorized = false;
  if (hasUrl && trimmedUrl) {
    try {
      const host = new URL(trimmedUrl).hostname.toLowerCase();
      urlAuthorized = parseAllowlist(env).includes(host);
    } catch {
      urlAuthorized = false;
    }
  }

  // 3. Build intelligent scanner selection plan
  const scannerPlan = buildScannerPlan({
    mode,
    sourceDetection,
    urlSupplied: Boolean(trimmedUrl),
    urlAuthorized,
    env,
    isOwner,
    isAuthenticated,
    dockerWorkerOnline,
    workerStatus,
    customDockerQualified,
    qualifiedScanners,
    externalReportSupplied: false,
  });

  // 4. Execute selected native scanners with strict partial-failure isolation
  const completedScanners = [];
  const failedScanners = [];
  const skippedScanners = [];
  const restrictedScanners = [];
  const subReports = [];
  let urlDetection = null;

  const fileMap = new Map(validated.accepted.map((f) => [f.path, f.content]));

  for (const plan of scannerPlan) {
    if (plan.state === DECISION_STATES.RESTRICTED) {
      restrictedScanners.push({ scannerId: plan.scannerId, reason: plan.skipReason });
      continue;
    }
    if (plan.state !== DECISION_STATES.SELECTED) {
      skippedScanners.push({ scannerId: plan.scannerId, state: plan.state, reason: plan.skipReason });
      continue;
    }

    try {
      if (plan.scannerId === 'static_dockerfile') {
        for (const p of sourceDetection.artifacts.dockerfiles) {
          const r = runStaticAnalysis({ capability: 'static_dockerfile', text: fileMap.get(p), env, isOwner, isAuthenticated });
          subReports.push(normalizeUnifiedFindings({ ...r, target: { file: p } }));
        }
        completedScanners.push({ scannerId: plan.scannerId, executionMethod: plan.executionMethod, filesScanned: sourceDetection.artifacts.dockerfiles });
      } else if (plan.scannerId === 'static_deps') {
        for (const p of sourceDetection.artifacts.npmManifests) {
          const r = runStaticAnalysis({ capability: 'static_deps', format: 'npm', text: fileMap.get(p), env, isOwner, isAuthenticated });
          subReports.push(normalizeUnifiedFindings({ ...r, target: { file: p, format: 'npm' } }));
        }
        for (const p of sourceDetection.artifacts.composerManifests) {
          const r = runStaticAnalysis({ capability: 'static_deps', format: 'composer', text: fileMap.get(p), env, isOwner, isAuthenticated });
          subReports.push(normalizeUnifiedFindings({ ...r, target: { file: p, format: 'composer' } }));
        }
        completedScanners.push({ scannerId: plan.scannerId, executionMethod: plan.executionMethod });
      } else if (plan.scannerId === 'static_openapi') {
        for (const p of sourceDetection.artifacts.openapiSpecs) {
          const r = runStaticAnalysis({ capability: 'static_openapi', text: fileMap.get(p), env, isOwner, isAuthenticated });
          subReports.push(normalizeUnifiedFindings({ ...r, target: { file: p } }));
        }
        completedScanners.push({ scannerId: plan.scannerId, executionMethod: plan.executionMethod });
      } else if (plan.scannerId === 'static_config') {
        for (const p of sourceDetection.artifacts.djangoConfigs) {
          const r = runStaticAnalysis({ capability: 'static_config', profile: 'django', text: fileMap.get(p), env, isOwner, isAuthenticated });
          subReports.push(normalizeUnifiedFindings({ ...r, target: { file: p, profile: 'django' } }));
        }
        for (const p of sourceDetection.artifacts.springConfigs) {
          const r = runStaticAnalysis({ capability: 'static_config', profile: 'spring', text: fileMap.get(p), env, isOwner, isAuthenticated });
          subReports.push(normalizeUnifiedFindings({ ...r, target: { file: p, profile: 'spring' } }));
        }
        completedScanners.push({ scannerId: plan.scannerId, executionMethod: plan.executionMethod });
      } else if (plan.scannerId === 'native_secrets') {
        const r = scanNativeSecrets(validated.accepted);
        subReports.push(normalizeUnifiedFindings({ ...r, inputBytes: validated.totalBytes }));
        completedScanners.push({ scannerId: plan.scannerId, executionMethod: plan.executionMethod, filesScanned: validated.accepted.length });
      } else if (plan.scannerId === 'live_http_tls') {
        const rep = await passiveCheckFn({ targetUrl: trimmedUrl, env, isOwner, isAuthenticated });
        subReports.push(rep);
        urlDetection = detectUrlTechnologies({
          url: trimmedUrl,
          headers: rep?.target?.observedHeaders || {},
        });
        completedScanners.push({ scannerId: plan.scannerId, executionMethod: plan.executionMethod, targetUrl: trimmedUrl });
      } else {
        // Optional Docker scanners are not auto-executed inside this pure-JS orchestrator
        skippedScanners.push({
          scannerId: plan.scannerId,
          state: DECISION_STATES.DEFERRED,
          reason: 'Optional Docker execution is queued separately via WorkerJobsPanel.',
        });
      }
    } catch (err) {
      failedScanners.push({
        scannerId: plan.scannerId,
        error: String(err?.message || 'Scanner failed').slice(0, 200),
      });
    }
  }

  // 5. Aggregate unified findings & severity distribution (strictly preserving provenance & locations)
  const findings = [];
  const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const rep of subReports) {
    for (const f of rep.findings || []) {
      findings.push({
        ...f,
        sourceChannel: rep.origin === 'passive_http_tls' ? 'live_website' : 'source_code',
      });
      const sev = VALID_SEVERITIES.has(f.severity) ? f.severity : 'info';
      summary[sev] += 1;
      summary.total += 1;
    }
  }

  const queuedDocker = scannerPlan.filter((s) => s.scannerId.startsWith('docker_') && s.state === DECISION_STATES.SELECTED);
  const queuedIds = new Set(queuedDocker.map((s) => s.scannerId));
  const planById = new Map(scannerPlan.map((s) => [s.scannerId, s]));
  const notRunDocker = [
    ...restrictedScanners.filter((s) => s.scannerId.startsWith('docker_') && !queuedIds.has(s.scannerId)),
    ...skippedScanners.filter((s) => s.scannerId.startsWith('docker_') && !queuedIds.has(s.scannerId) && (s.state === DECISION_STATES.UNAVAILABLE || s.state === DECISION_STATES.DEFERRED)),
  ];

  const dockerLimitationLines = [];
  if (queuedDocker.length > 0) {
    dockerLimitationLines.push(
      `Optional Docker scanner(s) selected for asynchronous custom-input execution: ${queuedDocker.map((s) => s.scannerName).join(', ')}.`
    );
  }
  if (notRunDocker.length > 0) {
    dockerLimitationLines.push(
      `Optional Docker scanner(s) NOT executed on custom input: ${notRunDocker.map((s) => planById.get(s.scannerId)?.scannerName || s.scannerId).join(', ')}.`
    );
  }

  const limitations = [
    'Primary assessment executed in native JavaScript/TypeScript without Docker or a local worker.',
    'Uploaded source code is never assumed to match the deployed website unless separately verified.',
    ...dockerLimitationLines,
    ...(failedScanners.length > 0
      ? [`${failedScanners.length} scanner(s) encountered errors; partial results from completed scanners are preserved.`]
      : []),
    ...(validated.rejected.length > 0
      ? [`${validated.rejected.length} input file(s) were rejected by path/size/content validation.`]
      : []),
  ];

  const generatedAt = new Date().toISOString();
  const payload = {
    schema: 'sentinelaudit.automated-assessment.v1',
    mode,
    projectName: String(projectName || 'Untitled Assessment').slice(0, 120),
    targetUrl: hasUrl ? trimmedUrl.slice(0, 256) : null,
    generatedAt,
    dockerDependency: false,
    technologyDetection: {
      source: sourceDetection,
      website: urlDetection,
    },
    scannerPlan,
    executionStatus: {
      completed: completedScanners,
      failed: failedScanners,
      skipped: skippedScanners,
      restricted: restrictedScanners,
    },
    summary,
    findings,
    subReports,
    limitations,
  };

  const integritySha256 = createHash('sha256').update(canonicalJson(payload)).digest('hex');
  return {
    assessmentId: `SA-ASM-${integritySha256.slice(0, 12).toUpperCase()}`,
    integritySha256,
    integrityScope: 'canonical_json_key_sorted_payload_not_signature',
    ...payload,
  };
}
