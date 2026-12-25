// scanner-selector.mjs — Phase B: Deterministic Capability Registry & Intelligent Scanner Selection Engine.
// Selects applicable scanners strictly from input mode, detected technologies, available artifacts,
// runtime availability, and authorization. Zero Docker/local-worker mandatory dependencies.
import { evaluateScannerWorkerState } from './worker-availability.mjs';

export const DECISION_STATES = Object.freeze({
  SELECTED: 'selected',
  NOT_APPLICABLE: 'not_applicable',
  UNAVAILABLE: 'unavailable',
  RESTRICTED: 'restricted',
  MISSING_REQUIRED_INPUT: 'missing_required_input',
  DEFERRED: 'deferred',
});

export function buildScannerPlan({
  mode,
  sourceDetection = null,
  urlSupplied = false,
  urlAuthorized = false,
  env = process.env,
  isOwner = false,
  isAuthenticated = isOwner === true,
  dockerWorkerOnline = false,
  workerStatus = null,
  customDockerQualified = false,
  qualifiedScanners = null,
  externalReportSupplied = false,
} = {}) {
  const hasSource = mode === 'source_code' || mode === 'combined';
  const hasUrl = mode === 'url_only' || mode === 'combined';
  const arts = sourceDetection?.artifacts || {};

  const canUseNative = isAuthenticated === true || isOwner === true;
  const capEnabled = (key) => canUseNative && env?.[key] === '1';
  const decisions = [];

  // 1. Dockerfile Security (native pure-JS)
  if (!hasSource) {
    decisions.push({
      scannerId: 'static_dockerfile',
      scannerName: 'Dockerfile Security',
      applicability: 'not_applicable',
      availability: capEnabled('CAP_STATIC_DOCKERFILE') ? 'available' : 'disabled',
      requiredInputs: ['Dockerfile'],
      executionMethod: 'native_pure_js',
      state: DECISION_STATES.NOT_APPLICABLE,
      selectionReason: null,
      skipReason: 'Website URL-only mode has no source files.',
      requiredAuthorization: 'CAP_STATIC_DOCKERFILE=1 (owner)',
      expectedCoverage: 'Dockerfile base image pinning, root user, and stage checks.',
    });
  } else if (!(arts.dockerfiles?.length > 0)) {
    decisions.push({
      scannerId: 'static_dockerfile',
      scannerName: 'Dockerfile Security',
      applicability: 'not_applicable',
      availability: capEnabled('CAP_STATIC_DOCKERFILE') ? 'available' : 'disabled',
      requiredInputs: ['Dockerfile'],
      executionMethod: 'native_pure_js',
      state: DECISION_STATES.MISSING_REQUIRED_INPUT,
      selectionReason: null,
      skipReason: 'No Dockerfile detected in submitted source files.',
      requiredAuthorization: 'CAP_STATIC_DOCKERFILE=1 (owner)',
      expectedCoverage: 'Dockerfile base image pinning, root user, and stage checks.',
    });
  } else if (!capEnabled('CAP_STATIC_DOCKERFILE')) {
    decisions.push({
      scannerId: 'static_dockerfile',
      scannerName: 'Dockerfile Security',
      applicability: 'applicable',
      availability: 'disabled',
      requiredInputs: arts.dockerfiles,
      executionMethod: 'native_pure_js',
      state: DECISION_STATES.RESTRICTED,
      selectionReason: null,
      skipReason: 'Capability CAP_STATIC_DOCKERFILE is disabled or caller is not owner.',
      requiredAuthorization: 'CAP_STATIC_DOCKERFILE=1 (owner)',
      expectedCoverage: 'Dockerfile base image pinning, root user, and stage checks.',
    });
  } else {
    decisions.push({
      scannerId: 'static_dockerfile',
      scannerName: 'Dockerfile Security',
      applicability: 'applicable',
      availability: 'available',
      requiredInputs: arts.dockerfiles,
      executionMethod: 'native_pure_js',
      state: DECISION_STATES.SELECTED,
      selectionReason: `Detected ${arts.dockerfiles.length} Dockerfile(s).`,
      skipReason: null,
      requiredAuthorization: 'CAP_STATIC_DOCKERFILE=1 (owner)',
      expectedCoverage: 'Dockerfile base image pinning, root user, and stage checks.',
    });
  }

  // 2. Dependency Manifest Analysis (native pure-JS, npm + Composer)
  const depFiles = [...(arts.npmManifests || []), ...(arts.composerManifests || [])];
  if (!hasSource) {
    decisions.push({
      scannerId: 'static_deps',
      scannerName: 'Dependency Manifest Analysis',
      applicability: 'not_applicable',
      availability: capEnabled('CAP_STATIC_DEPS') ? 'available' : 'disabled',
      requiredInputs: ['package.json', 'composer.json'],
      executionMethod: 'native_pure_js',
      state: DECISION_STATES.NOT_APPLICABLE,
      selectionReason: null,
      skipReason: 'Website URL-only mode has no dependency manifests.',
      requiredAuthorization: 'CAP_STATIC_DEPS=1 (owner)',
      expectedCoverage: 'Mutable/wildcard versions, unpinned remote URLs, lifecycle hooks (not CVE DB lookup).',
    });
  } else if (depFiles.length === 0) {
    decisions.push({
      scannerId: 'static_deps',
      scannerName: 'Dependency Manifest Analysis',
      applicability: 'not_applicable',
      availability: capEnabled('CAP_STATIC_DEPS') ? 'available' : 'disabled',
      requiredInputs: ['package.json', 'composer.json'],
      executionMethod: 'native_pure_js',
      state: DECISION_STATES.MISSING_REQUIRED_INPUT,
      selectionReason: null,
      skipReason: 'No supported npm (package.json) or Composer (composer.json) manifest detected.',
      requiredAuthorization: 'CAP_STATIC_DEPS=1 (owner)',
      expectedCoverage: 'Mutable/wildcard versions, unpinned remote URLs, lifecycle hooks (not CVE DB lookup).',
    });
  } else if (!capEnabled('CAP_STATIC_DEPS')) {
    decisions.push({
      scannerId: 'static_deps',
      scannerName: 'Dependency Manifest Analysis',
      applicability: 'applicable',
      availability: 'disabled',
      requiredInputs: depFiles,
      executionMethod: 'native_pure_js',
      state: DECISION_STATES.RESTRICTED,
      selectionReason: null,
      skipReason: 'Capability CAP_STATIC_DEPS is disabled or caller is not owner.',
      requiredAuthorization: 'CAP_STATIC_DEPS=1 (owner)',
      expectedCoverage: 'Mutable/wildcard versions, unpinned remote URLs, lifecycle hooks (not CVE DB lookup).',
    });
  } else {
    decisions.push({
      scannerId: 'static_deps',
      scannerName: 'Dependency Manifest Analysis',
      applicability: 'applicable',
      availability: 'available',
      requiredInputs: depFiles,
      executionMethod: 'native_pure_js',
      state: DECISION_STATES.SELECTED,
      selectionReason: `Detected ${depFiles.length} supported dependency manifest(s).`,
      skipReason: null,
      requiredAuthorization: 'CAP_STATIC_DEPS=1 (owner)',
      expectedCoverage: 'Mutable/wildcard versions, unpinned remote URLs, lifecycle hooks (not CVE DB lookup).',
    });
  }

  // 3. OpenAPI Security (native pure-JS)
  const oapiFiles = arts.openapiSpecs || [];
  decisions.push({
    scannerId: 'static_openapi',
    scannerName: 'OpenAPI Security',
    applicability: !hasSource ? 'not_applicable' : oapiFiles.length ? 'applicable' : 'not_applicable',
    availability: capEnabled('CAP_STATIC_OPENAPI') ? 'available' : 'disabled',
    requiredInputs: oapiFiles.length ? oapiFiles : ['OpenAPI/Swagger JSON'],
    executionMethod: 'native_pure_js',
    state: !hasSource
      ? DECISION_STATES.NOT_APPLICABLE
      : oapiFiles.length === 0
      ? DECISION_STATES.MISSING_REQUIRED_INPUT
      : capEnabled('CAP_STATIC_OPENAPI')
      ? DECISION_STATES.SELECTED
      : DECISION_STATES.RESTRICTED,
    selectionReason: hasSource && oapiFiles.length > 0 && capEnabled('CAP_STATIC_OPENAPI')
      ? `Detected ${oapiFiles.length} OpenAPI/Swagger JSON specification(s).`
      : null,
    skipReason: !hasSource
      ? 'Website URL-only mode has no OpenAPI specification file.'
      : oapiFiles.length === 0
      ? 'No OpenAPI/Swagger JSON specification detected.'
      : capEnabled('CAP_STATIC_OPENAPI')
      ? null
      : 'Capability CAP_STATIC_OPENAPI is disabled or caller is not owner.',
    requiredAuthorization: 'CAP_STATIC_OPENAPI=1 (owner)',
    expectedCoverage: 'Cleartext server URLs and missing operation security declarations.',
  });

  // 4. Application Configuration (Django & Spring Boot JSON projections)
  const cfgFiles = [...(arts.djangoConfigs || []), ...(arts.springConfigs || [])];
  decisions.push({
    scannerId: 'static_config',
    scannerName: 'Application Configuration',
    applicability: !hasSource ? 'not_applicable' : cfgFiles.length ? 'applicable' : 'not_applicable',
    availability: capEnabled('CAP_STATIC_CONFIG') ? 'available' : 'disabled',
    requiredInputs: cfgFiles.length ? cfgFiles : ['Django/Spring Boot JSON config'],
    executionMethod: 'native_pure_js',
    state: !hasSource
      ? DECISION_STATES.NOT_APPLICABLE
      : cfgFiles.length === 0
      ? DECISION_STATES.MISSING_REQUIRED_INPUT
      : capEnabled('CAP_STATIC_CONFIG')
      ? DECISION_STATES.SELECTED
      : DECISION_STATES.RESTRICTED,
    selectionReason: hasSource && cfgFiles.length > 0 && capEnabled('CAP_STATIC_CONFIG')
      ? `Detected ${cfgFiles.length} supported configuration JSON file(s).`
      : null,
    skipReason: !hasSource
      ? 'Website URL-only mode has no application config file.'
      : cfgFiles.length === 0
      ? 'No supported Django or Spring Boot JSON config file detected.'
      : capEnabled('CAP_STATIC_CONFIG')
      ? null
      : 'Capability CAP_STATIC_CONFIG is disabled or caller is not owner.',
    requiredAuthorization: 'CAP_STATIC_CONFIG=1 (owner)',
    expectedCoverage: 'Debug flags and cookie security settings for Django/Spring Boot JSON.',
  });

  // 5. Native Static Secret Detection (Phase C, Docker-independent!)
  const hasTextFiles = (arts.textFiles?.length || 0) > 0;
  decisions.push({
    scannerId: 'native_secrets',
    scannerName: 'Native Static Secret Detection',
    applicability: hasSource ? 'applicable' : 'not_applicable',
    availability: canUseNative ? 'available' : 'disabled',
    requiredInputs: hasTextFiles ? ['Submitted source text files'] : ['Source text files'],
    executionMethod: 'native_pure_js',
    state: !hasSource
      ? DECISION_STATES.NOT_APPLICABLE
      : !hasTextFiles
      ? DECISION_STATES.MISSING_REQUIRED_INPUT
      : canUseNative
      ? DECISION_STATES.SELECTED
      : DECISION_STATES.RESTRICTED,
    selectionReason: hasSource && hasTextFiles && canUseNative
      ? `Always runs heuristically across ${arts.textFiles.length} submitted text file(s) without Docker.`
      : null,
    skipReason: !hasSource
      ? 'Website URL-only mode has no source files.'
      : !hasTextFiles
      ? 'No readable source text files accepted.'
      : canUseNative
      ? null
      : 'Authenticated session required.',
    requiredAuthorization: 'Authenticated Google session (native pure-JS, zero external calls)',
    expectedCoverage: 'Heuristic secret/token/private-key patterns (redacted; NOT equivalent to Gitleaks).',
  });

  // 6. Passive HTTP/TLS Observation
  decisions.push({
    scannerId: 'live_http_tls',
    scannerName: 'Passive HTTP/TLS Observation',
    applicability: hasUrl ? 'applicable' : 'not_applicable',
    availability: capEnabled('CAP_LIVE_HTTP_TLS') ? 'available' : 'disabled',
    requiredInputs: ['Allowlisted HTTPS target URL'],
    executionMethod: 'passive_https_head',
    state: !hasUrl
      ? DECISION_STATES.NOT_APPLICABLE
      : !urlSupplied
      ? DECISION_STATES.MISSING_REQUIRED_INPUT
      : !capEnabled('CAP_LIVE_HTTP_TLS') || !urlAuthorized
      ? DECISION_STATES.RESTRICTED
      : DECISION_STATES.SELECTED,
    selectionReason: hasUrl && urlSupplied && urlAuthorized && capEnabled('CAP_LIVE_HTTP_TLS')
      ? 'Authorized allowlisted HTTPS target URL supplied.'
      : null,
    skipReason: !hasUrl
      ? 'Source-only mode does not include a website URL.'
      : !urlSupplied
      ? 'No target URL provided.'
      : !capEnabled('CAP_LIVE_HTTP_TLS')
      ? 'Capability CAP_LIVE_HTTP_TLS is disabled or caller is not owner.'
      : !urlAuthorized
      ? 'Target URL is not in SA_PASSIVE_ALLOWLIST.'
      : null,
    requiredAuthorization: 'CAP_LIVE_HTTP_TLS=1 + SA_PASSIVE_ALLOWLIST match (owner)',
    expectedCoverage: 'TLS protocol/cert validity, HTTP status, and passive security headers (HEAD-only).',
  });

  // 7. External Report Import (never auto-executed as a scanner)
  decisions.push({
    scannerId: 'import_reports',
    scannerName: 'External Report Import',
    applicability: externalReportSupplied ? 'applicable' : 'not_applicable',
    availability: capEnabled('CAP_IMPORT_REPORTS') ? 'available' : 'disabled',
    requiredInputs: ['Explicitly supplied SARIF/Trivy/Opengrep/ZAP/Gitleaks/CycloneDX JSON'],
    executionMethod: 'import_adapter',
    state: externalReportSupplied
      ? (capEnabled('CAP_IMPORT_REPORTS') ? DECISION_STATES.SELECTED : DECISION_STATES.RESTRICTED)
      : DECISION_STATES.NOT_APPLICABLE,
    selectionReason: externalReportSupplied && capEnabled('CAP_IMPORT_REPORTS')
      ? 'Explicit external report supplied.'
      : null,
    skipReason: externalReportSupplied ? (capEnabled('CAP_IMPORT_REPORTS') ? null : 'CAP_IMPORT_REPORTS is disabled.') : 'No external report supplied (adapters never auto-execute scanners).',
    requiredAuthorization: 'CAP_IMPORT_REPORTS=1 (owner)',
    expectedCoverage: 'Normalizes supplied external report as unverified findings.',
  });

  // 8. Optional Docker Scanners (Gitleaks & Trivy Config) — NEVER block primary assessment!
  for (const [id, workerScannerKey, name, coverage] of [
    ['docker_gitleaks', 'gitleaks', 'Gitleaks (Optional)', 'Deep repository secret scanning when custom-input worker is qualified and online.'],
    ['docker_trivy_config', 'trivy', 'Trivy Config (Optional)', 'Container/IaC misconfiguration scanning when custom-input worker is qualified and online.'],
  ]) {
    const isScannerQualified = qualifiedScanners && typeof qualifiedScanners === 'object'
      ? qualifiedScanners[workerScannerKey] === true
      : customDockerQualified === true;
    const evalWorker = evaluateScannerWorkerState({
      status: workerStatus || (dockerWorkerOnline ? { online: true, dockerReady: true, scanners: [workerScannerKey], lastSeenAt: new Date().toISOString() } : null),
      scannerId: workerScannerKey,
      isOwner: isOwner === true,
      customInputQualified: isScannerQualified,
    });
    const state = !hasSource
      ? DECISION_STATES.NOT_APPLICABLE
      : evalWorker.ready
      ? DECISION_STATES.SELECTED
      : evalWorker.state === 'unqualified' || evalWorker.state === 'restricted'
      ? DECISION_STATES.RESTRICTED
      : DECISION_STATES.UNAVAILABLE;
    decisions.push({
      scannerId: id,
      scannerName: name,
      applicability: hasSource ? 'optional' : 'not_applicable',
      availability: evalWorker.state,
      requiredInputs: ['Qualified custom-input container scanner execution'],
      executionMethod: 'optional_local_docker_worker',
      state,
      selectionReason: state === DECISION_STATES.SELECTED ? evalWorker.reason : null,
      skipReason: !hasSource
        ? 'Website URL-only mode has no source files.'
        : state === DECISION_STATES.SELECTED
        ? null
        : evalWorker.reason,
      requiredAuthorization: 'Separate custom-input qualification + owner authorization',
      expectedCoverage: coverage,
    });
  }

  return decisions;
}
