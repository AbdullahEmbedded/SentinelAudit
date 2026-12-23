// docker-scanner-runner.mjs — Isolated Docker-based scanner executor for Option C Workstream B.
// Strictly enforces immutable @sha256 digest pinning (refuses :latest or mutable tags),
// --rm, --read-only, --cap-drop=ALL, --security-opt=no-new-privileges:true, --pids-limit,
// --memory, --cpus, non-root user, read-only bind mount of validated target dir only,
// and --network=none for all offline scanners. Zero shell interpolation (execFile only).
import { execFile as nodeExecFile } from 'node:child_process';
import { promisify } from 'node:util';
import { assertCapability } from './capabilities.mjs';
import { validateScanSourceDir } from './gitleaks-worker.mjs';
import { normalizeUnifiedFindings } from './unified-report.mjs';

const execFileAsync = promisify(nodeExecFile);

export const DIGEST_RE = /^[a-z0-9.-]+(?:\/[a-z0-9._-]+)+@sha256:[a-f0-9]{64}$/;

export const DOCKER_SCANNER_SPECS = Object.freeze({
  gitleaks: Object.freeze({
    capId: 'worker_gitleaks',
    officialRepo: 'ghcr.io/gitleaks/gitleaks',
    license: 'MIT',
    network: 'none',
    memory: '256m',
    cpus: '1.0',
    pidsLimit: 64,
    timeoutMs: 30_000,
    buildArgs: () => ['detect', '--source', '/work/src', '--no-git', '--no-banner', '--redact', '--report-format', 'json', '--report-path', '/dev/stdout', '--exit-code', '0'],
  }),
  semgrep: Object.freeze({
    capId: 'worker_gitleaks', // Placeholder until CAP_WORKER_SEMGREP is separately added & approved
    officialRepo: 'semgrep/semgrep',
    license: 'LGPL-2.1',
    network: 'none',
    memory: '1024m',
    cpus: '1.0',
    pidsLimit: 128,
    timeoutMs: 60_000,
    buildArgs: () => ['--config', '/work/rules', '--json', '--quiet', '/work/src'],
  }),
  trivy: Object.freeze({
    capId: 'worker_gitleaks',
    officialRepo: 'ghcr.io/aquasecurity/trivy',
    license: 'Apache-2.0',
    network: 'none',
    memory: '1024m',
    cpus: '1.0',
    pidsLimit: 128,
    timeoutMs: 60_000,
    buildArgs: () => ['config', '--skip-check-update', '--format', 'json', '--quiet', '/work/src'],
  }),
  'osv-scanner': Object.freeze({
    capId: 'worker_gitleaks',
    officialRepo: 'ghcr.io/google/osv-scanner',
    license: 'Apache-2.0',
    network: 'none',
    memory: '512m',
    cpus: '1.0',
    pidsLimit: 64,
    timeoutMs: 45_000,
    buildArgs: () => ['scan', '--offline-vulnerabilities', '--format', 'json', '/work/src'],
  }),
});

export function buildDockerRunArgs({ scannerId, imageRef, sourceDir }) {
  if (!Object.hasOwn(DOCKER_SCANNER_SPECS, scannerId)) {
    const e = new Error(`Scanner not in Docker allowlist: ${String(scannerId)}`);
    e.statusCode = 400;
    throw e;
  }
  const spec = DOCKER_SCANNER_SPECS[scannerId];
  if (typeof imageRef !== 'string' || !DIGEST_RE.test(imageRef)) {
    const e = new Error('Docker image must be pinned by immutable @sha256 digest (mutable tags rejected)');
    e.statusCode = 400;
    throw e;
  }
  if (!imageRef.startsWith(`${spec.officialRepo}@sha256:`)) {
    const e = new Error(`Image repository does not match pinned official source: ${spec.officialRepo}`);
    e.statusCode = 403;
    throw e;
  }
  const safeDir = validateScanSourceDir(sourceDir);
  if (safeDir.includes(',')) {
    const e = new Error('Commas in mount source paths are prohibited');
    e.statusCode = 400;
    throw e;
  }
  return Object.freeze([
    'run',
    '--rm',
    '--network', spec.network,
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    `--pids-limit=${spec.pidsLimit}`,
    `--memory=${spec.memory}`,
    `--cpus=${spec.cpus}`,
    '--user=65534:65534',
    '--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m',
    '--mount', `type=bind,source=${safeDir},target=/work/src,readonly`,
    imageRef,
    ...spec.buildArgs(),
  ]);
}

export async function runDockerScanner({
  scannerId,
  imageRef,
  sourceDir,
  env = process.env,
  isOwner = false,
  dockerBin = 'docker',
  execFn = execFileAsync,
} = {}) {
  if (!Object.hasOwn(DOCKER_SCANNER_SPECS, scannerId)) {
    const e = new Error(`Scanner not in Docker allowlist: ${String(scannerId)}`);
    e.statusCode = 400;
    throw e;
  }
  const spec = DOCKER_SCANNER_SPECS[scannerId];
  // Fail closed unless owner explicitly enabled Docker worker execution
  assertCapability('worker_gitleaks', env, { isOwner });
  const args = buildDockerRunArgs({ scannerId, imageRef, sourceDir });

  const { stdout } = await execFn(dockerBin, args, {
    timeout: spec.timeoutMs,
    maxBuffer: 2 * 1024 * 1024,
    windowsHide: true,
  });

  const parsed = JSON.parse(stdout || '[]');
  const origin = scannerId === 'gitleaks' ? 'local_worker_gitleaks' : 'native_static_analysis';
  const count = Array.isArray(parsed) ? parsed.length : Array.isArray(parsed?.results) ? parsed.results.length : 0;

  return normalizeUnifiedFindings({
    capability: `docker_${scannerId}`,
    origin,
    unverified: false,
    syntheticDemo: false,
    checkedAt: new Date().toISOString(),
    inputBytes: Buffer.byteLength(stdout || '', 'utf8'),
    findings: count > 0
      ? [{
          ruleId: `DOCKER-${scannerId.toUpperCase()}-SUMMARY`,
          severity: 'medium',
          title: `${scannerId} container execution reported ${count} record(s)`,
          evidence: `Executed inside isolated --network=${spec.network} --read-only container`,
          remediation: 'Inspect detailed sanitized findings and remediate confirmed exposures.',
          origin,
        }]
      : [],
  });
}
