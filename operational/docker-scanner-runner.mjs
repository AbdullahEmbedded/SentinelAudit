// docker-scanner-runner.mjs — Isolated Docker-based scanner executor for Option C Workstream B.
// Strictly enforces immutable @sha256 digest pinning, --rm, --read-only, --cap-drop=ALL,
// --security-opt=no-new-privileges:true, --pids-limit, --memory, --cpus, non-root user,
// read-only bind mount of validated target dir only, and --network=none. Zero shell interpolation.
// Emits detailed normalized findings (never generic summary stubs, never raw secret values).
import { execFile as nodeExecFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { promisify } from 'node:util';
import { assertCapability } from './capabilities.mjs';
import { validateScanSourceDir, assertSafeRealScanDir } from './gitleaks-worker.mjs';
import { redactSecrets } from './input-validation.mjs';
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
    capId: 'worker_gitleaks',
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

// Preserves normalized relative subpaths (e.g. a/.env vs b/.env) without exposing host mount prefixes.
export function safeRelativePath(rawPath) {
  let s = String(rawPath || 'unknown').replace(/\\/g, '/').trim();
  s = s.replace(/^\/work\/src\/?/i, '');
  s = s.replace(/^[a-zA-Z]:\/+/, '');
  const parts = s.split('/').filter((seg) => seg && seg !== '.' && seg !== '..');
  if (parts.length === 0) return 'unknown';
  return parts.join('/').slice(0, 180);
}

function safeFileName(rawPath) {
  return safeRelativePath(rawPath);
}

/**
 * Parses real scanner JSON output into detailed normalized findings (no generic summaries,
 * no raw secret values).
 */
export function parseDockerScannerOutput(scannerId, stdout) {
  const parsed = JSON.parse((stdout || '').trim() || '[]');

  if (scannerId === 'gitleaks') {
    const rows = Array.isArray(parsed) ? parsed : [];
    const findings = rows.slice(0, 500).map((f) => {
      const ruleId = String(f?.RuleID || 'gitleaks-secret');
      const file = safeFileName(f?.File);
      const line = Number.isInteger(f?.StartLine) && f.StartLine > 0 ? `:${f.StartLine}` : '';
      const desc = String(f?.Description || '').trim();
      return {
        ruleId,
        severity: 'high', // Gitleaks does not emit severity; documented default = high
        title: desc ? `${desc} (${ruleId})` : `Potential secret detected (${ruleId})`,
        evidence: `${file}${line} (secret value redacted)`,
        remediation: 'Revoke or rotate the exposed credential immediately, remove it from source control, and store it in managed secret storage.',
        origin: 'local_worker_gitleaks',
      };
    });
    return { origin: 'local_worker_gitleaks', findings };
  }

  if (scannerId === 'trivy') {
    // Trivy outputs capitalized `Results` containing `Misconfigurations` (config scan) or `Vulnerabilities` (fs scan)
    const results = Array.isArray(parsed?.Results) ? parsed.Results : [];
    const findings = [];
    for (const r of results) {
      const target = safeFileName(r?.Target);
      const misconfigs = Array.isArray(r?.Misconfigurations) ? r.Misconfigurations : [];
      for (const m of misconfigs) {
        if (m?.Status && String(m.Status).toUpperCase() === 'PASS') continue;
        const startLine = Number.isInteger(m?.CauseMetadata?.StartLine) && m.CauseMetadata.StartLine > 0
          ? `:${m.CauseMetadata.StartLine}`
          : '';
        const msg = redactSecrets(String(m?.Message || m?.Description || '').trim()).text.slice(0, 260);
        findings.push({
          ruleId: String(m?.ID || 'TRIVY-MISCONFIG'),
          severity: String(m?.Severity || 'medium').toLowerCase(),
          title: redactSecrets(String(m?.Title || m?.ID || 'Configuration misconfiguration')).text,
          evidence: `${target}${startLine}${msg ? ` — ${msg}` : ''}`,
          remediation: redactSecrets(String(m?.Resolution || 'Review and harden the flagged configuration according to Trivy policy guidance.')).text,
          origin: 'local_worker_trivy_config',
        });
      }
      if (findings.length >= 500) break;
    }
    return { origin: 'local_worker_trivy_config', findings: findings.slice(0, 500) };
  }

  if (scannerId === 'semgrep') {
    const rows = Array.isArray(parsed?.results) ? parsed.results : [];
    const findings = rows.slice(0, 500).map((f) => ({
      ruleId: String(f?.check_id || 'semgrep-rule'),
      severity: String(f?.extra?.severity || 'medium').toLowerCase(),
      title: redactSecrets(String(f?.extra?.message || f?.check_id || 'Static analysis finding')).text.slice(0, 240),
      evidence: `${safeFileName(f?.path)}${f?.start?.line ? `:${f.start.line}` : ''}`,
      remediation: 'Review the flagged pattern and apply secure coding remediation.',
      origin: 'native_static_analysis',
    }));
    return { origin: 'native_static_analysis', findings };
  }

  return { origin: 'native_static_analysis', findings: [] };
}

export async function runDockerScanner({
  scannerId,
  imageRef,
  sourceDir,
  env = process.env,
  isOwner = false,
  dockerBin = 'docker',
  execFn = execFileAsync,
  verifyFs = true,
} = {}) {
  if (!Object.hasOwn(DOCKER_SCANNER_SPECS, scannerId)) {
    const e = new Error(`Scanner not in Docker allowlist: ${String(scannerId)}`);
    e.statusCode = 400;
    throw e;
  }
  const spec = DOCKER_SCANNER_SPECS[scannerId];
  assertCapability('worker_gitleaks', env, { isOwner });
  const checkedDir = verifyFs ? await assertSafeRealScanDir(sourceDir) : sourceDir;
  const containerName = `sa-scan-${randomUUID()}`;
  const baseArgs = buildDockerRunArgs({ scannerId, imageRef, sourceDir: checkedDir });
  const args = [baseArgs[0], '--name', containerName, ...baseArgs.slice(1)];

  let stdout;
  try {
    ({ stdout } = await execFn(dockerBin, args, {
      timeout: spec.timeoutMs,
      maxBuffer: 2 * 1024 * 1024,
      windowsHide: true,
    }));
  } catch (err) {
    // Guarantee best-effort removal of timed-out or interrupted container (never touches unrelated containers)
    try {
      await execFn(dockerBin, ['rm', '-f', containerName], { timeout: 5_000, windowsHide: true });
    } catch { /* ignore if container already removed */ }
    throw err;
  }

  const { origin, findings } = parseDockerScannerOutput(scannerId, stdout);

  return normalizeUnifiedFindings({
    capability: `docker_${scannerId}`,
    origin,
    unverified: false,
    syntheticDemo: false,
    checkedAt: new Date().toISOString(),
    inputBytes: Buffer.byteLength(stdout || '', 'utf8'),
    findings,
  });
}
