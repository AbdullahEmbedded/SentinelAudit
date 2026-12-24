// gitleaks-worker.mjs — Phase C4 isolated local worker adapter for the qualified Gitleaks binary.
// Never runs on Vercel Hobby serverless; owner-only behind CAP_WORKER_GITLEAKS === '1'.
// Enforces: copy-only SHA-256 verification, strict path containment, minimal clean env,
// execFile (zero shell interpolation), --no-git --no-banner --redact, 15s timeout, 1 MiB report cap,
// and mandatory cleanup. Output is labeled origin: 'local_worker_gitleaks' (distinct from imports).
import { createHash } from 'node:crypto';
import { execFile as nodeExecFile } from 'node:child_process';
import { copyFile, lstat, mkdir, mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { promisify } from 'node:util';
import { assertCapability } from './capabilities.mjs';
import { normalizeUnifiedFindings } from './unified-report.mjs';

const execFileAsync = promisify(nodeExecFile);

export const PINNED_GITLEAKS_PATH = 'D:\\SentinelAudit\\tools\\bin\\gitleaks.exe';
export const PINNED_GITLEAKS_SHA256 = '671591BD75E11FCD4A25732852AFBBF0C3892B368181164BA19AA72E7513AF8E';
export const MAX_REPORT_BYTES = 1024 * 1024; // 1 MiB
export const WORKER_TIMEOUT_MS = 15_000;

async function sha256File(filePath) {
  const buf = await readFile(filePath);
  return createHash('sha256').update(buf).digest('hex').toUpperCase();
}

export function validateScanSourceDir(rawDir) {
  if (typeof rawDir !== 'string' || rawDir.trim().length === 0) {
    const e = new Error('Scan source directory must be a non-empty string'); e.statusCode = 400; throw e;
  }
  if (rawDir.includes('\0') || rawDir.startsWith('\\\\') || rawDir.startsWith('//')) {
    const e = new Error('UNC/network paths and null bytes are prohibited'); e.statusCode = 403; throw e;
  }
  const normalized = path.resolve(rawDir);
  // Refuse filesystem root (e.g. C:\ or /)
  if (path.parse(normalized).root === normalized) {
    const e = new Error('Scanning a drive or filesystem root is prohibited'); e.statusCode = 403; throw e;
  }
  // Refuse scanning any protected repository or private credential directory directly
  const lower = normalized.toLowerCase();
  const protectedDirs = [
    'd:\\sentinelaudit',
    'd:\\sentinelaudit-dev',
    'd:\\sentinelaudit-github-publish',
    'd:\\sentinelaudit-review',
  ];
  if (protectedDirs.some((d) => lower === d || lower.startsWith(`${d}\\`)) || lower.includes('.sentinelaudit-private')) {
    const e = new Error('Scanning protected or credential directories is prohibited'); e.statusCode = 403; throw e;
  }
  return normalized;
}

/**
 * Async symlink/junction/reparse-point guard for real mount targets.
 * Fails closed if rawDir or its resolved realpath points to a symlink or protected directory.
 */
export async function assertSafeRealScanDir(rawDir) {
  const normalized = validateScanSourceDir(rawDir);
  const st = await lstat(normalized);
  if (!st.isDirectory() || st.isSymbolicLink()) {
    const e = new Error('Scan target must be a real directory (no symlinks or junctions)');
    e.statusCode = 403;
    throw e;
  }
  const real = await realpath(normalized);
  return validateScanSourceDir(real);
}

export async function runGitleaksWorker({
  sourceDir,
  env = process.env,
  isOwner = false,
  binarySource = PINNED_GITLEAKS_PATH,
  expectedSha256 = PINNED_GITLEAKS_SHA256,
  execFn = execFileAsync,
  skipFsCopy = false,
  mockReportJson = null,
} = {}) {
  assertCapability('worker_gitleaks', env, { isOwner });
  const targetDir = validateScanSourceDir(sourceDir);

  if (!skipFsCopy) {
    const st = await lstat(targetDir);
    if (!st.isDirectory() || st.isSymbolicLink()) {
      const e = new Error('Scan target must be a real directory (no symlinks)'); e.statusCode = 400; throw e;
    }
    const resolved = await realpath(targetDir);
    validateScanSourceDir(resolved);
  }

  let workDir = null;
  try {
    let rawReport = '[]';
    if (skipFsCopy && mockReportJson !== null) {
      rawReport = mockReportJson;
    } else {
      workDir = await mkdtemp(path.join(os.tmpdir(), 'sa-gitleaks-'));
      const binDir = path.join(workDir, 'bin');
      const tmpDir = path.join(workDir, 'tmp');
      const reportPath = path.join(workDir, 'report.json');
      const exePath = path.join(binDir, 'gitleaks.exe');
      await mkdir(binDir, { recursive: true });
      await mkdir(tmpDir, { recursive: true });

      const srcHash = await sha256File(binarySource);
      if (srcHash !== expectedSha256) {
        const e = new Error(`Gitleaks source hash mismatch: ${srcHash}`); e.statusCode = 500; throw e;
      }
      await copyFile(binarySource, exePath);
      const copyHash = await sha256File(exePath);
      if (copyHash !== expectedSha256) {
        const e = new Error(`Gitleaks copy hash mismatch: ${copyHash}`); e.statusCode = 500; throw e;
      }

      const args = [
        'detect',
        '--source', targetDir,
        '--no-git',
        '--no-banner',
        '--redact',
        '--report-format', 'json',
        '--report-path', reportPath,
        '--exit-code', '0',
      ];
      const sysRoot = process.env.SystemRoot || 'C:\\Windows';
      await execFn(exePath, args, {
        timeout: WORKER_TIMEOUT_MS,
        maxBuffer: 64 * 1024,
        windowsHide: true,
        env: {
          SystemRoot: sysRoot,
          PATH: path.join(sysRoot, 'System32'),
          TEMP: tmpDir,
          TMP: tmpDir,
        },
      });
      const reportStat = await stat(reportPath);
      if (reportStat.size > MAX_REPORT_BYTES) {
        const e = new Error(`Gitleaks report exceeded ${MAX_REPORT_BYTES} byte cap`); e.statusCode = 413; throw e;
      }
      const buf = await readFile(reportPath);
      if (buf.byteLength > MAX_REPORT_BYTES) {
        const e = new Error(`Gitleaks report exceeded ${MAX_REPORT_BYTES} byte cap`); e.statusCode = 413; throw e;
      }
      rawReport = buf.toString('utf8');
    }

    const parsed = JSON.parse(rawReport || '[]');
    const items = Array.isArray(parsed) ? parsed : [];
    const findings = items.slice(0, 500).map((f) => ({
      ruleId: String(f?.RuleID ?? 'gitleaks-secret'),
      severity: 'high',
      title: `Potential secret detected by Gitleaks (${String(f?.RuleID ?? 'rule')})`,
      evidence: `File: ${path.basename(String(f?.File ?? 'unknown'))}${f?.StartLine ? ` line ${f.StartLine}` : ''} (redacted)`,
      remediation: 'Rotate or revoke the credential immediately and remove it from source control.',
      origin: 'local_worker_gitleaks',
    }));

    return normalizeUnifiedFindings({
      capability: 'worker_gitleaks',
      origin: 'local_worker_gitleaks',
      unverified: false,
      syntheticDemo: false,
      checkedAt: new Date().toISOString(),
      inputBytes: Buffer.byteLength(rawReport, 'utf8'),
      findings,
    });
  } finally {
    if (workDir) {
      await rm(workDir, { recursive: true, force: true }).catch(() => {});
    }
  }
}
