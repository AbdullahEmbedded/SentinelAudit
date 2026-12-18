// ============================================================
// SentinelAudit — Gitleaks Secrets Scanner Adapter
// ============================================================

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  ScannerAvailability,
  ScannerExecutionContext,
  ScannerExecutionResult,
  ProjectInspection,
  NormalizedFinding,
  VulnerabilitySeverity,
} from '@sentinelaudit/contracts';
import { BaseScannerAdapter } from '../base-adapter.js';
import { FindingNormalizer } from '../normalizer.js';
import * as trustedHashes from '../isolation/trusted-hashes.js';
import { TRUSTED_HASHES, verifyGitleaksBinary } from '../isolation/trusted-hashes.js';
import * as isolationRunner from '../isolation/isolation-runner.js';
import type { GitleaksAppContainerScanResult } from '../isolation/isolation-runner.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, '..', '..', '..', '..', '..', '..');
const defaultGitleaksPath = path.resolve(projectRoot, 'tools', 'bin', 'gitleaks.exe');

interface GitleaksRawFinding {
  Description: string;
  StartLine: number;
  EndLine: number;
  StartColumn: number;
  EndColumn: number;
  Match: string;
  Secret: string;
  File: string;
  RuleID: string;
  Entropy?: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/**
 * Constructs the mandatory argument vector for pinned Gitleaks 8.21.2.
 * `--redact=100` is unconditionally enforced as a single `=`-joined global flag
 * so `spf13/pflag` (`--redact uint[=100]`) never misinterprets `100` as a positional arg.
 */
export function buildGitleaksScanArgs(
  workspacePath: string,
  reportPath: string,
  configPath: string = TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
  ignorePath: string = TRUSTED_HASHES.GITLEAKS_IGNORE_PATH
): string[] {
  return [
    'dir',
    workspacePath,
    '--report-format',
    'json',
    '--report-path',
    reportPath,
    '--redact=100',
    '--no-banner',
    '--no-color',
    '--log-level',
    'error',
    '--exit-code',
    '0',
    '--config',
    configPath,
    '--gitleaks-ignore-path',
    ignorePath,
  ];
}

export class GitleaksAdapter extends BaseScannerAdapter {
  public readonly id = 'gitleaks';
  public readonly name = 'Gitleaks Secrets Scanner';
  public readonly category = 'secrets' as const;
  public readonly version = TRUSTED_HASHES.GITLEAKS_VERSION;
  protected override readonly requireAppContainer = true;

  private customBinaryPath?: string;

  constructor(customBinaryPath?: string) {
    super();
    this.customBinaryPath = customBinaryPath;
  }

  public getBinaryPath(): string {
    return this.customBinaryPath || defaultGitleaksPath;
  }

  /**
   * Checks host availability and cryptographic binary integrity of Gitleaks.
   */
  public async checkAvailability(): Promise<ScannerAvailability> {
    const binPath = this.getBinaryPath();

    if (!fs.existsSync(binPath)) {
      return {
        available: false,
        version: this.version,
        networkRequired: false,
        offlineSupported: true,
        missingReason: `Gitleaks executable not found at ${binPath}`,
      };
    }

    // Cryptographic SHA-256 verification of the executable
    const isValid = verifyGitleaksBinary(binPath);
    if (!isValid) {
      return {
        available: false,
        version: this.version,
        networkRequired: false,
        offlineSupported: true,
        missingReason: `Gitleaks binary failed cryptographic integrity verification. Expected SHA-256: ${TRUSTED_HASHES.GITLEAKS_EXE}`,
      };
    }

    return {
      available: true,
      version: this.version,
      networkRequired: false,
      offlineSupported: true,
    };
  }

  /**
   * Secrets scanning is language-agnostic and universally applicable to all projects.
   */
  public isApplicable(_inspection: ProjectInspection): boolean {
    return true;
  }

  /**
   * Executes pinned Gitleaks inside a zero-capability regular AppContainer with
   * protected SE_DACL_PROTECTED workspace/tool/scratch staging and validated post-exit handle ingestion.
   * Never falls back to unrestricted host or job_object/named-pipe execution.
   */
  public override async scan(context: ScannerExecutionContext): Promise<ScannerExecutionResult> {
    const startTime = Date.now();

    // 1. Verify Gitleaks availability and cryptographic binary integrity
    const avail = await this.checkAvailability();
    if (!avail.available) {
      return {
        scannerId: this.id,
        status: 'skipped',
        executionTimeMs: 0,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        errorMessage: avail.missingReason || 'Gitleaks is not available or failed integrity verification.',
      };
    }

    const binPath = this.getBinaryPath();

    try {
      // 2. Verify trusted Gitleaks configuration and ignore file integrity before staging
      const configStatus = trustedHashes.checkFileIntegrity(
        TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
        TRUSTED_HASHES.GITLEAKS_CONFIG_HASH
      );
      const ignoreStatus = trustedHashes.checkFileIntegrity(
        TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
        TRUSTED_HASHES.GITLEAKS_IGNORE_HASH
      );

      if (configStatus === 'missing' || ignoreStatus === 'missing') {
        return {
          scannerId: this.id,
          status: 'failed',
          executionTimeMs: 0,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: 'Trusted Gitleaks config or ignore file missing.',
        };
      }

      if (configStatus === 'hash_mismatch' || ignoreStatus === 'hash_mismatch') {
        return {
          scannerId: this.id,
          status: 'failed',
          executionTimeMs: 0,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage:
            'Trusted Gitleaks config or ignore file integrity verification failed.',
        };
      }

      if (configStatus !== 'valid' || ignoreStatus !== 'valid') {
        return {
          scannerId: this.id,
          status: 'failed',
          executionTimeMs: 0,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage:
            'Trusted Gitleaks config or ignore file verification error.',
        };
      }

      // 3. Verify mandatory --redact=100 argument template invariant
      const templateArgs = buildGitleaksScanArgs(
        context.workspacePath,
        path.join(context.scratchPath, 'gitleaks-report.json')
      );
      const templateRedact = templateArgs.filter(
        (arg) => arg === '--redact' || arg.startsWith('--redact=')
      );
      if (templateRedact.length !== 1 || templateRedact[0] !== '--redact=100') {
        throw new Error('Mandatory Gitleaks secret redaction (--redact=100) invariant violated.');
      }

      // 4. Execute inside regular AppContainer + protected DACLs + post-copy staged hash + post-exit validated report handle
      const acRes: GitleaksAppContainerScanResult =
        await isolationRunner.executeGitleaksAppContainerScan({
          gitleaksExePath: binPath,
          configPath: TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
          ignorePath: TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
          workspacePath: context.workspacePath,
          scratchPath: context.scratchPath,
          timeoutMs: context.timeoutMs,
          signal: (context as ScannerExecutionContext & { signal?: AbortSignal }).signal,
        });

      const elapsed = Date.now() - startTime;

      if (acRes.status === 'cleanup_failed') {
        const sanitizedErr =
          FindingNormalizer.sanitizeErrorMessage(acRes.errorDetail || acRes.stderr) ||
          'Gitleaks AppContainer cleanup failed.';
        return {
          scannerId: this.id,
          status: 'failed',
          executionTimeMs: elapsed,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: sanitizedErr,
        };
      }

      if (acRes.status === 'cancelled') {
        const sanitizedErr =
          FindingNormalizer.sanitizeErrorMessage(acRes.errorDetail || acRes.stderr) ||
          'Gitleaks AppContainer scan cancelled.';
        return {
          scannerId: this.id,
          status: 'failed',
          executionTimeMs: elapsed,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: sanitizedErr,
        };
      }

      if (acRes.status === 'timed_out') {
        return {
          scannerId: this.id,
          status: 'timed_out',
          executionTimeMs: elapsed,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: `Gitleaks scanner execution timed out after ${context.timeoutMs}ms.`,
        };
      }

      if (acRes.status === 'isolation_failed' || acRes.status === 'report_invalid') {
        const sanitizedErr =
          FindingNormalizer.sanitizeErrorMessage(acRes.errorDetail || acRes.stderr) ||
          'Gitleaks AppContainer isolation or report validation failed.';
        return {
          scannerId: this.id,
          status: 'failed',
          executionTimeMs: elapsed,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: sanitizedErr,
        };
      }

      if (acRes.status === 'scanner_nonzero' || acRes.exitCode !== 0) {
        const sanitizedErr =
          FindingNormalizer.sanitizeErrorMessage(acRes.stderr || acRes.stdout || acRes.errorDetail) ||
          'Gitleaks execution failed';
        return {
          scannerId: this.id,
          status: 'failed',
          executionTimeMs: elapsed,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: sanitizedErr,
        };
      }

      // Enforce fail-closed security, handle, staged-resource, output-limit, and cleanup post-conditions
      const executedRedact = (acRes.gitleaksArgs || []).filter(
        (arg) => arg === '--redact' || arg.startsWith('--redact=')
      );
      if (
        executedRedact.length !== 1 ||
        executedRedact[0] !== '--redact=100' ||
        acRes.isolationMode !== 'regular_appcontainer' ||
        !acRes.tokenVerified ||
        !acRes.zeroCapabilities ||
        !acRes.stageDaclVerified ||
        !acRes.stagedToolsVerified ||
        acRes.outputTruncated ||
        !acRes.reportHandleValidated ||
        acRes.activeProcsAtCollect !== 0 ||
        !acRes.cleanupScratchOk ||
        !acRes.cleanupRunRootOk ||
        !acRes.cleanupProfileOk
      ) {
        return {
          scannerId: this.id,
          status: 'failed',
          executionTimeMs: elapsed,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: 'Gitleaks AppContainer security or cleanup invariant not satisfied.',
        };
      }

      // 5. Parse findings from validated report handle bytes in memory
      const findings = await this.parseOutput(
        context,
        acRes.reportJson,
        acRes.stderr,
        acRes.exitCode,
        acRes.stagedSourceDir
      );

      return {
        scannerId: this.id,
        status: 'completed',
        executionTimeMs: elapsed,
        rawFindingsCount: findings.length,
        findings,
        networkUsed: false,
      };
    } catch (err: unknown) {
      const elapsed = Date.now() - startTime;
      const rawMsg = err instanceof Error ? err.message : String(err);
      const sanitizedMsg = FindingNormalizer.sanitizeErrorMessage(rawMsg) || 'Gitleaks scanner error';

      return {
        scannerId: this.id,
        status: 'failed',
        executionTimeMs: elapsed,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        errorMessage: sanitizedMsg,
      };
    }
  }

  protected async buildCommand(
    _context: ScannerExecutionContext
  ): Promise<{ command: string; args: string[] } | null> {
    // Unused directly because scan() handles pipe instantiation
    return null;
  }

  /**
   * Parses raw JSON report into NormalizedFinding records in memory.
   * Applies full secret redaction to eliminate raw credentials from evidence and fields.
   */
  public override async parseOutput(
    context: ScannerExecutionContext,
    stdoutOrJson: string,
    _stderr: string,
    _exitCode: number,
    stagedSourceDir?: string
  ): Promise<NormalizedFinding[]> {
    const trimmed = (stdoutOrJson || '').trim();
    if (!trimmed) {
      throw new Error('Gitleaks report is empty or missing.');
    }

    if (trimmed === '[]') {
      return [];
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('Failed to parse Gitleaks report as JSON.');
    }

    if (!Array.isArray(parsed)) {
      throw new Error('Gitleaks report is not a JSON array.');
    }

    const findings: NormalizedFinding[] = [];

    for (const rawItem of parsed) {
      if (!isRecord(rawItem)) {
        throw new Error('Gitleaks report contains invalid or corrupted finding entries.');
      }

      const item = rawItem;

      if (
        typeof item.RuleID !== 'string' ||
        item.RuleID.trim().length === 0 ||
        typeof item.File !== 'string' ||
        item.File.trim().length === 0 ||
        typeof item.StartLine !== 'number' ||
        !Number.isInteger(item.StartLine) ||
        item.StartLine <= 0
      ) {
        throw new Error('Gitleaks report contains invalid or corrupted finding entries.');
      }

      if (
        item.EndLine !== undefined &&
        (typeof item.EndLine !== 'number' || !Number.isInteger(item.EndLine) || item.EndLine < item.StartLine)
      ) {
        throw new Error('Gitleaks report contains invalid or corrupted finding entries.');
      }
      if (item.Description !== undefined && item.Description !== null && typeof item.Description !== 'string') {
        throw new Error('Gitleaks report contains invalid or corrupted finding entries.');
      }
      if (item.Match !== undefined && item.Match !== null && typeof item.Match !== 'string') {
        throw new Error('Gitleaks report contains invalid or corrupted finding entries.');
      }
      if (item.Secret !== undefined && item.Secret !== null && typeof item.Secret !== 'string') {
        throw new Error('Gitleaks report contains invalid or corrupted finding entries.');
      }
      if (
        item.Entropy !== undefined &&
        (typeof item.Entropy !== 'number' || !Number.isFinite(item.Entropy))
      ) {
        throw new Error('Gitleaks report contains invalid or corrupted finding entries.');
      }

      const ruleId = item.RuleID;
      const file = item.File;
      const startLine = item.StartLine;
      const endLine = item.EndLine !== undefined ? item.EndLine : startLine;
      const description = typeof item.Description === 'string' ? item.Description : undefined;
      const match = typeof item.Match === 'string' ? item.Match : null;
      const secret = typeof item.Secret === 'string' ? item.Secret : null;
      const entropy = typeof item.Entropy === 'number' ? item.Entropy : 0;

      const severity = this.determineSeverity(ruleId);
      const relativePath = this.normalizeFilePath(file, context.workspacePath, stagedSourceDir);

      const normalized = FindingNormalizer.normalize(context.auditId, context.scanId, {
        scannerId: this.id,
        ruleId,
        category: 'secrets',
        severity,
        title: description || ruleId || 'Hardcoded Secret Detected',
        description:
          description ||
          'Potential hardcoded secret, token, or private key detected in source code.',
        filePath: relativePath,
        lineNumber: startLine,
        endLineNumber: endLine,
        cweIds: ['CWE-798'], // CWE-798: Use of Hard-coded Credentials
        rawEvidence: match,
        rawSecretToken: secret,
        recommendation:
          'Remove the hardcoded secret immediately, revoke and rotate the credential across all environments, and store the value in an environment variable or secure secrets manager.',
        confidence: entropy > 4.5 ? 'high' : 'medium',
      });

      findings.push(normalized);
    }

    return findings;
  }

  private determineSeverity(ruleId: string): VulnerabilitySeverity {
    const id = (ruleId || '').toLowerCase();
    if (
      id.includes('aws') ||
      id.includes('private-key') ||
      id.includes('ssh') ||
      id.includes('rsa') ||
      id.includes('stripe') ||
      id.includes('github') ||
      id.includes('slack')
    ) {
      return 'critical';
    }
    if (id.includes('password') || id.includes('jwt') || id.includes('token') || id.includes('api-key')) {
      return 'high';
    }
    return 'medium';
  }

  private normalizeFilePath(
    filePath: string,
    workspacePath: string,
    stagedSourceDir?: string
  ): string {
    return normalizeGitleaksFilePath(filePath, workspacePath, stagedSourceDir);
  }
}

/**
 * Maps a raw Gitleaks finding file path strictly back to a safe relative path within workspacePath.
 * Enforces boundary-aware prefix matching and rejects UNC/device paths, NTFS streams,
 * Unix-rooted paths, sibling-prefix bypasses, outside-workspace absolute paths, and `..` traversal.
 */
export function normalizeGitleaksFilePath(
  filePath: string,
  workspacePath: string,
  stagedSourceDir?: string
): string {
  if (typeof filePath !== 'string' || filePath.trim().length === 0) {
    throw new Error('Invalid Gitleaks finding file path: empty path.');
  }
  if (filePath.includes('\0')) {
    throw new Error('Invalid Gitleaks finding file path: embedded NUL byte.');
  }
  if (filePath.startsWith('\\\\') || filePath.startsWith('//')) {
    throw new Error('Unsafe Gitleaks finding file path: UNC or device path rejected.');
  }

  const trimmed = filePath.trim();
  const norm = trimmed.replace(/\\/g, '/');

  // Reject Unix-rooted paths or extra colons (NTFS ADS / stream syntax)
  if (norm.startsWith('/')) {
    throw new Error('Unsafe Gitleaks finding file path: rooted non-workspace path rejected.');
  }
  const hasDrivePrefix = /^[A-Za-z]:\//.test(norm);
  if (norm.includes(':')) {
    if (!hasDrivePrefix || norm.indexOf(':', 2) !== -1) {
      throw new Error('Unsafe Gitleaks finding file path: unexpected drive or stream colon syntax.');
    }
  }

  const toCanonicalSlash = (p: string): string => {
    const resolved = path.win32.resolve(p).replace(/\\/g, '/');
    return resolved.length > 3 ? resolved.replace(/\/+$/, '') : resolved;
  };
  const ensureSlashPrefix = (canon: string): string => (canon.endsWith('/') ? canon : `${canon}/`);

  const wsCanon = toCanonicalSlash(workspacePath);
  const wsPrefixLower = ensureSlashPrefix(wsCanon).toLowerCase();
  const runsBaseCanon = toCanonicalSlash(isolationRunner.GITLEAKS_AC_RUNS_BASE_DIR);
  const runsBasePrefixLower = ensureSlashPrefix(runsBaseCanon).toLowerCase();
  const stagedPrefixLower = stagedSourceDir
    ? ensureSlashPrefix(toCanonicalSlash(stagedSourceDir)).toLowerCase()
    : null;

  const normLower = norm.toLowerCase();
  let rel: string;

  if (stagedPrefixLower && normLower.startsWith(stagedPrefixLower)) {
    rel = norm.slice(stagedPrefixLower.length);
  } else if (normLower.startsWith(wsPrefixLower)) {
    rel = norm.slice(wsPrefixLower.length);
  } else if (normLower.startsWith(runsBasePrefixLower)) {
    const afterRunsBase = norm.slice(runsBasePrefixLower.length);
    const stagedMatch = afterRunsBase.match(/^[0-9a-f]{1,64}\/source\/(.+)$/i);
    if (!stagedMatch) {
      throw new Error(
        'Unsafe Gitleaks finding file path: staged path outside per-run source directory.'
      );
    }
    rel = stagedMatch[1];
  } else if (!hasDrivePrefix) {
    // Allow plain workspace-relative path (e.g. "src/secret.ts") emitted when scanning cwd directly
    rel = norm;
  } else {
    throw new Error('Unsafe Gitleaks finding file path: path outside authorized workspace.');
  }

  const cleanRel = rel.replace(/^\/+/, '');
  if (cleanRel.length === 0) {
    throw new Error('Invalid Gitleaks finding file path: empty workspace-relative path.');
  }

  const segments = cleanRel.split('/');
  for (const seg of segments) {
    if (seg.length === 0 || seg === '.' || seg === '..' || seg.includes(':')) {
      throw new Error(
        'Unsafe Gitleaks finding file path: traversal or malformed segment rejected.'
      );
    }
  }

  const wsWinResolved = path.win32.resolve(workspacePath);
  const wsWinPrefix = wsWinResolved.endsWith('\\') ? wsWinResolved : `${wsWinResolved}\\`;
  const targetWinResolved = path.win32.resolve(wsWinResolved, cleanRel.replace(/\//g, '\\'));
  if (!targetWinResolved.toLowerCase().startsWith(wsWinPrefix.toLowerCase())) {
    throw new Error('Unsafe Gitleaks finding file path: resolved path escaped workspace root.');
  }

  return cleanRel;
}
