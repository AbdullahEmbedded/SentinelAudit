// ============================================================
// SentinelAudit — Gitleaks Secrets Scanner Adapter
// ============================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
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
import { executeIsolatedProcess, type IsolatedProcessResult } from '../isolation/isolation-runner.js';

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

export class GitleaksAdapter extends BaseScannerAdapter {
  public readonly id = 'gitleaks';
  public readonly name = 'Gitleaks Secrets Scanner';
  public readonly category = 'secrets' as const;
  public readonly version = TRUSTED_HASHES.GITLEAKS_VERSION;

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
   * Overrides base scan to implement Windows Named Pipe in-memory streaming.
   * Zero raw JSON reports are written to disk.
   */
  public override async scan(context: ScannerExecutionContext): Promise<ScannerExecutionResult> {
    const startTime = Date.now();

    // 1. Verify availability and binary integrity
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

    // 2. Create in-memory Windows Named Pipe Server
    const pipeId = crypto.randomUUID().replace(/-/g, '');
    const pipeName = `\\\\.\\pipe\\sentinelaudit-gitleaks-${pipeId}`;

    const MAX_REPORT_BYTES = 10 * 1024 * 1024; // 10 MiB in-memory cap
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let overflowed = false;
    let connectionCount = 0;
    let streamCompleted = false;
    let streamError: Error | null = null;
    let serverClosed = false;
    const activeSockets = new Set<net.Socket>();

    let resolvePipeCompletion: () => void = () => {};
    const pipeCompletionPromise = new Promise<void>((resolve) => {
      resolvePipeCompletion = resolve;
    });

    const pipeServer = net.createServer((socket) => {
      connectionCount++;
      if (connectionCount > 1) {
        // Enforce single-client connection policy
        socket.destroy();
        return;
      }

      activeSockets.add(socket);
      socket.once('close', () => {
        activeSockets.delete(socket);
      });

      socket.on('data', (chunk: Buffer) => {
        totalBytes += chunk.length;
        if (totalBytes > MAX_REPORT_BYTES) {
          overflowed = true;
          socket.destroy();
          resolvePipeCompletion();
        } else {
          chunks.push(chunk);
        }
      });

      socket.on('end', () => {
        streamCompleted = true;
        resolvePipeCompletion();
      });

      socket.on('error', (err) => {
        streamError = err;
        resolvePipeCompletion();
      });
    });

    try {
      // Await successful pipe server readiness before executing scanner
      await new Promise<void>((resolve, reject) => {
        const onListening = () => {
          pipeServer.removeListener('error', onError);
          resolve();
        };
        const onError = (err: Error) => {
          pipeServer.removeListener('listening', onListening);
          reject(err);
        };
        pipeServer.once('listening', onListening);
        pipeServer.once('error', onError);
        try {
          pipeServer.listen(pipeName);
        } catch (err) {
          pipeServer.removeListener('listening', onListening);
          pipeServer.removeListener('error', onError);
          reject(err);
        }
      });

      pipeServer.on('error', (err) => {
        streamError = err;
        resolvePipeCompletion();
      });

      // Verify trusted Gitleaks configuration and ignore file integrity before proceeding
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
      // 3. Construct arguments
      // Ignore project-local .gitleaks.toml or .gitleaksignore by pointing ignore path to non-existent config
      const args: string[] = [
        'dir',
        context.workspacePath,
        '--report-format',
        'json',
        '--report-path',
        pipeName,
        '--no-banner',
        '--no-color',
        '--log-level',
        'error',
        '--exit-code',
        '0',
        '--config',
        TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
        '--gitleaks-ignore-path',
        TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
      ];

      // 4. Execute under Windows Job Object isolation
      const res: IsolatedProcessResult = await executeIsolatedProcess({
        command: binPath,
        args,
        cwd: context.workspacePath,
        scratchDir: context.scratchPath,
        timeoutMs: context.timeoutMs,
        networkAllowed: false, // Advisory proxy and telemetry suppression; no OS-level network isolation
      });

      const elapsed = Date.now() - startTime;

      if (res.timedOut) {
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

      // Check for scanner crash / failure (non-zero when exit-code is set to 0)
      if (res.exitCode !== 0) {
        const sanitizedErr = FindingNormalizer.sanitizeErrorMessage(res.stderr || res.stdout) || 'Gitleaks execution failed';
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

      // Wait for pipe report stream completion (bounded by maximum 5s guard timeout)
      if (!streamCompleted && !streamError && !overflowed) {
        let streamTimer: NodeJS.Timeout | undefined;
        try {
          await Promise.race([
            pipeCompletionPromise,
            new Promise<void>((_, reject) => {
              streamTimer = setTimeout(
                () => reject(new Error('Timed out waiting for report stream completion.')),
                5000
              );
            }),
          ]);
        } finally {
          if (streamTimer !== undefined) {
            clearTimeout(streamTimer);
          }
        }
      }

      if (overflowed) {
        throw new Error('Gitleaks report exceeded maximum allowed size (10 MiB).');
      }

      if (streamError) {
        throw new Error('Named pipe connection error during report transmission.');
      }

      if (connectionCount !== 1) {
        throw new Error('Scanner communication failed: expected exactly one pipe connection.');
      }

      if (!streamCompleted) {
        throw new Error('Gitleaks report stream was incomplete.');
      }

      const rawJson = Buffer.concat(chunks).toString('utf8');

      // 5. Parse findings in memory
      const findings = await this.parseOutput(context, rawJson, res.stderr, res.exitCode);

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
    } finally {
      // Clean up pipe server and active socket connections safely
      if (!serverClosed) {
        serverClosed = true;
        try {
          for (const socket of activeSockets) {
            try {
              socket.destroy();
            } catch {
              // Best effort socket destruction
            }
          }
          activeSockets.clear();

          pipeServer.close();
        } catch {
          // Best effort server close
        }
      }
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
    _exitCode: number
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

      const ruleId = item.RuleID;
      const file = item.File;
      const startLine = item.StartLine;
      const endLine =
        typeof item.EndLine === 'number' && Number.isInteger(item.EndLine) && item.EndLine >= startLine
          ? item.EndLine
          : startLine;
      const description = typeof item.Description === 'string' ? item.Description : undefined;
      const match = typeof item.Match === 'string' ? item.Match : null;
      const secret = typeof item.Secret === 'string' ? item.Secret : null;
      const entropy = typeof item.Entropy === 'number' ? item.Entropy : 0;

      const severity = this.determineSeverity(ruleId);
      const relativePath = this.normalizeFilePath(file, context.workspacePath);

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

  private normalizeFilePath(filePath: string, workspacePath: string): string {
    if (!filePath) return 'unknown';
    let normalized = filePath.replace(/\\/g, '/');
    const wsNormalized = workspacePath.replace(/\\/g, '/').replace(/\/+$/, '');

    if (normalized.startsWith(wsNormalized)) {
      normalized = normalized.slice(wsNormalized.length);
    }

    return normalized.replace(/^\/+/, '');
  }
}
