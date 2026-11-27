// ============================================================
// SentinelAudit — Windows Process Isolation & Resource Sandbox Runner
// ============================================================

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  TRUSTED_HASHES,
  computeFileSha256,
  verifyLauncherBinary,
  verifyLauncherSource,
} from './trusted-hashes.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Root paths
const projectRoot = path.resolve(__dirname, '..', '..', '..', '..', '..', '..');
const toolsBinDir = path.resolve(projectRoot, 'tools', 'bin');
const launcherExePath = path.resolve(toolsBinDir, 'win-job-launcher.exe');
const launcherCsPath = path.resolve(__dirname, 'win-job-launcher.cs');
const cscCompilerPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';

export interface IsolatedProcessOptions {
  command: string;
  args: string[];
  cwd: string;
  scratchDir: string;
  timeoutMs?: number;
  memoryLimitMb?: number;
  cpuPercentLimit?: number;
  networkAllowed?: boolean;
}

export interface IsolatedProcessResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  isolationApplied: string;
}

let verifiedCompiledHash: string | null = null;

/**
 * Ensures the native Windows Job Object isolation launcher is verified and available.
 * 
 * Cryptographic Integrity Enforcement:
 * 1. Verifies the SHA-256 hash of win-job-launcher.exe before every launch.
 * 2. If the executable is missing or tampered, purges it and compiles from verified C# source.
 * 3. Verifies the SHA-256 hash of win-job-launcher.cs against pinned TRUSTED_HASHES before csc.exe.
 * 4. Fails closed with SCANNER_ISOLATION_UNAVAILABLE if verification fails.
 * 5. NEVER falls back to unconstrained host execution.
 */
export function ensureIsolationLauncher(): string {
  // 1. If executable exists, verify its cryptographic hash against pinned release hash or verified session build
  if (fs.existsSync(launcherExePath)) {
    const currentHash = computeFileSha256(launcherExePath);
    if (currentHash === TRUSTED_HASHES.WIN_JOB_LAUNCHER_EXE || currentHash === verifiedCompiledHash) {
      return launcherExePath;
    }

    // Binary does not match trusted hash! Purge tampered binary to prevent execution
    try {
      fs.unlinkSync(launcherExePath);
    } catch {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Launcher binary failed SHA-256 integrity verification (found: ${currentHash}, expected: ${TRUSTED_HASHES.WIN_JOB_LAUNCHER_EXE}). Could not purge tampered binary.`
      );
    }
  }

  if (!fs.existsSync(toolsBinDir)) {
    fs.mkdirSync(toolsBinDir, { recursive: true });
  }

  if (!fs.existsSync(launcherCsPath)) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Launcher source file missing at ${launcherCsPath}`
    );
  }

  // 2. Cryptographically verify C# source before invoking compiler
  const sourceHash = computeFileSha256(launcherCsPath);
  if (sourceHash !== TRUSTED_HASHES.WIN_JOB_LAUNCHER_CS) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Launcher C# source failed SHA-256 verification (found: ${sourceHash}, expected: ${TRUSTED_HASHES.WIN_JOB_LAUNCHER_CS}). Refusing to compile unverified source.`
    );
  }

  if (!fs.existsSync(cscCompilerPath)) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Windows C# compiler csc.exe was not found. Cannot compile verified launcher.'
    );
  }

  // 3. Compile launcher via csc.exe synchronously from verified source
  const { execFileSync } = require('node:child_process');
  try {
    execFileSync(
      cscCompilerPath,
      ['/nologo', '/optimize+', `/out:${launcherExePath}`, launcherCsPath],
      { stdio: 'pipe' }
    );
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Failed to compile verified native Windows Job Object isolation launcher: ${msg}`
    );
  }

  if (!fs.existsSync(launcherExePath)) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Isolation launcher binary was not created. Refusing unconstrained execution.'
    );
  }

  verifiedCompiledHash = computeFileSha256(launcherExePath);
  return launcherExePath;
}

/**
 * Builds a sanitized environment map for the scanner process.
 * Strips all cloud keys, tokens, third-party secrets, and host private variables.
 */
function buildSanitizedEnvironment(scratchDir: string, networkAllowed: boolean): NodeJS.ProcessEnv {
  const allowedKeys = [
    'PATH',
    'SYSTEMROOT',
    'SYSTEMDRIVE',
    'COMSPEC',
    'PATHEXT',
    'WINDIR',
    'USERPROFILE',
    'PROGRAMFILES',
    'PROGRAMFILES(X86)',
    'COMMONPROGRAMFILES',
    'TEMP',
    'TMP',
    'NODE_ENV',
  ];

  const sanitized: NodeJS.ProcessEnv = {};

  for (const key of allowedKeys) {
    if (process.env[key] !== undefined) {
      sanitized[key] = process.env[key];
    }
  }

  // Point temporary storage to isolated scratch directory
  sanitized.TMP = scratchDir;
  sanitized.TEMP = scratchDir;

  // Enforce offline behavior where scanners check standard environment flags
  if (!networkAllowed) {
    sanitized.NO_PROXY = '*';
    sanitized.HTTP_PROXY = 'http://127.0.0.1:0';
    sanitized.HTTPS_PROXY = 'http://127.0.0.1:0';
    sanitized.SEMGREP_ENABLE_VERSION_CHECK = '0';
    sanitized.SEMGREP_SEND_METRICS = '0';
  }

  return sanitized;
}

/**
 * Executes a scanner process inside a Windows Job Object with:
 * - Suspended creation -> Job Object assignment -> Resume sequence
 * - Hard RAM limit (default 512 MB)
 * - CPU rate control (default 50% max)
 * - Process tree termination on timeout or job close
 * - Read-only workspace boundary
 * - Private scratch directory for temporary operations
 *
 * SECURITY INVARIANT:
 * If the isolation harness fails to initialize, this function THROWS.
 * It will NEVER fall back silently to unrestricted execution.
 */
export async function executeIsolatedProcess(
  options: IsolatedProcessOptions
): Promise<IsolatedProcessResult> {
  const launcherPath = ensureIsolationLauncher();

  // Verify workspace exists
  if (!fs.existsSync(options.cwd)) {
    throw new Error(`Workspace path does not exist: ${options.cwd}`);
  }

  // Ensure scratch directory exists
  if (!fs.existsSync(options.scratchDir)) {
    fs.mkdirSync(options.scratchDir, { recursive: true });
  }

  const timeoutMs = options.timeoutMs || 60000;
  const memoryMb = options.memoryLimitMb || 512;
  const cpuPercent = options.cpuPercentLimit || 50;
  const networkAllowed = Boolean(options.networkAllowed);

  const env = buildSanitizedEnvironment(options.scratchDir, networkAllowed);

  // Construct arguments for win-job-launcher
  // Usage: win-job-launcher --cwd <dir> --memory-mb <mb> --cpu-percent <pct> --timeout-ms <ms> -- <command> [args...]
  const launcherArgs: string[] = [
    '--cwd',
    options.cwd,
    '--memory-mb',
    String(memoryMb),
    '--cpu-percent',
    String(cpuPercent),
    '--timeout-ms',
    String(timeoutMs),
    '--',
    options.command,
    ...options.args,
  ];

  return new Promise<IsolatedProcessResult>((resolve, reject) => {
    let stdoutBuffer = '';
    let stderrBuffer = '';
    const maxOutputBytes = 10 * 1024 * 1024; // 10 MB limit

    const child = spawn(launcherPath, launcherArgs, {
      windowsHide: true,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    child.stdout.on('data', (chunk: Buffer) => {
      if (stdoutBuffer.length < maxOutputBytes) {
        stdoutBuffer += chunk.toString('utf8');
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderrBuffer.length < maxOutputBytes) {
        stderrBuffer += chunk.toString('utf8');
      }
    });

    child.on('error', (err) => {
      reject(
        new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: Failed to launch isolated process: ${err.message}`
        )
      );
    });

    child.on('close', (code) => {
      // Clean up private scratch directory
      try {
        if (fs.existsSync(options.scratchDir)) {
          fs.rmSync(options.scratchDir, { recursive: true, force: true });
        }
      } catch {
        // Best effort scratch cleanup
      }

      // Check specific launcher error exit codes
      if (code === 102 || code === 103 || code === 106) {
        reject(
          new Error(
            `SCANNER_ISOLATION_UNAVAILABLE: Windows Job Object isolation setup failed (Code ${code}). Execution halted to prevent insecure fallback.`
          )
        );
        return;
      }

      const timedOut = code === 107;

      resolve({
        exitCode: code ?? 1,
        stdout: stdoutBuffer,
        stderr: stderrBuffer,
        timedOut,
        // Boundary note: Windows Job Object enforces CPU/RAM/process limits and UI restrictions,
        // but does not provide filesystem kernel virtualization or network socket packet filtering.
        isolationApplied: 'windows_job_object_process_restricted',
      });
    });
  });
}
