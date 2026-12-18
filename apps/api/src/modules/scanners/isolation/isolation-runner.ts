// ============================================================
// SentinelAudit — Windows Process Isolation & Resource Sandbox Runner
// ============================================================

import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  TRUSTED_HASHES,
  checkFileIntegrity,
  computeFileSha256,
  getTrustedAppContainerScanner,
  isValidSha256Hex,
  isVitestRuntime,
  verifyLauncherBinary,
  verifyLauncherSource,
  type TrustedAppContainerScannerPolicy,
} from './trusted-hashes.js';
import { FindingNormalizer } from '../normalizer.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Root paths
const projectRoot = path.resolve(__dirname, '..', '..', '..', '..', '..', '..');
const toolsBinDir = path.resolve(projectRoot, 'tools', 'bin');
const launcherExePath = path.resolve(toolsBinDir, 'win-job-launcher.exe');
const launcherCsPath = path.resolve(__dirname, 'win-job-launcher.cs');
const cscCompilerPath = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe';
export const GITLEAKS_AC_RUNS_BASE_DIR = path.resolve(
  projectRoot,
  'data',
  'workspaces',
  '.gitleaks-runs'
);
export const APPCONTAINER_RUNS_BASE_DIR = path.resolve(
  projectRoot,
  'data',
  'workspaces',
  '.ac-runs'
);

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

const WHOAMI_EXE_PATH = 'C:\\Windows\\System32\\whoami.exe';
const POWERSHELL_EXE_PATH = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const TEST_LAUNCHER_DIR_PREFIX = 'sentinelaudit-test-launcher-';
const TEST_LAUNCHER_OWNER_FILE = '.owner.json';

const SYSTEM_SID = 'S-1-5-18';
const BUILTIN_ADMINS_SID = 'S-1-5-32-544';
const CREATOR_OWNER_SID = 'S-1-3-0';
const SAFE_READ_RIGHTS_MASK = 0xa01200a9 >>> 0;

const INHERIT_ONLY_ACL_TOKENS = new Set<string>(['I', 'OI', 'CI', 'IO', 'NP']);
const WRITE_OR_MODIFY_ACL_TOKENS = new Set<string>([
  'F',
  'M',
  'W',
  'D',
  'WDAC',
  'WO',
  'AD',
  'WD',
  'DC',
  'WA',
  'WEA',
  'DE',
  'GW',
  'GA',
]);
const SAFE_READ_ONLY_ACL_TOKENS = new Set<string>(['R', 'RX', 'REA', 'RA', 'RD', 'S', 'GR', 'GE']);

export interface WindowsUserIdentity {
  accountName: string;
  sid: string;
}

let cachedCurrentUserIdentity: WindowsUserIdentity | null = null;

export interface TestLauncherCleanupResult {
  cleaned: boolean;
  removedDir: string | null;
  error?: string;
}

export interface TestLauncherOptions {
  tempRootDir?: string;
  finalExeName?: string;
  ownedDirOverride?: string;
  isolatedContext?: boolean;
  allowCache?: boolean;
  // Vitest may shorten the deadline or interrupt the cache commit, never skip verification.
  compilerTimeoutMs?: number;
  failCacheCommitForTest?: boolean;
  compilerRunner?: (cscPath: string, args: string[]) => void;
  aclValidator?: (dirPath: string) => void;
  // Additional negative test evidence only. Cannot replace either live ACL check.
  childAclEvidence?: (dir: string) => string;
}

interface TestLauncherOwnerMetadata {
  ownerNonce: string;
  pid: number;
  createdAt: string;
  sourceHash: string;
}

let testLauncherState = {
  baseDir: '' as string,
  tempRootReal: '' as string,
  exePath: '' as string,
  sha256: null as string | null,
  ownerNonce: '' as string,
  lastOrphanedDir: null as string | null,
  lastCleanupError: null as string | null,
  exitHandlerRegistered: false,
  initializing: false,
};

function onTestLauncherProcessExit(): void {
  // Vitest may have torn down its worker globals. Only previously registered leases qualify.
  for (const result of sweepLauncherLeases()) {
    if (!result.cleaned) {
      try { fs.writeSync(2, 'Test launcher cleanup failed: ' + result.error + '\n'); } catch { /* closed stderr */ }
    }
  }
}

function sweepLauncherLeases(): TestLauncherCleanupResult[] {
  return Array.from(launcherLeases.values(), lease => cleanupLease(lease));
}

export function cleanupAllTestIsolationLaunchers(): TestLauncherCleanupResult[] {
  if (!isVitestRuntime() || testLauncherState.initializing) throw new Error('Unsafe launcher sweep');
  return sweepLauncherLeases();
}

export function getTestLauncherLeases() {
  if (!isVitestRuntime()) throw new Error('Forbidden outside Vitest runtime');
  return Array.from(launcherLeases.values(), ({ dir, status, marker, lastError, retiring }) =>
    ({ dir, status, marker, lastError, retiring }));
}

// Diagnostic only. No cleanup code reads this collection.
const unregisteredDirectories: Array<{ path: string; stage: string; error: string }> = [];

export function getTestLauncherRegistrationFailures() {
  if (!isVitestRuntime()) throw new Error('Forbidden outside Vitest runtime');
  return unregisteredDirectories.map(record => ({ ...record }));
}

function registerTestLauncherExitHandlerOnce(): void {
  if (!isVitestRuntime()) return;
  if (
    !testLauncherState.exitHandlerRegistered &&
    !process.listeners('exit').includes(onTestLauncherProcessExit)
  ) {
    process.once('exit', onTestLauncherProcessExit);
  }
  testLauncherState.exitHandlerRegistered = true;
}

export function getTestIsolationLauncherState(): Readonly<{
  baseDir: string;
  tempRootReal: string;
  exePath: string;
  sha256: string | null;
  ownerNonce: string;
  lastOrphanedDir: string | null;
  lastCleanupError: string | null;
  exitHandlerRegistered: boolean;
}> {
  if (!isVitestRuntime()) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Test launcher state inspection is prohibited outside Vitest runtime.'
    );
  }
  return {
    baseDir: testLauncherState.baseDir,
    tempRootReal: testLauncherState.tempRootReal,
    exePath: testLauncherState.exePath,
    sha256: testLauncherState.sha256,
    ownerNonce: testLauncherState.ownerNonce,
    lastOrphanedDir: testLauncherState.lastOrphanedDir,
    lastCleanupError: testLauncherState.lastCleanupError,
    exitHandlerRegistered: testLauncherState.exitHandlerRegistered,
  };
}

/**
 * Resolves the current Windows user's exact qualified account name and SID via `whoami.exe /user`.
 * Fails closed if the identity cannot be established reliably.
 */
export function resolveCurrentWindowsUserIdentity(): WindowsUserIdentity {
  if (cachedCurrentUserIdentity) {
    return cachedCurrentUserIdentity;
  }
  if (!fs.existsSync(WHOAMI_EXE_PATH)) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: whoami.exe not found to resolve current Windows user identity.'
    );
  }
  let raw = '';
  try {
    raw = execFileSync(WHOAMI_EXE_PATH, ['/user', '/fo', 'csv', '/nh'], {
      shell: false, maxBuffer: 4096, timeout: 10000,
      encoding: 'utf8',
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Failed to resolve current Windows user identity via whoami.exe: ${msg}`
    );
  }

  const trimmed = raw.trim();
  const match = trimmed.match(/^"([^"]+)","(S-1-\d+(?:-\d+)+)"$/i);
  if (!match || !match[1].trim()) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Malformed whoami /user identity output: ${trimmed}`
    );
  }

  cachedCurrentUserIdentity = {
    accountName: match[1].trim(),
    sid: match[2].trim().toUpperCase(),
  };
  return cachedCurrentUserIdentity;
}

function normalizePrincipalSidOrName(rawPrincipal: string): { lower: string; sidUpper: string | null } {
  const trimmed = rawPrincipal.trim();
  const sidCandidate = trimmed.startsWith('*') ? trimmed.slice(1).trim() : trimmed;
  const sidUpper = /^S-1-\d+(?:-\d+)+$/i.test(sidCandidate) ? sidCandidate.toUpperCase() : null;
  return { lower: trimmed.toLowerCase(), sidUpper };
}

function isAllowlistedWritePrincipalIcacls(
  principal: string,
  tokens: string[],
  currentUser: WindowsUserIdentity
): boolean {
  const { lower, sidUpper } = normalizePrincipalSidOrName(principal);
  if (sidUpper === SYSTEM_SID || lower === 'nt authority\\system') {
    return true;
  }
  if (sidUpper === BUILTIN_ADMINS_SID || lower === 'builtin\\administrators') {
    return true;
  }
  if (
    sidUpper === currentUser.sid.toUpperCase() ||
    lower === currentUser.accountName.toLowerCase()
  ) {
    return true;
  }
  // CREATOR OWNER only applies safely to newly created child objects when InheritOnly (IO) is set
  if ((sidUpper === CREATOR_OWNER_SID || lower === 'creator owner') && tokens.includes('IO')) {
    return true;
  }
  return false;
}

/**
 * Parses `icacls.exe` ACE output for a Windows temp root using a strict principal allowlist.
 * Fails closed for unrecognized principals, localized/malformed ACL output, or unsafe write grants.
 */
export function assertSafeWindowsTempAclOutput(
  aclOutput: string,
  dirPath: string,
  currentUser?: WindowsUserIdentity
): void {
  const resolvedUser = currentUser ?? resolveCurrentWindowsUserIdentity();
  const normalizedDir = path.win32.resolve(dirPath).replace(/[\\/]+$/, '').toLowerCase();
  const lines = String(aclOutput || '').split(/\r?\n/);
  const aceEntries: string[] = [];
  let sawValidFooter = false;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (sawValidFooter) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Unexpected trailing icacls output after footer for '${dirPath}'.`
      );
    }
    const footerMatch = trimmed.match(/^Successfully processed\s+(\d+)\s+files?;\s*Failed processing\s+(\d+)\s+files?$/i);
    if (footerMatch) {
      if (footerMatch[1] !== '1' || footerMatch[2] !== '0') {
        throw new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: icacls reported incomplete or failed processing for '${dirPath}': ${trimmed}`
        );
      }
      sawValidFooter = true;
      continue;
    }

    let ace = trimmed;
    if (!/^\s/.test(rawLine)) {
      const lower = rawLine.toLowerCase();
      if (lower.startsWith(normalizedDir)) {
        ace = rawLine.slice(normalizedDir.length).replace(/^[\\/]+/, '').trim();
      } else {
        throw new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: Unexpected or localized icacls path output while inspecting '${dirPath}'.`
        );
      }
    }
    if (!ace) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Empty ACE line encountered in ACL output for '${dirPath}'.`
      );
    }
    aceEntries.push(ace);
  }

  if (!sawValidFooter) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Missing or unrecognized icacls completion summary for '${dirPath}'.`
    );
  }
  if (aceEntries.length === 0) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Empty or unreadable ACL output for temp root '${dirPath}'.`
    );
  }

  for (const ace of aceEntries) {
    const parenIdx = ace.indexOf('(');
    if (parenIdx <= 1 || ace[parenIdx - 1] !== ':') {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Unrecognized ACE format in temp root '${dirPath}' ACL.`
      );
    }
    const principal = ace.slice(0, parenIdx - 1).trim();
    const principalLower = principal.toLowerCase();
    const flagsPart = ace.slice(parenIdx);
    const tokens = Array.from(flagsPart.matchAll(/\(([^)]+)\)/g)).map((m) =>
      m[1].trim().toUpperCase()
    );
    if (tokens.length === 0) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Malformed ACE flags for '${principal}' in '${dirPath}'.`
      );
    }
    // Verify the entire flags string consists only of valid parenthesized token groups
    if (flagsPart.replace(/\(([^)]+)\)/g, '').trim().length > 0) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Malformed trailing ACE syntax for '${principal}' in '${dirPath}'.`
      );
    }

    if (principalLower.startsWith('mandatory label\\')) {
      continue;
    }
    if (tokens.includes('DENY') || tokens.includes('N')) {
      continue;
    }

    let hasNonReadOrWriteGrant = false;
    for (const tokenGroup of tokens) {
      const parts = tokenGroup.split(',').map((t) => t.trim()).filter(Boolean);
      if (parts.length === 0) {
        hasNonReadOrWriteGrant = true;
        break;
      }
      for (const perm of parts) {
        if (INHERIT_ONLY_ACL_TOKENS.has(perm)) continue;
        if (WRITE_OR_MODIFY_ACL_TOKENS.has(perm) || !SAFE_READ_ONLY_ACL_TOKENS.has(perm)) {
          hasNonReadOrWriteGrant = true;
          break;
        }
      }
      if (hasNonReadOrWriteGrant) break;
    }

    if (hasNonReadOrWriteGrant && !isAllowlistedWritePrincipalIcacls(principal, tokens, resolvedUser)) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Temp root directory '${dirPath}' grants write or unrecognized ACL permissions to non-allowlisted principal '${principal}'.`
      );
    }
  }
}

/**
 * Evaluates locale-independent SID + numeric access-mask rules returned from Windows `Get-Acl`.
 * Fails closed for any non-allowlisted SID holding Allow rights outside read-only bits.
 */
export function assertSafeWindowsTempSidAclRules(
  rulesOutput: string,
  dirPath: string,
  currentUserSid: string
): void {
  const userSidUpper = currentUserSid.trim().toUpperCase();
  if (!/^S-1-\d+(?:-\d+)+$/.test(userSidUpper)) {
    throw new Error('SCANNER_ISOLATION_UNAVAILABLE: Invalid current user SID for ACL verification.');
  }

  const lines = String(rulesOutput || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length === 0) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Empty SID ACL rule list returned for temp root '${dirPath}'.`
    );
  }

  for (const line of lines) {
    const parts = line.split('|');
    if (parts.length !== 6) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Malformed SID ACL rule entry for temp root '${dirPath}': ${line}`
      );
    }
    const sid = parts[0].trim().toUpperCase();
    const accessType = parts[1].trim();
    const isInherited = parts[2].trim();
    const rightsRaw = parts[3].trim();
    const propagationFlags = parts[5].trim();

    if (!/^S-1-\d+(?:-\d+)+$/.test(sid)) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Invalid SID '${sid}' in temp root ACL for '${dirPath}'.`
      );
    }
    if (accessType !== 'Allow' && accessType !== 'Deny') {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Invalid AccessControlType '${accessType}' for '${dirPath}'.`
      );
    }
    if (isInherited !== 'True' && isInherited !== 'False') {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Invalid IsInherited flag '${isInherited}' for '${dirPath}'.`
      );
    }
    if (!/^\d+$/.test(rightsRaw)) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Non-numeric FileSystemRights '${rightsRaw}' for '${dirPath}'.`
      );
    }
    const rightsMask = Number(rightsRaw);
    const inheritance = parts[4].trim();
    if (!Number.isSafeInteger(rightsMask) || rightsMask <= 0 || rightsMask > 0xffffffff ||
        !/^(None|ContainerInherit|ObjectInherit|ContainerInherit, ObjectInherit)$/.test(inheritance) ||
        !/^(None|NoPropagateInherit|InheritOnly|NoPropagateInherit, InheritOnly)$/.test(propagationFlags) ||
        (inheritance === 'None' && propagationFlags !== 'None')) {
      throw new Error('Malformed SID ACL rule mask or inheritance');
    }

    if (accessType === 'Deny') {
      continue;
    }

    const unsafeBits = (rightsMask & (~SAFE_READ_RIGHTS_MASK >>> 0)) >>> 0;
    if (unsafeBits === 0) {
      continue;
    }

    const propTokens = propagationFlags
      .toLowerCase()
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const sidAllowed =
      sid === SYSTEM_SID ||
      sid === BUILTIN_ADMINS_SID ||
      sid === userSidUpper ||
      (sid === CREATOR_OWNER_SID && propTokens.includes('inheritonly'));

    if (!sidAllowed) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Temp root '${dirPath}' grants unsafe write/modify rights (mask=0x${rightsMask.toString(16)}) to non-allowlisted SID '${sid}'.`
      );
    }
  }
}

export function validateWindowsTempRootSidAcl(realDir: string, currentUserSid: string, owned = false): void {
  if (!fs.existsSync(POWERSHELL_EXE_PATH)) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: powershell.exe not found for locale-independent SID ACL validation.'
    );
  }
  // Count raw ACEs too. Managed projections can omit unsupported ACE types.
  const psScript = `
    $ErrorActionPreference = 'Stop'
    $item = Get-Item -Force -LiteralPath $env:SA_ACL_DIR
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 4 }
    $acl = Get-Acl -LiteralPath $env:SA_ACL_DIR
    $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    $d = $raw.DiscretionaryAcl
    if (!$d -or !$d.Count) { exit 2 }
    "BEGIN|$($raw.Owner.Value)|$($d.Count)"
    foreach ($ace in $d) {
      if ($ace -isnot [System.Security.AccessControl.CommonAce] -or $ace.IsCallback -or
          $ace.AceType.ToString() -notin @('AccessAllowed','AccessDenied') -or
          ([int]$ace.AceFlags -band 224)) { exit 3 }
      $kind = if ($ace.AceType.ToString() -eq 'AccessAllowed') { 'Allow' } else { 'Deny' }
      $mask = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$ace.AccessMask),0)
      "$($ace.SecurityIdentifier.Value)|$kind|$($ace.IsInherited)|$mask|$($ace.InheritanceFlags)|$($ace.PropagationFlags)"
    }
    'END'
  `;
  let output = '';
  try {
    output = execFileSync(
      POWERSHELL_EXE_PATH,
      ['-NoProfile', '-NonInteractive', '-Command', psScript],
      {
        encoding: 'utf8',
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        shell: false, timeout: 10000, maxBuffer: 256 * 1024,
        env: { SystemRoot: 'C:\\Windows', SA_ACL_DIR: realDir },
      }
    );
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Failed locale-independent SID ACL check for '${realDir}': ${msg}`
    );
  }
  checkLauncherDescriptor(output, realDir, currentUserSid, owned);
}

function checkLauncherDescriptor(output: string, realDir: string, currentUserSid: string, owned: boolean): void {
  const lines = output.trim().split(/\r?\n/);
  const header = /^BEGIN\|([^|]+)\|(\d+)$/.exec(lines.shift() ?? '');
  const owners = owned ? [currentUserSid] : [currentUserSid, SYSTEM_SID, BUILTIN_ADMINS_SID];
  if (!header) throw new Error('Malformed ACL header');
  if (!owners.includes(header[1])) throw new Error('Unsafe owner of Windows temp directory');
  if (lines.pop() !== 'END') throw new Error('Missing ACL completion marker');
  if (lines.length !== Number(header[2])) throw new Error('ACL entry count mismatch');
  if (lines.some(line => !line.trim())) throw new Error('Blank ACL record');
  assertSafeWindowsTempSidAclRules(lines.join('\n'), realDir, currentUserSid);
}

export function validateWindowsTempRootAcl(dirPath: string): void {
  const realDir = fs.realpathSync(dirPath);
  validateWindowsTempRootSidAcl(realDir, resolveCurrentWindowsUserIdentity().sid);
}

// Only this worker can register a directory. A copied marker is never authority.
interface LauncherLease {
  nonce: string;
  pid: number;
  status: 'initializing' | 'verified' | 'published' | 'cleanup-pending';
  retiring: boolean;
  marker: 'absent' | 'present' | 'removed';
  lastError: string | null;
  isolated: boolean;
  dir: string;
  root: string;
  rootId: string;
  dirId: string;
  markerId: string;
  metadata: string;
  binary: string;
  binaryId: string;
}
const launcherLeases = new Map<string, LauncherLease>();

function launcherIdentity(p: string, directory = false): string {
  const st = fs.lstatSync(p, { bigint: true });
  if (st.isSymbolicLink() || !st.ino ||
      (directory ? !st.isDirectory() : !st.isFile() || Number(st.nlink) !== 1)) {
    throw new Error('Refusing to unlink symlink, junction, or non-regular file or ambiguous identity: ' + p);
  }
  return [st.dev, st.ino, st.birthtimeNs].join('/');
}

function verifyDirectory(lease: LauncherLease): void {
  validateSafeWindowsPathChain(lease.dir, true, 'Owned launcher directory');
  if (launcherIdentity(lease.root, true) !== lease.rootId ||
      launcherIdentity(lease.dir, true) !== lease.dirId ||
      fs.realpathSync(lease.dir) !== lease.dir || path.dirname(lease.dir) !== lease.root) {
    throw new Error('Replaced launcher directory or unexpected root');
  }
}

function readAndVerifyTestLauncherOwner(dirPath: string, expectedNonce: string): void {
  if (typeof expectedNonce !== 'string' || !/^[a-f0-9]{32}$/.test(expectedNonce)) {
    throw new Error(`Invalid or missing test launcher ownerNonce for directory ${dirPath}`);
  }
  const lease = launcherLeases.get(expectedNonce);
  if (!lease || lease.dir !== dirPath || lease.pid !== process.pid || lease.nonce !== expectedNonce || lease.marker !== 'present') throw new Error('Test launcher ownership or PID mismatch');
  verifyDirectory(lease);
  const ownerPath = path.join(dirPath, TEST_LAUNCHER_OWNER_FILE);
  if (launcherIdentity(ownerPath) !== lease.markerId) throw new Error('Changed owner marker identity');
  const resolvedOwner = validateSafeWindowsPathChain(ownerPath, false, 'Test launcher owner marker');
  const raw = fs.readFileSync(resolvedOwner, 'utf8');
  let parsed: Partial<TestLauncherOwnerMetadata>;
  try {
    parsed = JSON.parse(raw) as Partial<TestLauncherOwnerMetadata>;
  } catch {
    throw new Error(`Malformed test launcher ownership metadata at ${resolvedOwner}`);
  }
  if (
    !parsed ||
    raw !== lease.metadata ||
    typeof parsed.ownerNonce !== 'string' ||
    !/^[a-f0-9]{32}$/.test(parsed.ownerNonce) ||
    parsed.ownerNonce !== expectedNonce ||
    typeof parsed.pid !== 'number' ||
    parsed.pid !== process.pid ||
    typeof parsed.sourceHash !== 'string' ||
    !/^[a-f0-9]{64}$/i.test(parsed.sourceHash) ||
    typeof parsed.createdAt !== 'string' ||
    Number.isNaN(Date.parse(parsed.createdAt))
  ) {
    throw new Error(`Test launcher ownership or PID mismatch for directory ${dirPath}`);
  }
}

function assertDestinationAbsentViaLstat(targetPath: string, label: string): void {
  let st: fs.Stats | null = null;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err: unknown) {
    const code =
      err && typeof err === 'object' && 'code' in err
        ? String((err as { code?: unknown }).code)
        : '';
    if (code === 'ENOENT') {
      return;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Cannot inspect ${label} (${targetPath}): ${msg}`
    );
  }

  if (st.isSymbolicLink()) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: ${label} must not be a symbolic link or reparse point: ${targetPath}`
    );
  }
  throw new Error(`SCANNER_ISOLATION_UNAVAILABLE: ${label} already exists: ${targetPath}`);
}

function isPathContainedInDir(parentReal: string, childReal: string): boolean {
  const p = parentReal.replace(/[\\/]+$/, '').toLowerCase();
  const c = childReal.replace(/[\\/]+$/, '').toLowerCase();
  return c.startsWith(`${p}\\`);
}

function removeLauncherFiles(lease: LauncherLease, nonce: string, failedBuild = false): void {
  const dir = lease.dir;
  if (launcherLeases.get(nonce) !== lease || lease.nonce !== nonce || lease.pid !== process.pid) {
    throw new Error('Test launcher ownership or PID mismatch');
  }
  verifyDirectory(lease);
  // Never infer this state from a missing file. Only this worker changes the phase.
  if (lease.marker !== 'present') {
    if (fs.readdirSync(dir).length) throw new Error('Unmarked launcher directory is not empty');
    verifyDirectory(lease);
    fs.rmdirSync(dir);
    return;
  }
  readAndVerifyTestLauncherOwner(dir, nonce);
  const marker = path.join(dir, TEST_LAUNCHER_OWNER_FILE);
  const entries = fs.readdirSync(dir);
  if (!failedBuild && entries.some(name => {
    const child = path.join(dir, name);
    return child !== marker && child !== lease.binary;
  })) throw new Error('Unexpected symlink, junction, or non-file or unrelated child');

  if (lease.binary && entries.includes(path.basename(lease.binary))) {
    readAndVerifyTestLauncherOwner(dir, nonce);
    if (path.dirname(lease.binary) !== dir || launcherIdentity(lease.binary) !== lease.binaryId) {
      throw new Error('Refusing to unlink replacement file with mismatched NTFS identity');
    }
    fs.unlinkSync(lease.binary);
  }
  readAndVerifyTestLauncherOwner(dir, nonce);
  if (fs.readdirSync(dir).length !== 1) {
    throw new Error('Unexpected entry(s) remain, preserving owner marker and directory');
  }
  fs.unlinkSync(marker);
  lease.marker = 'removed';
  verifyDirectory(lease);
  if (fs.readdirSync(dir).length) throw new Error('Directory no longer empty');
  fs.rmdirSync(dir);
}

/**
 * Compiles and returns a separate test-only launcher binary with `/define:TEST_BUILD`
 * inside a unique per-process OS temp directory verified for ACLs and reparse safety.
 * Strictly forbidden outside Vitest runtime and never placed in tools/bin/win-job-launcher.exe.
 */
export function ensureTestIsolationLauncher(options?: TestLauncherOptions): string {
  if (!isVitestRuntime()) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Test isolation launcher is strictly prohibited outside Vitest test runtime.'
    );
  }
  if (process.platform !== 'win32') {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Windows test isolation launcher is unsupported on platform '${process.platform}'.`
    );
  }
  if (testLauncherState.initializing) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Re-entrant test isolation launcher initialization is prohibited.'
    );
  }

  // A failed replacement has no cache entry. Resolve it before starting another build.
  for (const pending of launcherLeases.values()) {
    if (pending.status !== 'cleanup-pending' || pending.isolated ||
        pending.nonce === testLauncherState.ownerNonce) continue;
    const result = cleanupLease(pending);
    // Retirement is best effort. A busy retired lease cannot invalidate the live cache.
    if (!result.cleaned && !pending.retiring) throw new Error('Unresolved launcher cleanup: ' + result.error);
  }
  if (options?.isolatedContext && testLauncherState.lastOrphanedDir) {
    throw new Error('Unresolved cached test launcher cleanup failure');
  }
  const useCache = options?.allowCache ?? !options;
  let previous: LauncherLease | undefined;
  if (
    !options?.isolatedContext &&
    testLauncherState.baseDir &&
    testLauncherState.exePath &&
    testLauncherState.sha256 &&
    testLauncherState.ownerNonce
  ) {
    let cacheValid = false;
    try {
      validateSafeWindowsPathChain(testLauncherState.baseDir, true, 'Cached test launcher directory');
      validateSafeWindowsPathChain(testLauncherState.exePath, false, 'Cached test launcher binary');
      readAndVerifyTestLauncherOwner(testLauncherState.baseDir, testLauncherState.ownerNonce);
      const lease = launcherLeases.get(testLauncherState.ownerNonce)!;
      if (lease.status === 'published' && !testLauncherState.lastOrphanedDir &&
          lease.binary === testLauncherState.exePath && launcherIdentity(lease.binary) === lease.binaryId &&
          computeFileSha256(lease.binary) === testLauncherState.sha256) {
        cacheValid = true;
      }
    } catch {
      cacheValid = false;
    }

    if (cacheValid && useCache) {
      registerTestLauncherExitHandlerOnce();
      return testLauncherState.exePath;
    }

    if (cacheValid) {
      // Commit an explicit refresh only after the new build passes verification.
      previous = launcherLeases.get(testLauncherState.ownerNonce);
    } else {
      const prevBaseDir = testLauncherState.baseDir;
      const prevCleanup = cleanupTestIsolationLauncher();
      if (!prevCleanup.cleaned) {
        testLauncherState.lastOrphanedDir = prevBaseDir;
        testLauncherState.lastCleanupError = prevCleanup.error ?? 'Previous launcher cleanup failed';
        throw new Error(
          'SCANNER_ISOLATION_UNAVAILABLE: Cached test launcher failed integrity or ownership check and cleanup of ' +
          prevBaseDir + ' failed: ' + testLauncherState.lastCleanupError
        );
      }
    }
  }

  if (!fs.existsSync(launcherCsPath)) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Launcher source file missing at ${launcherCsPath}`
    );
  }

  const sourceHash = computeFileSha256(launcherCsPath);
  if (sourceHash !== TRUSTED_HASHES.WIN_JOB_LAUNCHER_CS) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Launcher C# source failed SHA-256 verification before test build (found: ${sourceHash}, expected: ${TRUSTED_HASHES.WIN_JOB_LAUNCHER_CS}).`
    );
  }

  if (!fs.existsSync(cscCompilerPath)) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Windows C# compiler csc.exe was not found for test launcher build.'
    );
  }

  let ownedDir = '';
  let ownedDirReal = '';
  let tempRootReal = '';
  let createdOwnedDir = false;
  let registrationStage = 'initial identity';
  const ownerNonce = crypto.randomBytes(16).toString('hex');
  if (launcherLeases.has(ownerNonce)) throw new Error('Duplicate launcher nonce');
  testLauncherState.initializing = true;

  try {
    const rawTempRoot = options?.tempRootDir ?? os.tmpdir();
    validateExistingAncestorsNoSymlinks(rawTempRoot, 'Test launcher temp root');
    const validatedTempRoot = validateSafeWindowsPathChain(
      rawTempRoot,
      true,
      'Test launcher temp root'
    );
    const rootId = launcherIdentity(validatedTempRoot, true);
    validateWindowsTempRootAcl(validatedTempRoot);
    options?.aclValidator?.(validatedTempRoot);
    tempRootReal = fs.realpathSync(validatedTempRoot);
    if (launcherIdentity(tempRootReal, true) !== rootId) throw new Error('Temp root changed during ACL validation');

    if (options?.ownedDirOverride) {
      const resolvedOverride = validateSafeWindowsPathChain(
        options.ownedDirOverride,
        true,
        'Owned test launcher directory'
      );
      if (!path.win32.basename(resolvedOverride).startsWith(TEST_LAUNCHER_DIR_PREFIX)) {
        throw new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: Invalid owned test launcher directory prefix: ${resolvedOverride}`
        );
      }
      const overrideReal = fs.realpathSync(resolvedOverride);
      if (!isPathContainedInDir(tempRootReal, overrideReal)) {
        throw new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: Owned test launcher directory escapes validated temp root: ${resolvedOverride}`
        );
      }
      ownedDir = resolvedOverride;
    } else {
      const prefix = path.join(validatedTempRoot, TEST_LAUNCHER_DIR_PREFIX);
      ownedDir = fs.mkdtempSync(prefix);
      createdOwnedDir = true;
      const dirId = launcherIdentity(ownedDir, true);
      registrationStage = 'lease registration';
      const created: LauncherLease = {
        nonce: ownerNonce, pid: process.pid, status: 'initializing', lastError: null, retiring: false,
        isolated: !!options?.isolatedContext, marker: 'absent',
        root: tempRootReal, rootId, dir: path.join(tempRootReal, path.basename(ownedDir)), dirId,
        markerId: '', metadata: '', binary: '', binaryId: '',
      };
      launcherLeases.set(ownerNonce, created);
      registerTestLauncherExitHandlerOnce();
      const ownedSt = fs.lstatSync(ownedDir);
      if (ownedSt.isSymbolicLink() || !ownedSt.isDirectory()) {
        throw new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: Created test launcher directory is unsafe: ${ownedDir}`
        );
      }
      validateSafeWindowsPathChain(ownedDir, true, 'Unique test launcher directory');
      const createdReal = fs.realpathSync(ownedDir);
      if (!isPathContainedInDir(tempRootReal, createdReal)) {
        throw new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: Created test launcher directory escaped validated temp root: ${ownedDir}`
        );
      }
    }

    ownedDirReal = fs.realpathSync(ownedDir);
    const ownerFilePath = path.join(ownedDir, TEST_LAUNCHER_OWNER_FILE);
    if (createdOwnedDir) {
      const created = launcherLeases.get(ownerNonce)!;
      verifyDirectory(created);
      const sid = resolveCurrentWindowsUserIdentity().sid;
      validateWindowsTempRootSidAcl(created.dir, sid, true);
      if (options?.childAclEvidence) {
        checkLauncherDescriptor(options.childAclEvidence(created.dir), created.dir, sid, true);
      }
      verifyDirectory(created);
      const ownerPayload: TestLauncherOwnerMetadata = {
        ownerNonce,
        pid: process.pid,
        createdAt: new Date().toISOString(),
        sourceHash,
      };
      const fd = fs.openSync(
        ownerFilePath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
        0o600
      );
      created.marker = 'present';
      created.metadata = JSON.stringify(ownerPayload);
      try {
        const st = fs.fstatSync(fd, { bigint: true });
        created.markerId = [st.dev, st.ino, st.birthtimeNs].join('/');
        fs.writeFileSync(fd, created.metadata, 'utf8');
      } finally {
        fs.closeSync(fd);
      }
    }

    const exeTag = crypto.randomBytes(8).toString('hex');
    const finalExeName = options?.finalExeName
      ? validateSafeSingleSegmentName(options.finalExeName, 'Test launcher filename')
      : `win-job-launcher-test-${process.pid}-${exeTag}.exe`;
    if (!finalExeName.toLowerCase().endsWith('.exe')) {
      throw new Error('Test launcher filename must end with .exe.');
    }

    const outExe = path.join(ownedDir, finalExeName);
    if (!isPathContainedInDir(ownedDirReal, path.win32.resolve(outExe))) {
      throw new Error(`Test launcher destination escapes owned directory: ${outExe}`);
    }

    assertDestinationAbsentViaLstat(outExe, 'Test launcher destination');

    const lease = launcherLeases.get(ownerNonce);
    if (!lease) throw new Error('Cannot compile into an unowned directory');
    const tmpFileName = `compile-${process.pid}-${crypto.randomBytes(6).toString('hex')}.tmp.exe`;
    const tmpOutExe = path.join(ownedDir, tmpFileName);
    assertDestinationAbsentViaLstat(tmpOutExe, 'Test launcher temporary output');

    readAndVerifyTestLauncherOwner(ownedDir, ownerNonce);
    fs.closeSync(fs.openSync(tmpOutExe, 'wx', 0o600));
    lease.binary = tmpOutExe;
    lease.binaryId = launcherIdentity(tmpOutExe);
    const cscArgs = ['/nologo', '/optimize+', '/define:TEST_BUILD', `/out:${tmpOutExe}`, launcherCsPath];
    if (options?.compilerRunner) {
      options.compilerRunner(cscCompilerPath, cscArgs);
    } else {
      const timeout = options?.compilerTimeoutMs ?? 20_000;
      if (!Number.isInteger(timeout) || timeout < 1 || timeout > 20_000) {
        throw new Error('Invalid test compiler timeout');
      }
      try {
        execFileSync(cscCompilerPath, cscArgs, {
          stdio: 'pipe', windowsHide: true, shell: false, timeout, maxBuffer: 256 * 1024,
        });
      } catch (error) {
        const code = (error as NodeJS.ErrnoException)?.code;
        if (code === 'ETIMEDOUT') throw new Error('Test compiler timed out after ' + timeout + ' ms');
        throw new Error('Test compiler failed: ' + String(error));
      }
    }

    const verifiedTmp = validateSafeWindowsPathChain(
      tmpOutExe,
      false,
      'Compiled test launcher temp binary'
    );
    const tmpSt = fs.lstatSync(verifiedTmp);
    if (tmpSt.size <= 0) {
      throw new Error('Compiled test launcher temp binary is empty.');
    }
    readAndVerifyTestLauncherOwner(ownedDir, ownerNonce);
    if (launcherIdentity(verifiedTmp) !== lease.binaryId) {
      throw new Error('Temporary launcher file identity changed during compilation');
    }
    const compiledSha256 = computeFileSha256(verifiedTmp);

    assertDestinationAbsentViaLstat(outExe, 'Test launcher destination');
    fs.renameSync(verifiedTmp, outExe);
    lease.binary = outExe;
    readAndVerifyTestLauncherOwner(ownedDir, ownerNonce);

    const verifiedOut = validateSafeWindowsPathChain(outExe, false, 'Published test launcher binary');
    const outReal = fs.realpathSync(verifiedOut);
    if (!isPathContainedInDir(ownedDirReal, outReal)) {
      throw new Error(`Published test launcher binary escaped owned directory: ${verifiedOut}`);
    }
    if (launcherIdentity(verifiedOut) !== lease.binaryId) throw new Error('Published launcher identity changed');
    const publishedSha256 = computeFileSha256(verifiedOut);
    if (publishedSha256 !== compiledSha256) {
      throw new Error('Published test launcher binary SHA-256 changed unexpectedly after rename.');
    }

    lease.status = 'verified';
    if (!options?.isolatedContext) {
      const next = {
        ...testLauncherState, baseDir: ownedDir, tempRootReal, exePath: verifiedOut,
        sha256: publishedSha256, ownerNonce, lastOrphanedDir: null, lastCleanupError: null,
      };
      if (options?.failCacheCommitForTest) throw new Error('Injected cache publication failure');
      // Single synchronous commit. Only this assignment changes the cache owner.
      testLauncherState = next;
    }
    lease.status = 'published';
    if (previous) {
      previous.retiring = true;
      // A pending retirement is reported by getTestLauncherLeases(). The return value
      // always identifies the committed replacement, including on retirement failure.
      cleanupLease(previous);
    }

    return verifiedOut;
  } catch (err: unknown) {
    const cleanupErrors: string[] = [];
    const failedLease = launcherLeases.get(ownerNonce);
    if (failedLease?.status === 'verified' || failedLease?.status === 'published') {
      // A verified but uncommitted file stays independently owned until the sweep.
      // A committed cache must never be rolled back by a retirement failure.
      throw err;
    }
    if (failedLease) {
      const result = cleanupLease(failedLease, true);
      if (!result.cleaned) cleanupErrors.push(result.error ?? 'Unknown cleanup failure');
    } else if (createdOwnedDir) {
      try {
        unregisteredDirectories.push({
          path: ownedDir, stage: registrationStage, error: err instanceof Error ? err.message : String(err),
        });
      } catch { /* Preserve the original exception even if diagnostics fail. */ }
      cleanupErrors.push('Cannot prove directory ownership, preserving ' + ownedDir);
    }

    const msg = err instanceof Error ? err.message : String(err);
    const suffix = cleanupErrors.length > 0 ? ` [cleanup errors: ${cleanupErrors.join(' | ')}]` : '';
    if (msg.startsWith('SCANNER_ISOLATION_UNAVAILABLE:')) {
      throw new Error(`${msg}${suffix}`);
    }
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Failed to initialize hardened TEST_BUILD launcher: ${msg}${suffix}`
    );
  } finally {
    testLauncherState.initializing = false;
  }
}

export function cleanupTestIsolationLauncher(target?: {
  baseDir: string;
  ownerNonce: string;
  expectedTempRoot?: string;
}): TestLauncherCleanupResult {
  if (!isVitestRuntime()) {
    return { cleaned: false, removedDir: null, error: 'Forbidden outside Vitest runtime.' };
  }

  let baseDirToRemove = '';
  let expectedNonce = '';
  let expectedTempRootReal = '';
  const clearingCachedState = target === undefined;
  if (!clearingCachedState && !target) {
    return { cleaned: false, removedDir: null, error: 'Invalid cleanup target' };
  }
  baseDirToRemove = target ? target.baseDir : testLauncherState.baseDir;
  expectedNonce = target ? target.ownerNonce : testLauncherState.ownerNonce;
  expectedTempRootReal = target ? target.expectedTempRoot ?? '' : testLauncherState.tempRootReal;

  if (clearingCachedState && !baseDirToRemove) {
    return { cleaned: true, removedDir: null };
  }
  if (!baseDirToRemove || typeof baseDirToRemove !== 'string') {
    return {
      cleaned: false,
      removedDir: null,
      error: 'Test launcher cleanup failed fail-closed: missing target baseDir.',
    };
  }
  if (typeof expectedNonce !== 'string' || !/^[a-f0-9]{32}$/.test(expectedNonce)) {
    return {
      cleaned: false,
      removedDir: null,
      error: 'Test launcher cleanup failed fail-closed: missing or invalid ownerNonce.',
    };
  }

  let resolvedDir = '';
  try {
    resolvedDir = validateWindowsDrivePathSyntax(baseDirToRemove, 'Test launcher cleanup directory');
    if (resolvedDir.length <= 3) {
      return {
        cleaned: false,
        removedDir: null,
        error: `Refusing to remove drive root directory: ${resolvedDir}`,
      };
    }
    const sysTmpResolved = path.win32.resolve(os.tmpdir()).toLowerCase();
    if (resolvedDir.toLowerCase() === sysTmpResolved) {
      return {
        cleaned: false,
        removedDir: null,
        error: `Refusing to remove shared system temp directory: ${resolvedDir}`,
      };
    }
    if (!path.win32.basename(resolvedDir).startsWith(TEST_LAUNCHER_DIR_PREFIX)) {
      return {
        cleaned: false,
        removedDir: null,
        error: `Refusing to remove directory without SentinelAudit test launcher prefix: ${resolvedDir}`,
      };
    }

    const rootToCheck = expectedTempRootReal || os.tmpdir();
    const validatedRoot = validateSafeWindowsPathChain(
      rootToCheck,
      true,
      'Test launcher expected temp root'
    );
    const rootReal = fs.realpathSync(validatedRoot);
    const parent = path.dirname(resolvedDir);
    if (!isPathContainedInDir(rootReal, resolvedDir)) throw new Error('Target outside expected temp root');
    validateSafeWindowsPathChain(parent, true, 'Launcher cleanup parent');

    const lease = launcherLeases.get(expectedNonce);
    if (!lease || lease.dir !== resolvedDir) {
      if (fs.lstatSync(resolvedDir, { throwIfNoEntry: false })?.isSymbolicLink()) {
        throw new Error('Refusing symlink/junction directory');
      }
      throw new Error('Test launcher ownership or PID mismatch');
    }
    if (lease.status === 'initializing') throw new Error('Launcher is still initializing');
    return cleanupLease(lease);
  } catch (err) {
    return { cleaned: false, removedDir: null, error: String(err) };
  }
}

// Identity and marker transitions are shared by rollback, explicit cleanup, retry and exit.
function cleanupLease(lease: LauncherLease, failedBuild = false): TestLauncherCleanupResult {
  const { nonce, dir } = lease;
  try {
    if (lease.pid !== process.pid || launcherLeases.get(nonce) !== lease ||
        !/^[a-f0-9]{32}$/.test(nonce) || path.dirname(dir) !== lease.root ||
        !path.basename(dir).startsWith(TEST_LAUNCHER_DIR_PREFIX)) {
      throw new Error('Invalid launcher lease');
    }
    validateExistingAncestorsNoSymlinks(lease.root, 'Launcher cleanup root');
    const st = fs.lstatSync(dir, { throwIfNoEntry: false });
    if (st?.isSymbolicLink()) throw new Error('Refusing symlink/junction directory');
    if (st) removeLauncherFiles(lease, nonce, failedBuild);
    launcherLeases.delete(nonce);
    if (testLauncherState.ownerNonce === nonce) {
      Object.assign(testLauncherState, {
        baseDir: '', tempRootReal: '', exePath: '', sha256: null, ownerNonce: '',
        lastOrphanedDir: null, lastCleanupError: null,
      });
    }
    return { cleaned: true, removedDir: st ? dir : null };
  } catch (err) {
    lease.status = 'cleanup-pending';
    lease.lastError = dir + ': ' + String(err);
    return { cleaned: false, removedDir: null, error: lease.lastError };
  }
}

export const DEFAULT_SCANNER_TIMEOUT_MS = 30_000;
export const MAX_SCANNER_TIMEOUT_MS = 300_000;

/**
 * Resolves and strictly validates scanner execution timeout (defaults to 30,000 ms when omitted, max 300,000 ms).
 * Explicit invalid, zero, negative, NaN, Infinity, or oversized values are rejected with an error.
 */
export function resolveScannerTimeoutMs(timeoutMs?: number): number {
  if (timeoutMs === undefined) {
    return DEFAULT_SCANNER_TIMEOUT_MS;
  }
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs)) {
    throw new Error(
      `Invalid scanner timeout: ${String(timeoutMs)}. Expected a finite number between 1 and ${MAX_SCANNER_TIMEOUT_MS} ms.`
    );
  }
  const normalized = Math.floor(timeoutMs);
  if (normalized <= 0 || timeoutMs > MAX_SCANNER_TIMEOUT_MS) {
    throw new Error(
      `Invalid scanner timeout: ${timeoutMs} ms. Must be greater than 0 and at most ${MAX_SCANNER_TIMEOUT_MS} ms.`
    );
  }
  return normalized;
}

/**
 * Builds a sanitized environment map for the scanner process.
 * Strips all cloud keys, tokens, third-party secrets, USERPROFILE, and host private variables.
 */
export function buildSanitizedEnvironment(scratchDir: string, networkAllowed: boolean): NodeJS.ProcessEnv {
  const allowedKeys = [
    'PATH',
    'SYSTEMROOT',
    'SYSTEMDRIVE',
    'COMSPEC',
    'PATHEXT',
    'WINDIR',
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

export function classifyLauncherExitCode(code: number | null): { exitCode: number; timedOut: boolean } {
  // Check specific launcher error exit codes (102/103/106/108/109 = Job Object setup failure)
  if (code === 102 || code === 103 || code === 106 || code === 108 || code === 109) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Windows Job Object isolation setup failed (Code ${code}). Execution halted to prevent insecure fallback.`
    );
  }

  if (code === 110) {
    throw new Error(
      `SCANNER_ISOLATION_CLEANUP_FAILED: Scanner process timed out and Windows Job Object process-tree cleanup could not be confirmed (Code ${code}).`
    );
  }

  return {
    exitCode: code ?? 1,
    timedOut: code === 107,
  };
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
  if (!isVitestRuntime()) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Legacy Job-Object-only --cwd execution is disabled in production builds. Use executeAppContainerScanner.'
    );
  }
  const launcherPath = ensureTestIsolationLauncher();

  // Verify workspace exists
  if (!fs.existsSync(options.cwd)) {
    throw new Error(`Workspace path does not exist: ${options.cwd}`);
  }

  // Ensure scratch directory exists
  if (!fs.existsSync(options.scratchDir)) {
    fs.mkdirSync(options.scratchDir, { recursive: true });
  }

  const timeoutMs = resolveScannerTimeoutMs(options.timeoutMs);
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

      try {
        const outcome = classifyLauncherExitCode(code);
        resolve({
          exitCode: outcome.exitCode,
          stdout: stdoutBuffer,
          stderr: stderrBuffer,
          timedOut: outcome.timedOut,
          // Boundary note: Windows Job Object enforces CPU/RAM/process limits and UI restrictions,
          // but does not provide filesystem kernel virtualization or network socket packet filtering.
          isolationApplied: 'windows_job_object_process_restricted',
        });
      } catch (err: unknown) {
        reject(err);
      }
    });
  });
}

export interface GitleaksAppContainerScanOptions {
  gitleaksExePath: string;
  configPath: string;
  ignorePath: string;
  workspacePath: string;
  scratchPath: string;
  timeoutMs?: number;
  memoryLimitMb?: number;
  cpuPercentLimit?: number;
  maxReportBytes?: number;
  signal?: AbortSignal;
}

export type GitleaksAppContainerWorkflowStatus =
  | 'completed'
  | 'timed_out'
  | 'scanner_nonzero'
  | 'isolation_failed'
  | 'report_invalid'
  | 'cleanup_failed'
  | 'cancelled';

export interface GitleaksAppContainerScanResult {
  status: GitleaksAppContainerWorkflowStatus;
  exitCode: number;
  profileName: string;
  isolationMode: 'regular_appcontainer';
  tokenVerified: boolean;
  zeroCapabilities: boolean;
  stageDaclVerified: boolean;
  stagedToolsVerified: boolean;
  outputTruncated: boolean;
  activeProcsAtCollect: number;
  reportHandleValidated: boolean;
  cleanupScratchOk: boolean;
  cleanupRunRootOk: boolean;
  cleanupProfileOk: boolean;
  stagedSourceDir: string;
  reportPath: string;
  gitleaksArgs: string[];
  stdout: string;
  stderr: string;
  errorDetail: string;
  reportJson: string;
}

export interface AcCleanupCommandResult {
  ok: boolean;
  exitCode: number | null;
  stderr: string;
}

export const DEFAULT_MAX_REPORT_BYTES = 10 * 1024 * 1024;
export const MAX_PERMITTED_REPORT_BYTES = 16 * 1024 * 1024;
export const MAX_CAPTURED_STREAM_UTF8_BYTES = 1 * 1024 * 1024;
export const ENVELOPE_METADATA_ALLOWANCE_BYTES = 131_072;

export function computeMaxEnvelopeUtf8Bytes(maxReportBytes: number): number {
  if (!Number.isInteger(maxReportBytes) || maxReportBytes <= 0 || maxReportBytes > MAX_PERMITTED_REPORT_BYTES) {
    throw new Error(
      `Invalid maxReportBytes: ${String(maxReportBytes)}. Must be a positive integer <= ${MAX_PERMITTED_REPORT_BYTES}.`
    );
  }
  const reportB64Max = 4 * Math.ceil(maxReportBytes / 3);
  const streamB64Max = 4 * Math.ceil(MAX_CAPTURED_STREAM_UTF8_BYTES / 3);
  return reportB64Max + 2 * streamB64Max + ENVELOPE_METADATA_ALLOWANCE_BYTES;
}

const REQUIRED_ENVELOPE_KEYS = [
  'STATUS',
  'EXIT_CODE',
  'PROFILE_NAME',
  'ISOLATION_MODE',
  'TOKEN_VERIFIED',
  'ZERO_CAPABILITIES',
  'STAGE_DACL_VERIFIED',
  'STAGED_TOOLS_VERIFIED',
  'OUTPUT_TRUNCATED',
  'ACTIVE_PROCS_AT_COLLECT',
  'REPORT_HANDLE_VALIDATED',
  'CLEANUP_SCRATCH_OK',
  'CLEANUP_RUNROOT_OK',
  'CLEANUP_PROFILE_OK',
  'STAGE_SOURCE_DIR_B64',
  'REPORT_PATH_B64',
  'GITLEAKS_ARGS_B64',
  'SCANNER_STDOUT_B64',
  'SCANNER_STDERR_B64',
  'ERROR_DETAIL_B64',
  'REPORT_B64',
] as const;
const ALLOWED_ENVELOPE_KEY_SET = new Set<string>(REQUIRED_ENVELOPE_KEYS);
const VALID_AC_STATUS_SET = new Set<GitleaksAppContainerWorkflowStatus>([
  'completed',
  'timed_out',
  'scanner_nonzero',
  'isolation_failed',
  'report_invalid',
  'cleanup_failed',
  'cancelled',
]);

function decodeStrictB64Utf8(raw: string, keyName: string): { bytes: Buffer; text: string } {
  if (raw === '') {
    return { bytes: Buffer.alloc(0), text: '' };
  }
  if (raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
    throw new Error(`Malformed base64 payload in envelope field ${keyName}.`);
  }
  const bytes = Buffer.from(raw, 'base64');
  if (bytes.toString('base64') !== raw) {
    throw new Error(`Non-canonical base64 encoding in envelope field ${keyName}.`);
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return { bytes, text };
  } catch {
    throw new Error(`Invalid UTF-8 byte sequence in envelope field ${keyName}.`);
  }
}

function parseStrictEnvelopeBool(raw: string, keyName: string): boolean {
  if (raw === 'True') return true;
  if (raw === 'False') return false;
  throw new Error(`Invalid boolean literal for envelope field ${keyName}: ${String(raw)}`);
}

export const GENERIC_AC_MIN_MEMORY_MB = 16;
export const GENERIC_AC_MAX_MEMORY_MB = 512;
export const GENERIC_AC_MIN_CPU_PERCENT = 1;
export const GENERIC_AC_MAX_CPU_PERCENT = 50;
export const GENERIC_AC_MIN_PROCESSES = 1;
export const GENERIC_AC_MAX_PROCESSES = 4;
export const GENERIC_AC_MIN_STREAM_BYTES = 1024;
export const GENERIC_AC_MAX_STREAM_BYTES = MAX_CAPTURED_STREAM_UTF8_BYTES;

export type AppContainerWorkdirMode = 'source' | 'scratch' | 'tools';

export interface AppContainerSupportingFileRequest {
  id: string;
  hostPath: string;
  stagedFileName?: string;
  expectedSha256?: string;
}

export interface AppContainerReadOnlyDataDirRequest {
  mountName: string;
  hostPath: string;
}

export interface AppContainerExecutionRequest {
  scannerId: string;
  executablePath: string;
  expectedExeSha256?: string;
  workspacePath: string;
  scratchPath: string;
  args: string[];
  supportingFiles?: AppContainerSupportingFileRequest[];
  readOnlyDataDirs?: AppContainerReadOnlyDataDirRequest[];
  reportFileName?: string;
  workdirMode?: AppContainerWorkdirMode;
  allowedEnv?: Record<string, string>;
  timeoutMs?: number;
  memoryLimitMb?: number;
  cpuPercentLimit?: number;
  maxProcesses?: number;
  maxReportBytes?: number;
  maxStdoutBytes?: number;
  maxStderrBytes?: number;
  networkAllowed?: false;
  requireAppContainer?: true;
  signal?: AbortSignal;
}

export interface AppContainerExecutionResult {
  status: GitleaksAppContainerWorkflowStatus;
  exitCode: number;
  scannerId: string;
  profileName: string;
  isolationMode: 'regular_appcontainer';
  tokenVerified: boolean;
  zeroCapabilities: boolean;
  stageDaclVerified: boolean;
  stagedToolsVerified: boolean;
  outputTruncated: boolean;
  activeProcsAtCollect: number;
  reportHandleValidated: boolean;
  cleanupScratchOk: boolean;
  cleanupRunRootOk: boolean;
  cleanupProfileOk: boolean;
  stagedSourceDir: string;
  reportPath: string;
  resolvedArgs: string[];
  stdout: string;
  stderr: string;
  errorDetail: string;
  reportText: string;
}

const REQUIRED_GENERIC_ENVELOPE_KEYS = [
  'STATUS',
  'EXIT_CODE',
  'SCANNER_ID',
  'PROFILE_NAME',
  'ISOLATION_MODE',
  'TOKEN_VERIFIED',
  'ZERO_CAPABILITIES',
  'STAGE_DACL_VERIFIED',
  'STAGED_TOOLS_VERIFIED',
  'OUTPUT_TRUNCATED',
  'ACTIVE_PROCS_AT_COLLECT',
  'REPORT_HANDLE_VALIDATED',
  'CLEANUP_SCRATCH_OK',
  'CLEANUP_RUNROOT_OK',
  'CLEANUP_PROFILE_OK',
  'STAGE_SOURCE_DIR_B64',
  'REPORT_PATH_B64',
  'RESOLVED_ARGS_B64',
  'SCANNER_STDOUT_B64',
  'SCANNER_STDERR_B64',
  'ERROR_DETAIL_B64',
  'REPORT_B64',
] as const;
const ALLOWED_GENERIC_ENVELOPE_KEY_SET = new Set<string>(REQUIRED_GENERIC_ENVELOPE_KEYS);

export function computeGenericMaxEnvelopeUtf8Bytes(
  maxReportBytes: number,
  maxStdoutBytes: number = MAX_CAPTURED_STREAM_UTF8_BYTES,
  maxStderrBytes: number = MAX_CAPTURED_STREAM_UTF8_BYTES
): number {
  if (!Number.isInteger(maxReportBytes) || maxReportBytes < 0 || maxReportBytes > MAX_PERMITTED_REPORT_BYTES) {
    throw new Error(
      `Invalid maxReportBytes: ${String(maxReportBytes)}. Must be an integer between 0 and ${MAX_PERMITTED_REPORT_BYTES}.`
    );
  }
  if (
    !Number.isInteger(maxStdoutBytes) ||
    maxStdoutBytes < GENERIC_AC_MIN_STREAM_BYTES ||
    maxStdoutBytes > GENERIC_AC_MAX_STREAM_BYTES
  ) {
    throw new Error(
      `Invalid maxStdoutBytes: ${String(maxStdoutBytes)}. Must be between ${GENERIC_AC_MIN_STREAM_BYTES} and ${GENERIC_AC_MAX_STREAM_BYTES}.`
    );
  }
  if (
    !Number.isInteger(maxStderrBytes) ||
    maxStderrBytes < GENERIC_AC_MIN_STREAM_BYTES ||
    maxStderrBytes > GENERIC_AC_MAX_STREAM_BYTES
  ) {
    throw new Error(
      `Invalid maxStderrBytes: ${String(maxStderrBytes)}. Must be between ${GENERIC_AC_MIN_STREAM_BYTES} and ${GENERIC_AC_MAX_STREAM_BYTES}.`
    );
  }
  const reportB64Max = maxReportBytes === 0 ? 0 : 4 * Math.ceil(maxReportBytes / 3);
  const outB64Max = 4 * Math.ceil(maxStdoutBytes / 3);
  const errB64Max = 4 * Math.ceil(maxStderrBytes / 3);
  return reportB64Max + outB64Max + errB64Max + ENVELOPE_METADATA_ALLOWANCE_BYTES;
}

interface ParsedEnvelopeCommon {
  map: Record<string, string>;
  status: GitleaksAppContainerWorkflowStatus;
  exitCode: number;
  tokenVerified: boolean;
  zeroCapabilities: boolean;
  stageDaclVerified: boolean;
  stagedToolsVerified: boolean;
  outputTruncated: boolean;
  activeProcsAtCollect: number;
  reportHandleValidated: boolean;
  cleanupScratchOk: boolean;
  cleanupRunRootOk: boolean;
  cleanupProfileOk: boolean;
  stagedSourceDir: string;
  reportPath: string;
  parsedArgs: string[];
  stdout: string;
  stderr: string;
  errorDetail: string;
  reportText: string;
  reportBytesLen: number;
}

function parseEnvelopeCore(
  stdoutUtf8: Buffer,
  beginMarker: string,
  endMarker: string,
  allowedKeys: Set<string>,
  requiredKeys: readonly string[],
  argsFieldKey: string,
  expectedProfileName: string,
  expectReportHandleOnCompleted: boolean | null,
  maxReportBytes: number,
  processExitCode: number | null
): ParsedEnvelopeCommon {
  let stdoutText: string;
  try {
    stdoutText = new TextDecoder('utf-8', { fatal: true }).decode(stdoutUtf8);
  } catch {
    throw new Error('Launcher stdout contained invalid UTF-8 bytes.');
  }

  const beginIdx = stdoutText.indexOf(beginMarker);
  if (beginIdx === -1 || stdoutText.indexOf(beginMarker, beginIdx + beginMarker.length) !== -1) {
    throw new Error('Missing or duplicate AppContainer workflow envelope header.');
  }
  if (stdoutText.slice(0, beginIdx).trim().length > 0) {
    throw new Error('Unexpected output preceding AppContainer workflow envelope.');
  }
  const endIdx = stdoutText.indexOf(endMarker, beginIdx + beginMarker.length);
  if (endIdx === -1 || stdoutText.indexOf(endMarker, endIdx + endMarker.length) !== -1) {
    throw new Error('Truncated or duplicate AppContainer workflow envelope footer.');
  }
  if (stdoutText.slice(endIdx + endMarker.length).trim().length > 0) {
    throw new Error('Unexpected trailing data after AppContainer workflow envelope.');
  }

  const block = stdoutText.slice(beginIdx + beginMarker.length, endIdx);
  const map: Record<string, string> = Object.create(null);
  for (const rawLine of block.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) {
      throw new Error('Malformed key-value line in AppContainer workflow envelope.');
    }
    const k = line.slice(0, eq);
    if (!allowedKeys.has(k)) {
      throw new Error(`Unexpected field in AppContainer workflow envelope: ${k}`);
    }
    if (Object.prototype.hasOwnProperty.call(map, k)) {
      throw new Error(`Duplicate field in AppContainer workflow envelope: ${k}`);
    }
    map[k] = line.slice(eq + 1);
  }

  for (const reqKey of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(map, reqKey)) {
      throw new Error(`Missing required field in AppContainer workflow envelope: ${reqKey}`);
    }
  }

  const status = map.STATUS as GitleaksAppContainerWorkflowStatus;
  if (!VALID_AC_STATUS_SET.has(status)) {
    throw new Error(`Invalid workflow status in envelope: ${String(map.STATUS)}`);
  }

  if (!/^-?\d+$/.test(map.EXIT_CODE)) {
    throw new Error(`Invalid EXIT_CODE in envelope: ${String(map.EXIT_CODE)}`);
  }
  const exitCode = Number.parseInt(map.EXIT_CODE, 10);
  if (!Number.isSafeInteger(exitCode) || exitCode < -0x80000000 || exitCode > 0xffffffff) {
    throw new Error(`Out-of-range EXIT_CODE in envelope: ${String(map.EXIT_CODE)}`);
  }
  if (processExitCode !== null) {
    if (
      !Number.isSafeInteger(processExitCode) ||
      processExitCode < -0x80000000 ||
      processExitCode > 0xffffffff ||
      (processExitCode >>> 0) !== (exitCode >>> 0)
    ) {
      throw new Error(
        `Inconsistent launcher exit code (${processExitCode}) vs envelope EXIT_CODE (${exitCode}).`
      );
    }
  }

  if (map.ISOLATION_MODE !== 'regular_appcontainer') {
    throw new Error(`Invalid isolation mode in envelope: ${String(map.ISOLATION_MODE)}`);
  }
  if (map.PROFILE_NAME !== expectedProfileName) {
    throw new Error(
      `Envelope PROFILE_NAME mismatch (expected=${expectedProfileName}, actual=${String(map.PROFILE_NAME)}).`
    );
  }

  if (!/^\d+$/.test(map.ACTIVE_PROCS_AT_COLLECT)) {
    throw new Error(
      `Invalid ACTIVE_PROCS_AT_COLLECT in envelope: ${String(map.ACTIVE_PROCS_AT_COLLECT)}`
    );
  }
  const activeProcsAtCollect = Number.parseInt(map.ACTIVE_PROCS_AT_COLLECT, 10);

  const tokenVerified = parseStrictEnvelopeBool(map.TOKEN_VERIFIED, 'TOKEN_VERIFIED');
  const zeroCapabilities = parseStrictEnvelopeBool(map.ZERO_CAPABILITIES, 'ZERO_CAPABILITIES');
  const stageDaclVerified = parseStrictEnvelopeBool(map.STAGE_DACL_VERIFIED, 'STAGE_DACL_VERIFIED');
  const stagedToolsVerified = parseStrictEnvelopeBool(
    map.STAGED_TOOLS_VERIFIED,
    'STAGED_TOOLS_VERIFIED'
  );
  const outputTruncated = parseStrictEnvelopeBool(map.OUTPUT_TRUNCATED, 'OUTPUT_TRUNCATED');
  const reportHandleValidated = parseStrictEnvelopeBool(
    map.REPORT_HANDLE_VALIDATED,
    'REPORT_HANDLE_VALIDATED'
  );
  const cleanupScratchOk = parseStrictEnvelopeBool(map.CLEANUP_SCRATCH_OK, 'CLEANUP_SCRATCH_OK');
  const cleanupRunRootOk = parseStrictEnvelopeBool(map.CLEANUP_RUNROOT_OK, 'CLEANUP_RUNROOT_OK');
  const cleanupProfileOk = parseStrictEnvelopeBool(map.CLEANUP_PROFILE_OK, 'CLEANUP_PROFILE_OK');

  const stagedSourceDir = decodeStrictB64Utf8(map.STAGE_SOURCE_DIR_B64, 'STAGE_SOURCE_DIR_B64').text;
  const reportPath = decodeStrictB64Utf8(map.REPORT_PATH_B64, 'REPORT_PATH_B64').text;
  const argsRaw = decodeStrictB64Utf8(map[argsFieldKey], argsFieldKey).text;
  const stdout = decodeStrictB64Utf8(map.SCANNER_STDOUT_B64, 'SCANNER_STDOUT_B64').text;
  const stderr = decodeStrictB64Utf8(map.SCANNER_STDERR_B64, 'SCANNER_STDERR_B64').text;
  const errorDetail = decodeStrictB64Utf8(map.ERROR_DETAIL_B64, 'ERROR_DETAIL_B64').text;
  const reportDecoded = decodeStrictB64Utf8(map.REPORT_B64, 'REPORT_B64');
  if (reportDecoded.bytes.length > maxReportBytes) {
    throw new Error(
      `Decoded report size (${reportDecoded.bytes.length}) exceeds maxReportBytes (${maxReportBytes}).`
    );
  }
  if (expectReportHandleOnCompleted === false && reportDecoded.bytes.length > 0) {
    throw new Error('Unexpected non-empty REPORT_B64 when no reportFileName was configured.');
  }

  // Cleanup inconsistency check: any false cleanup indicator is only valid on cleanup_failed.
  if (status !== 'cleanup_failed' && (!cleanupScratchOk || !cleanupRunRootOk || !cleanupProfileOk)) {
    throw new Error(
      `Inconsistent cleanup state for status '${status}' (scratch=${cleanupScratchOk}, runRoot=${cleanupRunRootOk}, profile=${cleanupProfileOk}).`
    );
  }

  // Status vs exit code & security flag cross-checks
  if (status === 'completed') {
    const reportCheckOk =
      expectReportHandleOnCompleted === null
        ? reportHandleValidated
        : reportHandleValidated === expectReportHandleOnCompleted;
    if (
      exitCode !== 0 ||
      (processExitCode !== null && processExitCode !== 0) ||
      !tokenVerified ||
      !zeroCapabilities ||
      !stageDaclVerified ||
      !stagedToolsVerified ||
      !reportCheckOk ||
      outputTruncated ||
      activeProcsAtCollect !== 0 ||
      !cleanupScratchOk ||
      !cleanupRunRootOk ||
      !cleanupProfileOk
    ) {
      throw new Error(
        'AppContainer completed envelope failed mandatory security, exit-code, or cleanup invariant check.'
      );
    }
  } else if (status === 'timed_out' && exitCode !== 107) {
    throw new Error(`Inconsistent EXIT_CODE ${exitCode} for timed_out status.`);
  } else if (status === 'cleanup_failed' && exitCode !== 110) {
    throw new Error(`Inconsistent EXIT_CODE ${exitCode} for cleanup_failed status.`);
  } else if (status === 'report_invalid' && exitCode !== 111) {
    throw new Error(`Inconsistent EXIT_CODE ${exitCode} for report_invalid status.`);
  } else if (status === 'cancelled' && exitCode !== 112) {
    throw new Error(`Inconsistent EXIT_CODE ${exitCode} for cancelled status.`);
  } else if ((status === 'isolation_failed' || status === 'scanner_nonzero') && exitCode === 0) {
    throw new Error(`Inconsistent zero EXIT_CODE for failure status ${status}.`);
  }

  const parsedArgs = argsRaw ? argsRaw.split('\0').filter((s) => s.length > 0) : [];

  return {
    map,
    status,
    exitCode,
    tokenVerified,
    zeroCapabilities,
    stageDaclVerified,
    stagedToolsVerified,
    outputTruncated,
    activeProcsAtCollect,
    reportHandleValidated,
    cleanupScratchOk,
    cleanupRunRootOk,
    cleanupProfileOk,
    stagedSourceDir,
    reportPath,
    parsedArgs,
    stdout,
    stderr,
    errorDetail,
    reportText: reportDecoded.text,
    reportBytesLen: reportDecoded.bytes.length,
  };
}

export function parseAndValidateGitleaksAcEnvelope(
  stdoutUtf8: Buffer,
  expectedProfileName: string,
  maxReportBytes: number,
  processExitCode: number | null
): GitleaksAppContainerScanResult {
  const c = parseEnvelopeCore(
    stdoutUtf8,
    '[SA_GL_AC_BEGIN]',
    '[SA_GL_AC_END]',
    ALLOWED_ENVELOPE_KEY_SET,
    REQUIRED_ENVELOPE_KEYS,
    'GITLEAKS_ARGS_B64',
    expectedProfileName,
    true,
    maxReportBytes,
    processExitCode
  );

  return {
    status: c.status,
    exitCode: c.exitCode,
    profileName: c.map.PROFILE_NAME,
    isolationMode: 'regular_appcontainer',
    tokenVerified: c.tokenVerified,
    zeroCapabilities: c.zeroCapabilities,
    stageDaclVerified: c.stageDaclVerified,
    stagedToolsVerified: c.stagedToolsVerified,
    outputTruncated: c.outputTruncated,
    activeProcsAtCollect: c.activeProcsAtCollect,
    reportHandleValidated: c.reportHandleValidated,
    cleanupScratchOk: c.cleanupScratchOk,
    cleanupRunRootOk: c.cleanupRunRootOk,
    cleanupProfileOk: c.cleanupProfileOk,
    stagedSourceDir: c.stagedSourceDir,
    reportPath: c.reportPath,
    gitleaksArgs: c.parsedArgs,
    stdout: c.stdout,
    stderr: c.stderr,
    errorDetail: c.errorDetail,
    reportJson: c.reportText,
  };
}

export function parseAndValidateGenericAcEnvelope(
  stdoutUtf8: Buffer,
  expectedScannerId: string,
  expectedProfileName: string,
  expectReportFile: boolean,
  maxReportBytes: number,
  processExitCode: number | null
): AppContainerExecutionResult {
  const c = parseEnvelopeCore(
    stdoutUtf8,
    '[SA_AC_BEGIN]',
    '[SA_AC_END]',
    ALLOWED_GENERIC_ENVELOPE_KEY_SET,
    REQUIRED_GENERIC_ENVELOPE_KEYS,
    'RESOLVED_ARGS_B64',
    expectedProfileName,
    expectReportFile,
    maxReportBytes,
    processExitCode
  );

  if (c.map.SCANNER_ID !== expectedScannerId) {
    throw new Error(
      `Envelope SCANNER_ID mismatch (expected=${expectedScannerId}, actual=${String(c.map.SCANNER_ID)}).`
    );
  }

  return {
    status: c.status,
    exitCode: c.exitCode,
    scannerId: c.map.SCANNER_ID,
    profileName: c.map.PROFILE_NAME,
    isolationMode: 'regular_appcontainer',
    tokenVerified: c.tokenVerified,
    zeroCapabilities: c.zeroCapabilities,
    stageDaclVerified: c.stageDaclVerified,
    stagedToolsVerified: c.stagedToolsVerified,
    outputTruncated: c.outputTruncated,
    activeProcsAtCollect: c.activeProcsAtCollect,
    reportHandleValidated: c.reportHandleValidated,
    cleanupScratchOk: c.cleanupScratchOk,
    cleanupRunRootOk: c.cleanupRunRootOk,
    cleanupProfileOk: c.cleanupProfileOk,
    stagedSourceDir: c.stagedSourceDir,
    reportPath: c.reportPath,
    resolvedArgs: c.parsedArgs,
    stdout: c.stdout,
    stderr: c.stderr,
    errorDetail: c.errorDetail,
    reportText: c.reportText,
  };
}

export async function runAcCleanupCommand(
  launcherPath: string,
  profileName: string,
  runRootDir: string,
  scratchRunDir: string,
  options?: { terminateJob?: boolean; waitMs?: number; runNonce?: string }
): Promise<AcCleanupCommandResult> {
  const args = [
    '--cleanup-ac-run',
    '--ac-profile',
    profileName,
    '--run-root',
    runRootDir,
    '--scratch-dir',
    scratchRunDir,
  ];
  if (options?.runNonce) {
    args.push('--run-nonce', options.runNonce);
  }
  if (options?.waitMs !== undefined) {
    args.push('--wait-ms', String(options.waitMs));
  }
  if (options?.terminateJob) {
    args.push('--terminate-job');
  }

  return new Promise<AcCleanupCommandResult>((resolve) => {
    let stderrBuf = '';
    try {
      const child = spawn(launcherPath, args, {
        windowsHide: true,
        stdio: ['ignore', 'ignore', 'pipe'],
      });
      child.stderr?.on('data', (chunk: Buffer) => {
        if (stderrBuf.length < 16384) {
          stderrBuf += chunk.toString('utf8');
        }
      });
      child.on('error', (err) =>
        resolve({ ok: false, exitCode: null, stderr: err.message || 'spawn error' })
      );
      child.on('close', (code) =>
        resolve({ ok: code === 0, exitCode: code, stderr: stderrBuf.trim() })
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      resolve({ ok: false, exitCode: null, stderr: msg });
    }
  });
}

export const acLifecycleHooks = {
  runAcCleanupCommand,
};

const RESERVED_WINDOWS_DOS_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  'COM1',
  'COM2',
  'COM3',
  'COM4',
  'COM5',
  'COM6',
  'COM7',
  'COM8',
  'COM9',
  'LPT1',
  'LPT2',
  'LPT3',
  'LPT4',
  'LPT5',
  'LPT6',
  'LPT7',
  'LPT8',
  'LPT9',
]);

const FORBIDDEN_AC_ENV_KEYS = new Set([
  'PATH',
  'SYSTEMROOT',
  'SYSTEMDRIVE',
  'WINDIR',
  'COMSPEC',
  'PATHEXT',
  'LOCALAPPDATA',
  'APPDATA',
  'USERPROFILE',
  'HOME',
  'HOMEDRIVE',
  'HOMEPATH',
  'TEMP',
  'TMP',
  'TMPDIR',
  'PSMODULEPATH',
  'NODE_OPTIONS',
  'NODE_EXTRA_CA_CERTS',
  'PYTHONHOME',
  'PYTHONPATH',
  'RUBYOPT',
  'PERL5OPT',
  'JAVA_TOOL_OPTIONS',
  '_JAVA_OPTIONS',
  'VITEST',
  'NODE_ENV',
]);

function validateSafeSingleSegmentName(value: string, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 128) {
    throw new Error(`${label} must be a non-empty single filename segment (max 128 chars).`);
  }
  if (value === '.' || value === '..') {
    throw new Error(`${label} cannot be '.' or '..'.`);
  }
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    const ch = value[i];
    if (
      code < 0x20 ||
      ch === '/' ||
      ch === '\\' ||
      ch === ':' ||
      ch === '|' ||
      ch === '*' ||
      ch === '?' ||
      ch === '"' ||
      ch === '<' ||
      ch === '>'
    ) {
      throw new Error(`${label} contains unsafe or disallowed filename characters.`);
    }
  }
  if (value.endsWith(' ') || value.endsWith('.')) {
    throw new Error(`${label} cannot end with whitespace or '.'.`);
  }
  const stem = value.split('.')[0].toUpperCase();
  if (RESERVED_WINDOWS_DOS_NAMES.has(stem)) {
    throw new Error(`${label} uses a reserved Windows device name.`);
  }
  return value;
}

function validateWindowsDrivePathSyntax(rawPath: string, label: string): string {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new Error(`${label} must be a non-empty path.`);
  }
  if (rawPath.includes('\0') || rawPath.includes('|')) {
    throw new Error(`${label} contains forbidden NUL or pipe characters.`);
  }
  if (rawPath.startsWith('\\\\') || rawPath.startsWith('//')) {
    throw new Error(`${label} must not be a UNC or device namespace path: ${rawPath}`);
  }
  if (!/^[A-Za-z]:[\\/]/.test(rawPath)) {
    throw new Error(`${label} must be an absolute Windows drive path: ${rawPath}`);
  }
  if (rawPath.indexOf(':', 2) !== -1) {
    throw new Error(`${label} contains unexpected colon / ADS stream syntax: ${rawPath}`);
  }
  const parts = rawPath.slice(3).split(/[\\/]/);
  for (const part of parts) {
    if (part === '.' || part === '..') {
      throw new Error(`${label} must not contain explicit traversal segments: ${rawPath}`);
    }
  }
  return path.win32.resolve(rawPath);
}

function validateSafeWindowsPathChain(rawPath: string, expectDir: boolean, label: string): string {
  const resolved = validateWindowsDrivePathSyntax(rawPath, label);
  const driveRoot = resolved.slice(0, 3);
  let rootSt: fs.Stats;
  try {
    rootSt = fs.lstatSync(driveRoot);
  } catch {
    throw new Error(`${label} drive root does not exist or is inaccessible: ${driveRoot}`);
  }
  if (rootSt.isSymbolicLink()) {
    throw new Error(`${label} drive root must not be a symbolic link or reparse point: ${driveRoot}`);
  }

  const remainder = resolved.length > 3 ? resolved.slice(3) : '';
  const segments = remainder ? remainder.split('\\').filter((s) => s.length > 0) : [];
  let cur = driveRoot.replace(/\\+$/, '');
  for (let i = 0; i < segments.length; i++) {
    cur = `${cur}\\${segments[i]}`;
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cur);
    } catch {
      throw new Error(`${label} does not exist: ${cur}`);
    }
    if (st.isSymbolicLink()) {
      throw new Error(`${label} must not contain symbolic links or reparse points: ${cur}`);
    }
    const isLast = i === segments.length - 1;
    if (!isLast && !st.isDirectory()) {
      throw new Error(`${label} intermediate path component is not a directory: ${cur}`);
    }
    if (isLast) {
      if (expectDir && !st.isDirectory()) {
        throw new Error(`${label} is not a directory: ${cur}`);
      }
      if (!expectDir && !st.isFile()) {
        throw new Error(`${label} is not a regular file: ${cur}`);
      }
    }
  }

  if (segments.length === 0 && !expectDir) {
    throw new Error(`${label} cannot point to a drive root.`);
  }

  return resolved;
}

export function validateExistingAncestorsNoSymlinks(rawPath: string, label: string): string {
  const resolved = validateWindowsDrivePathSyntax(rawPath, label);
  const driveRoot = resolved.slice(0, 3);
  let rootSt: fs.Stats;
  try {
    rootSt = fs.lstatSync(driveRoot);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`${label} drive root is inaccessible (${driveRoot}): ${msg}`);
  }
  if (rootSt.isSymbolicLink()) {
    throw new Error(`${label} drive root must not be a symbolic link or reparse point: ${driveRoot}`);
  }

  const remainder = resolved.length > 3 ? resolved.slice(3) : '';
  const segments = remainder ? remainder.split('\\').filter((s) => s.length > 0) : [];
  let cur = driveRoot.replace(/\\+$/, '');
  for (const seg of segments) {
    cur = `${cur}\\${seg}`;
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cur);
    } catch (err: unknown) {
      const code =
        err && typeof err === 'object' && 'code' in err
          ? String((err as { code?: unknown }).code)
          : '';
      if (code === 'ENOENT') {
        continue;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`${label} ancestor inspection failed fail-closed (${cur}): ${msg}`);
    }
    if (st.isSymbolicLink()) {
      throw new Error(`${label} ancestor must not be a symbolic link or reparse point: ${cur}`);
    }
    if (!st.isDirectory()) {
      throw new Error(`${label} ancestor is not a directory: ${cur}`);
    }
  }
  return resolved;
}

function validateBoundedInt(
  value: number | undefined,
  defaultValue: number,
  minValue: number,
  maxValue: number,
  label: string
): number {
  if (value === undefined) {
    return defaultValue;
  }
  if (typeof value !== 'number' || !Number.isInteger(value) || value < minValue || value > maxValue) {
    throw new Error(
      `Invalid ${label}: ${String(value)}. Expected integer between ${minValue} and ${maxValue}.`
    );
  }
  return value;
}

function validateGenericPlaceholders(
  args: string[],
  hasReportFile: boolean,
  configuredFileIds: Set<string>,
  configuredDataMounts: Set<string>
): void {
  if (!Array.isArray(args)) {
    throw new Error('Scanner args must be an array.');
  }
  if (args.length > 128) {
    throw new Error('Scanner args exceed maximum argument count (128).');
  }
  for (let i = 0; i < args.length; i++) {
    const raw = args[i];
    if (typeof raw !== 'string') {
      throw new Error(`Scanner arg at index ${i} must be a string.`);
    }
    if (raw.includes('\0') || raw.includes('\r') || raw.includes('\n')) {
      throw new Error(`Scanner arg at index ${i} contains forbidden control characters.`);
    }
    let pos = 0;
    while (pos < raw.length) {
      const open = raw.indexOf('{{', pos);
      if (open === -1) {
        if (raw.indexOf('}}', pos) !== -1) {
          throw new Error('Unmatched placeholder closing delimiter in scanner arguments.');
        }
        break;
      }
      if (raw.slice(pos, open).includes('}}')) {
        throw new Error('Unmatched placeholder closing delimiter in scanner arguments.');
      }
      const close = raw.indexOf('}}', open + 2);
      if (close === -1) {
        throw new Error('Unclosed placeholder delimiter in scanner arguments.');
      }
      const token = raw.slice(open + 2, close);
      if (token.includes('{{')) {
        throw new Error('Nested placeholder delimiter rejected in scanner arguments.');
      }
      if (token === 'STAGED_SOURCE' || token === 'STAGED_SCRATCH' || token === 'STAGED_TOOLS') {
        // valid built-in staged directory placeholder
      } else if (token === 'STAGED_REPORT') {
        if (!hasReportFile) {
          throw new Error('Argument references {{STAGED_REPORT}} without reportFileName.');
        }
      } else if (token.startsWith('STAGED_FILE:')) {
        const fileId = token.slice('STAGED_FILE:'.length);
        if (!configuredFileIds.has(fileId)) {
          throw new Error(`Argument references unconfigured staged supporting file ID: ${fileId}`);
        }
      } else if (token.startsWith('STAGED_DATA:')) {
        const mountName = token.slice('STAGED_DATA:'.length);
        if (!configuredDataMounts.has(mountName)) {
          throw new Error(`Argument references unconfigured staged read-only data mount: ${mountName}`);
        }
      } else {
        throw new Error(`Unsupported placeholder token in scanner arguments: {{${token}}}`);
      }
      pos = close + 2;
    }
  }
}

function validateAndBuildPolicyInputs(
  request: AppContainerExecutionRequest,
  policy: TrustedAppContainerScannerPolicy
): {
  executablePath: string;
  workspacePath: string;
  scratchBasePath: string;
  supportingFiles: Array<{ id: string; stagedFileName: string; hostPath: string; expectedSha256: string }>;
  readOnlyDataDirs: Array<{ mountName: string; hostPath: string }>;
  allowedEnvEntries: Array<[string, string]>;
  reportFileName: string;
  workdirMode: AppContainerWorkdirMode;
  timeoutMs: number;
  memoryMb: number;
  cpuPercent: number;
  maxProcesses: number;
  maxReportBytes: number;
  maxStdoutBytes: number;
  maxStderrBytes: number;
} {
  const executablePath = validateSafeWindowsPathChain(
    request.executablePath,
    false,
    'Scanner executable'
  );
  if (!executablePath.toLowerCase().endsWith('.exe')) {
    throw new Error('Scanner executable path must refer to a .exe binary.');
  }
  validateSafeSingleSegmentName(path.win32.basename(executablePath), 'Scanner executable filename');

  if (request.expectedExeSha256 !== undefined) {
    if (!isValidSha256Hex(request.expectedExeSha256)) {
      throw new Error('SCANNER_ISOLATION_UNAVAILABLE: Malformed expectedExeSha256.');
    }
    if (request.expectedExeSha256.toLowerCase() !== policy.expectedExeSha256.toLowerCase()) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Requested SHA-256 for scanner '${policy.scannerId}' does not match trusted registry.`
      );
    }
  }

  const exeIntegrity = checkFileIntegrity(executablePath, policy.expectedExeSha256);
  if (exeIntegrity !== 'valid') {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Scanner '${policy.scannerId}' executable failed SHA-256 integrity verification (status=${exeIntegrity}).`
    );
  }

  const workspacePath = validateSafeWindowsPathChain(
    request.workspacePath,
    true,
    'Workspace path'
  );
  const scratchBasePath = validateExistingAncestorsNoSymlinks(
    request.scratchPath,
    'Scratch path'
  );

  // Validate supporting read-only files against policy
  const reqFiles = request.supportingFiles ?? [];
  const configuredFiles: Array<{
    id: string;
    stagedFileName: string;
    hostPath: string;
    expectedSha256: string;
  }> = [];
  const configuredFileIds = new Set<string>();
  const usedStagedNames = new Set<string>([
    path.win32.basename(executablePath).toLowerCase(),
    '.sa-run-state.txt',
  ]);

  for (const sf of reqFiles) {
    if (!sf || typeof sf.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(sf.id)) {
      throw new Error(`Invalid supporting file identifier: ${String(sf?.id)}`);
    }
    if (configuredFileIds.has(sf.id)) {
      throw new Error(`Duplicate supporting file identifier: ${sf.id}`);
    }

    const pinned = Object.prototype.hasOwnProperty.call(policy.supportingFiles, sf.id)
      ? policy.supportingFiles[sf.id]
      : undefined;

    if (!pinned && !policy.allowUnpinnedSupportingFiles) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Supporting file '${sf.id}' is not permitted by policy for '${policy.scannerId}'.`
      );
    }

    const stagedName = pinned ? pinned.stagedFileName : sf.stagedFileName || '';
    if (pinned && sf.stagedFileName && sf.stagedFileName !== pinned.stagedFileName) {
      throw new Error(
        `Supporting file '${sf.id}' stagedFileName mismatch (expected ${pinned.stagedFileName}).`
      );
    }
    validateSafeSingleSegmentName(stagedName, `Supporting file staged name (${sf.id})`);
    if (usedStagedNames.has(stagedName.toLowerCase())) {
      throw new Error(`Duplicate staged supporting filename: ${stagedName}`);
    }
    usedStagedNames.add(stagedName.toLowerCase());

    const expectedSha = pinned ? pinned.expectedSha256 : sf.expectedSha256;
    if (!isValidSha256Hex(expectedSha)) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Supporting file '${sf.id}' requires a valid SHA-256 digest.`
      );
    }
    if (pinned && sf.expectedSha256 && sf.expectedSha256.toLowerCase() !== pinned.expectedSha256.toLowerCase()) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Supporting file '${sf.id}' SHA-256 does not match trusted registry.`
      );
    }

    const hostPath = validateSafeWindowsPathChain(
      sf.hostPath,
      false,
      `Supporting file (${sf.id})`
    );
    const sfStatus = checkFileIntegrity(hostPath, expectedSha);
    if (sfStatus !== 'valid') {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Supporting file '${sf.id}' failed SHA-256 integrity verification (status=${sfStatus}).`
      );
    }

    configuredFileIds.add(sf.id);
    configuredFiles.push({
      id: sf.id,
      stagedFileName: stagedName,
      hostPath,
      expectedSha256: expectedSha.toLowerCase(),
    });
  }

  for (const reqPinned of Object.values(policy.supportingFiles)) {
    if (reqPinned.required && !configuredFileIds.has(reqPinned.id)) {
      throw new Error(
        `Required supporting file '${reqPinned.id}' missing for scanner '${policy.scannerId}'.`
      );
    }
  }

  // Validate read-only supporting data/database mounts against policy
  const reqDataDirs = request.readOnlyDataDirs ?? [];
  const configuredDataDirs: Array<{ mountName: string; hostPath: string }> = [];
  const configuredDataMounts = new Set<string>();
  const allowedMountSet = new Set(policy.allowedReadOnlyDataMountNames);
  for (const dd of reqDataDirs) {
    if (!dd || typeof dd.mountName !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,31}$/.test(dd.mountName)) {
      throw new Error(`Invalid read-only data mount name: ${String(dd?.mountName)}`);
    }
    if (!allowedMountSet.has(dd.mountName)) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Read-only data mount '${dd.mountName}' is not permitted by policy for '${policy.scannerId}'.`
      );
    }
    if (configuredDataMounts.has(dd.mountName)) {
      throw new Error(`Duplicate read-only data mount name: ${dd.mountName}`);
    }
    validateSafeSingleSegmentName(dd.mountName, `Read-only data mount (${dd.mountName})`);
    const hostPath = validateSafeWindowsPathChain(
      dd.hostPath,
      true,
      `Read-only data directory (${dd.mountName})`
    );
    configuredDataMounts.add(dd.mountName);
    configuredDataDirs.push({ mountName: dd.mountName, hostPath });
  }

  // Validate allowlisted env variables strictly
  const allowedEnvKeySet = new Set(policy.allowedEnvKeys);
  const allowedEnvEntries: Array<[string, string]> = [];
  if (request.allowedEnv !== undefined) {
    const seenUpper = new Set<string>();
    for (const [k, v] of Object.entries(request.allowedEnv)) {
      if (!allowedEnvKeySet.has(k)) {
        throw new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: Environment variable '${k}' is not allowlisted for scanner '${policy.scannerId}'.`
        );
      }
      if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(k)) {
        throw new Error(`Invalid environment variable key '${k}'.`);
      }
      const upper = k.toUpperCase();
      if (
        FORBIDDEN_AC_ENV_KEYS.has(upper) ||
        upper.startsWith('LD_') ||
        upper.startsWith('DYLD_')
      ) {
        throw new Error(`Forbidden privileged environment variable key '${k}'.`);
      }
      if (seenUpper.has(upper)) {
        throw new Error(`Duplicate case-insensitive environment variable '${k}'.`);
      }
      if (typeof v !== 'string' || v.length === 0 || v.length > 4096) {
        throw new Error(`Invalid value for environment variable '${k}'.`);
      }
      for (let i = 0; i < v.length; i++) {
        const ch = v.charCodeAt(i);
        if (ch < 0x20 || ch === 0) {
          throw new Error(`Environment variable '${k}' value contains invalid control characters.`);
        }
      }
      seenUpper.add(upper);
      allowedEnvEntries.push([k, v]);
    }
  }

  const reportFileName = request.reportFileName
    ? validateSafeSingleSegmentName(request.reportFileName, 'reportFileName')
    : '';
  const workdirMode: AppContainerWorkdirMode = request.workdirMode ?? 'source';
  if (workdirMode !== 'source' && workdirMode !== 'scratch' && workdirMode !== 'tools') {
    throw new Error(`Invalid workdirMode: ${String(workdirMode)}`);
  }

  const timeoutMs = validateBoundedInt(
    request.timeoutMs,
    Math.min(DEFAULT_SCANNER_TIMEOUT_MS, policy.maxTimeoutMs),
    1,
    Math.min(MAX_SCANNER_TIMEOUT_MS, policy.maxTimeoutMs),
    'timeoutMs'
  );
  const memoryMb = validateBoundedInt(
    request.memoryLimitMb,
    Math.min(GENERIC_AC_MAX_MEMORY_MB, policy.maxMemoryLimitMb),
    GENERIC_AC_MIN_MEMORY_MB,
    Math.min(GENERIC_AC_MAX_MEMORY_MB, policy.maxMemoryLimitMb),
    'memoryLimitMb'
  );
  const cpuPercent = validateBoundedInt(
    request.cpuPercentLimit,
    Math.min(GENERIC_AC_MAX_CPU_PERCENT, policy.maxCpuPercentLimit),
    GENERIC_AC_MIN_CPU_PERCENT,
    Math.min(GENERIC_AC_MAX_CPU_PERCENT, policy.maxCpuPercentLimit),
    'cpuPercentLimit'
  );
  const maxProcesses = validateBoundedInt(
    request.maxProcesses,
    Math.min(GENERIC_AC_MAX_PROCESSES, policy.maxProcesses),
    GENERIC_AC_MIN_PROCESSES,
    Math.min(GENERIC_AC_MAX_PROCESSES, policy.maxProcesses),
    'maxProcesses'
  );
  const maxStdoutBytes = validateBoundedInt(
    request.maxStdoutBytes,
    GENERIC_AC_MAX_STREAM_BYTES,
    GENERIC_AC_MIN_STREAM_BYTES,
    GENERIC_AC_MAX_STREAM_BYTES,
    'maxStdoutBytes'
  );
  const maxStderrBytes = validateBoundedInt(
    request.maxStderrBytes,
    GENERIC_AC_MAX_STREAM_BYTES,
    GENERIC_AC_MIN_STREAM_BYTES,
    GENERIC_AC_MAX_STREAM_BYTES,
    'maxStderrBytes'
  );
  const maxReportBytes = reportFileName
    ? validateBoundedInt(
        request.maxReportBytes,
        Math.min(DEFAULT_MAX_REPORT_BYTES, policy.maxReportBytes),
        1,
        Math.min(MAX_PERMITTED_REPORT_BYTES, policy.maxReportBytes),
        'maxReportBytes'
      )
    : request.maxReportBytes !== undefined
      ? validateBoundedInt(
          request.maxReportBytes,
          0,
          0,
          Math.min(MAX_PERMITTED_REPORT_BYTES, policy.maxReportBytes),
          'maxReportBytes'
        )
      : 0;

  validateGenericPlaceholders(
    request.args,
    reportFileName.length > 0,
    configuredFileIds,
    configuredDataMounts
  );

  return {
    executablePath,
    workspacePath,
    scratchBasePath,
    supportingFiles: configuredFiles,
    readOnlyDataDirs: configuredDataDirs,
    allowedEnvEntries,
    reportFileName,
    workdirMode,
    timeoutMs,
    memoryMb,
    cpuPercent,
    maxProcesses,
    maxReportBytes,
    maxStdoutBytes,
    maxStderrBytes,
  };
}

/**
 * Executes a trusted scanner binary inside a per-run Windows regular AppContainer
 * with zero capabilities, SE_DACL_PROTECTED staging, post-copy hash verification,
 * Job Object CPU/RAM/process-tree limits, bounded output/report capture, and kernel-verified cleanup.
 * Fails closed without fallback on unsupported platforms, policy violations, or isolation errors.
 */
export async function executeAppContainerScanner(
  request: AppContainerExecutionRequest
): Promise<AppContainerExecutionResult> {
  if (process.platform !== 'win32') {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Windows AppContainer execution is unsupported on platform '${process.platform}'. Refusing insecure fallback.`
    );
  }
  if (!request || typeof request !== 'object') {
    throw new Error('SCANNER_ISOLATION_UNAVAILABLE: AppContainer execution request is missing.');
  }
  if ((request.requireAppContainer as unknown) === false) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: AppContainer isolation is mandatory for this execution contract.'
    );
  }
  if (request.networkAllowed) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Outbound network access is prohibited inside zero-capability AppContainer execution.'
    );
  }
  if (request.signal?.aborted) {
    throw new Error('SCANNER_CANCELLED: AppContainer scan aborted prior to execution.');
  }

  const policy = getTrustedAppContainerScanner(request.scannerId);
  if (!policy) {
    throw new Error(
      `SCANNER_ISOLATION_UNAVAILABLE: Scanner '${String(request.scannerId)}' is not authorized in trusted AppContainer registry.`
    );
  }

  const isTestFixture = policy.scannerId.startsWith('test-');
  if (isTestFixture && !isVitestRuntime()) {
    throw new Error(
      'SCANNER_ISOLATION_UNAVAILABLE: Test AppContainer fixtures are strictly prohibited outside Vitest runtime.'
    );
  }

  const launcherPath = isTestFixture ? ensureTestIsolationLauncher() : ensureIsolationLauncher();
  validateSafeWindowsPathChain(launcherPath, false, 'Isolation launcher');

  const validated = validateAndBuildPolicyInputs(request, policy);
  const maxEnvelopeBytes = computeGenericMaxEnvelopeUtf8Bytes(
    validated.maxReportBytes,
    validated.maxStdoutBytes,
    validated.maxStderrBytes
  );

  const runsBaseDir =
    policy.scannerId === 'gitleaks' ? GITLEAKS_AC_RUNS_BASE_DIR : APPCONTAINER_RUNS_BASE_DIR;
  validateExistingAncestorsNoSymlinks(runsBaseDir, 'AppContainer runs base directory');
  if (!fs.existsSync(runsBaseDir)) {
    fs.mkdirSync(runsBaseDir, { recursive: true });
  }
  validateSafeWindowsPathChain(runsBaseDir, true, 'AppContainer runs base directory');

  if (!fs.existsSync(validated.scratchBasePath)) {
    fs.mkdirSync(validated.scratchBasePath, { recursive: true });
  }
  validateSafeWindowsPathChain(validated.scratchBasePath, true, 'Scratch path');

  const runId = crypto.randomBytes(12).toString('hex');
  const runNonce = crypto.randomBytes(16).toString('hex');
  const profilePrefix =
    policy.defaultProfilePrefix.length <= 39
      ? policy.defaultProfilePrefix
      : policy.defaultProfilePrefix.slice(0, 39);
  const profileName = `${profilePrefix}.${runId}`;
  if (!/^SentinelAudit\.[A-Za-z0-9._-]{1,50}$/.test(profileName) || profileName.length > 64) {
    throw new Error(`Invalid constructed AppContainer profile name: ${profileName}`);
  }

  const runRootDir = path.resolve(runsBaseDir, runId);
  const scratchRunDir = path.resolve(validated.scratchBasePath, `run-${runId}`);

  const hostEnv = buildSanitizedEnvironment(scratchRunDir, false);
  const isTestHarness = isTestFixture && isVitestRuntime();
  if (isTestHarness) {
    hostEnv.VITEST = 'true';
  }

  const cliArgs: string[] = [
    '--appcontainer-run',
    '--scanner-id',
    policy.scannerId,
    '--ac-profile',
    profileName,
    '--run-nonce',
    runNonce,
    '--exe',
    validated.executablePath,
    '--expected-exe-sha256',
    policy.expectedExeSha256,
    '--workspace',
    validated.workspacePath,
    '--run-root',
    runRootDir,
    '--scratch-dir',
    scratchRunDir,
    '--workdir-mode',
    validated.workdirMode,
    '--memory-mb',
    String(validated.memoryMb),
    '--cpu-percent',
    String(validated.cpuPercent),
    '--max-processes',
    String(validated.maxProcesses),
    '--timeout-ms',
    String(validated.timeoutMs),
    '--max-report-bytes',
    String(validated.maxReportBytes),
    '--max-stdout-bytes',
    String(validated.maxStdoutBytes),
    '--max-stderr-bytes',
    String(validated.maxStderrBytes),
    '--cancel-on-stdin-eof',
  ];

  if (isTestHarness) {
    cliArgs.push('--allow-test-fixture');
  }
  if (validated.reportFileName) {
    cliArgs.push('--report-name', validated.reportFileName);
  }
  for (const sf of validated.supportingFiles) {
    cliArgs.push(
      '--ro-file',
      `${sf.id}|${sf.stagedFileName}|${sf.hostPath}|${sf.expectedSha256}`
    );
  }
  for (const dd of validated.readOnlyDataDirs) {
    cliArgs.push('--ro-data-dir', `${dd.mountName}|${dd.hostPath}`);
  }
  for (const [k, v] of validated.allowedEnvEntries) {
    cliArgs.push('--env', `${k}=${v}`);
  }
  cliArgs.push('--', ...request.args);

  return new Promise<AppContainerExecutionResult>((resolve, reject) => {
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let stdoutTruncated = false;
    const maxStderrBytes = 2 * 1024 * 1024;
    let aborted = false;
    let settled = false;
    let abortKillTimer: NodeJS.Timeout | null = null;

    const child = spawn(launcherPath, cliArgs, {
      windowsHide: true,
      shell: false,
      env: hostEnv,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    child.stdin?.on('error', () => {
      // Ignore EPIPE if launcher already exited prior to cooperative cancel signal
    });

    const clearAbortTimer = () => {
      if (abortKillTimer) {
        clearTimeout(abortKillTimer);
        abortKillTimer = null;
      }
    };

    const onAbort = () => {
      aborted = true;
      try {
        if (child.stdin && !child.stdin.destroyed) {
          child.stdin.write('CANCEL\n');
          child.stdin.end();
        }
      } catch {
        // Best effort cooperative cancel
      }
      if (!abortKillTimer) {
        abortKillTimer = setTimeout(() => {
          try {
            child.kill();
          } catch {
            // Best effort process kill if cooperative cancel timed out
          }
        }, 6000);
      }
    };
    if (request.signal) {
      request.signal.addEventListener('abort', onAbort, { once: true });
    }

    child.stdout.on('data', (chunk: Buffer) => {
      const remaining = maxEnvelopeBytes - stdoutBytes;
      if (remaining > 0) {
        const take = chunk.length <= remaining ? chunk : chunk.subarray(0, remaining);
        stdoutChunks.push(take);
        stdoutBytes += take.length;
        if (take.length < chunk.length) {
          stdoutTruncated = true;
        }
      } else {
        stdoutTruncated = true;
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      const remaining = maxStderrBytes - stderrBytes;
      if (remaining > 0) {
        const take = chunk.length <= remaining ? chunk : chunk.subarray(0, remaining);
        stderrChunks.push(take);
        stderrBytes += take.length;
      }
    });

    child.on('error', async (err) => {
      if (settled) return;
      settled = true;
      clearAbortTimer();
      if (request.signal) {
        request.signal.removeEventListener('abort', onAbort);
      }
      const cleanup = await acLifecycleHooks.runAcCleanupCommand(
        launcherPath,
        profileName,
        runRootDir,
        scratchRunDir,
        { terminateJob: true, waitMs: 5000, runNonce }
      );
      const safeErr = FindingNormalizer.sanitizeErrorMessage(err.message) || 'spawn error';
      if (!cleanup.ok) {
        const safeCleanupErr = FindingNormalizer.sanitizeErrorMessage(cleanup.stderr) || safeErr;
        reject(
          new Error(
            `SCANNER_ISOLATION_CLEANUP_FAILED: Failed to launch AppContainer launcher and cleanup could not be confirmed: ${safeCleanupErr}`
          )
        );
        return;
      }
      reject(
        new Error(
          `SCANNER_ISOLATION_UNAVAILABLE: Failed to launch AppContainer launcher: ${safeErr}`
        )
      );
    });

    child.on('close', async (code) => {
      if (settled) return;
      settled = true;
      clearAbortTimer();
      if (request.signal) {
        request.signal.removeEventListener('abort', onAbort);
      }

      const stderrTail = FindingNormalizer.sanitizeErrorMessage(
        Buffer.concat(stderrChunks).toString('utf8').trim()
      );

      if (stdoutTruncated) {
        const fallback = await acLifecycleHooks.runAcCleanupCommand(
          launcherPath,
          profileName,
          runRootDir,
          scratchRunDir,
          { terminateJob: true, waitMs: 5000, runNonce }
        );
        if (!fallback.ok) {
          const safeCleanErr = FindingNormalizer.sanitizeErrorMessage(fallback.stderr);
          reject(
            new Error(
              `SCANNER_ISOLATION_CLEANUP_FAILED: AppContainer launcher output exceeded envelope limit and cleanup could not be confirmed${safeCleanErr ? `: ${safeCleanErr}` : ''}`
            )
          );
          return;
        }
        reject(
          new Error(
            `SCANNER_ISOLATION_UNAVAILABLE: AppContainer launcher output exceeded maximum UTF-8 envelope size (${maxEnvelopeBytes} bytes).`
          )
        );
        return;
      }

      let validatedResult: AppContainerExecutionResult;
      try {
        validatedResult = parseAndValidateGenericAcEnvelope(
          Buffer.concat(stdoutChunks),
          policy.scannerId,
          profileName,
          validated.reportFileName.length > 0,
          validated.maxReportBytes,
          code
        );
      } catch (parseErr: unknown) {
        const fallback = await acLifecycleHooks.runAcCleanupCommand(
          launcherPath,
          profileName,
          runRootDir,
          scratchRunDir,
          { terminateJob: true, waitMs: 5000, runNonce }
        );
        const rawParseMsg = parseErr instanceof Error ? parseErr.message : String(parseErr);
        const safeParseMsg = FindingNormalizer.sanitizeErrorMessage(rawParseMsg) || 'invalid envelope';
        if (!fallback.ok) {
          const safeCleanErr = FindingNormalizer.sanitizeErrorMessage(fallback.stderr);
          reject(
            new Error(
              `SCANNER_ISOLATION_CLEANUP_FAILED: AppContainer process-tree termination or cleanup could not be confirmed (code=${String(code)})${safeCleanErr ? `: ${safeCleanErr}` : ''}`
            )
          );
          return;
        }
        if (aborted) {
          reject(new Error('SCANNER_CANCELLED: AppContainer scan cancelled by caller.'));
          return;
        }
        reject(
          new Error(
            `SCANNER_ISOLATION_UNAVAILABLE: AppContainer launcher envelope rejected (code=${String(code)}, cleanupConfirmed=true): ${safeParseMsg}${stderrTail ? ` (${stderrTail})` : ''}`
          )
        );
        return;
      }

      if (aborted || validatedResult.status === 'cancelled') {
        if (validatedResult.status === 'cleanup_failed') {
          reject(
            new Error(
              'SCANNER_ISOLATION_CLEANUP_FAILED: Scan was cancelled and AppContainer cleanup could not be confirmed.'
            )
          );
          return;
        }
        if (aborted) {
          reject(new Error('SCANNER_CANCELLED: AppContainer scan cancelled by caller.'));
          return;
        }
      }

      resolve(validatedResult);
    });
  });
}

/**
 * Executes pinned Gitleaks 8.21.2 via the generalized Windows regular AppContainer runner:
 * - Preserves pinned binary, config, and ignore SHA-256 verification and `--redact=100`
 * - Stages SE_DACL_PROTECTED workspace, tools, and per-run scratch in GITLEAKS_AC_RUNS_BASE_DIR
 * - Never falls back to job_object or unconstrained host execution
 */
export async function executeGitleaksAppContainerScan(
  options: GitleaksAppContainerScanOptions
): Promise<GitleaksAppContainerScanResult> {
  const res = await executeAppContainerScanner({
    scannerId: 'gitleaks',
    executablePath: options.gitleaksExePath,
    expectedExeSha256: TRUSTED_HASHES.GITLEAKS_EXE,
    workspacePath: options.workspacePath,
    scratchPath: options.scratchPath,
    reportFileName: 'gitleaks-report.json',
    workdirMode: 'source',
    supportingFiles: [
      {
        id: 'config',
        hostPath: options.configPath,
        stagedFileName: 'gitleaks.toml',
        expectedSha256: TRUSTED_HASHES.GITLEAKS_CONFIG_HASH,
      },
      {
        id: 'ignore',
        hostPath: options.ignorePath,
        stagedFileName: '.gitleaksignore',
        expectedSha256: TRUSTED_HASHES.GITLEAKS_IGNORE_HASH,
      },
    ],
    args: [
      'dir',
      '{{STAGED_SOURCE}}',
      '--report-format',
      'json',
      '--report-path',
      '{{STAGED_REPORT}}',
      '--redact=100',
      '--no-banner',
      '--no-color',
      '--log-level',
      'error',
      '--exit-code',
      '0',
      '--config',
      '{{STAGED_FILE:config}}',
      '--gitleaks-ignore-path',
      '{{STAGED_FILE:ignore}}',
    ],
    timeoutMs: options.timeoutMs,
    memoryLimitMb: options.memoryLimitMb,
    cpuPercentLimit: options.cpuPercentLimit,
    maxProcesses: 4,
    maxReportBytes: options.maxReportBytes ?? DEFAULT_MAX_REPORT_BYTES,
    networkAllowed: false,
    requireAppContainer: true,
    signal: options.signal,
  });

  return {
    status: res.status,
    exitCode: res.exitCode,
    profileName: res.profileName,
    isolationMode: res.isolationMode,
    tokenVerified: res.tokenVerified,
    zeroCapabilities: res.zeroCapabilities,
    stageDaclVerified: res.stageDaclVerified,
    stagedToolsVerified: res.stagedToolsVerified,
    outputTruncated: res.outputTruncated,
    activeProcsAtCollect: res.activeProcsAtCollect,
    reportHandleValidated: res.reportHandleValidated,
    cleanupScratchOk: res.cleanupScratchOk,
    cleanupRunRootOk: res.cleanupRunRootOk,
    cleanupProfileOk: res.cleanupProfileOk,
    stagedSourceDir: res.stagedSourceDir,
    reportPath: res.reportPath,
    gitleaksArgs: res.resolvedArgs,
    stdout: res.stdout,
    stderr: res.stderr,
    errorDetail: res.errorDetail,
    reportJson: res.reportText,
  };
}
