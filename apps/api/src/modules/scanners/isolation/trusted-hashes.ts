// ============================================================
// SentinelAudit — Trusted Cryptographic Hashes & Binary Integrity
// ============================================================

import crypto from 'node:crypto';
import fs from 'node:fs';

/**
 * Pinned cryptographic SHA-256 hashes for core isolation binaries and static scanners.
 * Modifying these values requires a formal security review and build release approval.
 */
export const TRUSTED_HASHES = {
  // 1. Native Windows Job Object Launcher C# Source
  WIN_JOB_LAUNCHER_CS: '4655f4301a0a2f63dbf7a76883af7503852cf284a1e4aabbd09b7234ec618939',

  // 2. Compiled Native Windows Job Object Launcher Binary
  WIN_JOB_LAUNCHER_EXE: 'b154bc08e29869e3953b4bec12968f84fc64ca9f99ccd03cb99abd144afe7b65',

  // 3. Official Gitleaks Windows x64 Binary (Version 8.21.2)
  // Extracted from official release archive: gitleaks_8.21.2_windows_x64.zip
  // Archive SHA-256: f238c85e5f47e18fac779ce71ee11091cf70a0a8fb4415f165efba2800eef133
  GITLEAKS_EXE: '671591bd75e11fcd4a25732852afbbf0c3892b368181164ba19aa72e7513af8e',
  GITLEAKS_CONFIG_PATH: 'd:\\SentinelAudit\\tools\\config\\gitleaks.toml',
  GITLEAKS_CONFIG_HASH: '2ce9d818ed5aac0d9a36638a317284bd733c26d5069c980829335183397430bb',
  GITLEAKS_IGNORE_PATH: 'd:\\SentinelAudit\\tools\\config\\.gitleaksignore',
  GITLEAKS_IGNORE_HASH: '0cd319e782c05a696eea8864921208068daf1b4331d4ce847ec42a2e6d7d8f57',
  GITLEAKS_VERSION: '8.21.2',
} as const;

/**
 * Computes the lowercase hexadecimal SHA-256 digest of a local file.
 */
export function computeFileSha256(filePath: string): string {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Cannot compute hash: file does not exist at ${filePath}`);
  }
  const fileBuffer = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(fileBuffer).digest('hex').toLowerCase();
}

/**
 * Verifies that the native launcher binary matches its pinned SHA-256 hash.
 */
export function verifyLauncherBinary(launcherExePath: string): boolean {
  if (!fs.existsSync(launcherExePath)) return false;
  try {
    const actual = computeFileSha256(launcherExePath);
    return actual === TRUSTED_HASHES.WIN_JOB_LAUNCHER_EXE;
  } catch {
    return false;
  }
}

/**
 * Verifies that the native launcher C# source matches its pinned SHA-256 hash.
 */
export function verifyLauncherSource(launcherCsPath: string): boolean {
  if (!fs.existsSync(launcherCsPath)) return false;
  try {
    const actual = computeFileSha256(launcherCsPath);
    return actual === TRUSTED_HASHES.WIN_JOB_LAUNCHER_CS;
  } catch {
    return false;
  }
}

/**
 * Verifies that the Gitleaks executable matches its pinned SHA-256 hash.
 */
export function verifyGitleaksBinary(gitleaksExePath: string): boolean {
  if (!fs.existsSync(gitleaksExePath)) return false;
  try {
    const actual = computeFileSha256(gitleaksExePath);
    return actual === TRUSTED_HASHES.GITLEAKS_EXE;
  } catch {
    return false;
  }
}

export type FileIntegrityStatus = 'valid' | 'missing' | 'hash_mismatch' | 'verification_error';

/**
 * Cryptographically verifies that a local file exists and matches its expected SHA-256 hash.
 * Directly reads the file to avoid existsSync/read TOCTOU races.
 * Classifies only ENOENT as 'missing'; all other I/O, permission, or hashing errors as 'verification_error'.
 */
export function checkFileIntegrity(filePath: string, expectedSha256: string): FileIntegrityStatus {
  let fileBuffer: Buffer;
  try {
    fileBuffer = fs.readFileSync(filePath);
  } catch (err: unknown) {
    if (err && typeof err === 'object' && 'code' in err && (err as { code: string }).code === 'ENOENT') {
      return 'missing';
    }
    return 'verification_error';
  }

  try {
    const actual = crypto.createHash('sha256').update(fileBuffer).digest('hex').toLowerCase();
    return actual === expectedSha256.toLowerCase() ? 'valid' : 'hash_mismatch';
  } catch {
    return 'verification_error';
  }
}

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value);
}

export interface TrustedAppContainerSupportingFile {
  readonly id: string;
  readonly stagedFileName: string;
  readonly expectedSha256: string;
  readonly required: boolean;
}

export interface TrustedAppContainerScannerPolicy {
  readonly scannerId: string;
  readonly displayName: string;
  readonly version: string;
  readonly expectedExeSha256: string;
  readonly supportingFiles: Readonly<Record<string, TrustedAppContainerSupportingFile>>;
  readonly allowedEnvKeys: readonly string[];
  readonly allowedReadOnlyDataMountNames: readonly string[];
  readonly allowUnpinnedSupportingFiles: boolean;
  readonly maxTimeoutMs: number;
  readonly maxMemoryLimitMb: number;
  readonly maxCpuPercentLimit: number;
  readonly maxProcesses: number;
  readonly maxReportBytes: number;
  readonly defaultProfilePrefix: string;
}

function freezePolicy(policy: TrustedAppContainerScannerPolicy): TrustedAppContainerScannerPolicy {
  const frozenSupporting: Record<string, TrustedAppContainerSupportingFile> = Object.create(null);
  for (const [k, v] of Object.entries(policy.supportingFiles)) {
    frozenSupporting[k] = Object.freeze({ ...v });
  }
  return Object.freeze({
    ...policy,
    supportingFiles: Object.freeze(frozenSupporting),
    allowedEnvKeys: Object.freeze([...policy.allowedEnvKeys]),
    allowedReadOnlyDataMountNames: Object.freeze([...policy.allowedReadOnlyDataMountNames]),
  });
}

/**
 * Production registry of pinned scanner binaries authorized for Windows regular AppContainer execution.
 * Only reviewed, hash-pinned entries belong here. Future scanners (e.g., OSV-Scanner, Trivy) must be
 * explicitly qualified and pinned in their respective implementation batches before being added.
 */
export const TRUSTED_APPCONTAINER_SCANNERS: Readonly<Record<string, TrustedAppContainerScannerPolicy>> = Object.freeze({
  gitleaks: freezePolicy({
    scannerId: 'gitleaks',
    displayName: 'Gitleaks Secrets Scanner',
    version: TRUSTED_HASHES.GITLEAKS_VERSION,
    expectedExeSha256: TRUSTED_HASHES.GITLEAKS_EXE,
    supportingFiles: {
      config: {
        id: 'config',
        stagedFileName: 'gitleaks.toml',
        expectedSha256: TRUSTED_HASHES.GITLEAKS_CONFIG_HASH,
        required: true,
      },
      ignore: {
        id: 'ignore',
        stagedFileName: '.gitleaksignore',
        expectedSha256: TRUSTED_HASHES.GITLEAKS_IGNORE_HASH,
        required: true,
      },
    },
    allowedEnvKeys: [],
    allowedReadOnlyDataMountNames: [],
    allowUnpinnedSupportingFiles: false,
    maxTimeoutMs: 300_000,
    maxMemoryLimitMb: 512,
    maxCpuPercentLimit: 50,
    maxProcesses: 4,
    maxReportBytes: 16 * 1024 * 1024,
    defaultProfilePrefix: 'SentinelAudit.Gitleaks.Run',
  }),
});

const testAppContainerScanners = new Map<string, TrustedAppContainerScannerPolicy>();

export function isVitestRuntime(): boolean {
  if (process.env.NODE_ENV === 'production') {
    return false;
  }
  if (process.env.VITEST !== 'true') {
    return false;
  }
  const worker = (globalThis as Record<string, unknown>).__vitest_worker__;
  return typeof worker === 'object' && worker !== null;
}

/**
 * Looks up a trusted AppContainer scanner policy by ID.
 * Production lookups check only TRUSTED_APPCONTAINER_SCANNERS.
 * Isolated test-only fixtures registered under VITEST runtime are kept separate and never modify the production registry.
 */
export function getTrustedAppContainerScanner(
  scannerId: string
): TrustedAppContainerScannerPolicy | undefined {
  if (typeof scannerId !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,31}$/.test(scannerId)) {
    return undefined;
  }
  if (Object.prototype.hasOwnProperty.call(TRUSTED_APPCONTAINER_SCANNERS, scannerId)) {
    return TRUSTED_APPCONTAINER_SCANNERS[scannerId];
  }
  if (isVitestRuntime() && scannerId.startsWith('test-')) {
    return testAppContainerScanners.get(scannerId);
  }
  return undefined;
}

/**
 * Registers a temporary test-only AppContainer fixture policy under Vitest runtime.
 * Refuses production runtimes, non-`test-` scanner IDs, production ID collisions, and malformed SHA-256 digests.
 */
export function __registerTestAppContainerScanner(policy: TrustedAppContainerScannerPolicy): void {
  if (!isVitestRuntime()) {
    throw new Error('SECURITY: Test AppContainer scanner registration is forbidden outside Vitest runtime.');
  }
  if (!policy || typeof policy.scannerId !== 'string' || !/^test-[a-z0-9._-]{1,27}$/.test(policy.scannerId)) {
    throw new Error('Invalid test scannerId: must match /^test-[a-z0-9._-]{1,27}$/.');
  }
  if (Object.prototype.hasOwnProperty.call(TRUSTED_APPCONTAINER_SCANNERS, policy.scannerId)) {
    throw new Error(`Cannot override production trusted scanner '${policy.scannerId}'.`);
  }
  if (!isValidSha256Hex(policy.expectedExeSha256)) {
    throw new Error('Test AppContainer scanner policy requires a valid 64-hex SHA-256 executable digest.');
  }
  for (const sf of Object.values(policy.supportingFiles || {})) {
    if (!isValidSha256Hex(sf.expectedSha256)) {
      throw new Error(`Test AppContainer supporting file '${sf.id}' requires a valid 64-hex SHA-256 digest.`);
    }
  }
  testAppContainerScanners.set(policy.scannerId, freezePolicy({
    ...policy,
    expectedExeSha256: policy.expectedExeSha256.toLowerCase(),
  }));
}

export function __unregisterTestAppContainerScanner(scannerId: string): void {
  if (!isVitestRuntime()) {
    return;
  }
  testAppContainerScanners.delete(scannerId);
}
