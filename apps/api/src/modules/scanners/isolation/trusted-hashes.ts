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
  WIN_JOB_LAUNCHER_CS: '8e81f72848043994633a48a1ab1bc4016cd7dc9fbc2b776c924d36ce3e0e2322',

  // 2. Compiled Native Windows Job Object Launcher Binary
  WIN_JOB_LAUNCHER_EXE: '5d0014169150e2f8852a6a3ba74ac921d2bd7eb632205ee560eba78c011f6aea',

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
