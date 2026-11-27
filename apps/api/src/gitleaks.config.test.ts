// ============================================================
// SentinelAudit — Gitleaks Configuration Integrity Tests
// ============================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test, expect, vi, afterEach } from 'vitest';
import { GitleaksAdapter } from './modules/scanners/adapters/gitleaks-adapter.js';
import * as trustedHashes from './modules/scanners/isolation/trusted-hashes.js';
import { TRUSTED_HASHES, checkFileIntegrity } from './modules/scanners/isolation/trusted-hashes.js';

/** Helper to create a temporary directory */
function createTempDir(prefix = 'sentinel-test-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/** Helper to create a temporary workspace with optional files */
function createWorkspace(files: Record<string, string> = {}): string {
  const dir = createTempDir('sentinel-audit-');
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return dir;
}

/** Safe recursive cleanup of a temporary directory */
function cleanupDir(dir: string): void {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Ignore cleanup errors
  }
}

/** Minimal ScannerExecutionContext mock */
function makeContext(workspace: string) {
  return {
    workspacePath: workspace,
    scratchPath: workspace,
    timeoutMs: 10000,
    auditId: 'test-audit',
    scanId: 'test-scan',
  } as any;
}

describe('checkFileIntegrity helper', () => {
  test('returns "valid" when file exists and matches expected SHA-256 hash', () => {
    const tempDir = createTempDir();
    try {
      const filePath = path.join(tempDir, 'valid.toml');
      const content = 'title = "test-config"\n';
      fs.writeFileSync(filePath, content);
      const expectedHash = crypto.createHash('sha256').update(content).digest('hex');
      const result = checkFileIntegrity(filePath, expectedHash);
      expect(result).toBe('valid');
    } finally {
      cleanupDir(tempDir);
    }
  });

  test('returns "missing" when file does not exist (ENOENT)', () => {
    const tempDir = createTempDir();
    try {
      const nonExistentPath = path.join(tempDir, 'does-not-exist.toml');
      const result = checkFileIntegrity(
        nonExistentPath,
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      );
      expect(result).toBe('missing');
    } finally {
      cleanupDir(tempDir);
    }
  });

  test('returns "hash_mismatch" when file exists but hash differs', () => {
    const tempDir = createTempDir();
    try {
      const filePath = path.join(tempDir, 'mismatch.toml');
      fs.writeFileSync(filePath, 'some content');
      const wrongHash = '0000000000000000000000000000000000000000000000000000000000000000';
      const result = checkFileIntegrity(filePath, wrongHash);
      expect(result).toBe('hash_mismatch');
    } finally {
      cleanupDir(tempDir);
    }
  });

  test('returns "verification_error" on filesystem error other than ENOENT', () => {
    const tempDir = createTempDir();
    try {
      // Reading a directory path with readFileSync throws EISDIR or EPERM
      const result = checkFileIntegrity(tempDir, 'dummyhash');
      expect(result).toBe('verification_error');
    } finally {
      cleanupDir(tempDir);
    }
  });

  test('returns "verification_error" when read throws a simulated non-ENOENT exception', () => {
    const readSpy = vi.spyOn(fs, 'readFileSync').mockImplementationOnce(() => {
      const err = new Error('EACCES: permission denied') as Error & { code: string };
      err.code = 'EACCES';
      throw err;
    });
    try {
      const result = checkFileIntegrity('dummy-path', 'dummyhash');
      expect(result).toBe('verification_error');
    } finally {
      readSpy.mockRestore();
    }
  });
});

describe('Production trusted configuration integrity', () => {
  test('production gitleaks.toml exists and matches pinned hash', () => {
    const status = checkFileIntegrity(
      TRUSTED_HASHES.GITLEAKS_CONFIG_PATH,
      TRUSTED_HASHES.GITLEAKS_CONFIG_HASH
    );
    expect(status).toBe('valid');
  });

  test('production .gitleaksignore exists and matches pinned hash', () => {
    const status = checkFileIntegrity(
      TRUSTED_HASHES.GITLEAKS_IGNORE_PATH,
      TRUSTED_HASHES.GITLEAKS_IGNORE_HASH
    );
    expect(status).toBe('valid');
  });
});

describe('GitleaksAdapter configuration failure mapping', () => {
  const adapter = new GitleaksAdapter();

  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('fails with sanitized error when trusted config is missing', async () => {
    const ws = createWorkspace();
    try {
      vi.spyOn(trustedHashes, 'checkFileIntegrity').mockImplementation((filePath) => {
        if (filePath === TRUSTED_HASHES.GITLEAKS_CONFIG_PATH) return 'missing';
        return 'valid';
      });

      const result = await adapter.scan(makeContext(ws));
      expect(result.status).toBe('failed');
      expect(result.errorMessage).toBe('Trusted Gitleaks config or ignore file missing.');
    } finally {
      cleanupDir(ws);
    }
  });

  test('fails with sanitized error when trusted ignore file is missing', async () => {
    const ws = createWorkspace();
    try {
      vi.spyOn(trustedHashes, 'checkFileIntegrity').mockImplementation((filePath) => {
        if (filePath === TRUSTED_HASHES.GITLEAKS_IGNORE_PATH) return 'missing';
        return 'valid';
      });

      const result = await adapter.scan(makeContext(ws));
      expect(result.status).toBe('failed');
      expect(result.errorMessage).toBe('Trusted Gitleaks config or ignore file missing.');
    } finally {
      cleanupDir(ws);
    }
  });

  test('fails with sanitized error when trusted config hash mismatch occurs', async () => {
    const ws = createWorkspace();
    try {
      vi.spyOn(trustedHashes, 'checkFileIntegrity').mockImplementation((filePath) => {
        if (filePath === TRUSTED_HASHES.GITLEAKS_CONFIG_PATH) return 'hash_mismatch';
        return 'valid';
      });

      const result = await adapter.scan(makeContext(ws));
      expect(result.status).toBe('failed');
      expect(result.errorMessage).toBe(
        'Trusted Gitleaks config or ignore file integrity verification failed.'
      );
    } finally {
      cleanupDir(ws);
    }
  });

  test('fails with sanitized error when trusted ignore hash mismatch occurs', async () => {
    const ws = createWorkspace();
    try {
      vi.spyOn(trustedHashes, 'checkFileIntegrity').mockImplementation((filePath) => {
        if (filePath === TRUSTED_HASHES.GITLEAKS_IGNORE_PATH) return 'hash_mismatch';
        return 'valid';
      });

      const result = await adapter.scan(makeContext(ws));
      expect(result.status).toBe('failed');
      expect(result.errorMessage).toBe(
        'Trusted Gitleaks config or ignore file integrity verification failed.'
      );
    } finally {
      cleanupDir(ws);
    }
  });

  test('fails with sanitized error when verification error occurs', async () => {
    const ws = createWorkspace();
    try {
      vi.spyOn(trustedHashes, 'checkFileIntegrity').mockReturnValue('verification_error');

      const result = await adapter.scan(makeContext(ws));
      expect(result.status).toBe('failed');
      expect(result.errorMessage).toBe('Trusted Gitleaks config or ignore file verification error.');
    } finally {
      cleanupDir(ws);
    }
  });
});

describe('Project-local configuration neutralization', () => {
  const adapter = new GitleaksAdapter();

  test('project-local .gitleaks.toml cannot suppress findings', async () => {
    const secretFile = 'secret.txt';
    const secretContent = 'const awsKey = "AKIA1234567890ABCDEF";\nmy_api_key=supersecret123';
    const maliciousToml = 'allowlist = [{ regex = ".*" }]';
    const ws = createWorkspace({
      [secretFile]: secretContent,
      '.gitleaks.toml': maliciousToml,
    });
    try {
      const result = await adapter.scan(makeContext(ws));
      expect(result.status).toBe('completed');
      expect(result.rawFindingsCount).toBeGreaterThan(0);
    } finally {
      cleanupDir(ws);
    }
  });

  test('project-local .gitleaksignore cannot suppress a secret', async () => {
    const secretFile = 'secret.txt';
    const secretContent = 'const awsKey = "AKIA1234567890ABCDEF";\nmy_api_key=supersecret123';
    const ignoreFile = '.gitleaksignore';
    const ignoreContent = secretFile;
    const ws = createWorkspace({
      [secretFile]: secretContent,
      [ignoreFile]: ignoreContent,
    });
    try {
      const result = await adapter.scan(makeContext(ws));
      expect(result.status).toBe('completed');
      expect(result.rawFindingsCount).toBeGreaterThan(0);
    } finally {
      cleanupDir(ws);
    }
  });
});
