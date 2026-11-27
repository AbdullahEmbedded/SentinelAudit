// ============================================================
// SentinelAudit — Secure Archive Path Validator (ZIP Slip Protection)
// ============================================================

import path from 'node:path';

export interface PathValidationResult {
  valid: boolean;
  resolvedPath?: string;
  error?: string;
}

export class ArchivePathValidator {
  private seenPaths = new Set<string>();
  private workspaceRoot: string;
  private maxPathLength: number;

  constructor(workspaceRoot: string, maxPathLength = 240) {
    this.workspaceRoot = path.resolve(workspaceRoot);
    this.maxPathLength = maxPathLength;
  }

  /**
   * Validates an entry name against Zip Slip, absolute paths, UNC paths,
   * null bytes, collisions, and path length.
   * Supports standard valid archives created across Windows and POSIX archivers.
   */
  public validate(entryName: string): PathValidationResult {
    // 1. Null byte check
    if (entryName.includes('\0')) {
      return { valid: false, error: 'Path contains prohibited null byte.' };
    }

    // 2. Maximum path length check
    if (entryName.length > this.maxPathLength) {
      return {
        valid: false,
        error: `Path length (${entryName.length}) exceeds maximum allowed (${this.maxPathLength}).`,
      };
    }

    // 3. UNC path check (\\ or //)
    if (/^[\\/]{2}/.test(entryName)) {
      return { valid: false, error: 'Prohibited UNC path format.' };
    }

    // 4. Windows drive path check (e.g., C:, D:)
    if (/^[a-zA-Z]:/.test(entryName)) {
      return { valid: false, error: 'Prohibited absolute drive path format.' };
    }

    // 5. Absolute path check (starts with / or \)
    if (entryName.startsWith('/') || entryName.startsWith('\\')) {
      return { valid: false, error: 'Prohibited absolute path format.' };
    }

    // 6. Directory traversal token check (../ or ..\)
    if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(entryName)) {
      return { valid: false, error: 'Prohibited directory traversal sequence (../).' };
    }

    // 7. Uniform path conversion:
    // Convert backslashes to forward slashes for uniform relative path analysis across OS platforms
    const uniformRelative = entryName.replace(/\\/g, '/');
    const normalizedRelative = path.normalize(uniformRelative).replace(/^(\.\.[/\\])+/, '');

    // Check again after normalization for traversal
    if (normalizedRelative.startsWith('..') || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(normalizedRelative)) {
      return { valid: false, error: 'Prohibited directory traversal detected after normalization.' };
    }

    // 8. Strict boundary containment check
    const resolved = path.resolve(this.workspaceRoot, normalizedRelative);
    const expectedPrefix = this.workspaceRoot.endsWith(path.sep)
      ? this.workspaceRoot
      : this.workspaceRoot + path.sep;

    if (!resolved.startsWith(expectedPrefix) && resolved !== this.workspaceRoot) {
      return { valid: false, error: 'Resolved path escapes workspace boundary.' };
    }

    // 9. Case-insensitive collision & duplicate entry check
    // On Windows and case-insensitive systems, collision can overwrite files unpredictably.
    const lowercaseKey = resolved.toLowerCase();
    if (this.seenPaths.has(lowercaseKey)) {
      return {
        valid: false,
        error: `Duplicate or case-insensitive path collision detected: ${entryName}`,
      };
    }
    this.seenPaths.add(lowercaseKey);

    return {
      valid: true,
      resolvedPath: resolved,
    };
  }
}
