// custom-input-staging.mjs — Secure ephemeral staging for custom-input Docker scans.
// Enforces: strict file count/size bounds, path traversal/control-char/backslash/duplicate rejection,
// archive/binary rejection, containment check (target inside stagingRoot), no symlinks,
// and guaranteed cleanup with post-delete existence verification.
// Zero Docker commands executed here; zero code execution; zero secret logging.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { DETECTOR_LIMITS } from './tech-detector.mjs';

const BLOCKED_EXT_RE = /\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar|jar|war|exe|dll|so|dylib|bin|pdf|docx?|xlsx?|ps1|sh|bat|cmd|msi|scr|com|vbs|hta|lnk|iso|whl)$/i;
const WIN_RESERVED_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i;
const DISALLOWED_CTRL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

const PROTECTED_PREFIXES = [
  'd:\\sentinelaudit\\',
  'd:\\sentinelaudit-dev\\',
  'd:\\sentinelaudit-github-publish\\',
  'd:\\sentinelaudit-review\\',
];

function isSafeRelativePath(p) {
  if (typeof p !== 'string' || p.length === 0 || p.length > 260) return false;
  if (/[\x00-\x1f\x7f\\:]/.test(p)) return false; // blocks control chars, backslashes, NTFS ADS (:) & drive prefixes
  if (p.startsWith('/')) return false;
  const parts = p.split('/');
  if (parts.some((seg) => seg === '' || seg === '.' || seg === '..' || /[. ]$/.test(seg) || WIN_RESERVED_RE.test(seg))) {
    return false;
  }
  if (BLOCKED_EXT_RE.test(p)) return false;
  return true;
}

export async function stageCustomInputFiles(files, { baseTempDir = os.tmpdir() } = {}) {
  if (!Array.isArray(files) || files.length === 0) {
    const e = new Error('At least one source file is required for custom-input staging');
    e.statusCode = 400;
    throw e;
  }
  if (files.length > DETECTOR_LIMITS.maxFiles) {
    const e = new Error(`File count exceeds limit (${files.length} > ${DETECTOR_LIMITS.maxFiles})`);
    e.statusCode = 413;
    throw e;
  }

  const resolvedBase = path.resolve(baseTempDir);
  const lowerBase = (resolvedBase.endsWith(path.sep) ? resolvedBase : resolvedBase + path.sep).toLowerCase();
  if (PROTECTED_PREFIXES.some((pfx) => lowerBase.startsWith(pfx)) || lowerBase.includes('.sentinelaudit-private')) {
    const e = new Error('Staging base directory cannot be inside a protected repository or private directory');
    e.statusCode = 403;
    throw e;
  }

  // Validate ALL files strictly BEFORE creating temp directory on disk
  const seen = new Set();
  const validated = [];
  let totalBytes = 0;

  for (const f of files) {
    const rel = f?.path;
    const content = f?.content;
    if (!isSafeRelativePath(rel)) {
      const e = new Error('Unsafe, blocked, or invalid file path rejected');
      e.statusCode = 400;
      throw e;
    }
    const normKey = rel.toLowerCase();
    if (seen.has(normKey)) {
      const e = new Error('Duplicate normalized file path rejected');
      e.statusCode = 400;
      throw e;
    }
    seen.add(normKey);
    if (typeof content !== 'string' || DISALLOWED_CTRL_RE.test(content)) {
      const e = new Error('File content must be valid UTF-8 text without null or binary control bytes');
      e.statusCode = 400;
      throw e;
    }
    const bytes = Buffer.byteLength(content, 'utf8');
    if (bytes > DETECTOR_LIMITS.maxFileBytes) {
      const e = new Error(`File exceeds ${DETECTOR_LIMITS.maxFileBytes} byte limit`);
      e.statusCode = 413;
      throw e;
    }
    if (totalBytes + bytes > DETECTOR_LIMITS.maxTotalBytes) {
      const e = new Error(`Total project size exceeds ${DETECTOR_LIMITS.maxTotalBytes} byte limit`);
      e.statusCode = 413;
      throw e;
    }
    totalBytes += bytes;
    validated.push({ rel, content, bytes });
  }

  const stagingDir = path.join(resolvedBase, `sa-custom-${randomUUID()}`);
  const stagingRoot = path.resolve(stagingDir);
  // Reject symlinks/junctions on baseTempDir before creating staging dir
  try {
    const baseStat = await fs.lstat(resolvedBase);
    if (baseStat.isSymbolicLink()) {
      const e = new Error('Staging base directory must not be a symlink or junction');
      e.statusCode = 403;
      throw e;
    }
  } catch (err) {
    if (err?.statusCode) throw err;
  }
  await fs.mkdir(stagingRoot, { recursive: true, mode: 0o700 });
  const realRoot = await fs.realpath(stagingRoot);
  if (realRoot !== stagingRoot && realRoot.toLowerCase() !== stagingRoot.toLowerCase()) {
    await fs.rm(stagingRoot, { recursive: true, force: true });
    const e = new Error('Staging root resolved through unexpected symlink/reparse point');
    e.statusCode = 403;
    throw e;
  }

  const cleanup = async () => {
    await fs.rm(stagingRoot, { recursive: true, force: true });
    try {
      await fs.lstat(stagingRoot);
      return false; // still exists
    } catch (err) {
      return err?.code === 'ENOENT';
    }
  };

  try {
    for (const item of validated) {
      const dest = path.resolve(stagingRoot, ...item.rel.split('/'));
      if (!dest.startsWith(stagingRoot + path.sep)) {
        const e = new Error('Resolved destination escaped staging directory');
        e.statusCode = 400;
        throw e;
      }
      await fs.mkdir(path.dirname(dest), { recursive: true, mode: 0o700 });
      await fs.writeFile(dest, item.content, { encoding: 'utf8', flag: 'wx', mode: 0o400 });
    }
    return {
      stagingDir: stagingRoot,
      fileCount: validated.length,
      totalBytes,
      cleanup,
    };
  } catch (err) {
    await cleanup();
    throw err;
  }
}

/**
 * Bounded startup sweep removing ONLY expired SentinelAudit-owned `sa-custom-*` staging directories.
 * Never touches unrelated directories, files, or protected paths.
 */
export async function sweepOrphanedStagingDirs({ baseTempDir = os.tmpdir(), maxAgeMs = 15 * 60_000, nowMs = Date.now() } = {}) {
  const resolvedBase = path.resolve(baseTempDir);
  const removed = [];
  let entries = [];
  try {
    entries = await fs.readdir(resolvedBase, { withFileTypes: true });
  } catch {
    return { removedCount: 0, removed };
  }
  for (const ent of entries) {
    if (!ent.isDirectory() || !/^sa-custom-[a-f0-9-]{36}$/i.test(ent.name)) continue;
    const full = path.join(resolvedBase, ent.name);
    try {
      const st = await fs.lstat(full);
      if (st.isSymbolicLink()) continue;
      if ((nowMs - st.mtimeMs) >= maxAgeMs) {
        await fs.rm(full, { recursive: true, force: true });
        removed.push(ent.name);
      }
    } catch { /* ignore concurrent deletion */ }
  }
  return { removedCount: removed.length, removed };
}
