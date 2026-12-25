// source-archive.ts — Zero-dependency, browser-side secure ZIP archive, project folder, and file extractor.
// Uses native Web DecompressionStream('deflate-raw') — zero unreviewed npm libraries, zero code execution.
// Protects against: ZIP Slip, absolute/drive/reserved paths, symlinks, case-collisions, null/control chars,
// encrypted entries, nested archives, binaries, decompression bombs, and excessive compression ratios.

export const SOURCE_LIMITS = Object.freeze({
  maxZipBytes: 100 * 1024 * 1024,         // 100 MiB compressed ZIP archive target
  maxExtractedBytes: 250 * 1024 * 1024,   // 250 MiB total extracted target
  maxSingleFileBytes: 5 * 1024 * 1024,    // 5 MiB single file target
  maxFiles: 10_000,                       // 10,000 accepted files target
  maxCompressionRatio: 50,                // Bomb guard: reject entries > 50:1 uncompressed/compressed
  // Current hosted Vercel /api/assessments/run JSON envelope limit (2.5 MiB body => ~2 MiB raw text)
  apiInlineFileBytes: 256 * 1024,
  apiInlineTotalBytes: 2 * 1024 * 1024,
  apiInlineMaxFiles: 100,
});

export type ExtractionProgress = {
  processed: number;
  total: number;
  accepted: number;
  excluded: number;
};

export type UploadKind = 'files' | 'zip' | 'folder';

export type AcceptedSourceFile = {
  path: string;
  content: string;
  bytes: number;
};

export type SkippedSourceItem = {
  path: string;
  reason: string;
};

export type SourceIngestionSummary = {
  uploadKind: UploadKind;
  projectNameGuess: string;
  accepted: AcceptedSourceFile[];
  skipped: SkippedSourceItem[];
  sensitiveExcluded: Array<{ path: string; reason: string; category: 'sensitive_dir' | 'sensitive_file' }>;
  excludedDirs: string[];
  errors: string[];
  compressedBytes: number;
  extractedBytes: number;
  truncatedForApi: boolean;
};

const SENSITIVE_SKIP_DIR_RE = /(?:^|\/)(?:\.ssh|\.aws|\.azure|\.gnupg|\.kube|\.gcloud|credentials|private[-_]keys|keystore)(?:\/|$)/i;
const SENSITIVE_SKIP_FILE_RE = /(?:^|\/)(?:\.env(?:\.(?!example$|sample$|template$|dist$)[a-z0-9._-]+)?|credentials\.json|service[-_]?account[a-z0-9._-]*\.json|id_(?:rsa|ed25519|ecdsa|dsa)|[^/]+\.(?:pem|key|pfx|p12|jks|keystore|ppk|sqlite3?|db|dump|kdbx))$/i;

function recordSensitiveIfMatch(
  rawPath: string,
  out: Array<{ path: string; reason: string; category: 'sensitive_dir' | 'sensitive_file' }>
) {
  const norm = String(rawPath || '').replace(/\\/g, '/');
  if (SENSITIVE_SKIP_DIR_RE.test(norm)) {
    out.push({ path: norm, reason: 'Sensitive directory entry excluded before extraction', category: 'sensitive_dir' });
  } else if (SENSITIVE_SKIP_FILE_RE.test(norm)) {
    out.push({ path: norm, reason: 'Sensitive configuration, key, or database file excluded before extraction', category: 'sensitive_file' });
  }
}

const EXCLUDED_DIRS = new Set([
  'node_modules', '.git', 'venv', '.venv', '__pycache__', 'dist', 'build',
  'coverage', '.next', '.nuxt', '.cache', '.idea', '.vscode', '.pytest_cache',
  'target', 'vendor', 'obj', 'bin',
]);

const RESERVED_WIN_NAMES = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i;
const ARCHIVE_EXT_RE = /\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar)$/i;
const BINARY_EXT_RE = /\.(?:exe|dll|so|dylib|bin|wasm|pyc|pyo|class|jar|war|ear|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|webp|ico|svgz|mp4|webm|mp3|wav|woff2?|ttf|otf|eot|db|sqlite3?|dump|bak)$/i;
const ALLOWED_TEXT_EXT_RE = /\.(?:js|mjs|cjs|jsx|ts|tsx|py|rb|go|java|kt|cs|php|rs|c|h|cc|cpp|hpp|json|ya?ml|toml|ini|cfg|conf|env|properties|xml|html?|css|scss|sass|less|sql|sh|bash|zsh|ps1|bat|cmd|md|txt|dockerfile|tf|tfvars|hcl|gradle|mod|sum|lock|graphql|gql|proto|prisma|csv|editorconfig|gitignore|dockerignore|npmrc|eslintrc|prettierrc)$/i;
const ALLOWED_BASENAMES_RE = /^(?:Dockerfile(?:\.[a-z0-9._-]+)?|Makefile|Gemfile|Procfile|requirements(?:-[a-z0-9_-]+)?\.txt|Pipfile|pyproject\.toml|package(?:-lock)?\.json|composer\.json|pom\.xml|go\.(?:mod|sum)|Cargo\.(?:toml|lock)|\.env(?:\.[a-z0-9_-]+)?|\.npmrc|\.dockerignore|\.gitignore|\.gitlab-ci\.yml|docker-compose(?:\.[a-z0-9_-]+)?\.ya?ml)$/i;

export function normalizeAndValidatePath(rawPath: string): { ok: true; path: string } | { ok: false; reason: string; excludedDir?: string } {
  if (typeof rawPath !== 'string' || !rawPath.trim()) return { ok: false, reason: 'Empty path' };
  if (/[\x00-\x1f\x7f]/.test(rawPath)) return { ok: false, reason: 'Contains prohibited control or null character' };
  if (/^[a-zA-Z]:/.test(rawPath) || rawPath.startsWith('\\\\') || rawPath.startsWith('//')) {
    return { ok: false, reason: 'Absolute or drive path rejected' };
  }
  const slash = rawPath.replace(/\\/g, '/');
  if (slash.startsWith('/')) return { ok: false, reason: 'Absolute path rejected' };

  const parts = slash.split('/').filter((p) => p.length > 0 && p !== '.');
  if (!parts.length) return { ok: false, reason: 'Empty normalized path' };

  for (const seg of parts) {
    if (seg === '..') return { ok: false, reason: 'Path traversal (..) rejected' };
    if (RESERVED_WIN_NAMES.test(seg)) return { ok: false, reason: 'Windows reserved filename rejected' };
    if (EXCLUDED_DIRS.has(seg.toLowerCase())) {
      return { ok: false, reason: `Excluded directory (${seg})`, excludedDir: seg };
    }
  }
  const norm = parts.join('/');
  if (norm.length > 260) return { ok: false, reason: 'Path exceeds 260 characters' };
  return { ok: true, path: norm };
}

function isSupportedSourceName(path: string): { ok: true } | { ok: false; reason: string } {
  const base = path.split('/').pop() || path;
  if (ARCHIVE_EXT_RE.test(base)) return { ok: false, reason: 'Nested archive excluded' };
  if (BINARY_EXT_RE.test(base)) return { ok: false, reason: 'Binary or media file excluded' };
  if (ALLOWED_BASENAMES_RE.test(base) || ALLOWED_TEXT_EXT_RE.test(base)) return { ok: true };
  return { ok: false, reason: 'Unsupported file extension' };
}

function decodeUtf8Strict(bytes: Uint8Array): string | null {
  if (bytes.includes(0)) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

async function inflateRawBounded(compressed: Uint8Array, maxBytes: number): Promise<Uint8Array> {
  if (typeof DecompressionStream !== 'function') {
    throw new Error('Browser does not support DecompressionStream deflate-raw extraction.');
  }
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const writePromise = (async () => {
    const copy = new Uint8Array(compressed.byteLength);
    copy.set(compressed);
    await writer.write(copy);
    await writer.close();
  })();

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`Decompressed size exceeds limit (${maxBytes} bytes).`);
      }
      chunks.push(value);
    }
  } finally {
    await writePromise.catch(() => {});
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

export async function extractSecureZipArchive(
  file: File,
  opts?: { onProgress?: (p: ExtractionProgress) => void; isCancelled?: () => boolean }
): Promise<SourceIngestionSummary> {
  const errors: string[] = [];
  const accepted: AcceptedSourceFile[] = [];
  const skipped: SkippedSourceItem[] = [];
  const sensitiveExcluded: Array<{ path: string; reason: string; category: 'sensitive_dir' | 'sensitive_file' }> = [];
  const excludedDirs = new Set<string>();
  const seenLower = new Set<string>();
  const projectNameGuess = file.name.replace(/\.zip$/i, '').slice(0, 100) || 'ZIP Project';

  if (file.size > SOURCE_LIMITS.maxZipBytes) {
    return {
      uploadKind: 'zip',
      projectNameGuess,
      accepted,
      skipped,
      sensitiveExcluded: [],
      excludedDirs: [],
      errors: [`ZIP archive exceeds maximum allowed size (${Math.round(SOURCE_LIMITS.maxZipBytes / (1024 * 1024))} MiB).`],
      compressedBytes: file.size,
      extractedBytes: 0,
      truncatedForApi: false,
    };
  }

  const buf = new Uint8Array(await file.arrayBuffer());
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  // Locate End of Central Directory (EOCD) signature 0x06054b50
  let eocdOffset = -1;
  const searchStart = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= searchStart; i--) {
    if (dv.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    return {
      uploadKind: 'zip',
      projectNameGuess,
      accepted,
      skipped,
      sensitiveExcluded: [],
      excludedDirs: [],
      errors: ['Invalid or corrupted ZIP archive (missing End of Central Directory record).'],
      compressedBytes: file.size,
      extractedBytes: 0,
      truncatedForApi: false,
    };
  }

  const totalEntries = dv.getUint16(eocdOffset + 10, true);
  const cdOffset = dv.getUint32(eocdOffset + 16, true);
  if (cdOffset >= buf.length) {
    errors.push('Corrupted ZIP archive (invalid central directory offset).');
    return { uploadKind: 'zip', projectNameGuess, accepted, skipped, sensitiveExcluded, excludedDirs: [], errors, compressedBytes: file.size, extractedBytes: 0, truncatedForApi: false };
  }

  let ptr = cdOffset;
  let extractedBytes = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (opts?.isCancelled?.()) {
      errors.push('Extraction cancelled by user.');
      break;
    }
    if (opts?.onProgress && (i === 0 || i % 25 === 0 || i === totalEntries - 1)) {
      opts.onProgress({ processed: i + 1, total: totalEntries, accepted: accepted.length, excluded: skipped.length });
    }
    if (ptr + 46 > buf.length || dv.getUint32(ptr, true) !== 0x02014b50) {
      errors.push('Corrupted ZIP central directory entry.');
      break;
    }
    const gpbf = dv.getUint16(ptr + 8, true);
    const method = dv.getUint16(ptr + 10, true);
    const compSize = dv.getUint32(ptr + 20, true);
    const uncompSize = dv.getUint32(ptr + 24, true);
    const nameLen = dv.getUint16(ptr + 28, true);
    const extraLen = dv.getUint16(ptr + 30, true);
    const commentLen = dv.getUint16(ptr + 32, true);
    const externalAttr = dv.getUint32(ptr + 38, true);
    const localOffset = dv.getUint32(ptr + 42, true);

    const nameBytes = buf.subarray(ptr + 46, ptr + 46 + nameLen);
    ptr += 46 + nameLen + extraLen + commentLen;

    const rawName = new TextDecoder('utf-8', { fatal: false }).decode(nameBytes);
    // Skip directory entries
    if (rawName.endsWith('/')) continue;

    // Reject symlinks (UNIX S_IFLNK = 0o120000)
    const unixMode = externalAttr >>> 16;
    if ((unixMode & 0o170000) === 0o120000) {
      skipped.push({ path: rawName, reason: 'Symbolic link rejected' });
      continue;
    }
    // Reject encrypted entries (GPBF bit 0)
    if ((gpbf & 0x01) !== 0) {
      skipped.push({ path: rawName, reason: 'Encrypted archive entry rejected' });
      continue;
    }
    const vp = normalizeAndValidatePath(rawName);
    if (!vp.ok) {
      if (vp.excludedDir) excludedDirs.add(vp.excludedDir);
      else skipped.push({ path: rawName, reason: vp.reason });
      continue;
    }
    const lowerKey = vp.path.toLowerCase();
    if (seenLower.has(lowerKey)) {
      skipped.push({ path: vp.path, reason: 'Duplicate or case-colliding path rejected' });
      continue;
    }
    const sup = isSupportedSourceName(vp.path);
    if (!sup.ok) {
      recordSensitiveIfMatch(vp.path, sensitiveExcluded);
      skipped.push({ path: vp.path, reason: sup.reason });
      continue;
    }
    if (accepted.length >= SOURCE_LIMITS.maxFiles) {
      skipped.push({ path: vp.path, reason: `Maximum accepted file count (${SOURCE_LIMITS.maxFiles}) reached` });
      continue;
    }
    if (uncompSize > SOURCE_LIMITS.maxSingleFileBytes) {
      skipped.push({ path: vp.path, reason: `Exceeds ${Math.round(SOURCE_LIMITS.maxSingleFileBytes / (1024 * 1024))} MiB single-file limit` });
      continue;
    }
    if (compSize > 0 && uncompSize / compSize > SOURCE_LIMITS.maxCompressionRatio) {
      skipped.push({ path: vp.path, reason: 'Excessive compression ratio (bomb protection)' });
      continue;
    }
    if (localOffset + 30 > buf.length || dv.getUint32(localOffset, true) !== 0x04034b50) {
      skipped.push({ path: vp.path, reason: 'Invalid local file header' });
      continue;
    }
    const lNameLen = dv.getUint16(localOffset + 26, true);
    const lExtraLen = dv.getUint16(localOffset + 28, true);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > buf.length) {
      skipped.push({ path: vp.path, reason: 'Truncated archive entry' });
      continue;
    }
    const compData = buf.subarray(dataStart, dataStart + compSize);
    const remainingBudget = Math.min(SOURCE_LIMITS.maxSingleFileBytes, SOURCE_LIMITS.maxExtractedBytes - extractedBytes);
    if (remainingBudget <= 0) {
      skipped.push({ path: vp.path, reason: `Extracted size limit (${Math.round(SOURCE_LIMITS.maxExtractedBytes / (1024 * 1024))} MiB) reached` });
      continue;
    }

    let rawData: Uint8Array;
    try {
      if (method === 0) {
        if (compData.byteLength > remainingBudget) throw new Error('Exceeds extraction limit.');
        rawData = compData;
      } else if (method === 8) {
        rawData = await inflateRawBounded(compData, remainingBudget);
      } else {
        skipped.push({ path: vp.path, reason: `Unsupported ZIP compression method (${method})` });
        continue;
      }
    } catch {
      skipped.push({ path: vp.path, reason: 'Decompression failed or exceeded bomb guard' });
      continue;
    }

    if (compSize > 0 && rawData.byteLength / compSize > SOURCE_LIMITS.maxCompressionRatio) {
      skipped.push({ path: vp.path, reason: 'Actual decompressed ratio exceeded bomb guard' });
      continue;
    }
    const text = decodeUtf8Strict(rawData);
    if (text === null) {
      skipped.push({ path: vp.path, reason: 'Binary or non-UTF-8 content rejected' });
      continue;
    }
    seenLower.add(lowerKey);
    extractedBytes += rawData.byteLength;
    accepted.push({ path: vp.path, content: text, bytes: rawData.byteLength });
  }

  const inlineTruncated =
    accepted.length > SOURCE_LIMITS.apiInlineMaxFiles ||
    extractedBytes > SOURCE_LIMITS.apiInlineTotalBytes ||
    accepted.some((f) => f.bytes > SOURCE_LIMITS.apiInlineFileBytes);

  return {
    uploadKind: 'zip',
    projectNameGuess,
    accepted,
    skipped,
    sensitiveExcluded,
    excludedDirs: Array.from(excludedDirs).sort(),
    errors,
    compressedBytes: file.size,
    extractedBytes,
    truncatedForApi: inlineTruncated,
  };
}

export async function ingestBrowserFiles(fileList: File[], uploadKind: UploadKind): Promise<SourceIngestionSummary> {
  const accepted: AcceptedSourceFile[] = [];
  const skipped: SkippedSourceItem[] = [];
  const sensitiveExcluded: Array<{ path: string; reason: string; category: 'sensitive_dir' | 'sensitive_file' }> = [];
  const excludedDirs = new Set<string>();
  const errors: string[] = [];
  const seenLower = new Set<string>();
  let extractedBytes = 0;

  let projectNameGuess = 'Source Project';
  const firstRel = ((fileList[0] as File & { webkitRelativePath?: string })?.webkitRelativePath || '').replace(/\\/g, '/');
  if (uploadKind === 'folder' && firstRel.includes('/')) {
    projectNameGuess = firstRel.split('/')[0].slice(0, 100) || projectNameGuess;
  }

  for (const file of fileList) {
    const rawRel = ((file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name).replace(/\\/g, '/');
    const vp = normalizeAndValidatePath(rawRel);
    if (!vp.ok) {
      if (vp.excludedDir) excludedDirs.add(vp.excludedDir);
      else skipped.push({ path: rawRel, reason: vp.reason });
      continue;
    }
    const lowerKey = vp.path.toLowerCase();
    if (seenLower.has(lowerKey)) {
      skipped.push({ path: vp.path, reason: 'Duplicate or case-colliding path rejected' });
      continue;
    }
    const sup = isSupportedSourceName(vp.path);
    if (!sup.ok) {
      recordSensitiveIfMatch(vp.path, sensitiveExcluded);
      skipped.push({ path: vp.path, reason: sup.reason });
      continue;
    }
    if (accepted.length >= SOURCE_LIMITS.maxFiles) {
      skipped.push({ path: vp.path, reason: `Maximum accepted file count (${SOURCE_LIMITS.maxFiles}) reached` });
      continue;
    }
    if (file.size > SOURCE_LIMITS.maxSingleFileBytes) {
      skipped.push({ path: vp.path, reason: `Exceeds ${Math.round(SOURCE_LIMITS.maxSingleFileBytes / (1024 * 1024))} MiB single-file limit` });
      continue;
    }
    if (extractedBytes + file.size > SOURCE_LIMITS.maxExtractedBytes) {
      skipped.push({ path: vp.path, reason: `Total extracted size limit (${Math.round(SOURCE_LIMITS.maxExtractedBytes / (1024 * 1024))} MiB) reached` });
      continue;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const text = decodeUtf8Strict(bytes);
      if (text === null) {
        skipped.push({ path: vp.path, reason: 'Binary or non-UTF-8 content rejected' });
        continue;
      }
      seenLower.add(lowerKey);
      extractedBytes += bytes.byteLength;
      accepted.push({ path: vp.path, content: text, bytes: bytes.byteLength });
    } catch {
      skipped.push({ path: vp.path, reason: 'Unreadable file' });
    }
  }

  const inlineTruncated =
    accepted.length > SOURCE_LIMITS.apiInlineMaxFiles ||
    extractedBytes > SOURCE_LIMITS.apiInlineTotalBytes ||
    accepted.some((f) => f.bytes > SOURCE_LIMITS.apiInlineFileBytes);

  return {
    uploadKind,
    projectNameGuess,
    accepted,
    skipped,
    sensitiveExcluded,
    excludedDirs: Array.from(excludedDirs).sort(),
    errors,
    compressedBytes: 0,
    extractedBytes,
    truncatedForApi: inlineTruncated,
  };
}
