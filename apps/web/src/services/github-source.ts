// github-source.ts — Browser-side, direct public GitHub repository snapshot fetcher.
// Strictly validates https://github.com/<owner>/<repo> URLs (zero arbitrary URL fetching, zero SSRF).
// Retrieves files directly into the browser for mandatory LOCAL privacy inspection BEFORE
// any eligible file can enter SentinelAudit's cloud backend. Never asks for GitHub passwords or PATs.
import { normalizeAndValidatePath } from './source-archive.ts';

export type GitHubRepoRef = {
  owner: string;
  repo: string;
  canonicalUrl: string;
  branch?: string;
};

export type GitHubSnapshotResult = {
  owner: string;
  repo: string;
  canonicalUrl: string;
  branch: string;
  commitSha: string;
  retrievedAt: string;
  files: Array<{ path: string; content: string; bytes: number }>;
  skippedCount: number;
  warnings: string[];
};

const OWNER_REPO_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
const MAX_TREE_FILES = 150;
const MAX_SINGLE_BLOB_BYTES = 256 * 1024;
const MAX_TOTAL_FETCH_BYTES = 4 * 1024 * 1024;

export function parseGitHubRepoUrl(rawUrl: string): GitHubRepoRef {
  let u: URL;
  try {
    u = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Enter a valid GitHub repository URL (e.g. https://github.com/owner/repo).');
  }
  if (u.protocol !== 'https:' || u.hostname.toLowerCase() !== 'github.com') {
    throw new Error('Only https://github.com/<owner>/<repository> URLs are permitted.');
  }
  if (u.username || u.password) {
    throw new Error('Embedded credentials in GitHub URLs are prohibited.');
  }
  const parts = u.pathname.replace(/\/+$/, '').split('/').filter(Boolean);
  if (parts.length < 2) {
    throw new Error('GitHub URL must include both owner and repository name.');
  }
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, '');
  if (!OWNER_REPO_RE.test(owner) || !OWNER_REPO_RE.test(repo)) {
    throw new Error('Invalid GitHub owner or repository name.');
  }
  return {
    owner,
    repo,
    canonicalUrl: `https://github.com/${owner}/${repo}`,
  };
}

export async function fetchPublicGitHubSnapshot(
  rawUrl: string,
  opts: { branch?: string; onProgress?: (msg: string) => void; isCancelled?: () => boolean } = {}
): Promise<GitHubSnapshotResult> {
  const ref = parseGitHubRepoUrl(rawUrl);
  const warnings: string[] = [];
  opts.onProgress?.(`Resolving ${ref.owner}/${ref.repo}…`);

  const repoRes = await fetch(`https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}`, {
    headers: { Accept: 'application/vnd.github+json' },
  });
  if (repoRes.status === 404) {
    throw new Error('Repository not found or is private. Private repositories require read-only GitHub App authorization (do not paste passwords or personal tokens).');
  }
  if (!repoRes.ok) {
    throw new Error(`GitHub API returned HTTP ${repoRes.status} (rate limit or temporary error).`);
  }
  const repoMeta = (await repoRes.json()) as { default_branch?: string; private?: boolean };
  if (repoMeta.private) {
    throw new Error('Private GitHub repositories require authorized GitHub App installation.');
  }

  const branch = (opts.branch?.trim() || repoMeta.default_branch || 'main').slice(0, 120);
  const branchRes = await fetch(`https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/branches/${encodeURIComponent(branch)}`, {
    headers: { Accept: 'application/vnd.github+json' },
  });
  if (!branchRes.ok) {
    throw new Error(`Could not resolve branch "${branch}" (HTTP ${branchRes.status}).`);
  }
  const branchMeta = (await branchRes.json()) as { commit?: { sha?: string } };
  const commitSha = String(branchMeta?.commit?.sha || '');
  if (!/^[a-f0-9]{40}$/i.test(commitSha)) {
    throw new Error('Could not resolve a valid commit SHA for this branch.');
  }

  const treeRes = await fetch(`https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/git/trees/${commitSha}?recursive=1`, {
    headers: { Accept: 'application/vnd.github+json' },
  });
  if (!treeRes.ok) {
    throw new Error(`Could not fetch repository file tree (HTTP ${treeRes.status}).`);
  }
  const treeData = (await treeRes.json()) as { tree?: Array<{ path: string; type: string; size?: number }>; truncated?: boolean };
  if (treeData.truncated) {
    warnings.push('GitHub file tree response was truncated due to repository size.');
  }

  const blobs = (treeData.tree || []).filter((e) => e.type === 'blob');
  const files: Array<{ path: string; content: string; bytes: number }> = [];
  let skippedCount = 0;
  let totalBytes = 0;

  for (let i = 0; i < blobs.length; i++) {
    if (opts.isCancelled?.()) {
      warnings.push('GitHub snapshot retrieval cancelled by user.');
      break;
    }
    const entry = blobs[i];
    const vp = normalizeAndValidatePath(entry.path);
    if (!vp.ok) {
      skippedCount += 1;
      continue;
    }
    if ((entry.size || 0) > MAX_SINGLE_BLOB_BYTES) {
      skippedCount += 1;
      continue;
    }
    if (files.length >= MAX_TREE_FILES || totalBytes + (entry.size || 0) > MAX_TOTAL_FETCH_BYTES) {
      skippedCount += 1;
      if (files.length >= MAX_TREE_FILES) {
        warnings.push(`Browser-side public GitHub snapshot capped at ${MAX_TREE_FILES} files / 4 MiB to respect unauthenticated API limits.`);
        break;
      }
      continue;
    }
    if (opts.onProgress && (i === 0 || i % 10 === 0)) {
      opts.onProgress(`Fetching ${files.length + 1}/${Math.min(blobs.length, MAX_TREE_FILES)} files directly into browser…`);
    }
    const rawRes = await fetch(`https://raw.githubusercontent.com/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/${commitSha}/${vp.path.split('/').map(encodeURIComponent).join('/')}`);
    if (!rawRes.ok) {
      skippedCount += 1;
      continue;
    }
    const bytes = new Uint8Array(await rawRes.arrayBuffer());
    if (bytes.byteLength > MAX_SINGLE_BLOB_BYTES || bytes.includes(0)) {
      skippedCount += 1;
      continue;
    }
    let text: string;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      skippedCount += 1;
      continue;
    }
    totalBytes += bytes.byteLength;
    files.push({ path: `github/${ref.owner}-${ref.repo}/${vp.path}`, content: text, bytes: bytes.byteLength });
  }

  warnings.push('Snapshot scan covers only the selected commit tree — NOT the full Git commit history.');

  return {
    owner: ref.owner,
    repo: ref.repo,
    canonicalUrl: ref.canonicalUrl,
    branch,
    commitSha,
    retrievedAt: new Date().toISOString(),
    files,
    skippedCount,
    warnings,
  };
}
