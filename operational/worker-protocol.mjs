// worker-protocol.mjs — Outbound-only HMAC-SHA256 authenticated job protocol between
// SentinelAudit cloud backend and the isolated local Docker worker (zero inbound ports on PC).
// Enforces: timing-safe signature check, 60s replay window, nonce deduplication,
// strict scanner allowlist, UUID jobId, owner-only execution, and bounded payloads (256 KiB).
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { redactSecrets } from './input-validation.mjs';
import { normalizeUnifiedFindings } from './unified-report.mjs';

export const ALLOWED_WORKER_SCANNERS = Object.freeze([
  'gitleaks', 'semgrep', 'trivy', 'osv-scanner', 'npm-audit', 'local-http',
]);

function isApprovedLoopbackUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 64) return false;
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    const h = u.hostname.toLowerCase();
    return h === '127.0.0.1' || h === 'localhost';
  } catch {
    return false;
  }
}

export const MAX_JOB_PAYLOAD_BYTES = 256 * 1024;
export const MAX_CUSTOM_INPUT_TTL_MS = 15 * 60_000;
export const MAX_CLOCK_SKEW_MS = 60_000;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const HEX_64_RE = /^[a-f0-9]{64}$/;
const INPUT_REF_RE = /^sa-in-[a-f0-9-]{8,64}$/i;

/**
 * Validates an owner-scoped short-lived custom-input reference envelope.
 * Decouples the 256 KiB job metadata limit from the 2 MiB multi-file input bundle without bumping global limits.
 */
export function validateCustomInputEnvelope(env, { nowMs = Date.now() } = {}) {
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    const e = new Error('Custom-input envelope must be an object'); e.statusCode = 400; throw e;
  }
  if (!INPUT_REF_RE.test(String(env.inputRef || ''))) {
    const e = new Error('Invalid custom-input reference format'); e.statusCode = 400; throw e;
  }
  if (!HEX_64_RE.test(String(env.inputSha256 || ''))) {
    const e = new Error('Valid 64-char hex inputSha256 integrity hash required'); e.statusCode = 400; throw e;
  }
  const expMs = new Date(env.expiresAt || '').getTime();
  if (Number.isNaN(expMs) || expMs <= nowMs || (expMs - nowMs) > MAX_CUSTOM_INPUT_TTL_MS) {
    const e = new Error('Custom-input expiresAt must be in the future and <= 15 minutes'); e.statusCode = 400; throw e;
  }
  if (env.isOwner !== true) {
    const e = new Error('Custom-input envelope requires verified owner identity'); e.statusCode = 403; throw e;
  }
  return Object.freeze({
    inputRef: String(env.inputRef),
    inputSha256: String(env.inputSha256),
    expiresAt: new Date(expMs).toISOString(),
    isOwner: true,
  });
}

export function createNonceCache(ttlMs = MAX_CLOCK_SKEW_MS * 2) {
  const seen = new Map();
  return {
    consume(nonce, nowMs = Date.now()) {
      for (const [k, exp] of seen) if (exp <= nowMs) seen.delete(k);
      if (seen.has(nonce)) return false;
      seen.set(nonce, nowMs + ttlMs);
      return true;
    },
    size() { return seen.size; },
  };
}

export function signWorkerMessage({
  workerKey,
  method = 'POST',
  path = '',
  bodyString,
  timestampMs = Date.now(),
  nonce = randomBytes(16).toString('hex'),
}) {
  if (!HEX_64_RE.test(workerKey || '')) throw new Error('64-char hex workerKey required');
  const ts = String(timestampMs);
  const canon = `${String(method).toUpperCase()}.${String(path)}.${ts}.${nonce}.${bodyString}`;
  const mac = createHmac('sha256', workerKey).update(canon).digest('hex');
  return {
    'x-sa-worker-ts': ts,
    'x-sa-worker-nonce': nonce,
    'x-sa-worker-sig': mac,
  };
}

export function verifyWorkerMessage({
  workerKey,
  method = 'POST',
  path = '',
  bodyString,
  headers,
  nonceCache,
  nowMs = Date.now(),
}) {
  if (!HEX_64_RE.test(workerKey || '')) return { ok: false, reason: 'missing_key' };
  const ts = String(headers?.['x-sa-worker-ts'] || '');
  const nonce = String(headers?.['x-sa-worker-nonce'] || '');
  const sig = String(headers?.['x-sa-worker-sig'] || '');
  if (!/^\d{13}$/.test(ts) || !/^[a-f0-9]{32}$/.test(nonce) || !HEX_64_RE.test(sig)) {
    return { ok: false, reason: 'malformed_headers' };
  }
  if (Math.abs(nowMs - Number(ts)) > MAX_CLOCK_SKEW_MS) {
    return { ok: false, reason: 'timestamp_expired' };
  }
  const canon = `${String(method).toUpperCase()}.${String(path)}.${ts}.${nonce}.${bodyString}`;
  const expected = createHmac('sha256', workerKey).update(canon).digest('hex');
  if (!timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    return { ok: false, reason: 'signature_mismatch' };
  }
  if (nonceCache && !nonceCache.consume(nonce, nowMs)) {
    return { ok: false, reason: 'nonce_replayed' };
  }
  return { ok: true };
}

export function validateJobSpec(job) {
  if (!job || typeof job !== 'object' || Array.isArray(job)) {
    const e = new Error('Job spec must be an object'); e.statusCode = 400; throw e;
  }
  if (!UUID_RE.test(String(job.jobId || ''))) {
    const e = new Error('Invalid jobId UUID'); e.statusCode = 400; throw e;
  }
  if (!ALLOWED_WORKER_SCANNERS.includes(job.scannerId)) {
    const e = new Error(`Scanner not in worker allowlist: ${String(job.scannerId)}`); e.statusCode = 403; throw e;
  }
  if (job.isOwner !== true) {
    const e = new Error('Worker jobs require verified owner identity'); e.statusCode = 403; throw e;
  }
  if (Object.hasOwn(job, 'command') || Object.hasOwn(job, 'args') || Object.hasOwn(job, 'shell')) {
    const e = new Error('Arbitrary commands/args/shell fields are prohibited'); e.statusCode = 403; throw e;
  }
  const rawLen = Buffer.byteLength(JSON.stringify(job), 'utf8');
  if (rawLen > MAX_JOB_PAYLOAD_BYTES) {
    const e = new Error(`Job payload exceeds ${MAX_JOB_PAYLOAD_BYTES} bytes`); e.statusCode = 413; throw e;
  }
  let safeFixtureId = typeof job.fixtureId === 'string' ? job.fixtureId : null;
  if (job.scannerId === 'local-http') {
    if (!isApprovedLoopbackUrl(safeFixtureId)) {
      const e = new Error('local-http jobs require an approved loopback URL (127.0.0.1 or localhost)'); e.statusCode = 403; throw e;
    }
    safeFixtureId = safeFixtureId.trim();
  } else if (safeFixtureId !== null) {
    safeFixtureId = safeFixtureId.slice(0, 64);
  }
  return Object.freeze({
    jobId: String(job.jobId),
    scannerId: job.scannerId,
    isOwner: true,
    fixtureId: safeFixtureId,
  });
}

export function createWorkerHeartbeat({ workerId, scanners = [], dockerReady = false, nowMs = Date.now() }) {
  const safeScanners = Array.isArray(scanners)
    ? scanners.filter((s) => ALLOWED_WORKER_SCANNERS.includes(s))
    : [];
  return Object.freeze({
    workerId: String(workerId || 'local-worker-01').slice(0, 64),
    dockerReady: dockerReady === true,
    scanners: Object.freeze(safeScanners),
    timestamp: new Date(nowMs).toISOString(),
  });
}

/**
 * STRICT ALLOWLIST sanitizer for worker error/status messages.
 * Guarantees that raw Docker commands, Windows/POSIX paths, container IDs, digests,
 * flags, and stack traces can NEVER reach Neon, API responses, UI tables, history, or PDFs.
 */
export function sanitizeWorkerSummary(rawSummary, status = 'failed') {
  const cleaned = redactSecrets(String(rawSummary ?? '')).text.replace(/\s+/g, ' ').trim();
  const lower = cleaned.toLowerCase();
  if (status === 'completed') {
    if (/^[a-z0-9-]+ completed \(\d+ finding\(s\)\)$/i.test(cleaned)) {
      return cleaned;
    }
    return 'Scanner completed.';
  }
  if (/docker.*pipe|cannot connect to the docker daemon|failed to connect to the docker api|is the docker daemon running|docker engine unavailable|enoent.*docker|npipe:\/\/|open \/\/\.\/pipe\/docker/i.test(lower)) {
    return 'Docker Engine unavailable — scanner skipped.';
  }
  if (/timed out|etimedout|deadline/i.test(lower)) {
    return 'Scanner execution timed out.';
  }
  if (/encrypted input.*expired|has expired|\b(?:http|status)\s*410\b|failed:\s*410\b/i.test(lower)) {
    return 'Encrypted scan input expired before execution.';
  }
  if (/encrypted input.*(404|not found)|missing approved/i.test(lower)) {
    return 'Scan input was unavailable.';
  }
  if (/integrity|mismatch|authentication failed|tampered|\baad\b/i.test(lower)) {
    return 'Scan input integrity verification failed.';
  }
  return 'Scanner execution failed safely (internal details withheld).';
}

export function sanitizeWorkerResult(rawResult) {
  const status = rawResult?.status === 'completed' ? 'completed' : 'failed';
  const summary = sanitizeWorkerSummary(rawResult?.summary ?? '', status);
  const report = rawResult?.report && typeof rawResult.report === 'object' && !Array.isArray(rawResult.report)
    ? normalizeUnifiedFindings(rawResult.report)
    : null;
  return {
    jobId: String(rawResult?.jobId ?? ''),
    scannerId: String(rawResult?.scannerId ?? ''),
    status,
    summary,
    report,
  };
}
