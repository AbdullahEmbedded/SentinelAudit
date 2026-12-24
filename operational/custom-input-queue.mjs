// custom-input-queue.mjs — Serverless-safe custom-input job metadata & lifecycle helper.
// Reuses Migration 012 columns on public.sa_worker_jobs (assessment_id, idempotency_key,
// input_ref, input_sha256, input_expires_at). Zero raw source stored permanently in DB.
import { createHash, randomUUID } from 'node:crypto';
import { canonicalJson } from './assessment-orchestrator.mjs';
import { validateCustomInputEnvelope, MAX_CUSTOM_INPUT_TTL_MS } from './worker-protocol.mjs';

export function buildCustomInputJobMetadata({
  assessmentId,
  scannerId,
  ownerId,
  files = [],
  nowMs = Date.now(),
  ttlMs = MAX_CUSTOM_INPUT_TTL_MS,
} = {}) {
  if (!/^SA-ASM-[0-9A-F]{12}$/.test(String(assessmentId || ''))) {
    const e = new Error('Valid SA-ASM- assessmentId required'); e.statusCode = 400; throw e;
  }
  if (!ownerId || typeof ownerId !== 'string') {
    const e = new Error('Verified ownerId required'); e.statusCode = 403; throw e;
  }
  if (!['gitleaks', 'trivy'].includes(scannerId)) {
    const e = new Error('Only qualified custom-input scanners (gitleaks, trivy) are permitted'); e.statusCode = 400; throw e;
  }
  if (!Array.isArray(files) || files.length === 0) {
    const e = new Error('At least one validated source file required'); e.statusCode = 400; throw e;
  }
  const boundedTtl = Math.min(Math.max(Number(ttlMs) || MAX_CUSTOM_INPUT_TTL_MS, 60_000), MAX_CUSTOM_INPUT_TTL_MS);
  const inputRef = `sa-in-${randomUUID()}`;
  const inputSha256 = createHash('sha256').update(canonicalJson(files)).digest('hex');
  const expiresAt = new Date(nowMs + boundedTtl).toISOString();
  const idempotencyKey = `${assessmentId}:${scannerId}:${inputSha256.slice(0, 16)}`;

  const envelope = validateCustomInputEnvelope(
    { inputRef, inputSha256, expiresAt, isOwner: true },
    { nowMs }
  );

  return Object.freeze({
    assessmentId,
    scannerId,
    ownerId,
    idempotencyKey,
    inputRef: envelope.inputRef,
    inputSha256: envelope.inputSha256,
    inputExpiresAt: envelope.expiresAt,
  });
}

export function verifyInputBundleIntegrity(files, expectedSha256, expiresAt, { nowMs = Date.now() } = {}) {
  const expMs = new Date(expiresAt || '').getTime();
  if (Number.isNaN(expMs) || expMs <= nowMs) {
    return { ok: false, reason: 'input_expired' };
  }
  const actual = createHash('sha256').update(canonicalJson(files)).digest('hex');
  if (actual !== expectedSha256) {
    return { ok: false, reason: 'integrity_mismatch' };
  }
  return { ok: true, sha256: actual };
}
