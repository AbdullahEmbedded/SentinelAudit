// encrypted-input-relay.mjs — Zero-paid-storage, AES-256-GCM encrypted temporary byte relay
// for cloud-to-local-worker custom-input source file delivery via Neon PG18 (<= 15m TTL).
// Binds ciphertext AAD strictly to ownerId + inputRef + inputSha256 to block row-swap/cross-account attacks.
// Never logs raw source contents, keys, or secrets. Physical SSD/backup erasure is explicitly NOT guaranteed.
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { canonicalJson } from './assessment-orchestrator.mjs';
import { MAX_CUSTOM_INPUT_TTL_MS } from './worker-protocol.mjs';
import { DETECTOR_LIMITS } from './tech-detector.mjs';

const HEX_64_RE = /^[a-f0-9]{64}$/;
const INPUT_REF_RE = /^sa-in-[a-f0-9-]{8,64}$/;
const DERIVATION_LABEL = 'sentinelaudit-encrypted-input-relay-v1';

/**
 * Resolves a 32-byte AES-256-GCM key.
 * Uses dedicated 64-hex `env.INPUT_RELAY_KEY` when configured; otherwise derives an isolated
 * subkey from `env.WORKER_HMAC_KEY` via SHA-256 domain separation.
 */
export function resolveRelayKey(env = process.env) {
  const dedicated = String(env?.INPUT_RELAY_KEY || '').trim();
  if (dedicated) {
    if (!HEX_64_RE.test(dedicated)) {
      const e = new Error('INPUT_RELAY_KEY must be a 64-char hex string');
      e.statusCode = 500;
      throw e;
    }
    return Buffer.from(dedicated, 'hex');
  }
  if (env?.NODE_ENV === 'production') {
    const e = new Error('Dedicated INPUT_RELAY_KEY is required in production (fallback disabled)');
    e.statusCode = 503;
    throw e;
  }
  const master = String(env?.WORKER_HMAC_KEY || '').trim();
  if (!HEX_64_RE.test(master)) {
    const e = new Error('Relay encryption key unavailable (configure INPUT_RELAY_KEY or WORKER_HMAC_KEY)');
    e.statusCode = 503;
    throw e;
  }
  return createHash('sha256').update(`${DERIVATION_LABEL}:${master}`).digest();
}

function buildAad({ ownerId, inputRef, inputSha256 }) {
  return Buffer.from(`${DERIVATION_LABEL}|${ownerId}|${inputRef}|${inputSha256}`, 'utf8');
}

export function encryptInputBundle({
  files,
  ownerId,
  inputRef,
  key,
  nowMs = Date.now(),
  ttlMs = MAX_CUSTOM_INPUT_TTL_MS,
} = {}) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    const e = new Error('32-byte AES-256-GCM key required'); e.statusCode = 500; throw e;
  }
  if (!ownerId || typeof ownerId !== 'string' || !ownerId.trim()) {
    const e = new Error('Verified ownerId required'); e.statusCode = 403; throw e;
  }
  if (!INPUT_REF_RE.test(String(inputRef || ''))) {
    const e = new Error('Invalid inputRef format'); e.statusCode = 400; throw e;
  }
  if (!Array.isArray(files) || files.length === 0 || files.length > DETECTOR_LIMITS.maxFiles) {
    const e = new Error(`files must contain 1..${DETECTOR_LIMITS.maxFiles} entries`); e.statusCode = 400; throw e;
  }

  const plaintext = Buffer.from(canonicalJson(files), 'utf8');
  if (plaintext.length > DETECTOR_LIMITS.maxTotalBytes) {
    const e = new Error(`Encoded input bundle exceeds ${DETECTOR_LIMITS.maxTotalBytes} bytes`); e.statusCode = 413; throw e;
  }

  const inputSha256 = createHash('sha256').update(plaintext).digest('hex');
  const boundedTtl = Math.min(Math.max(Number(ttlMs) || MAX_CUSTOM_INPUT_TTL_MS, 60_000), MAX_CUSTOM_INPUT_TTL_MS);
  const expiresAt = new Date(nowMs + boundedTtl).toISOString();
  const iv = randomBytes(12);
  const aad = buildAad({ ownerId, inputRef, inputSha256 });

  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return Object.freeze({
    inputRef: String(inputRef),
    ownerId: String(ownerId),
    inputSha256,
    ciphertext,
    iv,
    authTag,
    byteLen: plaintext.length,
    expiresAt,
  });
}

export function decryptInputBundle({
  record,
  ownerId,
  inputRef,
  expectedSha256,
  key,
  nowMs = Date.now(),
} = {}) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    const e = new Error('32-byte AES-256-GCM key required'); e.statusCode = 500; throw e;
  }
  if (
    !record ||
    !Buffer.isBuffer(record.ciphertext) ||
    !Buffer.isBuffer(record.iv) ||
    record.iv.length !== 12 ||
    !Buffer.isBuffer(record.authTag) ||
    record.authTag.length !== 16
  ) {
    const e = new Error('Encrypted input record is incomplete or has invalid IV/authTag length'); e.statusCode = 400; throw e;
  }
  const expMs = new Date(record.expiresAt || '').getTime();
  if (Number.isNaN(expMs) || expMs <= nowMs) {
    const e = new Error('Encrypted input bundle has expired'); e.statusCode = 410; throw e;
  }
  if (!HEX_64_RE.test(String(expectedSha256 || ''))) {
    const e = new Error('Valid 64-char hex expectedSha256 required'); e.statusCode = 400; throw e;
  }
  if (record.ownerId !== ownerId || record.inputRef !== inputRef || record.inputSha256 !== expectedSha256) {
    const e = new Error('Encrypted input binding mismatch'); e.statusCode = 403; throw e;
  }

  const aad = buildAad({ ownerId, inputRef, inputSha256: expectedSha256 });
  let plaintext;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, record.iv, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(record.authTag);
    plaintext = Buffer.concat([decipher.update(record.ciphertext), decipher.final()]);
  } catch {
    const e = new Error('Encrypted input authentication failed (tampered or wrong key/AAD)'); e.statusCode = 403; throw e;
  }

  const actualSha = createHash('sha256').update(plaintext).digest('hex');
  if (actualSha !== expectedSha256) {
    const e = new Error('Decrypted input integrity hash mismatch'); e.statusCode = 409; throw e;
  }

  const parsed = JSON.parse(plaintext.toString('utf8'));
  if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > DETECTOR_LIMITS.maxFiles) {
    const e = new Error('Decrypted input payload is invalid'); e.statusCode = 400; throw e;
  }
  return parsed;
}
