// worker-routes.mjs — Durable, serverless-safe authenticated outbound worker routes.
// Uses injected `store` (createPostgresWorkerStore(db) in Vercel prod; createMemoryWorkerStore() in tests).
// Owner routes (require verified owner session + exact Origin on mutations):
//   GET  /api/worker/status
//   GET  /api/worker/jobs
//   POST /api/worker/jobs
//   GET  /api/worker/jobs/:jobId
// Worker routes (outbound-only HMAC-SHA256 signed + ±60s replay window + persistent nonce dedup):
//   POST /api/worker/heartbeat
//   POST /api/worker/jobs/next
//   POST /api/worker/jobs/:jobId/result
import express from 'express';
import { randomUUID } from 'node:crypto';
import {
  createWorkerHeartbeat,
  MAX_CLOCK_SKEW_MS,
  sanitizeWorkerResult,
  validateJobSpec,
  verifyWorkerMessage,
} from './worker-protocol.mjs';
import { createMemoryWorkerStore } from './worker-store.mjs';
import { createMemoryInputStore } from './worker-input-store.mjs';

const INPUT_REF_RE = /^sa-in-[a-f0-9-]{8,64}$/;

export function createWorkerRouter({
  env = process.env,
  allowedOrigin,
  resolveSession,
  workerKey = env.WORKER_HMAC_KEY || '',
  store = createMemoryWorkerStore(),
  inputStore = createMemoryInputStore(),
}) {
  if (typeof resolveSession !== 'function') throw new Error('resolveSession function required');
  if (typeof allowedOrigin !== 'string' || !/^https:\/\/[a-z0-9.-]+(?::\d+)?$/.test(allowedOrigin)) {
    throw new Error('Valid HTTPS allowedOrigin required');
  }

  const router = express.Router();

  const rawJson = express.json({
    limit: '280kb',
    inflate: false,
    verify: (req, _res, buf) => { req.rawBody = buf.toString('utf8'); },
  });

  const requireOwner = async (req, res, next) => {
    res.set('Cache-Control', 'private, no-store');
    if (req.method !== 'GET' && req.get('origin') !== allowedOrigin) {
      return res.status(403).json({ error: 'Origin rejected' });
    }
    try {
      const session = await resolveSession(req);
      if (!session) return res.status(401).json({ error: 'Sign in required' });
      if (session.isOwner !== true) return res.status(403).json({ error: 'Owner access required' });
      req.saOwner = true;
      req.saOwnerId = String(session.id || '');
      next();
    } catch {
      return res.status(401).json({ error: 'Session unavailable' });
    }
  };

  const requireWorkerHmac = async (req, res, next) => {
    res.set('Cache-Control', 'private, no-store');
    const nonce = String(req.get('x-sa-worker-nonce') || '');
    const check = verifyWorkerMessage({
      workerKey,
      method: req.method,
      path: req.path,
      bodyString: req.rawBody ?? '',
      headers: {
        'x-sa-worker-ts': req.get('x-sa-worker-ts'),
        'x-sa-worker-nonce': nonce,
        'x-sa-worker-sig': req.get('x-sa-worker-sig'),
      },
    });
    if (!check.ok) return res.status(403).json({ error: `Worker auth rejected: ${check.reason}` });
    try {
      const fresh = await store.consumeNonce(nonce, MAX_CLOCK_SKEW_MS * 2);
      if (!fresh) return res.status(403).json({ error: 'Worker auth rejected: nonce_replayed' });
      next();
    } catch {
      return res.status(503).json({ error: 'Replay protection unavailable' });
    }
  };

  // --- Owner-facing endpoints ---
  router.get('/api/worker/status', requireOwner, async (_req, res) => {
    try {
      return res.json(await store.getLatestStatus());
    } catch {
      return res.status(503).json({ error: 'Worker status unavailable' });
    }
  });

  router.get('/api/worker/jobs', requireOwner, async (req, res) => {
    try {
      return res.json({ jobs: await store.listJobsForOwner(req.saOwnerId, 20) });
    } catch {
      return res.status(503).json({ error: 'Worker history unavailable' });
    }
  });

  const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;

  router.post('/api/worker/jobs', requireOwner, rawJson, async (req, res) => {
    let spec;
    try {
      const jobId = randomUUID();
      spec = validateJobSpec({ ...(req.body || {}), jobId, isOwner: req.saOwner === true });
    } catch (err) {
      return res.status(err?.statusCode || 400).json({ error: err?.message || 'Job rejected' });
    }
    try {
      const record = await store.enqueueJob({
        jobId: spec.jobId,
        ownerId: req.saOwnerId,
        scannerId: spec.scannerId,
        fixtureId: spec.fixtureId,
      });
      return res.status(201).json({ job: record });
    } catch {
      return res.status(503).json({ error: 'Job enqueue unavailable' });
    }
  });

  router.get('/api/worker/jobs/:jobId', requireOwner, async (req, res) => {
    if (!UUID_RE.test(req.params.jobId || '')) return res.status(400).json({ error: 'Invalid jobId' });
    try {
      const job = await store.getJobForOwner(req.params.jobId, req.saOwnerId);
      if (!job) return res.status(404).json({ error: 'Job not found' });
      return res.json({ job });
    } catch {
      return res.status(503).json({ error: 'Job lookup unavailable' });
    }
  });

  // --- Outbound worker-facing endpoints (HMAC-SHA256 + persistent nonce replay check) ---
  router.post('/api/worker/heartbeat', rawJson, requireWorkerHmac, async (req, res) => {
    try {
      await store.recordHeartbeat(createWorkerHeartbeat(req.body || {}));
      return res.status(200).json({ ok: true, serverTime: new Date().toISOString() });
    } catch {
      return res.status(503).json({ error: 'Heartbeat unavailable' });
    }
  });

  router.post('/api/worker/jobs/next', rawJson, requireWorkerHmac, async (_req, res) => {
    try {
      const job = await store.claimNextJob();
      return res.status(200).json({ job });
    } catch {
      return res.status(503).json({ error: 'Job claim unavailable' });
    }
  });

  // HMAC-authenticated encrypted custom-input retrieval & cleanup (returns ciphertext envelope only)
  router.get('/api/worker/jobs/:jobId/input', requireWorkerHmac, async (req, res) => {
    const jobId = String(req.params.jobId || '');
    const inputRef = String(req.query?.inputRef || '');
    const ownerId = String(req.query?.ownerId || '');
    if (!UUID_RE.test(jobId) || !INPUT_REF_RE.test(inputRef) || !UUID_RE.test(ownerId)) {
      return res.status(400).json({ error: 'Valid jobId, inputRef, and ownerId required' });
    }
    try {
      const rec = await inputStore.getEncryptedInputForJob({ inputRef, jobId, ownerId });
      if (!rec) return res.status(404).json({ error: 'Encrypted input not found or expired' });
      return res.status(200).json({
        inputRef: rec.inputRef,
        jobId: rec.jobId,
        ownerId: rec.ownerId,
        inputSha256: rec.inputSha256,
        ciphertextB64: rec.ciphertext.toString('base64'),
        ivB64: rec.iv.toString('base64'),
        authTagB64: rec.authTag.toString('base64'),
        byteLen: rec.byteLen,
        expiresAt: rec.expiresAt,
      });
    } catch {
      return res.status(503).json({ error: 'Encrypted input retrieval unavailable' });
    }
  });

  router.delete('/api/worker/jobs/:jobId/input', requireWorkerHmac, async (req, res) => {
    const jobId = String(req.params.jobId || '');
    const inputRef = String(req.query?.inputRef || '');
    if (!UUID_RE.test(jobId) || !INPUT_REF_RE.test(inputRef)) {
      return res.status(400).json({ error: 'Valid jobId and inputRef required' });
    }
    try {
      const deleted = await inputStore.deleteEncryptedInput({ inputRef, jobId });
      return res.status(200).json({ ok: true, deleted });
    } catch {
      return res.status(503).json({ error: 'Encrypted input deletion unavailable' });
    }
  });

  router.post('/api/worker/jobs/:jobId/result', rawJson, requireWorkerHmac, async (req, res) => {
    if (!UUID_RE.test(req.params.jobId || '')) return res.status(400).json({ error: 'Invalid jobId' });
    try {
      const clean = sanitizeWorkerResult({ ...(req.body || {}), jobId: req.params.jobId, scannerId: req.body?.scannerId ?? '' });
      if (!Number.isInteger(req.body?.attempt) || req.body.attempt < 1) {
        return res.status(400).json({ error: 'Positive integer attempt field is required for fenced result submission' });
      }
      const expectedAttempt = req.body.attempt;
      const done = await store.completeJob({
        jobId: req.params.jobId,
        expectedAttempt,
        status: clean.status,
        summary: clean.summary,
        report: clean.report,
      });
      if (!done) return res.status(409).json({ error: 'Job not found, not running, or stale attempt' });
      return res.status(200).json({ ok: true, status: done.status });
    } catch {
      return res.status(503).json({ error: 'Result submission unavailable' });
    }
  });

  return router;
}
