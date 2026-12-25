// operational-routes.mjs — Owner-only Option C Express routes (isolated candidate).
// Keeps global 8kb JSON limit intact; applies route-scoped body limits strictly to:
//   - POST /api/static/analyze  (280kb max JSON envelope for 256 KiB Dockerfile)
//   - POST /api/reports/import  (160kb max JSON envelope for 128 KiB report)
// Every mutation requires: exact Origin === allowedOrigin, verified session, isOwner === true,
// and the corresponding granular capability flag === '1'.
import express from 'express';
import { randomUUID } from 'node:crypto';
import { listCapabilities, assertCapability } from './capabilities.mjs';
import { runStaticAnalysis } from './static-runner.mjs';
import { runReportImport } from './report-import-runner.mjs';
import { executePassiveHttpTlsCheck } from './c5-transport.mjs';
import { normalizeUnifiedFindings } from './unified-report.mjs';
import { runAutomatedAssessment } from './assessment-orchestrator.mjs';
import { resolveServerWorkerStatus } from './worker-availability.mjs';
import { getActiveCustomQualifiedMap } from './qualified-scanners.mjs';
import { buildCustomInputJobMetadata } from './custom-input-queue.mjs';
import { resolveRelayKey, encryptInputBundle } from './encrypted-input-relay.mjs';

export function createOperationalRouter({
  env = process.env,
  allowedOrigin,
  resolveSession,
  getWorkerStatus = null,
  workerStore = null,
  inputStore = null,
}) {
  if (typeof resolveSession !== 'function') throw new Error('resolveSession function required');
  if (typeof allowedOrigin !== 'string' || !/^https:\/\/[a-z0-9.-]+(?::\d+)?$/.test(allowedOrigin)) {
    throw new Error('Valid HTTPS allowedOrigin required');
  }

  const router = express.Router();

  const requireAuthenticated = async (req, res, next) => {
    res.set('Cache-Control', 'private, no-store');
    if (req.method !== 'GET' && req.get('origin') !== allowedOrigin) {
      return res.status(403).json({ error: 'Origin rejected' });
    }
    try {
      const session = await resolveSession(req);
      if (!session) return res.status(401).json({ error: 'Sign in required' });
      req.saAuthenticated = true;
      req.saOwner = session.isOwner === true;
      req.saUserId = String(session.id || '');
      req.saOwnerId = req.saUserId;
      next();
    } catch {
      return res.status(401).json({ error: 'Session unavailable' });
    }
  };

  router.get('/api/capabilities', requireAuthenticated, (req, res) => {
    res.json({
      isOwner: req.saOwner === true,
      capabilities: listCapabilities(env, { isOwner: req.saOwner === true, isAuthenticated: true }),
    });
  });

  router.post(
    '/api/static/analyze',
    requireAuthenticated,
    express.json({ limit: '280kb', inflate: false }),
    (req, res) => {
      try {
        const { capability, text, format, profile } = req.body || {};
        const result = runStaticAnalysis({
          capability,
          text,
          format,
          profile,
          env,
          isOwner: req.saOwner === true,
          isAuthenticated: true,
        });
        return res.status(200).json({ ...result, report: normalizeUnifiedFindings(result) });
      } catch (err) {
        const code = err?.statusCode || 400;
        return res.status(code).json({ error: err?.message || 'Analysis rejected' });
      }
    }
  );

  router.post(
    '/api/reports/import',
    requireAuthenticated,
    express.json({ limit: '160kb', inflate: false }),
    (req, res) => {
      try {
        const { format, text } = req.body || {};
        const result = runReportImport({
          format,
          text,
          env,
          isOwner: req.saOwner === true,
          isAuthenticated: true,
        });
        return res.status(200).json({ ...result, report: normalizeUnifiedFindings(result) });
      } catch (err) {
        const code = err?.statusCode || 400;
        return res.status(code).json({ error: err?.message || 'Import rejected' });
      }
    }
  );

  router.post(
    '/api/passive-check',
    requireAuthenticated,
    express.json({ limit: '4kb', inflate: false }),
    async (req, res) => {
      try {
        const { targetUrl } = req.body || {};
        const report = await executePassiveHttpTlsCheck({
          targetUrl,
          env,
          isOwner: req.saOwner === true,
          isAuthenticated: true,
        });
        return res.status(200).json({ origin: 'passive_http_tls', syntheticDemo: false, report });
      } catch (err) {
        const code = err?.statusCode || 400;
        return res.status(code).json({ error: err?.message || 'Passive check rejected' });
      }
    }
  );

  // Docker-independent automated assessment (source_code | url_only | combined).
  // Available to every authenticated, non-suspended Google user.
  // Personal local Docker worker / encrypted input relay remain strictly OWNER-EXCLUSIVE.
  // Route-scoped 2.5mb JSON envelope (fits within Vercel Hobby 4.5 MB limit; global 8kb limit untouched).
  router.post(
    '/api/assessments/run',
    requireAuthenticated,
    express.json({ limit: '2.5mb', inflate: false }),
    async (req, res) => {
      try {
        assertCapability('automated_assessment', env, { isOwner: req.saOwner === true, isAuthenticated: true });
        const { mode, projectName, files, targetUrl } = req.body || {};
        const isOwner = req.saOwner === true;
        // Personal local Docker worker is strictly owner-exclusive: non-owners never query worker status or enqueue jobs.
        const workerStatus = isOwner ? await resolveServerWorkerStatus(getWorkerStatus) : null;
        const dockerWorkerOnline = isOwner && Boolean(workerStatus && workerStatus.online === true && workerStatus.dockerReady === true);
        const qualifiedScanners = isOwner ? getActiveCustomQualifiedMap(env) : {};
        const submittedFiles = Array.isArray(files) ? files : [];
        const assessment = await runAutomatedAssessment({
          mode,
          projectName,
          files: submittedFiles,
          targetUrl: typeof targetUrl === 'string' ? targetUrl : '',
          env,
          isOwner,
          isAuthenticated: true,
          dockerWorkerOnline,
          workerStatus,
          qualifiedScanners,
        });

        // If optional qualified Docker scanners are selected AND caller is the verified owner,
        // encrypt the actual submitted files (AES-256-GCM) and enqueue associated worker jobs.
        const optionalJobs = [];
        if (isOwner && workerStore && inputStore && submittedFiles.length > 0 && req.saOwnerId) {
          const selectedDocker = (assessment.scannerPlan || []).filter(
            (p) => (p.scannerId === 'docker_gitleaks' || p.scannerId === 'docker_trivy_config') && p.state === 'selected'
          );
          if (selectedDocker.length > 0) {
            const relayKey = resolveRelayKey(env);
            for (const plan of selectedDocker) {
              const scannerId = plan.scannerId === 'docker_gitleaks' ? 'gitleaks' : 'trivy';
              const meta = buildCustomInputJobMetadata({
                assessmentId: assessment.assessmentId,
                scannerId,
                ownerId: req.saOwnerId,
                files: submittedFiles,
              });
              const enc = encryptInputBundle({
                files: submittedFiles,
                ownerId: req.saOwnerId,
                inputRef: meta.inputRef,
                key: relayKey,
              });
              const jobId = randomUUID();
              const job = await workerStore.enqueueJob({
                jobId,
                ownerId: req.saOwnerId,
                scannerId,
                fixtureId: null,
                assessmentId: meta.assessmentId,
                idempotencyKey: meta.idempotencyKey,
                inputRef: enc.inputRef,
                inputSha256: enc.inputSha256,
                inputExpiresAt: enc.expiresAt,
              });
              // Only store encrypted input when this call created the job (idempotency dedup)
              if (job.jobId === jobId) {
                await inputStore.storeEncryptedInput({ ...enc, jobId: job.jobId });
              }
              optionalJobs.push({ scannerId, jobId: job.jobId, status: job.status, inputRef: job.inputRef });
            }
          }
        }

        return res.status(200).json({ assessment: optionalJobs.length ? { ...assessment, optionalJobs } : assessment });
      } catch (err) {
        const code = err?.statusCode || 400;
        return res.status(code).json({ error: err?.message || 'Automated assessment rejected' });
      }
    }
  );

  // Scoped error handler catches route-scoped body-parser >limit / malformed JSON cleanly
  router.use((err, _req, res, _next) => {
    const status = err?.status === 413 || err?.type === 'entity.too.large' ? 413 : 400;
    return res.status(status).json({ error: status === 413 ? 'Payload too large' : 'Invalid request' });
  });

  return router;
}
