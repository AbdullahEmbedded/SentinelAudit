// operational-routes.mjs — Owner-only Option C Express routes (isolated candidate).
// Keeps global 8kb JSON limit intact; applies route-scoped body limits strictly to:
//   - POST /api/static/analyze  (280kb max JSON envelope for 256 KiB Dockerfile)
//   - POST /api/reports/import  (160kb max JSON envelope for 128 KiB report)
// Every mutation requires: exact Origin === allowedOrigin, verified session, isOwner === true,
// and the corresponding granular capability flag === '1'.
import express from 'express';
import { listCapabilities, assertCapability } from './capabilities.mjs';
import { runStaticAnalysis } from './static-runner.mjs';
import { runReportImport } from './report-import-runner.mjs';
import { executePassiveHttpTlsCheck } from './c5-transport.mjs';
import { normalizeUnifiedFindings } from './unified-report.mjs';
import { runAutomatedAssessment } from './assessment-orchestrator.mjs';
import { resolveServerWorkerStatus } from './worker-availability.mjs';
import { getActiveCustomQualifiedMap } from './qualified-scanners.mjs';

export function createOperationalRouter({ env = process.env, allowedOrigin, resolveSession, getWorkerStatus = null }) {
  if (typeof resolveSession !== 'function') throw new Error('resolveSession function required');
  if (typeof allowedOrigin !== 'string' || !/^https:\/\/[a-z0-9.-]+(?::\d+)?$/.test(allowedOrigin)) {
    throw new Error('Valid HTTPS allowedOrigin required');
  }

  const router = express.Router();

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
      next();
    } catch {
      return res.status(401).json({ error: 'Session unavailable' });
    }
  };

  router.get('/api/capabilities', requireOwner, (_req, res) => {
    res.json({ capabilities: listCapabilities(env, { isOwner: true }) });
  });

  router.post(
    '/api/static/analyze',
    requireOwner,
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
    requireOwner,
    express.json({ limit: '160kb', inflate: false }),
    (req, res) => {
      try {
        const { format, text } = req.body || {};
        const result = runReportImport({
          format,
          text,
          env,
          isOwner: req.saOwner === true,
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
    requireOwner,
    express.json({ limit: '4kb', inflate: false }),
    async (req, res) => {
      try {
        const { targetUrl } = req.body || {};
        const report = await executePassiveHttpTlsCheck({
          targetUrl,
          env,
          isOwner: req.saOwner === true,
        });
        return res.status(200).json({ origin: 'passive_http_tls', syntheticDemo: false, report });
      } catch (err) {
        const code = err?.statusCode || 400;
        return res.status(code).json({ error: err?.message || 'Passive check rejected' });
      }
    }
  );

  // Docker-independent automated assessment (source_code | url_only | combined).
  // Route-scoped 2.5mb JSON envelope (fits within Vercel Hobby 4.5 MB limit; global 8kb limit untouched).
  // Never trusts client-provided ownership, capability flags, or scanner availability.
  router.post(
    '/api/assessments/run',
    requireOwner,
    express.json({ limit: '2.5mb', inflate: false }),
    async (req, res) => {
      try {
        assertCapability('automated_assessment', env, { isOwner: req.saOwner === true });
        const { mode, projectName, files, targetUrl } = req.body || {};
        // Derive real worker heartbeat/readiness & per-scanner qualification strictly server-side.
        // Default fail-closed: both scanners require explicit CAP_CUSTOM_DOCKER_*=1 in Vercel env.
        const workerStatus = await resolveServerWorkerStatus(getWorkerStatus);
        const dockerWorkerOnline = Boolean(workerStatus && workerStatus.online === true && workerStatus.dockerReady === true);
        const qualifiedScanners = getActiveCustomQualifiedMap(env);
        const assessment = await runAutomatedAssessment({
          mode,
          projectName,
          files: Array.isArray(files) ? files : [],
          targetUrl: typeof targetUrl === 'string' ? targetUrl : '',
          env,
          isOwner: req.saOwner === true,
          dockerWorkerOnline,
          workerStatus,
          qualifiedScanners,
        });
        return res.status(200).json({ assessment });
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
