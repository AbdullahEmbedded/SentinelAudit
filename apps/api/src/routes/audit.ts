// ============================================================
// SentinelAudit — Audit Routes
// ============================================================

import { Router } from 'express';
import { createAuditSchema, createAuditUploadSchema, validateModeConsistency } from '../validators/audit.js';
import { createAudit, getAuditById, getAuditByIdForTenant, getAllAudits } from '../services/audit.js';
import { getStorage } from '../storage/index.js';
import { getDatabaseAdapter } from '../db/index.js';
import {
  DuplicateActiveInspectionJobError,
  inspectionJobQueue,
  sanitizeJobErrorMessage,
} from '../jobs/inspection-queue.js';
import { DuplicateActiveScanError } from '../jobs/queue.js';
import {
  getInspectionByAuditId,
  createPendingInspection,
  runInspection,
  queueInspection,
  isInspectionActive,
} from '../services/inspection.js';
import { upload, validateZipFile, removeUploadedFile } from '../middleware/upload.js';
import { config, isDurableScanMode } from '../config/index.js';
import {
  authenticateRequest,
  isAuthEnforced,
  requireAuditOwnership,
  requireRole,
  resolveTenantScope,
} from '../auth/middleware.js';
import { reportService } from '../services/report.js';
import {
  runSecurityScan,
  queueSecurityScan,
  getLatestScan,
  getAuditFindings,
  getExecutionsForScan,
} from '../services/scan.js';
import { quotaService } from '../services/quota.js';
import type { Request, Response, NextFunction } from 'express';
import { ZodError } from 'zod';

const router = Router();

// ---- GET /api/health (Public) ----
router.get('/health', (_req: Request, res: Response) => {
  res.json({
    status: 'ok',
    version: config.version,
    timestamp: new Date().toISOString(),
  });
});

// Protect all subsequent audit routes with authentication
router.use(authenticateRequest);

// ---- GET /api/audits ----
router.get('/audits', async (req: Request, res: Response) => {
  const scope = resolveTenantScope(req);
  if (!scope) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const userId = scope.isAdmin ? undefined : scope.userId!;
  const audits = await getAllAudits(userId);
  res.json({ data: audits });
});

// ---- GET /api/audits/:id ----
router.get('/audits/:id', requireAuditOwnership, async (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const audit = await getAuditById(id);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }
  res.json({ data: audit });
});

// ---- GET /api/audits/:id/inspection ----
router.get('/audits/:id/inspection', requireAuditOwnership, async (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const audit = await getAuditById(id);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }

  const inspection = await getInspectionByAuditId(id);
  if (!inspection) {
    // If local storage audit has an archive and inspection hasn't been created yet, queue local inspection
    if (audit.input_mode !== 'url_only' && audit.stored_filename && config.storage.type !== 'vercel_blob') {
      const pending = await createPendingInspection(id);
      queueInspection(id);
      res.json({ data: pending });
      return;
    }

    res.status(404).json({ error: 'No inspection record found for this audit.' });
    return;
  }

  res.json({ data: inspection });
});

// ---- GET /api/audits/:id/technologies ----
router.get('/audits/:id/technologies', requireAuditOwnership, async (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const audit = await getAuditById(id);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }

  const inspection = await getInspectionByAuditId(id);
  if (!inspection) {
    res.status(404).json({ error: 'Technology inspection has not been run for this audit.' });
    return;
  }

  res.json({
    data: {
      status: inspection.inspection_status,
      languages: inspection.detected_languages,
      frameworks: inspection.detected_frameworks,
      technologies: inspection.detected_technologies,
      components: inspection.detected_components,
      manifests: inspection.dependency_manifests,
      lockfiles: inspection.lockfiles,
      configFiles: inspection.configuration_files,
      apiSpecifications: inspection.api_specifications,
    },
  });
});

// ---- GET /api/audits/:id/report (Private Report Download) ----
router.get('/audits/:id/report', requireAuditOwnership, async (req: Request, res: Response) => {
  const scope = resolveTenantScope(req);
  if (!scope) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const safeId = id.replace(/[^a-zA-Z0-9_-]/g, '');
  const format = req.query.format === 'markdown' ? 'markdown' : 'json';

  try {
    const reportData = await reportService.getReportDataForTenant(id, scope);
    if (!reportData) {
      res.status(404).json({ error: 'Audit not found.' });
      return;
    }

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, no-cache, no-store');

    if (format === 'markdown') {
      const md = reportService.generateMarkdownReport(reportData);
      res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="sentinelaudit-report-${safeId}.md"`);
      res.send(md);
      return;
    }

    res.json({ data: reportData });
  } catch {
    res.status(500).json({ error: 'Failed to generate report.' });
  }
});

const REPORT_CONTENT_TYPES: Record<string, { contentType: string; ext: string }> = {
  json: { contentType: 'application/json; charset=utf-8', ext: 'json' },
  markdown: { contentType: 'text/markdown; charset=utf-8', ext: 'md' },
  pdf: { contentType: 'application/pdf', ext: 'pdf' },
};

// ---- GET /api/audits/:id/reports/:reportId/download (Authenticated Saved Report Stream) ----
router.get(
  '/audits/:id/reports/:reportId/download',
  requireAuditOwnership,
  async (req: Request, res: Response) => {
    const scope = resolveTenantScope(req);
    if (!scope) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const auditId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const reportId = Array.isArray(req.params.reportId) ? req.params.reportId[0] : req.params.reportId;

    try {
      const record = await reportService.getReportRecordForTenant(reportId, scope);
      if (!record || record.audit_id !== auditId) {
        res.status(404).json({ error: 'Report not found.' });
        return;
      }

      const stored = await getStorage().getStream(record.stored_key);
      const formatInfo = REPORT_CONTENT_TYPES[record.format] ?? {
        contentType: 'application/octet-stream',
        ext: 'bin',
      };
      const safeAuditId = auditId.replace(/[^a-zA-Z0-9_-]/g, '');
      const safeReportId = reportId.replace(/[^a-zA-Z0-9_-]/g, '');

      res.setHeader('Content-Type', formatInfo.contentType);
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="sentinelaudit-report-${safeAuditId}-${safeReportId}.${formatInfo.ext}"`
      );
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'private, no-cache, no-store');

      stored.stream.on('error', () => {
        if (!res.headersSent) {
          res.status(500).json({ error: 'Failed to retrieve report object.' });
        } else {
          res.destroy();
        }
      });
      stored.stream.pipe(res);
    } catch {
      if (!res.headersSent) {
        res.status(500).json({ error: 'Failed to retrieve report object.' });
      }
    }
  }
);

// ---- GET /api/audits/:id/source/download (Authenticated Source Archive Stream) ----
router.get('/audits/:id/source/download', requireAuditOwnership, async (req: Request, res: Response) => {
  const scope = resolveTenantScope(req);
  if (!scope) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  const auditId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;

  try {
    const audit = await getAuditByIdForTenant(auditId, scope);
    if (!audit || !audit.stored_filename) {
      res.status(404).json({ error: 'Source archive not found.' });
      return;
    }

    const stored = await getStorage().getStream(audit.stored_filename);
    const safeAuditId = auditId.replace(/[^a-zA-Z0-9_-]/g, '');

    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="sentinelaudit-source-${safeAuditId}.zip"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, no-cache, no-store');

    stored.stream.on('error', () => {
      if (!res.headersSent) {
        res.status(500).json({ error: 'Failed to retrieve source archive.' });
      } else {
        res.destroy();
      }
    });
    stored.stream.pipe(res);
  } catch {
    if (!res.headersSent) {
      res.status(500).json({ error: 'Failed to retrieve source archive.' });
    }
  }
});

// ---- GET /api/user/quota ----
router.get('/user/quota', async (req: Request, res: Response) => {
  const scope = resolveTenantScope(req);
  if (!scope) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }

  const quotaUserId = isAuthEnforced() ? scope.userId! : 'anonymous';
  const quota = await quotaService.getTenantQuota(quotaUserId);
  res.json({ data: quota });
});

// ---- POST /api/audits/:id/scan (Trigger or Enqueue Security Scan) ----
router.post(
  '/audits/:id/scan',
  requireRole(['admin', 'auditor']),
  requireAuditOwnership,
  async (req: Request, res: Response) => {
    const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const audit = await getAuditById(id);
    if (!audit) {
      res.status(404).json({ error: 'Audit not found.' });
      return;
    }

    if (audit.input_mode === 'url_only') {
      res.status(400).json({ error: 'Static security scanning is unavailable for URL-only audits.' });
      return;
    }

    // Quota check
    if (req.user?.role !== 'admin') {
      if (!req.user?.id) {
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }
      const quotaCheck = await quotaService.checkQuota(req.user.id);
      if (!quotaCheck.allowed) {
        res.status(429).json({ error: quotaCheck.reason, quota: quotaCheck.quota });
        return;
      }
    }

    const durableMode = isDurableScanMode();

    try {
      // If configured for durable/cloud queue execution, enqueue job for isolated worker
      if (durableMode) {
        const queued = await queueSecurityScan(id, audit.user_id ?? null);
        res.status(202).json({
          data: {
            message: 'Security scan job enqueued for isolated worker execution.',
            scanId: queued.scanId,
            jobId: queued.jobId,
            status: 'queued',
          },
        });
        return;
      }

      // Local development mode: execute scan synchronously
      const scan = await runSecurityScan(id);
      res.json({ data: scan });
    } catch (err: unknown) {
      if (err instanceof DuplicateActiveScanError) {
        res.status(409).json({
          error: 'An active security scan is already queued or running for this audit.',
          code: err.code,
          data: {
            scanId: err.existingScanId ?? null,
            jobId: err.existingJobId ?? null,
          },
        });
        return;
      }

      const rawMsg = err instanceof Error ? err.message : '';
      if (/inspection must be completed/i.test(rawMsg) || /URL-only/i.test(rawMsg)) {
        res.status(400).json({ error: sanitizeJobErrorMessage(rawMsg) });
        return;
      }

      res.status(500).json({ error: 'Scan execution failed.' });
    }
  }
);

// ---- GET /api/audits/:id/scan (Latest Scan Status) ----
router.get('/audits/:id/scan', requireAuditOwnership, async (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const scan = await getLatestScan(id);
  if (!scan) {
    res.status(404).json({ error: 'No scan record found for this audit.' });
    return;
  }
  res.json({ data: scan });
});

// ---- GET /api/audits/:id/findings (Normalized Vulnerability Findings) ----
router.get('/audits/:id/findings', requireAuditOwnership, async (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  // Opt-in projection keeps the existing findings array contract for other callers.
  if (req.query.assessment === '1') {
    const scope = resolveTenantScope(req);
    res.setHeader('Cache-Control', 'private, no-store');
    if (!scope) { res.sendStatus(401); return; }
    try {
      const snapshot = await reportService.getReportDataForTenant(id, scope);
      if (!snapshot) { res.sendStatus(404); return; }
      const { scan, findings, assessment } = snapshot;
      res.json({ data: { auditId: id, scan, findings, assessment } });
    } catch {
      res.status(503).json({ error: 'Assessment snapshot unavailable.' });
    }
    return;
  }
  const findings = await getAuditFindings(id);
  res.json({ data: findings });
});

// ---- GET /api/audits/:id/scan/executions (Scanner Execution Logs) ----
router.get('/audits/:id/scan/executions', requireAuditOwnership, async (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const scan = await getLatestScan(id);
  if (!scan) {
    res.status(404).json({ error: 'No scan record found for this audit.' });
    return;
  }
  const executions = await getExecutionsForScan(scan.id);
  res.json({ data: executions });
});

// ---- POST /api/audits/:id/inspect (Manual Trigger / Retry) ----
router.post(
  '/audits/:id/inspect',
  requireRole(['admin', 'auditor']),
  requireAuditOwnership,
  async (req: Request, res: Response) => {
    const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const audit = await getAuditById(id);
    if (!audit) {
      res.status(404).json({ error: 'Audit not found.' });
      return;
    }

    if (audit.input_mode === 'url_only' || !audit.stored_filename) {
      res.status(400).json({
        error: 'Cannot inspect source code: No source code archive was uploaded for this audit.',
      });
      return;
    }

    if (config.storage.type === 'vercel_blob') {
      try {
        getStorage();
      } catch (storageErr) {
        res.status(503).json({
          error: sanitizeJobErrorMessage(
            storageErr instanceof Error ? storageErr.message : 'Cloud storage is misconfigured.'
          ),
        });
        return;
      }

      try {
        const db = getDatabaseAdapter();
        const queuedJob = await db.transaction(async (tx) => {
          const job = await inspectionJobQueue.enqueue(audit.id, audit.user_id ?? null, {}, tx);
          const existingInsp = await tx.get<{ id: string }>(
            'SELECT id FROM audit_inspections WHERE audit_id = ? ORDER BY created_at DESC LIMIT 1',
            [audit.id]
          );
          if (existingInsp) {
            await tx.run(
              `UPDATE audit_inspections
               SET inspection_status = 'pending',
                   error_code = null,
                   error_message = null,
                   completed_at = null
               WHERE id = ?`,
              [existingInsp.id]
            );
          } else {
            await createPendingInspection(audit.id, tx);
          }
          return job;
        });

        const inspection = await getInspectionByAuditId(id);
        res.status(202).json({ data: inspection, jobId: queuedJob.id });
        return;
      } catch (err) {
        if (err instanceof DuplicateActiveInspectionJobError) {
          res.status(409).json({ error: 'An inspection job is already queued or running for this audit.' });
          return;
        }
        res.status(500).json({ error: 'Failed to queue cloud inspection.' });
        return;
      }
    }

    if (isInspectionActive(id)) {
      res.status(409).json({ error: 'An inspection is already running for this audit.' });
      return;
    }

    try {
      const inspection = await runInspection(id);
      res.json({ data: inspection });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : 'Inspection execution failed.';
      if (errMsg.includes('already running')) {
        res.status(409).json({ error: errMsg });
        return;
      }
      res.status(500).json({ error: 'Inspection execution failed.' });
    }
  }
);

// ---- POST /api/audits (JSON body, URL-only mode) ----
router.post('/audits', requireRole(['admin', 'auditor']), async (req: Request, res: Response) => {
  try {
    if (isAuthEnforced() && !req.user?.id) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const parsed = createAuditSchema.parse(req.body);

    // Mode consistency check
    const modeError = validateModeConsistency(
      parsed.input_mode,
      false,
      parsed.target_url
    );
    if (modeError) {
      res.status(400).json({ error: modeError });
      return;
    }

    // Quota enforcement
    if (req.user?.role !== 'admin') {
      if (!req.user?.id) {
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }
      const quotaCheck = await quotaService.checkQuota(req.user.id);
      if (!quotaCheck.allowed) {
        res.status(429).json({ error: quotaCheck.reason, quota: quotaCheck.quota });
        return;
      }
    }

    const audit = await createAudit({
      project_name: parsed.project_name,
      input_mode: parsed.input_mode,
      target_url: parsed.target_url ?? null,
      authorization_confirmed: parsed.authorization_confirmed,
      scope_description: parsed.scope_description,
      user_id: isAuthEnforced() ? req.user!.id : null,
    });

    res.status(201).json({ data: audit });
  } catch (err) {
    if (err instanceof ZodError) {
      const messages = err.errors.map((e) => e.message).join('; ');
      res.status(400).json({ error: messages });
      return;
    }
    throw err;
  }
});

// ---- POST /api/audits/upload (multipart, with file — local storage mode only) ----
router.post(
  '/audits/upload',
  requireRole(['admin', 'auditor']),
  (_req: Request, res: Response, next: NextFunction) => {
    if (config.storage.type === 'vercel_blob') {
      res.status(409).json({
        error: 'Direct private Blob upload is required when cloud storage is configured. Use POST /api/uploads/intents.',
        code: 'DIRECT_UPLOAD_REQUIRED',
      });
      return;
    }
    next();
  },
  (req: Request, res: Response, next: NextFunction) => {
    upload.single('file')(req, res, (err) => {
      if (err) {
        next(err);
        return;
      }
      next();
    });
  },
  async (req: Request, res: Response) => {
    const file = req.file;

    try {
      if (isAuthEnforced() && !req.user?.id) {
        if (file) removeUploadedFile(file.path);
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }

      // Parse and validate body fields
      const parsed = createAuditUploadSchema.parse(req.body);

      // Mode consistency check
      const modeError = validateModeConsistency(
        parsed.input_mode,
        !!file,
        parsed.target_url || undefined
      );
      if (modeError) {
        if (file) removeUploadedFile(file.path);
        res.status(400).json({ error: modeError });
        return;
      }

      // Ensure file is present for modes that require it
      if (!file) {
        res.status(400).json({ error: 'A ZIP file is required.' });
        return;
      }

      // Quota enforcement
      if (req.user?.role !== 'admin') {
        if (!req.user?.id) {
          removeUploadedFile(file.path);
          res.status(401).json({ error: 'Authentication required.' });
          return;
        }
        const quotaCheck = await quotaService.checkQuota(req.user.id, file.size);
        if (!quotaCheck.allowed) {
          removeUploadedFile(file.path);
          res.status(429).json({ error: quotaCheck.reason, quota: quotaCheck.quota });
          return;
        }
      }

      // Validate actual ZIP signature (not just extension)
      const isValidZip = await validateZipFile(file.path);
      if (!isValidZip) {
        res.status(400).json({ error: 'Uploaded file is not a valid ZIP archive.' });
        return;
      }

      const audit = await createAudit({
        project_name: parsed.project_name,
        input_mode: parsed.input_mode,
        target_url: parsed.target_url || null,
        original_filename: file.originalname,
        stored_filename: file.filename,
        uploaded_file_size: file.size,
        authorization_confirmed: true,
        scope_description: parsed.scope_description,
        user_id: isAuthEnforced() ? req.user!.id : null,
      });

      // Automatically initialize and queue project inspection
      await createPendingInspection(audit.id);
      queueInspection(audit.id);

      res.status(201).json({ data: audit });
    } catch (err) {
      // Clean up uploaded file on validation failure
      if (file) removeUploadedFile(file.path);

      if (err instanceof ZodError) {
        const messages = err.errors.map((e) => e.message).join('; ');
        res.status(400).json({ error: messages });
        return;
      }
      throw err;
    }
  }
);

export default router;
