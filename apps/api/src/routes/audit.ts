// ============================================================
// SentinelAudit — Audit Routes
// ============================================================

import { Router } from 'express';
import { createAuditSchema, createAuditUploadSchema, validateModeConsistency } from '../validators/audit.js';
import { createAudit, getAuditById, getAllAudits } from '../services/audit.js';
import {
  getInspectionByAuditId,
  createPendingInspection,
  runInspection,
  queueInspection,
  isInspectionActive,
} from '../services/inspection.js';
import { upload, validateZipFile, removeUploadedFile } from '../middleware/upload.js';
import { config } from '../config/index.js';
import type { Request, Response, NextFunction } from 'express';
import { ZodError } from 'zod';

const router = Router();

// ---- GET /api/health ----
router.get('/health', (_req: Request, res: Response) => {
  res.json({
    status: 'ok',
    version: config.version,
    timestamp: new Date().toISOString(),
  });
});

// ---- GET /api/audits ----
router.get('/audits', (_req: Request, res: Response) => {
  const audits = getAllAudits();
  res.json({ data: audits });
});

// ---- GET /api/audits/:id ----
router.get('/audits/:id', (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const audit = getAuditById(id);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }
  res.json({ data: audit });
});

// ---- GET /api/audits/:id/inspection ----
router.get('/audits/:id/inspection', (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const audit = getAuditById(id);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }

  const inspection = getInspectionByAuditId(id);
  if (!inspection) {
    // If audit has an archive and inspection hasn't been created yet, return pending
    if (audit.input_mode !== 'url_only' && audit.stored_filename) {
      const pending = createPendingInspection(id);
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
router.get('/audits/:id/technologies', (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const audit = getAuditById(id);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }

  const inspection = getInspectionByAuditId(id);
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

// ---- POST /api/audits/:id/inspect (Manual Trigger / Retry) ----
router.post('/api/audits/:id/inspect', async (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const audit = getAuditById(id);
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

  try {
    const inspection = await runInspection(id);
    res.json({ data: inspection });
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Inspection execution failed.';
    if (errMsg.includes('already running')) {
      res.status(409).json({ error: errMsg });
      return;
    }
    res.status(500).json({ error: errMsg });
  }
});

// Also support route without /api prefix when mounted under /api router
router.post('/audits/:id/inspect', async (req: Request, res: Response) => {
  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const audit = getAuditById(id);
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
    res.status(500).json({ error: errMsg });
  }
});

// ---- POST /api/audits (JSON body, URL-only mode) ----
router.post('/audits', (req: Request, res: Response) => {
  try {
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

    const audit = createAudit({
      project_name: parsed.project_name,
      input_mode: parsed.input_mode,
      target_url: parsed.target_url ?? null,
      authorization_confirmed: parsed.authorization_confirmed,
      scope_description: parsed.scope_description,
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

// ---- POST /api/audits/upload (multipart, with file) ----
router.post(
  '/audits/upload',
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

      // Validate actual ZIP signature (not just extension)
      const isValidZip = await validateZipFile(file.path);
      if (!isValidZip) {
        res.status(400).json({ error: 'Uploaded file is not a valid ZIP archive.' });
        return;
      }

      const audit = createAudit({
        project_name: parsed.project_name,
        input_mode: parsed.input_mode,
        target_url: parsed.target_url || null,
        original_filename: file.originalname,
        stored_filename: file.filename,
        uploaded_file_size: file.size,
        authorization_confirmed: true,
        scope_description: parsed.scope_description,
      });

      // Automatically initialize and queue project inspection
      createPendingInspection(audit.id);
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
