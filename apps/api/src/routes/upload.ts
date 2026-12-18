// ============================================================
// SentinelAudit — Authenticated Private Blob Upload Intent Routes
// ============================================================

import { Router, type Request, type Response } from 'express';
import { ZodError } from 'zod';
import { authenticateRequest, requireRole } from '../auth/middleware.js';
import {
  cancelUploadIntent,
  createUploadIntent,
  finalizeUploadIntent,
  finalizeUploadIntentSchema,
  UploadIntentError,
} from '../services/upload-intent.js';

const router = Router();

router.use(authenticateRequest);

function handleUploadRouteError(err: unknown, res: Response): void {
  if (err instanceof UploadIntentError) {
    res.status(err.statusCode).json({ error: err.message, code: err.code });
    return;
  }
  if (err instanceof ZodError) {
    const messages = err.errors.map((e) => e.message).join('; ');
    res.status(400).json({ error: messages, code: 'VALIDATION_ERROR' });
    return;
  }
  throw err;
}

// ---- POST /api/uploads/intents ----
router.post('/intents', requireRole(['admin', 'auditor']), async (req: Request, res: Response) => {
  try {
    if (!req.user?.id) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const result = await createUploadIntent(req.body, req.user);
    res.status(201).json({ data: result });
  } catch (err) {
    handleUploadRouteError(err, res);
  }
});

// ---- POST /api/uploads/intents/:intentId/finalize ----
router.post(
  '/intents/:intentId/finalize',
  requireRole(['admin', 'auditor']),
  async (req: Request, res: Response) => {
    try {
      if (!req.user?.id) {
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }

      const intentId = Array.isArray(req.params.intentId) ? req.params.intentId[0] : req.params.intentId;
      const hints = finalizeUploadIntentSchema.parse(req.body);
      const result = await finalizeUploadIntent(intentId, req.user, hints);
      res.status(200).json({ data: result });
    } catch (err) {
      handleUploadRouteError(err, res);
    }
  }
);

// ---- POST /api/uploads/intents/:intentId/cancel ----
router.post(
  '/intents/:intentId/cancel',
  requireRole(['admin', 'auditor']),
  async (req: Request, res: Response) => {
    try {
      if (!req.user?.id) {
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }

      const intentId = Array.isArray(req.params.intentId) ? req.params.intentId[0] : req.params.intentId;
      const result = await cancelUploadIntent(intentId, req.user);
      res.status(200).json({ data: result });
    } catch (err) {
      handleUploadRouteError(err, res);
    }
  }
);

export default router;
