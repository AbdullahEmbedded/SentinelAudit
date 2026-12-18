// ============================================================
// SentinelAudit — Public configuration endpoint
// ============================================================

import { Router } from 'express';
import { config } from '../config/index.js';

const router = Router();

// Expose only non‑sensitive configuration values
router.get('/config', (_req, res) => {
  res.json({
    maxUploadBytes: config.uploads.maxSizeBytes,
    uploadMode: config.storage.type === 'vercel_blob' ? 'direct_blob' : 'local_multipart',
  });
});

export default router;
