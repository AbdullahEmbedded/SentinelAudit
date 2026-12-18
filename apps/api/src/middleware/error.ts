// ============================================================
// SentinelAudit — Error Handling Middleware
// ============================================================

import type { Request, Response, NextFunction } from 'express';
import multer from 'multer';
import { config } from '../config/index.js';

/**
 * Global error handler.
 * Returns safe JSON errors without exposing internal details.
 */
export function errorHandler(
  err: Error,
  _req: Request,
  res: Response,
  _next: NextFunction
): void {
  // Handle Multer errors
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      res.status(413).json({
        error: `File too large. Maximum upload size is ${config.uploads.maxSizeMB} MB.`,
      });
      return;
    }
    if (err.code === 'LIMIT_FILE_COUNT') {
      res.status(400).json({ error: 'Only one file may be uploaded per request.' });
      return;
    }
    res.status(400).json({ error: 'Upload error.' });
    return;
  }

  // Handle known validation errors from multer file filter
  if (err.message === 'Only ZIP files are accepted.') {
    res.status(400).json({ error: err.message });
    return;
  }

  // Generic server error — do not expose internals
  console.error('[SentinelAudit] Unhandled error:', err.message);
  res.status(500).json({ error: 'Internal server error.' });
}
