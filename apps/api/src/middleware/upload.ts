// ============================================================
// SentinelAudit — Upload Middleware (Multer + ZIP Validation)
// ============================================================

import multer from 'multer';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { config } from '../config/index.js';

// Ensure upload directory exists in local storage mode
if (config.storage.type !== 'vercel_blob') {
  fs.mkdirSync(config.uploads.dir, { recursive: true });
}

/** ZIP magic bytes: PK\x03\x04 */
const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);

/** Validate that buffer starts with ZIP signature */
export function isZipSignature(buffer: Buffer): boolean {
  if (buffer.length < 4) return false;
  return buffer.subarray(0, 4).equals(ZIP_MAGIC);
}

/** Multer storage with random filenames */
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    try {
      fs.mkdirSync(config.uploads.dir, { recursive: true });
      cb(null, config.uploads.dir);
    } catch (err) {
      cb(err as Error, config.uploads.dir);
    }
  },
  filename: (_req, _file, cb) => {
    // Generate a random filename — never use the original
    const randomName = crypto.randomBytes(32).toString('hex');
    cb(null, `${randomName}.zip`);
  },
});

/** Multer file filter: check extension only (signature checked after upload) */
function fileFilter(
  _req: Express.Request,
  file: Express.Multer.File,
  cb: multer.FileFilterCallback
): void {
  const ext = path.extname(file.originalname).toLowerCase();
  if (ext !== '.zip') {
    cb(new Error('Only ZIP files are accepted.'));
    return;
  }
  cb(null, true);
}

/** Configured multer upload instance */
export const upload = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: config.uploads.maxSizeBytes,
    files: 1,
  },
});

/**
 * Post-upload ZIP signature validation.
 * Returns true if the file has a valid ZIP header, false otherwise.
 * Cleans up the file if invalid.
 */
export async function validateZipFile(filePath: string): Promise<boolean> {
  try {
    const fd = fs.openSync(filePath, 'r');
    const buffer = Buffer.alloc(4);
    try {
      if (fs.readSync(fd, buffer, 0, 4, 0) !== 4) throw new Error('Incomplete ZIP signature');
    } finally {
      fs.closeSync(fd);
    }

    if (!isZipSignature(buffer)) {
      // Clean up invalid file
      fs.unlinkSync(filePath);
      return false;
    }

    return true;
  } catch {
    // Clean up on error
    try {
      fs.unlinkSync(filePath);
    } catch {
      // File may not exist
    }
    return false;
  }
}

/**
 * Remove an uploaded file (for cleanup on validation failure).
 */
export function removeUploadedFile(filePath: string): void {
  try {
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch {
    // Best-effort cleanup
  }
}
