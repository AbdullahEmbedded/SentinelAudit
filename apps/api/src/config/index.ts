// ============================================================
// SentinelAudit — Application Configuration
// ============================================================

import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..', '..', '..', '..');

export const config = {
  port: parseInt(process.env.API_PORT || '4170', 10),
  host: process.env.API_HOST || '127.0.0.1',
  version: '1.0.0',

  db: {
    path: path.resolve(projectRoot, process.env.DB_PATH || 'data/sentinelaudit.db'),
  },

  uploads: {
    dir: path.resolve(projectRoot, process.env.UPLOAD_DIR || 'data/uploads'),
    quarantineDir: path.resolve(projectRoot, process.env.QUARANTINE_DIR || 'data/quarantine'),
    workspacesDir: path.resolve(projectRoot, process.env.WORKSPACES_DIR || 'data/workspaces'),
    maxSizeMB: parseInt(process.env.MAX_UPLOAD_SIZE_MB || '50', 10),
    maxSizeBytes: parseInt(process.env.MAX_UPLOAD_SIZE_MB || '50', 10) * 1024 * 1024,
  },

  extraction: {
    maxArchiveBytes: parseInt(process.env.MAX_UPLOAD_SIZE_MB || '50', 10) * 1024 * 1024,
    maxUncompressedBytes: parseInt(process.env.MAX_UNCOMPRESSED_MB || '500', 10) * 1024 * 1024,
    maxFileBytes: parseInt(process.env.MAX_INDIVIDUAL_FILE_MB || '100', 10) * 1024 * 1024,
    maxEntries: parseInt(process.env.MAX_ARCHIVE_ENTRIES || '20000', 10),
    maxRatio: parseInt(process.env.MAX_COMPRESSION_RATIO || '100', 10),
    maxPathLength: parseInt(process.env.MAX_PATH_LENGTH || '240', 10),
    maxMetadataFileBytes: 1024 * 1024, // 1 MB
    concurrency: 2,
  },

  cors: {
    origin: process.env.CORS_ORIGIN || 'http://127.0.0.1:5173',
  },

  rateLimit: {
    windowMs: 15 * 60 * 1000, // 15 minutes
    maxRequests: 100,
    uploadMaxRequests: 20,
  },
} as const;
