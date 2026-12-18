// ============================================================
// SentinelAudit — Storage Factory Entrypoint
// ============================================================

import { config, resolveBlobAccess } from '../config/index.js';
import type { IStorageAdapter } from './adapter.js';
import { LocalStorageAdapter } from './local-adapter.js';
import { VercelBlobStorageAdapter } from './blob-adapter.js';

let storageInstance: IStorageAdapter | null = null;

export function getStorage(): IStorageAdapter {
  if (storageInstance) {
    return storageInstance;
  }

  if (config.storage.type === 'vercel_blob') {
    // Fail closed if STORAGE_TYPE=vercel_blob lacks BLOB_READ_WRITE_TOKEN or explicit BLOB_STORE_ACCESS=private
    const access = resolveBlobAccess(config.storage.blobAccess, 'vercel_blob');
    storageInstance = new VercelBlobStorageAdapter(config.storage.blobToken, { access });
  } else {
    // Default to local filesystem storage
    storageInstance = new LocalStorageAdapter(config.uploads.dir);
  }

  return storageInstance;
}

/**
 * Resets cached storage instance (for isolated unit/integration tests).
 */
export function resetStorageInstance(): void {
  storageInstance = null;
}

export * from './adapter.js';
export * from './local-adapter.js';
export * from './blob-adapter.js';
