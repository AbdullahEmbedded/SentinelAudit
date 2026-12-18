// ============================================================
// SentinelAudit — Storage Abstraction Layer
// Supports Local Filesystem (offline dev) and Private Vercel Blob (cloud)
// ============================================================

import type { Readable } from 'node:stream';

export interface StorageSaveOptions {
  contentType?: string;
  ownerId?: string | null;
  isPrivate?: boolean;
}

export interface StoredObjectMetadata {
  key: string;
  size: number;
  contentType: string;
  uploadedAt: string;
  ownerId?: string | null;
  storageType: 'local' | 'vercel_blob';
  url?: string;
}

export interface StoredObjectStream {
  stream: Readable;
  contentType: string;
  size?: number;
}

export interface StoredObjectHeadBytes {
  key: string;
  bytes: Buffer;
  size: number;
  contentType: string;
  isPrivate: boolean;
}

export interface UploadTokenOptions {
  allowedContentTypes?: string[];
  ttlMs?: number;
  /** Authoritative absolute expiration timestamp (ms since epoch) shared with DB upload_intents.expires_at */
  expiresAtMs?: number;
  /** Optional provisional Blob TTL in days (1-730), signed into presigned PUT URL */
  ttlDays?: number;
}

export interface ReadHeadBytesOptions {
  timeoutMs?: number;
}

export interface GetStreamOptions {
  signal?: AbortSignal;
}

export interface UploadAuthorizationResult {
  token: string;
  presignedUrl?: string;
  headers?: Record<string, string>;
  key: string;
  expiresAt: string;
  allowedContentTypes?: string[];
  maxBytes?: number;
}

export interface IStorageAdapter {
  readonly type: 'local' | 'vercel_blob';

  /** Store data buffer into storage */
  put(key: string, data: Buffer | Uint8Array, options?: StorageSaveOptions): Promise<StoredObjectMetadata>;

  /** Retrieve file content as Buffer */
  get(key: string): Promise<Buffer>;

  /** Retrieve file content as a readable stream without exposing storage URLs */
  getStream(key: string, options?: GetStreamOptions): Promise<StoredObjectStream>;

  /** Read at most `maxBytes` from the head of a stored object without buffering/downloading the whole file */
  readHeadBytes(key: string, maxBytes: number, options?: ReadHeadBytesOptions): Promise<StoredObjectHeadBytes | null>;

  /** Check if file exists */
  exists(key: string): Promise<boolean>;

  /** Delete a stored object */
  delete(key: string): Promise<void>;

  /** Get metadata of a stored object */
  getMetadata(key: string): Promise<StoredObjectMetadata | null>;

  /**
   * Generates a signed client upload authorization or presigned URL.
   * Enables direct browser-to-private-Blob uploads without proxying heavy payloads through serverless functions.
   */
  generateUploadToken(
    key: string,
    ownerId: string,
    maxBytes: number,
    options?: UploadTokenOptions
  ): Promise<UploadAuthorizationResult>;

  /** Clears any provisional TTL on a finalized object (no-op on local storage) */
  clearObjectTtl(key: string): Promise<void>;
}
