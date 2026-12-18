// ============================================================
// SentinelAudit — Local Filesystem Storage Adapter
// ============================================================

import fs from 'node:fs';
import path from 'node:path';
import type {
  GetStreamOptions,
  IStorageAdapter,
  ReadHeadBytesOptions,
  StorageSaveOptions,
  StoredObjectHeadBytes,
  StoredObjectMetadata,
  StoredObjectStream,
  UploadAuthorizationResult,
  UploadTokenOptions,
} from './adapter.js';

export class LocalStorageAdapter implements IStorageAdapter {
  public readonly type = 'local' as const;

  constructor(private readonly baseDir: string) {
    if (!fs.existsSync(baseDir)) {
      fs.mkdirSync(baseDir, { recursive: true });
    }
  }

  private resolvePath(key: string): string {
    if (!key || typeof key !== 'string' || key.includes('\0') || /^[A-Za-z]:/.test(key) || key.includes('\\')) {
      throw new Error('Invalid storage key: unsafe path characters.');
    }
    const trimmed = key.replace(/^\/+/, '');
    if (!trimmed || trimmed.split('/').some((seg) => seg === '..' || seg === '.')) {
      throw new Error('Invalid storage key: path traversal is prohibited.');
    }
    const resolvedBase = path.resolve(this.baseDir);
    const resolvedTarget = path.resolve(resolvedBase, trimmed);
    const rel = path.relative(resolvedBase, resolvedTarget);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new Error('Invalid storage key: path escapes storage root.');
    }
    return resolvedTarget;
  }

  public async put(
    key: string,
    data: Buffer | Uint8Array,
    options?: StorageSaveOptions
  ): Promise<StoredObjectMetadata> {
    const filePath = this.resolvePath(key);
    const dir = path.dirname(filePath);

    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    fs.writeFileSync(filePath, data);
    const stats = fs.statSync(filePath);

    return {
      key,
      size: stats.size,
      contentType: options?.contentType || 'application/octet-stream',
      uploadedAt: stats.mtime.toISOString(),
      ownerId: options?.ownerId ?? null,
      storageType: 'local',
      url: undefined, // Local storage files do not have public URLs
    };
  }

  public async get(key: string): Promise<Buffer> {
    const filePath = this.resolvePath(key);
    if (!fs.existsSync(filePath)) {
      throw new Error(`Storage object not found: ${key}`);
    }
    return fs.readFileSync(filePath);
  }

  public async getStream(key: string, options?: GetStreamOptions): Promise<StoredObjectStream> {
    const signal = options?.signal;
    if (signal?.aborted) {
      const reason = signal.reason;
      if (reason instanceof Error) {
        throw reason;
      }
      const abortErr = new Error(typeof reason === 'string' && reason ? reason : 'Storage stream aborted.');
      abortErr.name = 'AbortError';
      throw abortErr;
    }

    const filePath = this.resolvePath(key);
    if (!fs.existsSync(filePath)) {
      throw new Error('Storage object not found.');
    }
    const stats = fs.statSync(filePath);
    const stream = fs.createReadStream(filePath);

    if (signal) {
      const onAbort = () => {
        if (!stream.destroyed) {
          const reason = signal.reason;
          if (reason instanceof Error) {
            stream.destroy(reason);
          } else {
            const abortErr = new Error(typeof reason === 'string' && reason ? reason : 'Storage stream aborted.');
            abortErr.name = 'AbortError';
            stream.destroy(abortErr);
          }
        }
      };
      signal.addEventListener('abort', onAbort, { once: true });
      const detach = () => {
        signal.removeEventListener('abort', onAbort);
      };
      stream.once('close', detach);
      stream.once('end', detach);
      stream.once('error', detach);
    }

    return {
      stream,
      contentType: 'application/octet-stream',
      size: stats.size,
    };
  }

  public async readHeadBytes(
    key: string,
    maxBytes: number,
    _options?: ReadHeadBytesOptions
  ): Promise<StoredObjectHeadBytes | null> {
    const filePath = this.resolvePath(key);
    if (!fs.existsSync(filePath)) {
      return null;
    }
    const stats = fs.statSync(filePath);
    const boundedMax = Math.max(1, Math.min(maxBytes, 4096));
    const buf = Buffer.alloc(boundedMax);
    const fd = fs.openSync(filePath, 'r');
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(fd, buf, 0, boundedMax, 0);
    } finally {
      fs.closeSync(fd);
    }
    return {
      key,
      bytes: buf.subarray(0, bytesRead),
      size: stats.size,
      contentType: 'application/octet-stream',
      isPrivate: true,
    };
  }

  public async exists(key: string): Promise<boolean> {
    const filePath = this.resolvePath(key);
    return fs.existsSync(filePath);
  }

  public async delete(key: string): Promise<void> {
    const filePath = this.resolvePath(key);
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  }

  public async getMetadata(key: string): Promise<StoredObjectMetadata | null> {
    const filePath = this.resolvePath(key);
    if (!fs.existsSync(filePath)) {
      return null;
    }
    const stats = fs.statSync(filePath);
    return {
      key,
      size: stats.size,
      contentType: 'application/octet-stream',
      uploadedAt: stats.mtime.toISOString(),
      ownerId: null,
      storageType: 'local',
    };
  }

  public async generateUploadToken(
    _key: string,
    _ownerId: string,
    _maxBytes: number,
    _options?: UploadTokenOptions
  ): Promise<UploadAuthorizationResult> {
    throw new Error('UPLOAD_TOKEN_UNSUPPORTED: Direct cloud upload tokens require Vercel Blob storage.');
  }

  public async clearObjectTtl(_key: string): Promise<void> {
    // No-op on local filesystem storage
  }
}
