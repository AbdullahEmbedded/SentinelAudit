// ============================================================
// SentinelAudit — Private Vercel Blob Storage Adapter
// Enforces access: 'private' on uploads and server-side retrieval.
// Never exposes Blob URLs or tokens to callers.
// ============================================================

import { Readable } from 'node:stream';
import type { ReadableStream as NodeWebReadableStream } from 'node:stream/web';
import { put, head, del, get, setTtl, issueSignedToken, presignUrl, parseStoreIdFromDelegationToken } from '@vercel/blob';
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

export const BLOB_PRESIGN_API_VERSION = '13';
export const DEFAULT_HEAD_READ_TIMEOUT_MS = 10_000;
/** Shortest integer TTL supported by @vercel/blob@2.9.0 presignUrl() (`ttlDays`: 1..730). */
export const PROVISIONAL_UPLOAD_TTL_DAYS = 1;
const MAX_BLOB_TTL_DAYS = 730;

const DEFAULT_ZIP_CONTENT_TYPES = [
  'application/zip',
  'application/x-zip-compressed',
  'application/octet-stream',
];

function normalizeStoreId(raw: string): string {
  return raw.startsWith('store_') ? raw.slice('store_'.length) : raw;
}

function parseExpectedStoreIdFromRwToken(token: string): string {
  const parts = token.split('_');
  if (
    parts.length < 5 ||
    parts[0] !== 'vercel' ||
    parts[1] !== 'blob' ||
    parts[2] !== 'rw' ||
    !/^[A-Za-z0-9-]+$/.test(parts[3] || '') ||
    !parts[4]
  ) {
    throw new Error(
      'STORAGE_MISCONFIGURED: BLOB_READ_WRITE_TOKEN is malformed or missing store identity.'
    );
  }
  return normalizeStoreId(parts[3]);
}

function verifyDelegationStoreIdentity(delegationToken: string, expectedStoreId: string): string {
  if (typeof parseStoreIdFromDelegationToken !== 'function') {
    throw new Error('STORAGE_MISCONFIGURED: Vercel Blob delegation token parser is unavailable.');
  }
  let rawParsed = '';
  try {
    rawParsed = parseStoreIdFromDelegationToken(delegationToken);
  } catch {
    throw new Error(
      'STORAGE_DELEGATION_TOKEN_INVALID: Delegation token is malformed or missing storeId.'
    );
  }
  const parsedStoreId = typeof rawParsed === 'string' ? normalizeStoreId(rawParsed.trim()) : '';
  if (!parsedStoreId) {
    throw new Error(
      'STORAGE_DELEGATION_TOKEN_INVALID: Delegation token is malformed or missing storeId.'
    );
  }
  if (parsedStoreId !== expectedStoreId) {
    throw new Error(
      'STORAGE_STORE_ID_MISMATCH: Delegation token storeId does not match configured private Blob store.'
    );
  }
  return parsedStoreId;
}

function assertSafeTenantUploadKey(key: string, ownerId: string): string {
  if (!ownerId || typeof ownerId !== 'string' || !ownerId.trim() || ownerId.includes('/') || ownerId.includes('..')) {
    throw new Error('UPLOAD_OWNER_REQUIRED: Valid ownerId is required for upload authorization.');
  }
  const safeKey = sanitizeKey(key);
  const expectedPrefix = `tenants/${ownerId}/uploads/`;
  if (!safeKey.startsWith(expectedPrefix)) {
    throw new Error('UPLOAD_KEY_POLICY_VIOLATION: Object key must reside under the tenant upload prefix.');
  }
  const remainder = safeKey.slice(expectedPrefix.length);
  if (!remainder || remainder.includes('/') || !/^[a-zA-Z0-9._-]+\.zip$/i.test(remainder) || remainder.length <= 4) {
    throw new Error('UPLOAD_KEY_POLICY_VIOLATION: Upload filename must be a safe single-segment .zip object.');
  }
  return safeKey;
}

function sanitizeKey(key: string): string {
  if (!key || typeof key !== 'string' || key.includes('\0') || /^[A-Za-z]:/.test(key) || key.includes('\\')) {
    throw new Error('Invalid storage key: unsafe path characters.');
  }
  const trimmed = key.replace(/^\/+/, '');
  if (!trimmed || trimmed.split('/').some((seg) => seg === '..' || seg === '.')) {
    throw new Error('Invalid storage key: path traversal is prohibited.');
  }
  return trimmed;
}

export class VercelBlobStorageAdapter implements IStorageAdapter {
  public readonly type = 'vercel_blob' as const;
  private readonly expectedStoreId: string;

  constructor(private readonly token: string, options?: { access?: string }) {
    if (!token) {
      throw new Error(
        'STORAGE_MISCONFIGURED: BLOB_READ_WRITE_TOKEN is required when using Vercel Blob storage.'
      );
    }
    if (options?.access !== 'private') {
      throw new Error(
        'STORAGE_POLICY_VIOLATION: VercelBlobStorageAdapter requires explicit private store access ("private").'
      );
    }
    this.expectedStoreId = parseExpectedStoreIdFromRwToken(token);
  }

  public async put(
    key: string,
    data: Buffer | Uint8Array,
    options?: StorageSaveOptions
  ): Promise<StoredObjectMetadata> {
    if (options?.isPrivate === false) {
      throw new Error('STORAGE_POLICY_VIOLATION: Public object uploads are prohibited.');
    }

    const safeKey = sanitizeKey(key);
    const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const contentType = options?.contentType || 'application/octet-stream';

    const blob = await put(safeKey, buffer, {
      access: 'private',
      token: this.token,
      contentType,
      addRandomSuffix: false,
    });

    return {
      key: blob.pathname || safeKey,
      size: buffer.byteLength,
      contentType,
      uploadedAt: new Date().toISOString(),
      ownerId: options?.ownerId ?? null,
      storageType: 'vercel_blob',
      url: undefined, // Never expose Blob URLs for private objects
    };
  }

  public async getStream(key: string, options?: GetStreamOptions): Promise<StoredObjectStream> {
    const safeKey = sanitizeKey(key);
    const signal = options?.signal;

    const toSignalAbortError = (sig: AbortSignal): Error => {
      const reason = sig.reason;
      if (reason instanceof Error) {
        return reason;
      }
      const err = new Error(typeof reason === 'string' && reason ? reason : 'Storage stream request aborted.');
      err.name = 'AbortError';
      return err;
    };

    if (signal?.aborted) {
      throw toSignalAbortError(signal);
    }

    let streamCancelled = false;
    const cancelWebStreamOnce = async (candidate: Awaited<ReturnType<typeof get>> | null | undefined) => {
      if (streamCancelled) return;
      if (candidate && candidate.stream && !candidate.stream.locked) {
        streamCancelled = true;
        await candidate.stream.cancel().catch(() => {});
      }
    };

    const getPromise = get(safeKey, {
      access: 'private',
      token: this.token,
      useCache: false,
      ...(signal ? { abortSignal: signal } : {}),
    });

    // If get() ignores abortSignal and resolves or rejects after caller abort,
    // cancel any returned body stream immediately and prevent unhandled rejections.
    let settledBeforeAbort = false;
    getPromise.then(
      (lateRes) => {
        if (!settledBeforeAbort && signal?.aborted) {
          void cancelWebStreamOnce(lateRes);
        }
      },
      () => {
        // Swallow late rejection after abort
      }
    );

    let res: Awaited<ReturnType<typeof get>>;
    try {
      res = signal
        ? await new Promise<Awaited<ReturnType<typeof get>>>((resolve, reject) => {
            if (signal.aborted) {
              reject(toSignalAbortError(signal));
              return;
            }
            const onAbort = () => reject(toSignalAbortError(signal));
            signal.addEventListener('abort', onAbort, { once: true });
            getPromise.then(
              (val) => {
                signal.removeEventListener('abort', onAbort);
                settledBeforeAbort = true;
                resolve(val);
              },
              (err) => {
                signal.removeEventListener('abort', onAbort);
                settledBeforeAbort = true;
                reject(err);
              }
            );
          })
        : await getPromise;
    } catch (err: unknown) {
      if (signal?.aborted) {
        throw toSignalAbortError(signal);
      }
      if (err instanceof Error && err.message === 'Storage object not found.') {
        throw err;
      }
      throw new Error('STORAGE_GET_FAILED: Failed to retrieve private Blob object stream.');
    }

    if (signal?.aborted) {
      await cancelWebStreamOnce(res);
      throw toSignalAbortError(signal);
    }

    if (!res || res.statusCode !== 200 || !res.stream) {
      await cancelWebStreamOnce(res);
      throw new Error('Storage object not found.');
    }

    const blobUrl = typeof res.blob?.url === 'string' ? res.blob.url : '';
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(blobUrl);
    } catch {
      await cancelWebStreamOnce(res);
      throw new Error('STORAGE_POLICY_VIOLATION: Private Blob object returned an invalid or missing URL.');
    }

    const hostnameLower = parsedUrl.hostname.toLowerCase();
    if (
      parsedUrl.protocol !== 'https:' ||
      !hostnameLower.endsWith('.blob.vercel-storage.com') ||
      hostnameLower.endsWith('.public.blob.vercel-storage.com')
    ) {
      await cancelWebStreamOnce(res);
      throw new Error('STORAGE_POLICY_VIOLATION: Public or untrusted Blob object URL is prohibited.');
    }

    const rawUrlPathname = parsedUrl.pathname.replace(/^\/+/, '');
    let decodedUrlPathname = rawUrlPathname;
    try {
      decodedUrlPathname = decodeURIComponent(rawUrlPathname);
    } catch {
      await cancelWebStreamOnce(res);
      throw new Error('STORAGE_PATHNAME_MISMATCH: Returned private Blob URL pathname is malformed.');
    }
    if (rawUrlPathname !== safeKey && decodedUrlPathname !== safeKey) {
      await cancelWebStreamOnce(res);
      throw new Error('STORAGE_PATHNAME_MISMATCH: Returned Blob URL pathname does not match requested key.');
    }

    const returnedPathname =
      typeof res.blob?.pathname === 'string' ? res.blob.pathname.replace(/^\/+/, '') : '';
    if (!returnedPathname || returnedPathname !== safeKey) {
      await cancelWebStreamOnce(res);
      throw new Error('STORAGE_PATHNAME_MISMATCH: Returned private Blob object pathname does not match requested key.');
    }

    const stream = Readable.fromWeb(res.stream as unknown as NodeWebReadableStream);
    if (signal) {
      const onStreamAbort = () => {
        if (!stream.destroyed) {
          stream.destroy(toSignalAbortError(signal));
        }
      };
      signal.addEventListener('abort', onStreamAbort, { once: true });
      const detach = () => {
        signal.removeEventListener('abort', onStreamAbort);
      };
      stream.once('close', detach);
      stream.once('end', detach);
      stream.once('error', detach);
    }

    return {
      stream,
      contentType: res.blob.contentType || 'application/octet-stream',
      size: res.blob.size,
    };
  }

  public async get(key: string): Promise<Buffer> {
    const { stream } = await this.getStream(key);
    const chunks: Buffer[] = [];
    for await (const chunk of stream) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  public async readHeadBytes(
    key: string,
    maxBytes: number,
    options?: ReadHeadBytesOptions
  ): Promise<StoredObjectHeadBytes | null> {
    const safeKey = sanitizeKey(key);
    const boundedMax = Math.max(1, Math.min(maxBytes, 4096));
    const timeoutMs = options?.timeoutMs && options.timeoutMs > 0 ? options.timeoutMs : DEFAULT_HEAD_READ_TIMEOUT_MS;

    const controller = new AbortController();
    const timeoutErr = new Error('STORAGE_HEAD_READ_TIMEOUT: Timed out reading private object header.');
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort(timeoutErr);
    }, timeoutMs);

    const raceWithAbort = <T>(promise: Promise<T>): Promise<T> => {
      if (controller.signal.aborted) {
        return Promise.reject(timeoutErr);
      }
      return new Promise<T>((resolve, reject) => {
        const onAbort = () => reject(timeoutErr);
        controller.signal.addEventListener('abort', onAbort, { once: true });
        promise.then(
          (val) => {
            controller.signal.removeEventListener('abort', onAbort);
            resolve(val);
          },
          (err) => {
            controller.signal.removeEventListener('abort', onAbort);
            reject(err);
          }
        );
      });
    };

    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let res: Awaited<ReturnType<typeof get>> | null = null;
    let streamOwnershipTransferredToReader = false;
    let streamCancelled = false;

    const cancelUnusedStream = async (candidate: Awaited<ReturnType<typeof get>> | null | undefined) => {
      if (streamCancelled) return;
      if (candidate && candidate.stream && !candidate.stream.locked) {
        streamCancelled = true;
        await candidate.stream.cancel().catch(() => {});
      }
    };

    try {
      const getPromise = get(safeKey, {
        access: 'private',
        token: this.token,
        useCache: false,
        abortSignal: controller.signal,
      });

      // If get() ignores abortSignal and settles after timeout, cancel any late stream immediately.
      let getSettledBeforeAbort = false;
      getPromise.then(
        (lateRes) => {
          if (!getSettledBeforeAbort && (timedOut || controller.signal.aborted)) {
            void cancelUnusedStream(lateRes);
          }
        },
        () => {
          // Suppress late rejection after timeout so zero unhandled rejections escape.
        }
      );

      try {
        res = await raceWithAbort(getPromise);
        getSettledBeforeAbort = true;
      } catch (err) {
        if (timedOut || controller.signal.aborted || (err instanceof Error && err.message.includes('STORAGE_HEAD_READ_TIMEOUT'))) {
          throw timeoutErr;
        }
        return null;
      }

      if (timedOut || controller.signal.aborted) {
        await cancelUnusedStream(res);
        throw timeoutErr;
      }

      if (!res || res.statusCode !== 200 || !res.stream) {
        await cancelUnusedStream(res);
        return null;
      }

      const blobUrl = res.blob.url || '';
      const isPrivate = !/\.public\.blob\.vercel-storage\.com/i.test(blobUrl);

      reader = res.stream.getReader();
      streamOwnershipTransferredToReader = true;
      const chunks: Buffer[] = [];
      let collected = 0;

      while (collected < boundedMax) {
        const { done, value } = await raceWithAbort(reader.read());
        if (done || !value) break;
        const buf = Buffer.from(value);
        chunks.push(buf);
        collected += buf.byteLength;
      }

      return {
        key: res.blob.pathname || safeKey,
        bytes: Buffer.concat(chunks).subarray(0, boundedMax),
        size: res.blob.size,
        contentType: res.blob.contentType || 'application/octet-stream',
        isPrivate,
      };
    } catch (err) {
      if (timedOut || (err instanceof Error && err.message.includes('STORAGE_HEAD_READ_TIMEOUT'))) {
        throw timeoutErr;
      }
      throw new Error('STORAGE_HEAD_READ_FAILED: Failed reading private object header.');
    } finally {
      clearTimeout(timer);
      if (reader) {
        if (!streamCancelled) {
          streamCancelled = true;
          await reader.cancel().catch(() => {});
        }
        try {
          reader.releaseLock();
        } catch {
          // Already released or closed
        }
        reader = null;
      } else if (!streamOwnershipTransferredToReader) {
        await cancelUnusedStream(res);
      }
    }
  }

  public async exists(key: string): Promise<boolean> {
    try {
      const meta = await this.getMetadata(key);
      return meta !== null;
    } catch {
      return false;
    }
  }

  public async delete(key: string): Promise<void> {
    const safeKey = sanitizeKey(key);
    await del(safeKey, { token: this.token });
  }

  public async getMetadata(key: string): Promise<StoredObjectMetadata | null> {
    const safeKey = sanitizeKey(key);
    try {
      const blob = await head(safeKey, { token: this.token });
      return {
        key: blob.pathname || safeKey,
        size: blob.size,
        contentType: blob.contentType,
        uploadedAt: blob.uploadedAt.toISOString(),
        ownerId: null,
        storageType: 'vercel_blob',
        url: undefined, // Never expose Blob URLs
      };
    } catch {
      return null;
    }
  }

  public async clearObjectTtl(key: string): Promise<void> {
    const safeKey = sanitizeKey(key);
    const rawResult = (await setTtl(safeKey, {
      ttlDays: null,
      token: this.token,
    })) as unknown;

    if (!rawResult || typeof rawResult !== 'object' || Array.isArray(rawResult)) {
      throw new Error(
        'STORAGE_TTL_CLEAR_INVALID: Storage provider returned an empty or malformed TTL response.'
      );
    }

    const result = rawResult as {
      pathname?: unknown;
      ttlDays?: unknown;
      error?: unknown;
    };

    if ('error' in result && result.error !== undefined && result.error !== null) {
      throw new Error(
        'STORAGE_TTL_CLEAR_FAILED: Storage provider reported an error clearing provisional object TTL.'
      );
    }

    if (typeof result.pathname !== 'string' || result.pathname !== safeKey) {
      throw new Error(
        'STORAGE_TTL_CLEAR_INVALID: Storage provider TTL clear pathname mismatch.'
      );
    }

    if (result.ttlDays !== null) {
      throw new Error(
        'STORAGE_TTL_CLEAR_INVALID: Storage provider did not confirm null TTL after clear request.'
      );
    }
  }

  public async generateUploadToken(
    key: string,
    ownerId: string,
    maxBytes: number,
    options?: UploadTokenOptions
  ): Promise<UploadAuthorizationResult> {
    if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
      throw new Error('UPLOAD_LIMIT_INVALID: maxBytes must be a positive finite integer.');
    }
    const safeKey = assertSafeTenantUploadKey(key, ownerId);
    const nowMs = Date.now();
    const requestedValidUntil =
      options?.expiresAtMs !== undefined
        ? Math.trunc(options.expiresAtMs)
        : Math.trunc(nowMs + (options?.ttlMs ?? 15 * 60 * 1000));
    if (!Number.isSafeInteger(requestedValidUntil) || requestedValidUntil <= nowMs) {
      throw new Error('UPLOAD_EXPIRY_INVALID: Upload authorization expiry must be in the future.');
    }

    if (options?.ttlDays !== undefined) {
      if (!Number.isInteger(options.ttlDays) || options.ttlDays < 1 || options.ttlDays > MAX_BLOB_TTL_DAYS) {
        throw new Error(
          `UPLOAD_TTL_INVALID: ttlDays must be an integer between 1 and ${MAX_BLOB_TTL_DAYS}.`
        );
      }
    }

    const allowedContentTypes =
      options?.allowedContentTypes && options.allowedContentTypes.length > 0
        ? options.allowedContentTypes
        : DEFAULT_ZIP_CONTENT_TYPES;

    const signedToken = await issueSignedToken({
      token: this.token,
      pathname: safeKey,
      operations: ['put'],
      maximumSizeInBytes: maxBytes,
      allowedContentTypes,
      validUntil: requestedValidUntil,
    });

    // Fail closed on malformed or cross-store delegation tokens (never fall back silently).
    const storeId = verifyDelegationStoreIdentity(signedToken.delegationToken, this.expectedStoreId);

    const sdkValidUntil =
      typeof signedToken.validUntil === 'number' && Number.isFinite(signedToken.validUntil)
        ? Math.trunc(signedToken.validUntil)
        : requestedValidUntil;
    let effectiveValidUntil = Math.min(requestedValidUntil, sdkValidUntil);
    if (!Number.isSafeInteger(effectiveValidUntil) || effectiveValidUntil <= Date.now()) {
      throw new Error('UPLOAD_EXPIRY_INVALID: Issued upload authorization already expired.');
    }

    // Note on @vercel/blob@2.9.0: presignUrl() signs constraints (pathname, validUntil, size,
    // content types, overwrite, random suffix, ttlDays), while access='private' is transmitted
    // as the header x-vercel-blob-access and enforced server-side by the private Blob store.
    const { presignedUrl } = await presignUrl(signedToken, {
      operation: 'put',
      access: 'private',
      pathname: safeKey,
      validUntil: effectiveValidUntil,
      maximumSizeInBytes: maxBytes,
      allowedContentTypes,
      allowOverwrite: false,
      addRandomSuffix: false,
      ...(options?.ttlDays !== undefined ? { ttlDays: options.ttlDays } : {}),
    });

    let parsedPresignedUrl: URL;
    try {
      parsedPresignedUrl = new URL(presignedUrl);
    } catch {
      throw new Error('STORAGE_PRESIGN_INVALID: Presigned upload URL is not a valid URL.');
    }
    if (
      parsedPresignedUrl.protocol !== 'https:' ||
      /\.public\.blob\.vercel-storage\.com$/i.test(parsedPresignedUrl.hostname)
    ) {
      throw new Error(
        'STORAGE_POLICY_VIOLATION: Presigned upload URL must target an HTTPS non-public endpoint.'
      );
    }
    if (parsedPresignedUrl.searchParams.get('pathname') !== safeKey) {
      throw new Error('STORAGE_PRESIGN_INVALID: Presigned upload URL pathname mismatch.');
    }
    const urlValidUntilRaw = parsedPresignedUrl.searchParams.get('vercel-blob-valid-until');
    if (urlValidUntilRaw !== null) {
      const urlValidUntil = Number(urlValidUntilRaw);
      if (Number.isSafeInteger(urlValidUntil) && urlValidUntil > 0) {
        effectiveValidUntil = Math.min(effectiveValidUntil, urlValidUntil);
      }
    }

    const headers: Record<string, string> = {
      'content-type': 'application/zip',
      'x-content-type': 'application/zip',
      'x-vercel-blob-access': 'private',
      'x-api-version': BLOB_PRESIGN_API_VERSION,
      'x-vercel-blob-store-id': storeId,
    };

    return {
      token: signedToken.delegationToken,
      presignedUrl,
      headers,
      key: safeKey,
      expiresAt: new Date(effectiveValidUntil).toISOString(),
      allowedContentTypes,
      maxBytes,
    };
  }
}
