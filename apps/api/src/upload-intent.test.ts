// ============================================================
// SentinelAudit — Batch C3: Secure Private Blob Upload Intent Tests (Tests A–K)
// Verifies authenticated intent issuance, presigned private PUT authorization,
// bounded ZIP finalization, atomic queueing, tenant isolation, expiry/cleanup,
// local/cloud compatibility, and end-to-end C2/C2.2.3 worker integration.
// Zero real Vercel Blob or Neon network requests are used.
// ============================================================

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Express } from 'express';
import { buildZipBuffer } from './test-helpers/zip-builder.js';

interface MockBlobRecord {
  data: Buffer;
  contentType: string;
  uploadedAt: Date;
  url: string;
  access: 'private' | 'public';
  ttlDays?: number | null;
}

const blobStore = new Map<string, MockBlobRecord>();
const mockPut = vi.fn();
const mockGet = vi.fn();
const mockHead = vi.fn();
const mockDel = vi.fn();
const mockSetTtl = vi.fn();
const mockIssueSignedToken = vi.fn();
const mockPresignUrl = vi.fn();
const mockParseStoreIdFromDelegationToken = vi.fn();

vi.mock('@vercel/blob', () => ({
  put: mockPut,
  get: mockGet,
  head: mockHead,
  del: mockDel,
  setTtl: mockSetTtl,
  issueSignedToken: mockIssueSignedToken,
  presignUrl: mockPresignUrl,
  parseStoreIdFromDelegationToken: mockParseStoreIdFromDelegationToken,
}));

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(here, '..', '..', '..', 'data');
const testId = crypto.randomBytes(6).toString('hex');
const dbFile = path.resolve(dataDir, `test-upload-c3-${testId}.db`);
const testTmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), `sa-c3-tmp-${testId}-`));

let app: Express;
let config: typeof import('./config/index.js').config;
let dbMod: typeof import('./db/index.js');
let storageMod: typeof import('./storage/index.js');
let authService: typeof import('./auth/service.js').authService;
let inspectionQueueMod: typeof import('./jobs/inspection-queue.js');
let inspectionService: typeof import('./services/inspection.js');
let uploadIntentService: typeof import('./services/upload-intent.js');
let workerMod: typeof import('./worker.js');

const TEST_BLOB_TOKEN = 'vercel_blob_rw_storec3test_secret_token';

function setupMockBlobImpl() {
  mockPut.mockImplementation(async (pathname: string, body: Buffer, opts: { access: 'private' | 'public'; contentType?: string }) => {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
    const url = `https://store-c3.private.blob.vercel-storage.com/${pathname}`;
    blobStore.set(pathname, {
      data: buf,
      contentType: opts?.contentType || 'application/zip',
      uploadedAt: new Date(),
      url,
      access: opts?.access || 'private',
    });
    return {
      url,
      downloadUrl: `${url}?download=1`,
      pathname,
      contentType: opts?.contentType || 'application/zip',
      contentDisposition: 'inline',
      etag: 'etag-c3',
    };
  });

  mockGet.mockImplementation(async (pathname: string, opts: { access: string }) => {
    if (opts?.access !== 'private') {
      throw new Error('Private access required');
    }
    const entry = blobStore.get(pathname);
    if (!entry) return null;
    const webStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(entry.data));
        controller.close();
      },
    });
    return {
      statusCode: 200,
      stream: webStream,
      headers: new Headers(),
      blob: {
        url: entry.url,
        downloadUrl: `${entry.url}?download=1`,
        pathname,
        contentType: entry.contentType,
        size: entry.data.byteLength,
        contentDisposition: 'inline',
        cacheControl: 'private, no-cache',
        uploadedAt: entry.uploadedAt,
        etag: 'etag-c3',
      },
    };
  });

  mockHead.mockImplementation(async (pathname: string) => {
    const entry = blobStore.get(pathname);
    if (!entry) throw new Error('Not found');
    return {
      url: entry.url,
      downloadUrl: `${entry.url}?download=1`,
      pathname,
      contentType: entry.contentType,
      size: entry.data.byteLength,
      contentDisposition: 'inline',
      cacheControl: 'private, no-cache',
      uploadedAt: entry.uploadedAt,
      etag: 'etag-c3',
    };
  });

  mockDel.mockImplementation(async (pathnameOrArr: string | string[]) => {
    const keys = Array.isArray(pathnameOrArr) ? pathnameOrArr : [pathnameOrArr];
    for (const k of keys) {
      blobStore.delete(k);
    }
  });

  mockSetTtl.mockImplementation(
    async (pathnameOrArr: string | string[], opts: { ttlDays: number | null }) => {
      const keys = Array.isArray(pathnameOrArr) ? pathnameOrArr : [pathnameOrArr];
      for (const k of keys) {
        const entry = blobStore.get(k);
        if (entry) {
          entry.ttlDays = opts.ttlDays;
        }
      }
      return {
        url: `https://store-c3.private.blob.vercel-storage.com/${keys[0]}`,
        pathname: keys[0],
        ttlDays: opts.ttlDays,
      };
    }
  );

  mockIssueSignedToken.mockImplementation(
    async (opts: {
      token: string;
      pathname: string;
      operations?: string[];
      maximumSizeInBytes?: number;
      allowedContentTypes?: string[];
      validUntil?: number;
    }) => ({
      delegationToken: `deleg-${opts.pathname}`,
      clientSigningToken: 'c3-internal-signing-secret',
      validUntil: opts.validUntil ?? Date.now() + 900_000,
    })
  );

  mockPresignUrl.mockImplementation(
    async (
      signedToken: { delegationToken: string },
      opts: { pathname: string; maximumSizeInBytes?: number; operation: string; ttlDays?: number; validUntil?: number }
    ) => {
      const url = new URL('https://blob.vercel-storage.com/');
      url.searchParams.set('pathname', opts.pathname);
      url.searchParams.set('op', opts.operation);
      if (opts.maximumSizeInBytes !== undefined) {
        url.searchParams.set('max', String(opts.maximumSizeInBytes));
      }
      if (opts.validUntil !== undefined) {
        url.searchParams.set('vercel-blob-valid-until', String(opts.validUntil));
      }
      if (opts.ttlDays !== undefined) {
        url.searchParams.set('vercel-blob-ttl-days', String(opts.ttlDays));
      }
      url.searchParams.set('deleg', signedToken.delegationToken);
      return { presignedUrl: url.toString() };
    }
  );

  mockParseStoreIdFromDelegationToken.mockReturnValue('storec3test');
}

/** Simulates direct browser PUT to the returned presigned URL into private Blob storage. */
function simulateBrowserPresignedPut(
  presignedUrl: string,
  body: Buffer,
  options?: { contentType?: string; forcePublicUrl?: boolean; requestHeaders?: Record<string, string>; enforcePrivateStore?: boolean }
): string {
  const parsed = new URL(presignedUrl);
  const pathname = parsed.searchParams.get('pathname')!;
  const maxBytes = Number(parsed.searchParams.get('max'));
  if (Number.isFinite(maxBytes) && maxBytes > 0 && body.byteLength > maxBytes) {
    throw new Error('BLOB_MAX_SIZE_EXCEEDED');
  }
  if (
    options?.enforcePrivateStore &&
    options.requestHeaders &&
    options.requestHeaders['x-vercel-blob-access'] &&
    options.requestHeaders['x-vercel-blob-access'] !== 'private'
  ) {
    throw new Error('BLOB_ACCESS_ERROR: Public access header rejected by private store.');
  }
  const ttlParam = parsed.searchParams.get('vercel-blob-ttl-days');
  const ttlDays = ttlParam ? Number(ttlParam) : null;
  const url = options?.forcePublicUrl
    ? `https://store-c3.public.blob.vercel-storage.com/${pathname}`
    : `https://store-c3.private.blob.vercel-storage.com/${pathname}`;
  blobStore.set(pathname, {
    data: body,
    contentType: options?.contentType ?? 'application/zip',
    uploadedAt: new Date(),
    url,
    access: options?.forcePublicUrl ? 'public' : 'private',
    ttlDays,
  });
  return pathname;
}

async function createAuditor() {
  const suffix = crypto.randomBytes(4).toString('hex');
  const user = await authService.createUser(`c3-${suffix}@test.local`, 'UploadPass123!', 'auditor');
  const session = await authService.authenticate(user.email, 'UploadPass123!');
  return { user, token: session.token };
}

beforeAll(async () => {
  process.env.DB_PATH = dbFile;
  delete process.env.DATABASE_URL;
  process.env.DB_TYPE = 'sqlite';
  vi.resetModules();

  setupMockBlobImpl();

  config = (await import('./config/index.js')).config;
  dbMod = await import('./db/index.js');
  storageMod = await import('./storage/index.js');
  app = (await import('./app.js')).default as unknown as Express;
  authService = (await import('./auth/service.js')).authService;
  inspectionQueueMod = await import('./jobs/inspection-queue.js');
  inspectionService = await import('./services/inspection.js');
  uploadIntentService = await import('./services/upload-intent.js');
  workerMod = await import('./worker.js');

  (config.auth as { enabled: boolean }).enabled = true;
});

beforeEach(() => {
  blobStore.clear();
  mockPut.mockClear();
  mockGet.mockClear();
  mockHead.mockClear();
  mockDel.mockClear();
  mockSetTtl.mockClear();
  mockIssueSignedToken.mockClear();
  mockPresignUrl.mockClear();
  mockParseStoreIdFromDelegationToken.mockClear();
  setupMockBlobImpl();

  (config.storage as { type: 'local' | 'vercel_blob'; blobToken: string; blobAccess: string }).type = 'vercel_blob';
  (config.storage as { type: 'local' | 'vercel_blob'; blobToken: string; blobAccess: string }).blobToken = TEST_BLOB_TOKEN;
  (config.storage as { type: 'local' | 'vercel_blob'; blobToken: string; blobAccess: string }).blobAccess = 'private';
  (config.uploads as { maxSizeBytes: number; maxSizeMB: number; dir: string; workspacesDir: string }).maxSizeBytes =
    1024 * 1024;
  (config.uploads as { maxSizeBytes: number; maxSizeMB: number; dir: string; workspacesDir: string }).maxSizeMB = 1;
  (config.uploads as { dir: string }).dir = path.join(testTmpRoot, 'uploads');
  (config.uploads as { workspacesDir: string }).workspacesDir = path.join(testTmpRoot, 'workspaces');
  storageMod.resetStorageInstance();
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  const db = dbMod.getDatabaseAdapter();
  const rows = await db.all<{ id: string }>('SELECT id FROM audits');
  for (const r of rows) {
    fs.rmSync(path.resolve(config.uploads.workspacesDir, r.id), { recursive: true, force: true });
  }
  dbMod.closeDb();
  for (const suffix of ['', '-wal', '-shm']) {
    try {
      fs.unlinkSync(dbFile + suffix);
    } catch {
      // ignore
    }
  }
  fs.rmSync(testTmpRoot, { recursive: true, force: true });
});

describe('Batch C3 — Secure Private Blob Upload Integration (Tests A–K)', () => {
  it('Test A — Valid private upload: creates intent, uploads to private Blob, finalizes once, and enqueues 1 inspection job', async () => {
    const { user, token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'src/index.ts', content: 'export const ok = true;' }]);

    // Runtime /config advertises direct_blob mode
    const cfgRes = await request(app).get('/api/config');
    expect(cfgRes.status).toBe(200);
    expect(cfgRes.body.uploadMode).toBe('direct_blob');

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'C3 Valid Private App',
        input_mode: 'source_code',
        original_filename: 'repo.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
        scope_description: 'C3 test A',
      });

    expect(intentRes.status).toBe(201);
    const { intentId, auditId, uploadUrl, headers, expiresAt, maxBytes } = intentRes.body.data;
    expect(intentId).toBeTruthy();
    expect(auditId).toBeTruthy();
    expect(headers).toEqual({
      'content-type': 'application/zip',
      'x-content-type': 'application/zip',
      'x-vercel-blob-access': 'private',
      'x-api-version': '13',
      'x-vercel-blob-store-id': 'storec3test',
    });
    expect(uploadUrl).toContain(`tenants%2F${user.id}%2Fuploads%2F`);
    expect(uploadUrl).not.toContain(TEST_BLOB_TOKEN);
    expect(uploadUrl).not.toContain('c3-internal-signing-secret');
    expect(JSON.stringify(intentRes.body.data)).not.toContain(TEST_BLOB_TOKEN);
    expect(JSON.stringify(intentRes.body.data)).not.toContain('c3-internal-signing-secret');
    expect(new Date(expiresAt).getTime()).toBeGreaterThan(Date.now());
    expect(maxBytes).toBe(1024 * 1024);

    // Confirm no raw presigned URLs or tokens are saved in upload_intents table
    const db = dbMod.getDatabaseAdapter();
    const intentRow = await db.get<Record<string, unknown>>('SELECT * FROM upload_intents WHERE id = ?', [intentId]);
    expect(intentRow?.status).toBe('pending');
    expect(JSON.stringify(intentRow)).not.toContain('presigned');
    expect(JSON.stringify(intentRow)).not.toContain('deleg-');

    // Direct browser PUT to presigned URL
    const uploadedKey = simulateBrowserPresignedPut(uploadUrl, zip);
    expect(uploadedKey).toBe(intentRow?.expected_key);

    // Finalize intent -> verifies head bytes & creates pending inspection + 1 queued job
    const finRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});

    expect(finRes.status).toBe(200);
    expect(finRes.body.data.alreadyFinalized).toBe(false);
    expect(finRes.body.data.audit.id).toBe(auditId);
    expect(finRes.body.data.audit.stored_filename).toBe(uploadedKey);
    expect(finRes.body.data.audit.uploaded_file_size).toBe(zip.byteLength);
    expect(finRes.body.data.inspection.inspection_status).toBe('pending');
    expect(finRes.body.data.job.status).toBe('queued');

    const jobs = await db.all<{ id: string }>('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auditId]);
    expect(jobs).toHaveLength(1);
  });

  it('Test B — Cross-tenant isolation: User B cannot finalize or cancel User A intent', async () => {
    const userA = await createAuditor();
    const userB = await createAuditor();
    const zip = buildZipBuffer([{ name: 'a.txt', content: 'tenant-a' }]);

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${userA.token}`)
      .send({
        project_name: 'Tenant A Upload',
        input_mode: 'source_code',
        original_filename: 'a.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    expect(intentRes.status).toBe(201);
    const { intentId, auditId, uploadUrl } = intentRes.body.data;
    const key = simulateBrowserPresignedPut(uploadUrl, zip);

    const bFinalize = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${userB.token}`)
      .send({});
    expect(bFinalize.status).toBe(404);

    const bCancel = await request(app)
      .post(`/api/uploads/intents/${intentId}/cancel`)
      .set('Authorization', `Bearer ${userB.token}`)
      .send({});
    expect(bCancel.status).toBe(404);

    // User A intent, object, and queue remain completely untouched
    const db = dbMod.getDatabaseAdapter();
    const row = await db.get<{ status: string }>('SELECT status FROM upload_intents WHERE id = ?', [intentId]);
    expect(row?.status).toBe('pending');
    expect(blobStore.has(key)).toBe(true);
    expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auditId])).toEqual([]);
  });

  it('Test C — Wrong object key or URL supplied to finalize is rejected', async () => {
    const { user, token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'app.js', content: 'ok' }]);

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Key Mismatch',
        input_mode: 'source_code',
        original_filename: 'app.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const { intentId, uploadUrl } = intentRes.body.data;
    simulateBrowserPresignedPut(uploadUrl, zip);

    const wrongKeyRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({ key: `tenants/${user.id}/uploads/different-object.zip` });

    expect(wrongKeyRes.status).toBe(400);
    expect(wrongKeyRes.body.code).toBe('UPLOAD_KEY_MISMATCH');

    const wrongUrlRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({ url: 'https://evil.example.com/tenants/other/uploads/x.zip' });
    expect(wrongUrlRes.status).toBe(400);
    expect(wrongUrlRes.body.code).toBe('UPLOAD_KEY_MISMATCH');
  });

  it('Test D — Public Blob object rejection: rejects object hosted on public Blob domain and cleans it up', async () => {
    const { token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'leak.txt', content: 'public' }]);

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Public Object Reject',
        input_mode: 'source_code',
        original_filename: 'pub.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const { intentId, auditId, uploadUrl } = intentRes.body.data;
    const key = simulateBrowserPresignedPut(uploadUrl, zip, { forcePublicUrl: true });

    const finRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});

    expect(finRes.status).toBe(400);
    expect(finRes.body.code).toBe('UPLOAD_OBJECT_NOT_PRIVATE');
    expect(blobStore.has(key)).toBe(false);

    const db = dbMod.getDatabaseAdapter();
    expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auditId])).toEqual([]);
    const intent = await db.get<{ status: string; cleanup_status: string }>(
      'SELECT status, cleanup_status FROM upload_intents WHERE id = ?',
      [intentId]
    );
    expect(intent?.status).toBe('failed');
    // Pre-expiry best-effort delete reclaims object early, while keeping cleanup_status='pending'
    // so the signed URL expiry+grace window cannot be bypassed by a replay PUT.
    expect(intent?.cleanup_status).toBe('pending');
  });

  it('Test E — Oversized upload is rejected at intent creation and finalization and cleaned up', async () => {
    const { token } = await createAuditor();

    // 1. Oversized declared size rejected before creating intent
    const tooBigIntent = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Too Big',
        input_mode: 'source_code',
        original_filename: 'huge.zip',
        declared_size_bytes: 2 * 1024 * 1024,
        authorization_confirmed: true,
      });
    expect(tooBigIntent.status).toBe(400);
    expect(tooBigIntent.body.code).toBe('UPLOAD_SIZE_EXCEEDED');

    // 2. Client declares small size, bypasses client limit, uploads > maxSizeBytes -> rejected & deleted on finalize
    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Oversize Bypass Attempt',
        input_mode: 'source_code',
        original_filename: 'sneaky.zip',
        declared_size_bytes: 100,
        authorization_confirmed: true,
      });
    expect(intentRes.status).toBe(201);
    const { intentId, auditId, uploadUrl } = intentRes.body.data;
    const pathname = new URL(uploadUrl).searchParams.get('pathname')!;
    const oversizedBuf = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(1024 * 1024 + 10)]);
    blobStore.set(pathname, {
      data: oversizedBuf,
      contentType: 'application/zip',
      uploadedAt: new Date(),
      url: `https://store-c3.private.blob.vercel-storage.com/${pathname}`,
      access: 'private',
    });

    const finRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});
    expect(finRes.status).toBe(400);
    expect(finRes.body.code).toBe('UPLOAD_SIZE_EXCEEDED');
    expect(blobStore.has(pathname)).toBe(false);

    const db = dbMod.getDatabaseAdapter();
    expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auditId])).toEqual([]);
  });

  it('Test F — Invalid ZIP magic bytes rejected without enqueuing inspection job', async () => {
    const { token } = await createAuditor();
    const fakeZip = Buffer.from('#!/bin/sh\necho pwned\n', 'utf8');

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Fake Zip Test',
        input_mode: 'source_code',
        original_filename: 'fake.zip',
        declared_size_bytes: fakeZip.byteLength,
        authorization_confirmed: true,
      });
    const { intentId, auditId, uploadUrl } = intentRes.body.data;
    const key = simulateBrowserPresignedPut(uploadUrl, fakeZip);

    const finRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});

    expect(finRes.status).toBe(400);
    expect(finRes.body.code).toBe('INVALID_ZIP_ARCHIVE');
    expect(blobStore.has(key)).toBe(false);

    const db = dbMod.getDatabaseAdapter();
    expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auditId])).toEqual([]);
    expect(await db.get('SELECT id FROM audit_inspections WHERE audit_id = ?', [auditId])).toBeNull();
  });

  it('Test G — Expired intent rejects finalization (410) and cleans up uploaded object safely', async () => {
    const { token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'exp.txt', content: 'expired' }]);

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Expired Intent',
        input_mode: 'source_code',
        original_filename: 'exp.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const { intentId, auditId, uploadUrl } = intentRes.body.data;
    const key = simulateBrowserPresignedPut(uploadUrl, zip);

    // Backdate expires_at past expiry in DB
    const db = dbMod.getDatabaseAdapter();
    await db.run('UPDATE upload_intents SET expires_at = ? WHERE id = ?', [
      new Date(Date.now() - 10_000).toISOString(),
      intentId,
    ]);

    const finRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});

    expect(finRes.status).toBe(410);
    expect(finRes.body.code).toBe('UPLOAD_INTENT_EXPIRED');
    expect(blobStore.has(key)).toBe(false);

    const intentRow = await db.get<{ status: string; cleanup_status: string }>(
      'SELECT status, cleanup_status FROM upload_intents WHERE id = ?',
      [intentId]
    );
    expect(intentRow?.status).toBe('expired');
    expect(intentRow?.cleanup_status).toBe('completed');
    expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auditId])).toEqual([]);
  });

  it('Test H — Duplicate and concurrent finalization is idempotent and creates only 1 inspection job', async () => {
    const { token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'concurrent.txt', content: 'ok' }]);

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Concurrent Finalize',
        input_mode: 'source_code',
        original_filename: 'conc.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const { intentId, auditId, uploadUrl } = intentRes.body.data;
    simulateBrowserPresignedPut(uploadUrl, zip);

    // Concurrent calls + a third sequential call
    const [r1, r2] = await Promise.all([
      request(app).post(`/api/uploads/intents/${intentId}/finalize`).set('Authorization', `Bearer ${token}`).send({}),
      request(app).post(`/api/uploads/intents/${intentId}/finalize`).set('Authorization', `Bearer ${token}`).send({}),
    ]);
    const r3 = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});

    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r3.status).toBe(200);
    expect([r1.body.data.alreadyFinalized, r2.body.data.alreadyFinalized].filter((x) => x === false)).toHaveLength(1);
    expect(r3.body.data.alreadyFinalized).toBe(true);

    const db = dbMod.getDatabaseAdapter();
    const jobs = await db.all<{ id: string }>('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auditId]);
    expect(jobs).toHaveLength(1);
    expect(r1.body.data.job.id).toBe(r2.body.data.job.id);
    expect(r2.body.data.job.id).toBe(r3.body.data.job.id);
  });

  it('Test I — Cancellation & worker expiry reaping clean only incomplete intent objects and never touch completed audits', async () => {
    const { token } = await createAuditor();
    const zipGood = buildZipBuffer([{ name: 'good.txt', content: 'keep-me' }]);
    const zipCancel = buildZipBuffer([{ name: 'cancel.txt', content: 'delete-me' }]);
    const zipReap = buildZipBuffer([{ name: 'reap.txt', content: 'reap-me' }]);

    // 1. Completed intent (must NEVER be deleted or cancellable)
    const rGood = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Completed Protected',
        input_mode: 'source_code',
        original_filename: 'good.zip',
        declared_size_bytes: zipGood.byteLength,
        authorization_confirmed: true,
      });
    const goodKey = simulateBrowserPresignedPut(rGood.body.data.uploadUrl, zipGood);
    await request(app)
      .post(`/api/uploads/intents/${rGood.body.data.intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});

    const cancelCompleted = await request(app)
      .post(`/api/uploads/intents/${rGood.body.data.intentId}/cancel`)
      .set('Authorization', `Bearer ${token}`)
      .send({});
    expect(cancelCompleted.status).toBe(409);
    expect(blobStore.has(goodKey)).toBe(true);

    // 2. Cancelled incomplete intent -> deletes only its own object
    const rCancel = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Cancelled Intent',
        input_mode: 'source_code',
        original_filename: 'cancel.zip',
        declared_size_bytes: zipCancel.byteLength,
        authorization_confirmed: true,
      });
    const cancelKey = simulateBrowserPresignedPut(rCancel.body.data.uploadUrl, zipCancel);
    const cancelRes = await request(app)
      .post(`/api/uploads/intents/${rCancel.body.data.intentId}/cancel`)
      .set('Authorization', `Bearer ${token}`)
      .send({});
    expect(cancelRes.status).toBe(200);
    expect(cancelRes.body.data.status).toBe('failed');
    expect(cancelRes.body.data.cleanupStatus).toBe('pending');
    expect(blobStore.has(cancelKey)).toBe(false);
    expect(blobStore.has(goodKey)).toBe(true);

    // 3. Stale expired intent reaped via reapExpiredUploadIntents()
    const user2 = await createAuditor();
    const rReap = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${user2.token}`)
      .send({
        project_name: 'Reap Intent',
        input_mode: 'source_code',
        original_filename: 'reap.zip',
        declared_size_bytes: zipReap.byteLength,
        authorization_confirmed: true,
      });
    const reapKey = simulateBrowserPresignedPut(rReap.body.data.uploadUrl, zipReap);
    const db = dbMod.getDatabaseAdapter();
    await db.run('UPDATE upload_intents SET expires_at = ? WHERE id = ?', [
      new Date(Date.now() - 10_000).toISOString(),
      rReap.body.data.intentId,
    ]);

    const reapStats = await uploadIntentService.reapExpiredUploadIntents();
    expect(reapStats.expiredMarked).toBe(1);
    expect(reapStats.cleanedCount).toBe(1);
    expect(blobStore.has(reapKey)).toBe(false);
    expect(blobStore.has(goodKey)).toBe(true);
  });

  it('Test J — Local compatibility & cloud fail-closed guards', async () => {
    const { token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'local.txt', content: 'ok' }]);

    // 1. In vercel_blob mode, legacy /api/audits/upload is rejected BEFORE Multer writes any file to disk
    const existingUploads = fs.existsSync(config.uploads.dir) ? fs.readdirSync(config.uploads.dir).length : 0;
    const blockedRes = await request(app)
      .post('/api/audits/upload')
      .set('Authorization', `Bearer ${token}`)
      .field('project_name', 'Cloud Rejects Multer')
      .field('input_mode', 'source_code')
      .field('authorization_confirmed', 'true')
      .attach('file', zip, 'app.zip');
    expect(blockedRes.status).toBe(409);
    expect(blockedRes.body.code).toBe('DIRECT_UPLOAD_REQUIRED');
    const uploadsAfter = fs.existsSync(config.uploads.dir) ? fs.readdirSync(config.uploads.dir).length : 0;
    expect(uploadsAfter).toBe(existingUploads);

    // 2. In vercel_blob mode with missing token, fails closed (503) without falling back to local disk
    (config.storage as { type: 'local' | 'vercel_blob'; blobToken: string }).blobToken = '';
    storageMod.resetStorageInstance();
    const misconfRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Missing Token',
        input_mode: 'source_code',
        original_filename: 'a.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    expect(misconfRes.status).toBe(503);
    expect(misconfRes.body.code).toBe('STORAGE_MISCONFIGURED');

    // 3. In local storage mode without Blob credentials, /api/config returns local_multipart & /api/audits/upload works
    (config.storage as { type: 'local' | 'vercel_blob'; blobToken: string }).type = 'local';
    storageMod.resetStorageInstance();

    const cfgLocal = await request(app).get('/api/config');
    expect(cfgLocal.status).toBe(200);
    expect(cfgLocal.body.uploadMode).toBe('local_multipart');

    const localUploadRes = await request(app)
      .post('/api/audits/upload')
      .set('Authorization', `Bearer ${token}`)
      .field('project_name', 'Local Compatible')
      .field('input_mode', 'source_code')
      .field('authorization_confirmed', 'true')
      .attach('file', zip, 'local.zip');
    expect(localUploadRes.status).toBe(201);
    const localAuditId = localUploadRes.body.data.id as string;
    await vi.waitFor(async () => {
      const insp = await inspectionService.getInspectionByAuditId(localAuditId);
      expect(insp?.inspection_status).toBe('completed');
    });
    const localStored = localUploadRes.body.data.stored_filename;
    if (localStored) {
      fs.rmSync(path.join(config.uploads.dir, localStored), { force: true });
    }
  });

  it('Test K — Worker compatibility: durable worker retrieves finalized private Blob upload into immutable attempt workspace', async () => {
    vi.spyOn(os, 'tmpdir').mockReturnValue(testTmpRoot);
    const db = dbMod.getDatabaseAdapter();
    await db.run("DELETE FROM inspection_jobs WHERE status = 'queued'");

    const { token } = await createAuditor();
    const zip = buildZipBuffer([
      { name: 'package.json', content: '{"name":"c3-worker-app","dependencies":{"express":"4.18.2"}}' },
      { name: 'index.js', content: 'console.log("c3");' },
    ]);

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'C3 End-to-End Worker',
        input_mode: 'source_code',
        original_filename: 'worker.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const { intentId, auditId, uploadUrl } = intentRes.body.data;
    simulateBrowserPresignedPut(uploadUrl, zip);

    const finRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});
    expect(finRes.status).toBe(200);
    const jobId = finRes.body.data.job.id;

    // Run worker runtime against the real storage adapter (backed by @vercel/blob mocks)
    const runtime = workerMod.createWorkerRuntime({
      workerId: 'w-c3-e2e',
      storage: storageMod.getStorage(),
    });
    const outcome = await runtime.runOnce();
    expect(outcome).toEqual({ executed: 'inspection', outcome: 'completed', jobId });

    const completedInsp = (await inspectionService.getInspectionByAuditId(auditId))!;
    expect(completedInsp.inspection_status).toBe('completed');
    expect(completedInsp.authoritative_attempt_id).toBeTruthy();

    const attemptWorkspace = await inspectionService.resolveAuthoritativeWorkspacePath(auditId, completedInsp);
    expect(attemptWorkspace).toBe(
      path.resolve(config.uploads.workspacesDir, auditId, 'attempts', completedInsp.authoritative_attempt_id!, 'source')
    );
    expect(fs.readFileSync(path.join(attemptWorkspace, 'index.js'), 'utf8')).toBe('console.log("c3");');
  });

  // =========================================================================
  // Batch C3.1 Targeted Security Correction Tests
  // =========================================================================

  it('C3.1 HIGH-1A — Replay-safe cleanup: cancel before upload, replay signed URL before expiry, post-expiry sweep, and reconciliation of post-60s late PUTs', async () => {
    const { token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'replay.txt', content: 'replayed-bytes' }]);
    const db = dbMod.getDatabaseAdapter();
    await db.run('DELETE FROM upload_intents');

    // 1. Cancel BEFORE any upload occurs
    const res1 = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Cancel Replay Before Expiry',
        input_mode: 'source_code',
        original_filename: 'replay.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    expect(res1.status).toBe(201);
    const { intentId, uploadUrl } = res1.body.data;
    const intentRow1 = (await db.get<{ expected_key: string; expires_at: string }>(
      'SELECT expected_key, expires_at FROM upload_intents WHERE id = ?',
      [intentId]
    ))!;

    const cancelRes = await request(app)
      .post(`/api/uploads/intents/${intentId}/cancel`)
      .set('Authorization', `Bearer ${token}`)
      .send({});
    expect(cancelRes.status).toBe(200);
    // Pre-expiry cancel stays 'pending' until URL expires
    expect(cancelRes.body.data.cleanupStatus).toBe('pending');

    // 2. Simulate attacker replaying the still-valid signed PUT URL before expiry (after initial delete)
    const replayedKey = simulateBrowserPresignedPut(uploadUrl, zip);
    expect(replayedKey).toBe(intentRow1.expected_key);
    expect(blobStore.has(replayedKey)).toBe(true);

    // 3. Worker poll BEFORE expiry -> waits without hot-polling before expiry
    const expiresMs = Date.parse(intentRow1.expires_at);
    const beforeExpiry = await uploadIntentService.reapExpiredUploadIntents(50, undefined, {
      nowMs: expiresMs - 5_000,
    });
    expect(beforeExpiry.cleanedCount).toBe(0);
    expect(blobStore.has(replayedKey)).toBe(true);

    // 4. Reaper runs AFTER expires_at -> deletes pre-expiry replayed object & marks most recent pass completed
    const afterExpiry = await uploadIntentService.reapExpiredUploadIntents(50, undefined, {
      nowMs: expiresMs + 1_000,
    });
    expect(afterExpiry.cleanedCount).toBeGreaterThanOrEqual(1);
    expect(blobStore.has(replayedKey)).toBe(false);
    const passDone = await db.get<{ cleanup_status: string }>(
      'SELECT cleanup_status FROM upload_intents WHERE id = ?',
      [intentId]
    );
    expect(passDone?.cleanup_status).toBe('completed');

    // 5. Simulate an already-accepted slow PUT completing AFTER the old 60s grace (at expires_at + 90s)
    simulateBrowserPresignedPut(uploadUrl, zip);
    expect(blobStore.has(replayedKey)).toBe(true);
    const reconcileDueMs =
      expiresMs + 1_000 + uploadIntentService.CLEANUP_RECONCILE_BASE_MS * 2 + 1_000;
    const reconciled = await uploadIntentService.reapExpiredUploadIntents(50, undefined, {
      nowMs: reconcileDueMs,
    });
    expect(reconciled.cleanedCount).toBeGreaterThanOrEqual(1);
    expect(blobStore.has(replayedKey)).toBe(false);

    // 6. Validation rejection (invalid ZIP) followed by replay PUT before expiry -> swept at expiry
    const badZip = Buffer.from('not-a-zip', 'utf8');
    const rejRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Reject Replay Test',
        input_mode: 'source_code',
        original_filename: 'bad.zip',
        declared_size_bytes: badZip.byteLength,
        authorization_confirmed: true,
      });
    expect(rejRes.status).toBe(201);
    const rejKey = simulateBrowserPresignedPut(rejRes.body.data.uploadUrl, badZip);
    const rejFin = await request(app)
      .post(`/api/uploads/intents/${rejRes.body.data.intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});
    expect(rejFin.status).toBe(400);
    expect(blobStore.has(rejKey)).toBe(false);

    simulateBrowserPresignedPut(rejRes.body.data.uploadUrl, zip);
    const rejRow = (await db.get<{ expires_at: string }>('SELECT expires_at FROM upload_intents WHERE id = ?', [
      rejRes.body.data.intentId,
    ]))!;
    await uploadIntentService.reapExpiredUploadIntents(50, undefined, {
      nowMs: Date.parse(rejRow.expires_at) + 1_000,
    });
    expect(blobStore.has(rejKey)).toBe(false);
    const rejAfter = await db.get<{ cleanup_status: string }>(
      'SELECT cleanup_status FROM upload_intents WHERE id = ?',
      [rejRes.body.data.intentId]
    );
    expect(rejAfter?.cleanup_status).toBe('completed');
  });

  it('C3.1 HIGH-1B — Cleanup retry permanently recovers after >5 failures with exponential backoff and never corrupts completed concurrent finalizations', async () => {
    const { user, token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'retry.txt', content: 'ok' }]);
    const db = dbMod.getDatabaseAdapter();
    await db.run('DELETE FROM upload_intents');

    // Part 1: Simulate 6 failed delete attempts respecting exponential backoff; 7th succeeds
    const r = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Cleanup Retry Forever',
        input_mode: 'source_code',
        original_filename: 'retry.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const intentId = r.body.data.intentId as string;
    const key = simulateBrowserPresignedPut(r.body.data.uploadUrl, zip);
    const baseMs = Date.now() + 20 * 60 * 1000;
    await db.run('UPDATE upload_intents SET status = ?, expires_at = ? WHERE id = ?', [
      'expired',
      new Date(baseMs - 1_000).toISOString(),
      intentId,
    ]);

    mockDel.mockRejectedValue(new Error('Transient Blob 503 https://internal/secret?token=secret_123'));
    let simMs = baseMs;
    for (let i = 0; i < 6; i++) {
      const stats = await uploadIntentService.reapExpiredUploadIntents(50, undefined, { nowMs: simMs });
      expect(stats.failedCount).toBe(1);
      const backoffMs = Math.min(
        uploadIntentService.CLEANUP_FAILED_BACKOFF_MAX_MS,
        uploadIntentService.CLEANUP_FAILED_BACKOFF_BASE_MS * Math.pow(2, i)
      );
      simMs += backoffMs + 100;
    }
    const after6 = await db.get<{ cleanup_status: string; cleanup_attempts: number; cleanup_error: string }>(
      'SELECT cleanup_status, cleanup_attempts, cleanup_error FROM upload_intents WHERE id = ?',
      [intentId]
    );
    expect(after6?.cleanup_status).toBe('failed');
    expect(Number(after6?.cleanup_attempts)).toBe(6);
    expect(after6?.cleanup_error).not.toContain('secret_123');

    // Recover on 7th attempt after backoff elapses
    mockDel.mockImplementation(async (k: string) => {
      blobStore.delete(k);
    });
    const recovered = await uploadIntentService.reapExpiredUploadIntents(50, undefined, { nowMs: simMs });
    expect(recovered.cleanedCount).toBe(1);
    expect(blobStore.has(key)).toBe(false);
    const doneRow = await db.get<{ cleanup_status: string }>(
      'SELECT cleanup_status FROM upload_intents WHERE id = ?',
      [intentId]
    );
    expect(doneRow?.cleanup_status).toBe('completed');

    // Part 2: Cancellation vs Finalization race — mutually exclusive outcomes; completed objects can NEVER be deleted
    const rRace = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Race Guard',
        input_mode: 'source_code',
        original_filename: 'race.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const raceId = rRace.body.data.intentId as string;
    const raceKey = simulateBrowserPresignedPut(rRace.body.data.uploadUrl, zip);

    const [finSettled, cancelSettled] = await Promise.allSettled([
      uploadIntentService.finalizeUploadIntent(raceId, user),
      uploadIntentService.cancelUploadIntent(raceId, user),
    ]);
    expect([finSettled.status, cancelSettled.status].filter((s) => s === 'fulfilled')).toHaveLength(1);
    if (finSettled.status === 'fulfilled') {
      expect(finSettled.value.audit.stored_filename).toBe(raceKey);
      expect(cancelSettled.status).toBe('rejected');
      expect(blobStore.has(raceKey)).toBe(true);
    } else {
      expect(cancelSettled.status).toBe('fulfilled');
      expect(finSettled.reason).toBeInstanceOf(uploadIntentService.UploadIntentError);
      expect(blobStore.has(raceKey)).toBe(false);
    }

    // And even if a separate cleanup pass runs on an already-completed intent, its object is protected
    const rDone = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Done Protected Race',
        input_mode: 'source_code',
        original_filename: 'done.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const doneId = rDone.body.data.intentId as string;
    const doneKey = simulateBrowserPresignedPut(rDone.body.data.uploadUrl, zip);
    await uploadIntentService.finalizeUploadIntent(doneId, user);
    await uploadIntentService.cleanupSingleIntentObject(doneId, undefined, { allowReconcile: true });
    expect(blobStore.has(doneKey)).toBe(true);
  });

  it('C3.1 HIGH-2 — Real unmocked @vercel/blob@2.9.0 presignUrl() verifies exact URL signature params and PUT headers', async () => {
    const actualBlob = await vi.importActual<typeof import('@vercel/blob')>('@vercel/blob');
    const storeId = 'store_realtest99';
    // @vercel/blob delegation tokens are `<base64url(payloadJson)>.<signature>` (2 segments)
    const payloadSeg = Buffer.from(
      JSON.stringify({
        storeId,
        pathname: 'tenants/u-real/uploads/archive.zip',
        operations: ['put'],
        validUntil: Date.now() + 900_000,
        maximumSizeInBytes: 1024 * 1024,
        allowedContentTypes: ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'],
      })
    ).toString('base64url');
    const realShapeDelegation = `${payloadSeg}.mockhmacsig`;

    // Wire mocks to call the REAL unmocked @vercel/blob@2.9.0 presignUrl() and parseStoreIdFromDelegationToken()
    mockIssueSignedToken.mockResolvedValueOnce({
      delegationToken: realShapeDelegation,
      clientSigningToken: 'real-test-signing-key',
      validUntil: Date.now() + 900_000,
    });
    mockPresignUrl.mockImplementationOnce((tok, opts) => actualBlob.presignUrl(tok, opts));
    mockParseStoreIdFromDelegationToken.mockImplementationOnce((tok) => actualBlob.parseStoreIdFromDelegationToken(tok));

    const adapter = new storageMod.VercelBlobStorageAdapter('vercel_blob_rw_realtest99_secret', {
      access: 'private',
    });
    const key = 'tenants/u-real/uploads/archive.zip';
    const auth = await adapter.generateUploadToken(key, 'u-real', 1024 * 1024);

    const parsed = new URL(auth.presignedUrl!);
    expect(parsed.searchParams.get('pathname')).toBe(key);
    expect(parsed.searchParams.get('vercel-blob-maximum-size-in-bytes')).toBe(String(1024 * 1024));
    expect(parsed.searchParams.get('vercel-blob-allow-overwrite')).toBe('false');
    expect(parsed.searchParams.get('vercel-blob-add-random-suffix')).toBe('false');
    expect(parsed.searchParams.get('vercel-blob-allowed-content-types')).toContain('application/zip');
    expect(parsed.searchParams.get('vercel-blob-delegation')).toBe(realShapeDelegation);
    expect(parsed.searchParams.get('vercel-blob-signature')).toBeTruthy();

    // Verified required PUT headers matching @vercel/blob@2.9.0 client PUT contract
    expect(auth.headers).toEqual({
      'content-type': 'application/zip',
      'x-content-type': 'application/zip',
      'x-vercel-blob-access': 'private',
      'x-api-version': '13',
      'x-vercel-blob-store-id': 'realtest99',
    });
    expect(JSON.stringify(auth)).not.toContain('real-test-signing-key');
    expect(JSON.stringify(auth)).not.toContain('vercel_blob_rw_realtest99_secret');
  });

  it('C3.1 MEDIUM-1 — Cloud reinspection routes POST /api/audits/:id/inspect through inspectionJobQueue (202/409/404/rollback) and preserves local mode', async () => {
    const userA = await createAuditor();
    const userB = await createAuditor();
    const db = dbMod.getDatabaseAdapter();
    const zip = buildZipBuffer([{ name: 'reinsp.js', content: 'const x = 1;' }]);

    const intentRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${userA.token}`)
      .send({
        project_name: 'Cloud Reinspect App',
        input_mode: 'source_code',
        original_filename: 'reinsp.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    simulateBrowserPresignedPut(intentRes.body.data.uploadUrl, zip);
    const finRes = await request(app)
      .post(`/api/uploads/intents/${intentRes.body.data.intentId}/finalize`)
      .set('Authorization', `Bearer ${userA.token}`)
      .send({});
    const auditId = intentRes.body.data.auditId as string;

    // Simulate previous completed durable attempt
    await db.run("DELETE FROM inspection_jobs WHERE audit_id = ?", [auditId]);
    const oldAttemptId = crypto.randomUUID();
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO inspection_attempts (attempt_id, audit_id, inspection_id, status, created_at, started_at, completed_at, updated_at)
       VALUES (?, ?, ?, 'completed', ?, ?, ?, ?)`,
      [oldAttemptId, auditId, finRes.body.data.inspection.id, now, now, now, now]
    );
    await db.run(
      `UPDATE audit_inspections SET inspection_status = 'completed', authoritative_attempt_id = ? WHERE audit_id = ?`,
      [oldAttemptId, auditId]
    );

    const runLocalSpy = vi.spyOn(inspectionService, 'runInspection');

    // 1. Authorized cloud reinspection returns 202 pending & enqueues 1 durable job without calling local runInspection()
    const reinspRes = await request(app)
      .post(`/api/audits/${auditId}/inspect`)
      .set('Authorization', `Bearer ${userA.token}`);
    expect(reinspRes.status).toBe(202);
    expect(reinspRes.body.data.inspection_status).toBe('pending');
    expect(reinspRes.body.data.authoritative_attempt_id).toBe(oldAttemptId);
    expect(reinspRes.body.jobId).toBeTruthy();
    expect(runLocalSpy).not.toHaveBeenCalled();

    // 2. Duplicate active inspection returns 409 conflict
    const dupRes = await request(app)
      .post(`/api/audits/${auditId}/inspect`)
      .set('Authorization', `Bearer ${userA.token}`);
    expect(dupRes.status).toBe(409);

    // 3. Cross-tenant reinspection rejected with 404
    const crossRes = await request(app)
      .post(`/api/audits/${auditId}/inspect`)
      .set('Authorization', `Bearer ${userB.token}`);
    expect(crossRes.status).toBe(404);

    // 4. DB transaction failure rolls back enqueued job cleanly without leaving pending state
    await db.run("DELETE FROM inspection_jobs WHERE audit_id = ?", [auditId]);
    await db.run(`UPDATE audit_inspections SET inspection_status = 'failed' WHERE audit_id = ?`, [auditId]);
    const origRun = db.transaction.bind(db);
    vi.spyOn(db, 'transaction').mockImplementationOnce(async (fn) =>
      origRun(async (tx) => {
        const res = await fn(tx);
        throw new Error('Simulated TX failure after enqueue');
        return res;
      })
    );
    const failTxRes = await request(app)
      .post(`/api/audits/${auditId}/inspect`)
      .set('Authorization', `Bearer ${userA.token}`);
    expect(failTxRes.status).toBe(500);
    expect(await db.all("SELECT id FROM inspection_jobs WHERE audit_id = ? AND status = 'queued'", [auditId])).toEqual([]);
    expect((await inspectionService.getInspectionByAuditId(auditId))?.inspection_status).toBe('failed');
  });

  it('C3.1 MEDIUM-2 — Concurrent quota check serializes competing intents and rejects excess with 429 and zero orphaned records', async () => {
    const { user, token } = await createAuditor();
    const db = dbMod.getDatabaseAdapter();
    const zip = buildZipBuffer([{ name: 'q.txt', content: 'quota' }]);

    // config.quotas.concurrentScansLimit is 2 -> 5 simultaneous requests must allow at most 2 (201) and reject 3 (429)
    const results = await Promise.all(
      Array.from({ length: 5 }, (_, idx) =>
        request(app)
          .post('/api/uploads/intents')
          .set('Authorization', `Bearer ${token}`)
          .send({
            project_name: `Quota Race ${idx}`,
            input_mode: 'source_code',
            original_filename: `q-${idx}.zip`,
            declared_size_bytes: zip.byteLength,
            authorization_confirmed: true,
          })
      )
    );

    const created = results.filter((r) => r.status === 201);
    const throttled = results.filter((r) => r.status === 429);
    expect(created).toHaveLength(2);
    expect(throttled).toHaveLength(3);

    const userIntents = await db.all<{ id: string }>('SELECT id FROM upload_intents WHERE user_id = ?', [user.id]);
    const userAudits = await db.all<{ id: string }>('SELECT id FROM audits WHERE user_id = ?', [user.id]);
    expect(userIntents).toHaveLength(2);
    expect(userAudits).toHaveLength(2);

    // Also verify PostgreSQL user-row lock (`SELECT id FROM users WHERE id = ? FOR UPDATE`) is used in Postgres transactions
    const pgSqlSeen: string[] = [];
    const mockPgAdapter = {
      type: 'postgres' as const,
      get: vi.fn(),
      all: vi.fn(),
      run: vi.fn(),
      transaction: vi.fn(async (fn: (tx: unknown) => Promise<unknown>) => {
        const fakeTx = {
          type: 'postgres' as const,
          get: vi.fn(async (sql: string, params?: unknown[]) => {
            pgSqlSeen.push(sql);
            if (sql.includes('FROM users WHERE id = ? FOR UPDATE')) return { id: params?.[0] };
            if (sql.includes('COALESCE(SUM(declared_size_bytes)')) return { total_bytes: 0 };
            if (sql.includes('COALESCE(SUM(uploaded_file_size)')) return { total_bytes: 0 };
            if (sql.includes('COUNT(*)')) return { count: 0 };
            return null;
          }),
          all: vi.fn(async () => []),
          run: vi.fn(async () => ({ changes: 1 })),
        };
        return fn(fakeTx);
      }),
      close: vi.fn(),
    };
    const dbSpy = vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPgAdapter as never);
    try {
      await uploadIntentService.createUploadIntent(
        {
          project_name: 'PG Lock Check',
          input_mode: 'source_code',
          original_filename: 'pg.zip',
          declared_size_bytes: zip.byteLength,
          authorization_confirmed: true,
        },
        user
      );
    } finally {
      dbSpy.mockRestore();
    }
    expect(pgSqlSeen[0]).toContain('SELECT id FROM users WHERE id = ? FOR UPDATE');
  });

  it('C3.1 MEDIUM-3 — Enforces expiry inside finalization transaction and bounds readHeadBytes() against stalled streams', async () => {
    const { user, token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'time.txt', content: 'timed' }]);
    const db = dbMod.getDatabaseAdapter();

    // Part 1: Deterministic time jump past expires_at BETWEEN initial check and inside-tx check
    const rExp = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'In-Tx Expiry Race',
        input_mode: 'source_code',
        original_filename: 'exp-race.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const { intentId, auditId, uploadUrl } = rExp.body.data;
    const key = simulateBrowserPresignedPut(uploadUrl, zip);
    const intentRow = (await db.get<{ expires_at: string }>('SELECT expires_at FROM upload_intents WHERE id = ?', [
      intentId,
    ]))!;
    const expiresMs = Date.parse(intentRow.expires_at);

    let timeCalls = 0;
    const jumpingNow = () => {
      timeCalls += 1;
      // 1st call (pre-read check) is BEFORE expiry; 2nd+ calls (inside tx) are PAST expiry
      return timeCalls === 1 ? expiresMs - 10_000 : expiresMs + 10_000;
    };

    await expect(
      uploadIntentService.finalizeUploadIntent(intentId, user, undefined, undefined, { now: jumpingNow })
    ).rejects.toMatchObject({ statusCode: 410, code: 'UPLOAD_INTENT_EXPIRED' });

    const finalIntent = await db.get<{ status: string }>('SELECT status FROM upload_intents WHERE id = ?', [intentId]);
    expect(finalIntent?.status).toBe('expired');
    expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auditId])).toEqual([]);
    expect(blobStore.has(key)).toBe(false);

    // Part 2: readHeadBytes() timeouts & bounded reading on VercelBlobStorageAdapter
    const adapter = storageMod.getStorage();

    // 2a. Stalled get() times out with sanitized STORAGE_HEAD_READ_TIMEOUT
    mockGet.mockImplementationOnce(
      (_k: string, opts: { abortSignal?: AbortSignal }) =>
        new Promise((_resolve, reject) => {
          opts.abortSignal?.addEventListener('abort', () => reject(new Error('aborted https://secret.url/?token=xyz')));
        })
    );
    await expect(adapter.readHeadBytes('tenants/u/uploads/stall-get.zip', 4, { timeoutMs: 25 })).rejects.toThrow(
      /STORAGE_HEAD_READ_TIMEOUT/
    );

    // 2b. Stalled reader.read() aborts at timeout & cancels reader (even if cancel rejects!)
    const cancelSpy = vi.fn().mockRejectedValue(new Error('cancel io err'));
    mockGet.mockResolvedValueOnce({
      statusCode: 200,
      stream: {
        getReader: () => ({
          read: () => new Promise(() => {}),
          cancel: cancelSpy,
        }),
      },
      headers: new Headers(),
      blob: {
        url: 'https://store-c3.private.blob.vercel-storage.com/tenants/u/uploads/stall-read.zip',
        pathname: 'tenants/u/uploads/stall-read.zip',
        contentType: 'application/zip',
        size: 100,
      },
    });
    await expect(adapter.readHeadBytes('tenants/u/uploads/stall-read.zip', 4, { timeoutMs: 25 })).rejects.toThrow(
      /STORAGE_HEAD_READ_TIMEOUT/
    );
    expect(cancelSpy).toHaveBeenCalled();

    // 2c. Bounded read stops pulling chunks once 4 bytes are collected
    let chunksPulled = 0;
    const boundedCancel = vi.fn().mockResolvedValue(undefined);
    mockGet.mockResolvedValueOnce({
      statusCode: 200,
      stream: {
        getReader: () => ({
          read: async () => {
            chunksPulled += 1;
            if (chunksPulled === 1) {
              return { done: false, value: new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x11, 0x22]) };
            }
            return { done: false, value: new Uint8Array(1024 * 1024) };
          },
          cancel: boundedCancel,
        }),
      },
      headers: new Headers(),
      blob: {
        url: 'https://store-c3.private.blob.vercel-storage.com/tenants/u/uploads/big.zip',
        pathname: 'tenants/u/uploads/big.zip',
        contentType: 'application/zip',
        size: 1024 * 1024 + 6,
      },
    });
    const headResult = await adapter.readHeadBytes('tenants/u/uploads/big.zip', 4, { timeoutMs: 1000 });
    expect(chunksPulled).toBe(1);
    expect(boundedCancel).toHaveBeenCalledTimes(1);
    expect(headResult?.bytes).toEqual(Buffer.from([0x50, 0x4b, 0x03, 0x04]));
  });

  // =========================================================================
  // Batch C3.2 Targeted Security Correction Tests
  // =========================================================================

  it('C3.2 HIGH-1A — Durable reconciliation catches post-60s late PUTs, delayed uploads, in-flight cancels, and protects finalized archives', async () => {
    const { token, user } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'late.txt', content: 'late-put-data' }]);
    const db = dbMod.getDatabaseAdapter();

    // 1. Finalized object is NEVER deleted by reconciliation passes
    const doneRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Finalized Immune Object',
        input_mode: 'source_code',
        original_filename: 'done.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const doneKey = simulateBrowserPresignedPut(doneRes.body.data.uploadUrl, zip);
    await request(app)
      .post(`/api/uploads/intents/${doneRes.body.data.intentId}/finalize`)
      .set('Authorization', `Bearer ${token}`)
      .send({});

    // 2. PUT accepted before expiry, completes AFTER old 60s grace (at expires_at + 90s)
    //    even after an earlier post-expiry sweep found nothing and set cleanup_status='completed'
    const lateRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Post-60s Slow PUT',
        input_mode: 'source_code',
        original_filename: 'slow.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const lateId = lateRes.body.data.intentId as string;
    const lateUrl = lateRes.body.data.uploadUrl as string;
    const lateExpiresMs = Date.parse(lateRes.body.data.expiresAt);

    // Sweep at expires_at + 5s finds NO object yet -> marks pass 'completed'
    await uploadIntentService.reapExpiredUploadIntents(50, undefined, { nowMs: lateExpiresMs + 5_000 });
    const pass1 = (await db.get<{ cleanup_status: string; cleanup_attempts: number; expected_key: string }>(
      'SELECT cleanup_status, cleanup_attempts, expected_key FROM upload_intents WHERE id = ?',
      [lateId]
    ))!;
    expect(pass1.cleanup_status).toBe('completed');
    expect(Number(pass1.cleanup_attempts)).toBe(1);

    // Delayed upload finishes at expires_at + 90s (past old 60s window!)
    simulateBrowserPresignedPut(lateUrl, zip);
    expect(blobStore.has(pass1.expected_key)).toBe(true);

    // At expires_at + 5m + 10s, durable reconciliation catches & deletes the late-completing object
    const pass2Time = lateExpiresMs + 5_000 + uploadIntentService.CLEANUP_RECONCILE_BASE_MS + 1_000;
    const reconcile1 = await uploadIntentService.reapExpiredUploadIntents(50, undefined, { nowMs: pass2Time });
    expect(reconcile1.cleanedCount).toBeGreaterThanOrEqual(1);
    expect(blobStore.has(pass1.expected_key)).toBe(false);

    // Subsequent empty pass -> another delayed upload appears -> caught by exponential reconciliation (10m interval)
    simulateBrowserPresignedPut(lateUrl, zip);
    // Too early (after 4m) -> skipped; due at +10m
    await uploadIntentService.reapExpiredUploadIntents(50, undefined, { nowMs: pass2Time + 4 * 60 * 1000 });
    expect(blobStore.has(pass1.expected_key)).toBe(true);

    const pass3Time = pass2Time + uploadIntentService.CLEANUP_RECONCILE_BASE_MS * 2 + 1_000;
    await uploadIntentService.reapExpiredUploadIntents(50, undefined, { nowMs: pass3Time });
    expect(blobStore.has(pass1.expected_key)).toBe(false);

    // Verify exponential cap at 6h on repeated passes
    const capMs = uploadIntentService.computeNextCleanupEligibleMs({
      cleanup_status: 'completed',
      cleanup_attempts: 20,
      cleanup_updated_at: new Date(pass3Time).toISOString(),
      expires_at: new Date(lateExpiresMs).toISOString(),
      cleanup_error: null,
    });
    expect(capMs - pass3Time).toBe(uploadIntentService.CLEANUP_RECONCILE_MAX_MS);

    // 3. Cancel DURING an in-flight upload (cancel returns before stream finishes transferring)
    const inflightRes = await uploadIntentService.createUploadIntent(
      {
        project_name: 'In-Flight Cancel',
        input_mode: 'source_code',
        original_filename: 'inflight.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      },
      user
    );
    const inflightExpiresMs = Date.parse(inflightRes.expiresAt);
    const cancelDuring = await uploadIntentService.cancelUploadIntent(inflightRes.intentId, user, undefined, {
      nowMs: inflightExpiresMs - 60_000,
    });
    expect(cancelDuring.cleanupStatus).toBe('pending');
    // Now the in-flight upload finishes transferring after cancel returned
    const inflightKey = simulateBrowserPresignedPut(inflightRes.uploadUrl, zip);
    expect(blobStore.has(inflightKey)).toBe(true);
    // Post-expiry sweep removes it
    await uploadIntentService.reapExpiredUploadIntents(50, undefined, { nowMs: inflightExpiresMs + 1_000 });
    expect(blobStore.has(inflightKey)).toBe(false);

    // Confirm finalized object is STILL untouched through all passes
    expect(blobStore.has(doneKey)).toBe(true);
  });

  it('C3.2 HIGH-1B & MEDIUM-1 — Worker 3s polling respects exponential backoff, skips hot loops, and recovers after DB error post-delete', async () => {
    const { token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'backoff.txt', content: 'ok' }]);
    const db = dbMod.getDatabaseAdapter();
    await db.run('DELETE FROM upload_intents');
    await db.run("DELETE FROM inspection_jobs WHERE status = 'queued'");

    // Create two expired intents: (1) for failing delete backoff, (2) for DB update failure after delete
    const rFail = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Backoff Test',
        input_mode: 'source_code',
        original_filename: 'backoff.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const rDbErr = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'DB Error Post Delete',
        input_mode: 'source_code',
        original_filename: 'dberr.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });

    const t0 = Date.now() + 30 * 60 * 1000;
    await db.run('UPDATE upload_intents SET status = ?, expires_at = ? WHERE id IN (?, ?)', [
      'expired',
      new Date(t0 - 1_000).toISOString(),
      rFail.body.data.intentId,
      rDbErr.body.data.intentId,
    ]);
    await db.run('DELETE FROM upload_intents WHERE id = ?', [rDbErr.body.data.intentId]); // isolate rFail first

    // Simulate 3s worker polls via createWorkerRuntime().runOnce() using Date.now spy
    mockDel.mockRejectedValue(new Error('Blob 503 transient'));
    let nowCursor = t0;
    const dateSpy = vi.spyOn(Date, 'now').mockImplementation(() => nowCursor);
    try {
      const runtime = workerMod.createWorkerRuntime({
        workerId: 'w-backoff-test',
        storage: storageMod.getStorage(),
        uploadCleanupIntervalMs: 15_000,
      });

      // Poll at t0 -> fails once (attempts=1, next retry at t0 + 15s)
      await runtime.runOnce();
      expect(mockDel).toHaveBeenCalledTimes(1);

      // Simulate 4 worker polls at +3s, +6s, +9s, +12s -> ZERO del() calls (no hot loop!)
      for (const offsetSec of [3, 6, 9, 12]) {
        nowCursor = t0 + offsetSec * 1000;
        await runtime.runOnce();
      }
      expect(mockDel).toHaveBeenCalledTimes(1);

      // Poll at +15s -> retries once (attempts=2, next retry at +30s)
      nowCursor = t0 + 15 * 1000;
      await runtime.runOnce();
      expect(mockDel).toHaveBeenCalledTimes(2);

      // Polls at +20s, +30s, +44s -> still backed off until t0 + 15s + 30s = +45s
      for (const offsetSec of [20, 30, 44]) {
        nowCursor = t0 + offsetSec * 1000;
        await runtime.runOnce();
      }
      expect(mockDel).toHaveBeenCalledTimes(2);

      // Recover at +45s -> succeeds once, moves to cleanup_status='completed'
      mockDel.mockImplementation(async (k: string) => {
        blobStore.delete(k);
      });
      nowCursor = t0 + 45 * 1000;
      await runtime.runOnce();
      expect(mockDel).toHaveBeenCalledTimes(3);

      // Polls over next 4 minutes (+48s .. +240s) do NOT re-trigger del() on healthy tombstone
      for (const offsetSec of [48, 60, 120, 240]) {
        nowCursor = t0 + offsetSec * 1000;
        await runtime.runOnce();
      }
      expect(mockDel).toHaveBeenCalledTimes(3);
    } finally {
      dateSpy.mockRestore();
    }

    // DB update failure AFTER Blob deletion leaves row eligible for next backoff retry and recovers
    const { user } = await createAuditor();
    const dbErrIntent = await uploadIntentService.createUploadIntent(
      {
        project_name: 'DB Update Fail',
        input_mode: 'source_code',
        original_filename: 'dbfail.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      },
      user
    );
    const dbErrKey = simulateBrowserPresignedPut(dbErrIntent.uploadUrl, zip);
    const postExpMs = Date.parse(dbErrIntent.expiresAt) + 1_000;
    await db.run('UPDATE upload_intents SET status = ? WHERE id = ?', ['expired', dbErrIntent.intentId]);

    const origRun = db.run.bind(db);
    let failPostDeleteUpdate = true;
    const runSpy = vi.spyOn(db, 'run').mockImplementation(async (sql: string, params?: unknown[]) => {
      if (failPostDeleteUpdate && sql.includes('SET cleanup_status = ?') && sql.includes('cleanup_error = null')) {
        failPostDeleteUpdate = false;
        throw new Error('Transient DB write failure after Blob delete');
      }
      return origRun(sql, params);
    });
    try {
      await expect(
        uploadIntentService.cleanupSingleIntentObject(dbErrIntent.intentId, undefined, { nowMs: postExpMs })
      ).rejects.toThrow(/Transient DB write failure/i);
    } finally {
      runSpy.mockRestore();
    }

    expect(blobStore.has(dbErrKey)).toBe(false);
    const stuckPending = await db.get<{ cleanup_status: string; cleanup_attempts: number }>(
      'SELECT cleanup_status, cleanup_attempts FROM upload_intents WHERE id = ?',
      [dbErrIntent.intentId]
    );
    expect(stuckPending?.cleanup_status).toBe('pending');
    expect(Number(stuckPending?.cleanup_attempts)).toBe(1);

    // Recover cleanly via reapExpiredUploadIntents after backoff elapses
    const rec = await uploadIntentService.reapExpiredUploadIntents(50, undefined, {
      nowMs: postExpMs + uploadIntentService.CLEANUP_FAILED_BACKOFF_BASE_MS + 1_000,
    });
    expect(rec.cleanedCount).toBe(1);
    const recoveredRow = await db.get<{ cleanup_status: string }>(
      'SELECT cleanup_status FROM upload_intents WHERE id = ?',
      [dbErrIntent.intentId]
    );
    expect(recoveredRow?.cleanup_status).toBe('completed');
  });

  it('C3.2 HIGH-1C — Provisional TTL=1 protects unfinalized objects and clears atomically before DB commit on finalization', async () => {
    const { user, token } = await createAuditor();
    const zip = buildZipBuffer([{ name: 'ttl.txt', content: 'ttl-protected' }]);
    const db = dbMod.getDatabaseAdapter();

    // 1. Provisional upload receives ttlDays=1; unfinalized retains ttlDays=1
    const unfinRes = await request(app)
      .post('/api/uploads/intents')
      .set('Authorization', `Bearer ${token}`)
      .send({
        project_name: 'Unfinalized TTL Retained',
        input_mode: 'source_code',
        original_filename: 'unfin.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      });
    const unfinKey = simulateBrowserPresignedPut(unfinRes.body.data.uploadUrl, zip);
    expect(blobStore.get(unfinKey)?.ttlDays).toBe(1);
    expect(mockSetTtl).not.toHaveBeenCalled();

    // 2. Finalization clears TTL cleanly before DB commit -> finalized archive retains ttlDays=null
    const finIntent = await uploadIntentService.createUploadIntent(
      {
        project_name: 'Finalized Clears TTL',
        input_mode: 'source_code',
        original_filename: 'finttl.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      },
      user
    );
    const finKey = simulateBrowserPresignedPut(finIntent.uploadUrl, zip);
    expect(blobStore.get(finKey)?.ttlDays).toBe(1);

    const finalized = await uploadIntentService.finalizeUploadIntent(finIntent.intentId, user);
    expect(finalized.audit.stored_filename).toBe(finKey);
    expect(mockSetTtl).toHaveBeenCalledWith(finKey, { ttlDays: null, token: TEST_BLOB_TOKEN });
    expect(blobStore.get(finKey)?.ttlDays).toBeNull();

    // 3. If setTtl fails during finalization -> fails closed (502), NO audit/inspection/job committed
    const userFailTtl = (await createAuditor()).user;
    const failTtlIntent = await uploadIntentService.createUploadIntent(
      {
        project_name: 'TTL Clear Failure',
        input_mode: 'source_code',
        original_filename: 'failttl.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      },
      userFailTtl
    );
    const failTtlKey = simulateBrowserPresignedPut(failTtlIntent.uploadUrl, zip);
    mockSetTtl.mockRejectedValueOnce(new Error('Blob setTtl 503'));
    await expect(uploadIntentService.finalizeUploadIntent(failTtlIntent.intentId, userFailTtl)).rejects.toMatchObject({
      statusCode: 502,
      code: 'UPLOAD_TTL_CLEAR_FAILED',
    });

    const pendingRow = await db.get<{ status: string }>(
      'SELECT status FROM upload_intents WHERE id = ?',
      [failTtlIntent.intentId]
    );
    expect(pendingRow?.status).toBe('pending');
    expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [failTtlIntent.auditId])).toEqual([]);
    expect(blobStore.get(failTtlKey)?.ttlDays).toBe(1); // still protected by TTL!

    // 4. If DB transaction fails AFTER setTtl succeeded -> unfinalized object remains eligible for cleanup and gets deleted
    const userTxFail = (await createAuditor()).user;
    const txFailIntent = await uploadIntentService.createUploadIntent(
      {
        project_name: 'DB Fail After TTL Clear',
        input_mode: 'source_code',
        original_filename: 'txfail.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      },
      userTxFail
    );
    const txFailKey = simulateBrowserPresignedPut(txFailIntent.uploadUrl, zip);
    const origTx = db.transaction.bind(db);
    const txSpy = vi.spyOn(db, 'transaction').mockImplementationOnce(async (fn) =>
      origTx(async (tx) => {
        await fn(tx);
        throw new Error('Simulated DB commit error after setTtl');
      })
    );
    try {
      await expect(uploadIntentService.finalizeUploadIntent(txFailIntent.intentId, userTxFail)).rejects.toThrow(
        /Simulated DB commit error/i
      );
    } finally {
      txSpy.mockRestore();
    }
    expect(blobStore.get(txFailKey)?.ttlDays).toBeNull();
    // Cleanup still deletes unfinalized object after expiry!
    await uploadIntentService.reapExpiredUploadIntents(50, undefined, {
      nowMs: Date.parse(txFailIntent.expiresAt) + 1_000,
    });
    expect(blobStore.has(txFailKey)).toBe(false);
  });

  it('C3.2 MEDIUM-2 — Aligns persisted upload_intents.expires_at with exact signed URL expiry despite delays or SDK clamping', async () => {
    const { user } = await createAuditor();
    const db = dbMod.getDatabaseAdapter();
    const baseMs = 1_800_000_000_000;

    // 1. Deliberate 3,500ms clock advance between intent DB insert and generateUploadToken()
    let clockMs = baseMs;
    const advancingNow = () => clockMs;
    const origGenToken = storageMod.VercelBlobStorageAdapter.prototype.generateUploadToken;
    const delaySpy = vi
      .spyOn(storageMod.VercelBlobStorageAdapter.prototype, 'generateUploadToken')
      .mockImplementationOnce(async function (this: unknown, ...args) {
        clockMs += 3_500;
        return origGenToken.apply(this as never, args);
      });
    try {
      const auth = await uploadIntentService.createUploadIntent(
        {
          project_name: 'Delayed Signing Clock',
          input_mode: 'source_code',
          original_filename: 'delay.zip',
          declared_size_bytes: 256,
          authorization_confirmed: true,
        },
        user,
        undefined,
        { now: advancingNow }
      );
      const dbRow = (await db.get<{ expires_at: string }>('SELECT expires_at FROM upload_intents WHERE id = ?', [
        auth.intentId,
      ]))!;
      const signedValidUntil = Number(new URL(auth.uploadUrl).searchParams.get('vercel-blob-valid-until'));
      expect(signedValidUntil).toBe(baseMs + uploadIntentService.INTENT_TTL_MS);
      expect(Date.parse(auth.expiresAt)).toBe(signedValidUntil);
      expect(Date.parse(dbRow.expires_at)).toBe(signedValidUntil);
    } finally {
      delaySpy.mockRestore();
    }

    // 2. If SDK issueSignedToken() clamps validUntil earlier, DB expires_at updates to exact clamped expiry
    const clampMs = Date.now() + 120_000;
    mockIssueSignedToken.mockImplementationOnce(async ({ pathname }) => ({
      delegationToken: `deleg-${pathname}`,
      clientSigningToken: 'c3-internal-signing-secret',
      validUntil: clampMs,
    }));
    const clampedAuth = await uploadIntentService.createUploadIntent(
      {
        project_name: 'Clamped Expiry Sync',
        input_mode: 'source_code',
        original_filename: 'clamp.zip',
        declared_size_bytes: 256,
        authorization_confirmed: true,
      },
      user
    );
    const clampedRow = (await db.get<{ expires_at: string }>('SELECT expires_at FROM upload_intents WHERE id = ?', [
      clampedAuth.intentId,
    ]))!;
    expect(Date.parse(clampedAuth.expiresAt)).toBe(clampMs);
    expect(Date.parse(clampedRow.expires_at)).toBe(clampMs);

    // 3. Token issuance failure marks intent failed and exposes no signed URL
    const userTokFail = (await createAuditor()).user;
    mockIssueSignedToken.mockRejectedValueOnce(new Error('Blob /signed-token outage'));
    await expect(
      uploadIntentService.createUploadIntent(
        {
          project_name: 'Token Issue Failure',
          input_mode: 'source_code',
          original_filename: 'failtok.zip',
          declared_size_bytes: 256,
          authorization_confirmed: true,
        },
        userTokFail
      )
    ).rejects.toMatchObject({ statusCode: 503, code: 'UPLOAD_AUTHORIZATION_FAILED' });
  });

  it('C3.2 HIGH-2 — Enforces private store configuration fail-closed and verifies unmocked @vercel/blob@2.9.0 presignUrl() + ttlDays', async () => {
    const { resolveBlobAccess } = await import('./config/index.js');
    expect(() => resolveBlobAccess(undefined, 'vercel_blob')).toThrow(/STORAGE_POLICY_VIOLATION/i);
    expect(resolveBlobAccess('private', 'vercel_blob')).toBe('private');
    expect(() => resolveBlobAccess('public', 'vercel_blob')).toThrow(/STORAGE_POLICY_VIOLATION/i);

    // Constructor fail-closed guards
    expect(() => new storageMod.VercelBlobStorageAdapter(TEST_BLOB_TOKEN, { access: 'public' })).toThrow(
      /STORAGE_POLICY_VIOLATION/i
    );
    expect(() => new storageMod.VercelBlobStorageAdapter(TEST_BLOB_TOKEN)).toThrow(/STORAGE_POLICY_VIOLATION/i);
    expect(() => new storageMod.VercelBlobStorageAdapter('invalid_token_format', { access: 'private' })).toThrow(
      /STORAGE_MISCONFIGURED/i
    );

    // Malformed delegation token fails closed (no silent fallback)
    const adapter = new storageMod.VercelBlobStorageAdapter('vercel_blob_rw_realtest99_secret', {
      access: 'private',
    });
    mockParseStoreIdFromDelegationToken.mockImplementationOnce(() => {
      throw new Error('bad token');
    });
    await expect(
      adapter.generateUploadToken('tenants/u1/uploads/a.zip', 'u1', 1024)
    ).rejects.toThrow(/STORAGE_DELEGATION_TOKEN_INVALID/i);

    // Mismatched storeId in delegation token fails closed
    mockParseStoreIdFromDelegationToken.mockReturnValueOnce('differentstore');
    await expect(
      adapter.generateUploadToken('tenants/u1/uploads/a.zip', 'u1', 1024)
    ).rejects.toThrow(/STORAGE_STORE_ID_MISMATCH/i);

    // Unmocked @vercel/blob@2.9.0 presignUrl() + ttlDays=1 verification
    const actualBlob = await vi.importActual<typeof import('@vercel/blob')>('@vercel/blob');
    const fixedExpiry = Date.now() + 900_000;
    const payloadSeg = Buffer.from(
      JSON.stringify({
        storeId: 'store_realtest99',
        pathname: 'tenants/u-real/uploads/archive.zip',
        operations: ['put'],
        validUntil: fixedExpiry,
        maximumSizeInBytes: 1024 * 1024,
        allowedContentTypes: ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'],
      })
    ).toString('base64url');
    const realShapeDelegation = `${payloadSeg}.mockhmacsig`;

    mockIssueSignedToken.mockResolvedValueOnce({
      delegationToken: realShapeDelegation,
      clientSigningToken: 'real-test-signing-key',
      validUntil: fixedExpiry,
    });
    mockPresignUrl.mockImplementationOnce((tok, opts) => actualBlob.presignUrl(tok, opts));
    mockParseStoreIdFromDelegationToken.mockImplementationOnce((tok) => actualBlob.parseStoreIdFromDelegationToken(tok));

    const auth = await adapter.generateUploadToken('tenants/u-real/uploads/archive.zip', 'u-real', 1024 * 1024, {
      expiresAtMs: fixedExpiry,
      ttlDays: storageMod.PROVISIONAL_UPLOAD_TTL_DAYS,
    });
    const parsed = new URL(auth.presignedUrl!);
    expect(parsed.protocol).toBe('https:');
    expect(parsed.hostname).not.toMatch(/\.public\.blob\.vercel-storage\.com$/i);
    expect(parsed.searchParams.get('vercel-blob-ttl-days')).toBe('1');
    // Honestly confirmed in @vercel/blob@2.9.0: access is NOT a signed canonical query param;
    // it is transmitted via unsigned x-vercel-blob-access header and enforced server-side by private store mode.
    expect(parsed.searchParams.get('vercel-blob-access')).toBeNull();
    expect(auth.headers?.['x-vercel-blob-access']).toBe('private');
    expect(Date.parse(auth.expiresAt)).toBe(fixedExpiry);

    // Modified header simulation against local mock store (proves client/mock behavior only;
    // live Vercel Blob store-level enforcement is documented as provider-side and not called here).
    expect(() =>
      simulateBrowserPresignedPut(auth.presignedUrl!, buildZipBuffer([{ name: 'x.txt', content: 'x' }]), {
        enforcePrivateStore: true,
        requestHeaders: { ...(auth.headers || {}), 'x-vercel-blob-access': 'public' },
      })
    ).toThrow(/BLOB_ACCESS_ERROR/i);
  });

  it('C3.2 LOW-1 — Cancels late-resolving get() stream after readHeadBytes() timeout without unhandled rejections', async () => {
    const adapter = storageMod.getStorage();
    const streamCancelSpy = vi.fn().mockResolvedValue(undefined);
    const lateWebStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([0x50, 0x4b, 0x03, 0x04]));
      },
      cancel: streamCancelSpy,
    });

    let resolveLateGet!: (val: unknown) => void;
    mockGet.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveLateGet = resolve;
        })
    );

    const headPromise = adapter.readHeadBytes('tenants/u/uploads/late-get.zip', 4, { timeoutMs: 25 });
    await expect(headPromise).rejects.toThrow(/STORAGE_HEAD_READ_TIMEOUT/);
    expect(streamCancelSpy).not.toHaveBeenCalled();

    // Now get() resolves late after readHeadBytes() has already timed out and rejected
    resolveLateGet({
      statusCode: 200,
      stream: lateWebStream,
      headers: new Headers(),
      blob: {
        url: 'https://store-c3.private.blob.vercel-storage.com/tenants/u/uploads/late-get.zip',
        pathname: 'tenants/u/uploads/late-get.zip',
        contentType: 'application/zip',
        size: 100,
      },
    });

    // Wait a tick for promise microtasks to run cleanup handler
    await vi.waitFor(() => {
      expect(streamCancelSpy).toHaveBeenCalledTimes(1);
    });
  });

  // =========================================================================
  // Batch C3.3 Targeted PostgreSQL, Cleanup & Private-Store Correction Tests
  // =========================================================================

  it('C3.3 MEDIUM-1 — Emits typed null/non-null PostgreSQL CAS cleanup SQL (no untyped $n IS NULL) and aborts on CAS loss', async () => {
    const { user } = await createAuditor();
    const { normalizeSql } = await import('./db/adapter.js');
    const db = dbMod.getDatabaseAdapter();
    const zip = buildZipBuffer([{ name: 'cas.txt', content: 'cas' }]);

    // 1. Real SQLite path for both null cleanup_updated_at (1st attempt) and non-null cleanup_updated_at (2nd attempt)
    const auth = await uploadIntentService.createUploadIntent(
      {
        project_name: 'CAS Dual Path',
        input_mode: 'source_code',
        original_filename: 'cas.zip',
        declared_size_bytes: zip.byteLength,
        authorization_confirmed: true,
      },
      user
    );
    const key = simulateBrowserPresignedPut(auth.uploadUrl, zip);
    const expiresMs = Date.parse(auth.expiresAt);
    await db.run("UPDATE upload_intents SET status = 'expired' WHERE id = ?", [auth.intentId]);

    const seenSql: Array<{ sql: string; pgSql: string; params: unknown[] }> = [];
    const origRun = db.run.bind(db);
    const runSpy = vi.spyOn(db, 'run').mockImplementation(async (sql: string, params?: unknown[]) => {
      if (sql.includes('SET cleanup_status = \'pending\'')) {
        seenSql.push({ sql, pgSql: normalizeSql(sql, 'postgres'), params: params ?? [] });
      }
      return origRun(sql, params);
    });
    try {
      // First pass: cleanup_updated_at IS NULL
      await uploadIntentService.cleanupSingleIntentObject(auth.intentId, undefined, { nowMs: expiresMs + 1_000 });
      expect(blobStore.has(key)).toBe(false);

      // Re-create object and run reconciliation pass: cleanup_updated_at = ?
      simulateBrowserPresignedPut(auth.uploadUrl, zip);
      await uploadIntentService.cleanupSingleIntentObject(auth.intentId, undefined, {
        nowMs: expiresMs + 1_000 + uploadIntentService.CLEANUP_RECONCILE_BASE_MS + 1_000,
        allowReconcile: true,
      });
      expect(blobStore.has(key)).toBe(false);
    } finally {
      runSpy.mockRestore();
    }

    expect(seenSql).toHaveLength(2);
    // Pass 1 (null cleanup_updated_at) -> literal IS NULL, 4 params, ZERO `$n IS NULL`
    expect(seenSql[0].pgSql).toContain('AND cleanup_updated_at IS NULL');
    expect(seenSql[0].pgSql).not.toMatch(/\$\d+\s+IS\s+NULL/i);
    expect(seenSql[0].params).toHaveLength(4);
    // Pass 2 (non-null cleanup_updated_at) -> typed `= $5`, 5 params, ZERO `$n IS NULL`
    expect(seenSql[1].pgSql).toContain('AND cleanup_updated_at = $5');
    expect(seenSql[1].pgSql).not.toMatch(/\$\d+\s+IS\s+NULL/i);
    expect(seenSql[1].params).toHaveLength(5);

    // 2. Mock PostgreSQL adapter verification + CAS mismatch (`changes: 0`) must prevent storage.delete()
    for (const prevUpdatedAt of [null, '2026-12-07T00:00:00.000Z']) {
      const pgCalls: Array<{ sql: string; params: unknown[] }> = [];
      const fakeKey = `tenants/${user.id}/uploads/pg-cas-${prevUpdatedAt ? 'nonnull' : 'null'}.zip`;
      const mockPg = {
        type: 'postgres' as const,
        get: vi.fn(async (sql: string) => {
          if (sql.includes('FROM upload_intents WHERE id = ?')) {
            return {
              id: 'pg-intent-1',
              user_id: user.id,
              expected_key: fakeKey,
              status: 'expired',
              cleanup_status: prevUpdatedAt ? 'failed' : 'none',
              cleanup_attempts: prevUpdatedAt ? 1 : 0,
              cleanup_error: null,
              cleanup_updated_at: prevUpdatedAt,
              audit_id: null,
              expires_at: '2026-12-07T00:00:00.000Z',
            };
          }
          return null;
        }),
        all: vi.fn(async () => []),
        run: vi.fn(async (sql: string, params?: unknown[]) => {
          pgCalls.push({ sql: normalizeSql(sql, 'postgres'), params: params ?? [] });
          return { changes: 0 }; // Simulate concurrent CAS loss!
        }),
        transaction: vi.fn(),
        close: vi.fn(),
      };
      const dbSpy = vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPg as never);
      mockDel.mockClear();
      try {
        await uploadIntentService.cleanupSingleIntentObject('pg-intent-1', undefined, {
          nowMs: Date.parse('2026-12-07T01:00:00.000Z'),
        });
      } finally {
        dbSpy.mockRestore();
      }
      expect(mockDel).not.toHaveBeenCalled();
      expect(pgCalls).toHaveLength(1);
      expect(pgCalls[0].sql).not.toMatch(/\$\d+\s+IS\s+NULL/i);
      if (prevUpdatedAt === null) {
        expect(pgCalls[0].sql).toContain('AND cleanup_updated_at IS NULL');
        expect(pgCalls[0].params).toHaveLength(4);
      } else {
        expect(pgCalls[0].sql).toContain('AND cleanup_updated_at = $5');
        expect(pgCalls[0].params).toHaveLength(5);
        expect(pgCalls[0].params[4]).toBe(prevUpdatedAt);
      }
    }
  });

  it('C3.3 MEDIUM-2 — Eliminates reaper starvation across >250 backed-off & policy-violation records and keeps invalid keys quarantined', async () => {
    const { user } = await createAuditor();
    const db = dbMod.getDatabaseAdapter();
    await db.run('DELETE FROM upload_intents');

    const nowMs = Date.now() + 2 * 60 * 60 * 1000;
    const oldTs = new Date(nowMs - 45 * 60 * 1000).toISOString(); // 45m ago (stale, high attempt backoff = 1h -> NOT due)
    const expOldIso = new Date(nowMs - 50 * 60 * 1000).toISOString();

    // Seed 120 permanent UPLOAD_KEY_POLICY_VIOLATION rows + 140 backed-off failed rows (260 > old LIMIT 200)
    await db.transaction(async (tx) => {
      for (let i = 0; i < 120; i += 1) {
        const id = crypto.randomUUID();
        const ts = new Date(nowMs - (55 * 60 - i) * 1000).toISOString();
        await tx.run(
          `INSERT INTO upload_intents (
            id, user_id, expected_key, project_name, input_mode, target_url,
            original_filename, declared_size_bytes, authorization_confirmed, scope_description,
            status, cleanup_status, cleanup_attempts, cleanup_error, cleanup_updated_at,
            audit_id, expires_at, completed_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'source_code', null, 'bad.zip', 100, 1, '', 'failed', 'failed', 1, ?, ?, null, ?, null, ?, ?)`,
          [
            id,
            user.id,
            `tenants/other-user/uploads/policy-viol-${i}.zip`,
            `Policy Viol ${i}`,
            'UPLOAD_KEY_POLICY_VIOLATION: Key does not match tenant prefix.',
            ts,
            expOldIso,
            ts,
            ts,
          ]
        );
      }
      for (let i = 0; i < 140; i += 1) {
        const id = crypto.randomUUID();
        // cleanup_attempts = 10 -> 1h backoff; last update 45m ago -> NOT due for 15m!
        const ts = new Date(nowMs - (45 * 60 - i) * 1000).toISOString();
        await tx.run(
          `INSERT INTO upload_intents (
            id, user_id, expected_key, project_name, input_mode, target_url,
            original_filename, declared_size_bytes, authorization_confirmed, scope_description,
            status, cleanup_status, cleanup_attempts, cleanup_error, cleanup_updated_at,
            audit_id, expires_at, completed_at, created_at, updated_at
          ) VALUES (?, ?, ?, ?, 'source_code', null, 'backoff.zip', 100, 1, '', 'expired', 'failed', 10, 'Transient', ?, null, ?, null, ?, ?)`,
          [
            id,
            user.id,
            `tenants/${user.id}/uploads/backedoff-${i}.zip`,
            `Backedoff ${i}`,
            ts,
            expOldIso,
            oldTs,
            oldTs,
          ]
        );
      }
    });

    // Seed 1 newly due expired row beyond the 260 older rows (failed 20s ago with attempts=1, 15s backoff elapsed)
    const dueId = crypto.randomUUID();
    const dueKey = `tenants/${user.id}/uploads/newly-due-261.zip`;
    const dueUpdated = new Date(nowMs - 20_000).toISOString();
    blobStore.set(dueKey, {
      data: Buffer.from('due'),
      contentType: 'application/zip',
      uploadedAt: new Date(),
      url: `https://store-c3.private.blob.vercel-storage.com/${dueKey}`,
      access: 'private',
      ttlDays: 1,
    });
    await db.run(
      `INSERT INTO upload_intents (
        id, user_id, expected_key, project_name, input_mode, target_url,
        original_filename, declared_size_bytes, authorization_confirmed, scope_description,
        status, cleanup_status, cleanup_attempts, cleanup_error, cleanup_updated_at,
        audit_id, expires_at, completed_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'Due 261', 'source_code', null, 'due.zip', 100, 1, '', 'expired', 'failed', 1, 'Transient', ?, null, ?, null, ?, ?)`,
      [dueId, user.id, dueKey, dueUpdated, expOldIso, dueUpdated, dueUpdated]
    );

    mockDel.mockClear();
    const res = await uploadIntentService.reapExpiredUploadIntents(10, undefined, { nowMs });
    expect(res.cleanedCount).toBe(1);
    expect(mockDel).toHaveBeenCalledTimes(1);
    expect(mockDel).toHaveBeenCalledWith(dueKey, { token: TEST_BLOB_TOKEN });
    expect(blobStore.has(dueKey)).toBe(false);

    // Invalid policy-violation rows stay visible and untouched; backed-off rows stay failed & untouched
    const violCount = await db.get<{ c: number }>(
      "SELECT COUNT(*) as c FROM upload_intents WHERE cleanup_error LIKE 'UPLOAD_KEY_POLICY_VIOLATION%' AND cleanup_attempts = 1"
    );
    expect(Number(violCount?.c)).toBe(120);

    // Also verify bounded keyset pagination terminates cleanly within CLEANUP_MAX_SCAN_PAGES even if SQL returns extra ineligible rows
    const { normalizeSql } = await import('./db/adapter.js');
    const mockPgPages: string[] = [];
    const mockPg = {
      type: 'postgres' as const,
      all: vi.fn(async (sql: string) => {
        mockPgPages.push(normalizeSql(sql, 'postgres'));
        if (sql.includes('cleanup_updated_at IS NOT NULL') && !sql.includes("cleanup_status = 'completed'")) {
          // Simulate full 100-row page of ineligible backed-off rows -> proves loop caps at CLEANUP_MAX_SCAN_PAGES
          return Array.from({ length: uploadIntentService.CLEANUP_SCAN_PAGE_SIZE }, (_, idx) => ({
            id: `fake-${mockPgPages.length}-${idx}`,
            cleanup_status: 'failed',
            cleanup_attempts: 5,
            cleanup_updated_at: new Date(nowMs - 10_000).toISOString(),
            expires_at: expOldIso,
            cleanup_error: 'Transient',
          }));
        }
        return [];
      }),
      get: vi.fn(async () => null),
      run: vi.fn(async () => ({ changes: 0 })),
      transaction: vi.fn(),
      close: vi.fn(),
    };
    const pgSpy = vi.spyOn(dbMod, 'getDatabaseAdapter').mockReturnValue(mockPg as never);
    try {
      const boundedStats = await uploadIntentService.reapExpiredUploadIntents(50, storageMod.getStorage(), { nowMs });
      expect(boundedStats.cleanedCount).toBe(0);
    } finally {
      pgSpy.mockRestore();
    }
    const query1BPages = mockPgPages.filter(
      (s) => s.includes('cleanup_attempts <= 1') && !s.includes("cleanup_status = 'completed'")
    );
    const query2Pages = mockPgPages.filter(
      (s) => s.includes('cleanup_attempts <= 1') && s.includes("cleanup_status = 'completed'")
    );
    expect(query1BPages).toHaveLength(uploadIntentService.CLEANUP_MAX_SCAN_PAGES);
    expect(query2Pages).toHaveLength(1);
    expect(query1BPages[1]).toContain('cleanup_attempts > $');
    expect(mockPgPages.every((s) => !/\$\d+\s+IS\s+NULL/i.test(s))).toBe(true);
  });

  it('C3.3 MEDIUM-3 & LOW-2 — Validates setTtl() result strictly, enforces clearObjectTtl on Blob mode, and preserves recovery', async () => {
    const zip = buildZipBuffer([{ name: 'ttl-val.txt', content: 'ok' }]);
    const db = dbMod.getDatabaseAdapter();
    const adapter = new storageMod.VercelBlobStorageAdapter(TEST_BLOB_TOKEN, { access: 'private' });

    const createReadyIntent = async (label: string) => {
      const { user } = await createAuditor();
      const auth = await uploadIntentService.createUploadIntent(
        {
          project_name: label,
          input_mode: 'source_code',
          original_filename: 'ttlval.zip',
          declared_size_bytes: zip.byteLength,
          authorization_confirmed: true,
        },
        user
      );
      const key = simulateBrowserPresignedPut(auth.uploadUrl, zip);
      return { user, auth, key };
    };

    // 1. Direct invalid setTtl() responses rejected with sanitized errors (tokens/URLs scrubbed)
    mockSetTtl.mockResolvedValueOnce(undefined);
    await expect(adapter.clearObjectTtl('tenants/u1/uploads/a.zip')).rejects.toThrow(/STORAGE_TTL_CLEAR_INVALID/i);

    mockSetTtl.mockResolvedValueOnce({ error: { code: 'not_found', message: `secret=${TEST_BLOB_TOKEN}` } });
    let capturedMsg = '';
    try {
      await adapter.clearObjectTtl('tenants/u1/uploads/a.zip');
    } catch (e) {
      capturedMsg = (e as Error).message;
    }
    expect(capturedMsg).toMatch(/STORAGE_TTL_CLEAR_FAILED/);
    expect(capturedMsg).not.toContain(TEST_BLOB_TOKEN);

    mockSetTtl.mockResolvedValueOnce({ pathname: 'tenants/u1/uploads/wrong.zip', ttlDays: null });
    await expect(adapter.clearObjectTtl('tenants/u1/uploads/a.zip')).rejects.toThrow(/pathname mismatch/i);

    mockSetTtl.mockResolvedValueOnce({ pathname: 'tenants/u1/uploads/a.zip', ttlDays: 1 });
    await expect(adapter.clearObjectTtl('tenants/u1/uploads/a.zip')).rejects.toThrow(/did not confirm null TTL/i);

    // 2. Finalization rejects cleanly (502, NO audit/job committed) for bad setTtl() results & recovers on retry
    for (const badReturn of [
      undefined,
      { error: { code: 'not_found', message: 'missing' } },
      { pathname: 'tenants/other/uploads/wrong.zip', ttlDays: null },
      { pathname: 'mismatch', ttlDays: 1 },
    ]) {
      const { user, auth } = await createReadyIntent('Bad setTtl Response');
      mockSetTtl.mockResolvedValueOnce(badReturn as never);
      await expect(uploadIntentService.finalizeUploadIntent(auth.intentId, user)).rejects.toMatchObject({
        statusCode: 502,
        code: 'UPLOAD_TTL_CLEAR_FAILED',
      });
      const intentRow = await db.get<{ status: string }>('SELECT status FROM upload_intents WHERE id = ?', [
        auth.intentId,
      ]);
      expect(intentRow?.status).toBe('pending');
      expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [auth.auditId])).toEqual([]);
    }

    // Retry after ambiguous provider throw -> idempotent valid setTtl succeeds cleanly
    const retryCase = await createReadyIntent('Retry setTtl Idempotent');
    mockSetTtl.mockRejectedValueOnce(new Error('Network ambiguous timeout'));
    await expect(
      uploadIntentService.finalizeUploadIntent(retryCase.auth.intentId, retryCase.user)
    ).rejects.toMatchObject({ statusCode: 502, code: 'UPLOAD_TTL_CLEAR_FAILED' });

    const finOk = await uploadIntentService.finalizeUploadIntent(retryCase.auth.intentId, retryCase.user);
    expect(finOk.audit.stored_filename).toBe(retryCase.key);
    expect(blobStore.get(retryCase.key)?.ttlDays).toBeNull();

    // 3. LOW-2: Blob storage adapter missing clearObjectTtl fails closed (503) without committing
    const stubCase = await createReadyIntent('Missing clearObjectTtl Method');
    const stubMissingClear = {
      type: 'vercel_blob',
      put: adapter.put.bind(adapter),
      get: adapter.get.bind(adapter),
      getStream: adapter.getStream.bind(adapter),
      readHeadBytes: adapter.readHeadBytes.bind(adapter),
      exists: adapter.exists.bind(adapter),
      delete: adapter.delete.bind(adapter),
      getMetadata: adapter.getMetadata.bind(adapter),
      generateUploadToken: adapter.generateUploadToken.bind(adapter),
    } as unknown as storageMod.IStorageAdapter;
    await expect(
      uploadIntentService.finalizeUploadIntent(stubCase.auth.intentId, stubCase.user, undefined, stubMissingClear)
    ).rejects.toMatchObject({ statusCode: 503, code: 'STORAGE_TTL_CLEAR_UNSUPPORTED' });
    expect(await db.all('SELECT id FROM inspection_jobs WHERE audit_id = ?', [stubCase.auth.auditId])).toEqual([]);

    // LocalStorageAdapter.clearObjectTtl remains a safe no-op
    const local = new storageMod.LocalStorageAdapter(path.join(testTmpRoot, 'local-noop'));
    await expect(local.clearObjectTtl('any.zip')).resolves.toBeUndefined();
  });

  it('C3.3 MEDIUM-4 — Requires explicit BLOB_STORE_ACCESS=private in Blob mode while preserving local mode', async () => {
    const { resolveBlobAccess } = await import('./config/index.js');

    // Vercel Blob mode: rejects unset, empty, whitespace, public, unknown; allows only 'private'
    for (const invalidVal of [undefined, '', '   ', 'public', 'PRIVATE_ISH', 'readonly']) {
      expect(() => resolveBlobAccess(invalidVal, 'vercel_blob')).toThrow(/STORAGE_POLICY_VIOLATION/i);
    }
    expect(resolveBlobAccess('private', 'vercel_blob')).toBe('private');
    expect(resolveBlobAccess('  Private ', 'vercel_blob')).toBe('private');

    // Local mode: allows unset/empty without failing, still blocks 'public'
    expect(resolveBlobAccess(undefined, 'local')).toBe('');
    expect(resolveBlobAccess('', 'local')).toBe('');
    expect(resolveBlobAccess('  ', 'local')).toBe('');
    expect(resolveBlobAccess('private', 'local')).toBe('private');
    expect(() => resolveBlobAccess('public', 'local')).toThrow(/STORAGE_POLICY_VIOLATION/i);

    // Runtime getStorage() fails closed if blobAccess is missing in vercel_blob mode
    (config.storage as { blobAccess: string }).blobAccess = '';
    storageMod.resetStorageInstance();
    expect(() => storageMod.getStorage()).toThrow(/STORAGE_POLICY_VIOLATION/i);

    // Restore valid private setting for subsequent checks
    (config.storage as { blobAccess: string }).blobAccess = 'private';
    storageMod.resetStorageInstance();
    expect(storageMod.getStorage().type).toBe('vercel_blob');
  });

  it('C3.3 LOW-1 — Decouples worker cleanup cadence (60s default) from 3s job polls and preserves startup recovery', async () => {
    const { user } = await createAuditor();
    const db = dbMod.getDatabaseAdapter();
    await db.run('DELETE FROM upload_intents');
    await db.run("DELETE FROM inspection_jobs WHERE status IN ('queued', 'claimed', 'running')");

    const t0 = Date.now() + 4 * 60 * 60 * 1000;
    const dueKey = `tenants/${user.id}/uploads/worker-cadence-test.zip`;
    blobStore.set(dueKey, {
      data: Buffer.from('cadence'),
      contentType: 'application/zip',
      uploadedAt: new Date(),
      url: `https://store-c3.private.blob.vercel-storage.com/${dueKey}`,
      access: 'private',
      ttlDays: 1,
    });
    const expIso = new Date(t0 - 1_000).toISOString();
    await db.run(
      `INSERT INTO upload_intents (
        id, user_id, expected_key, project_name, input_mode, target_url,
        original_filename, declared_size_bytes, authorization_confirmed, scope_description,
        status, cleanup_status, cleanup_attempts, cleanup_error, cleanup_updated_at,
        audit_id, expires_at, completed_at, created_at, updated_at
      ) VALUES (?, ?, ?, 'Cadence Test', 'source_code', null, 'cad.zip', 100, 1, '', 'expired', 'none', 0, null, null, null, ?, null, ?, ?)`,
      [crypto.randomUUID(), user.id, dueKey, expIso, expIso, expIso]
    );

    let intentSelectQueries = 0;
    const origAll = db.all.bind(db);
    const allSpy = vi.spyOn(db, 'all').mockImplementation(async (sql: string, params?: unknown[]) => {
      if (sql.includes('FROM upload_intents')) {
        intentSelectQueries += 1;
      }
      return origAll(sql, params);
    });

    let nowCursor = t0;
    const dateSpy = vi.spyOn(Date, 'now').mockImplementation(() => nowCursor);
    try {
      const runtime = workerMod.createWorkerRuntime({
        workerId: 'w-c33-cadence',
        storage: storageMod.getStorage(),
      });

      // 1. Immediate startup poll runs upload cleanup right away
      await runtime.runOnce();
      expect(blobStore.has(dueKey)).toBe(false);
      const startupIntentQueries = intentSelectQueries;
      expect(startupIntentQueries).toBeGreaterThan(0);

      // 2. Subsequent 3s worker polls for +3s .. +57s perform ZERO upload_intents DB SELECT queries
      for (let sec = 3; sec < workerMod.DEFAULT_UPLOAD_CLEANUP_INTERVAL_MS / 1000; sec += 3) {
        nowCursor = t0 + sec * 1000;
        await runtime.runOnce();
      }
      expect(intentSelectQueries).toBe(startupIntentQueries);

      // 3. At +60s, default cleanup cadence fires again
      nowCursor = t0 + workerMod.DEFAULT_UPLOAD_CLEANUP_INTERVAL_MS;
      await runtime.runOnce();
      expect(intentSelectQueries).toBeGreaterThan(startupIntentQueries);

      // 4. Worker restart (fresh runtime instance) runs cleanup immediately without waiting 60s
      const restartedRuntime = workerMod.createWorkerRuntime({
        workerId: 'w-c33-restarted',
        storage: storageMod.getStorage(),
      });
      nowCursor += 3_000;
      await restartedRuntime.runOnce();
      expect(intentSelectQueries).toBeGreaterThan(startupIntentQueries + 1);
    } finally {
      dateSpy.mockRestore();
      allSpy.mockRestore();
    }
  });
});
