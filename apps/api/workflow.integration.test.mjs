// Local integration only. Supertest handles cookies and loopback transport.
// No listener outside Supertest and no request to the synthetic audit URL.
import { afterAll, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import request from 'supertest';

let database;
afterAll(() => {
  vi.unstubAllGlobals();
  database?.closeDb();
  vi.unstubAllEnvs();
});

function localTransport(app) {
  const agent = request.agent(app);
  const responses = [];
  vi.stubGlobal('fetch', async (url, init = {}) => {
    if (typeof url !== 'string' || !url.startsWith('/api/') || init.credentials !== 'include') {
      throw new Error('Expected a credentialed same-origin API request');
    }
    const method = (init.method ?? 'GET').toLowerCase();
    if (!['get', 'post', 'delete'].includes(method)) throw new Error('Unexpected method');
    const call = agent[method](url).redirects(0).set(init.headers ?? {});
    if (init.body !== undefined) call.send(init.body);
    const result = await call.buffer(true).parse((stream, done) => {
      const chunks = [];
      stream.on('data', chunk => chunks.push(Buffer.from(chunk)));
      stream.once('error', done);
      stream.once('end', () => done(null, Buffer.concat(chunks)));
    });
    responses.push({ status: result.status, cache: result.headers['cache-control'] });
    return new Response(result.status === 204 ? null : result.body, {
      status: result.status,
      headers: { 'content-type': result.headers['content-type'] ?? 'application/octet-stream' },
    });
  });
  return responses;
}

it('uses the web client for an authenticated audit and private snapshot lifecycle', async () => {
  expect(process.env.NODE_ENV).toBe('test');
  expect(process.env.SCANNER_NETWORK_EGRESS).toBe('false');
  expect(tmpdir()).toBe(resolve('../..', '.m5-tmp'));
  const root = mkdtempSync(join(tmpdir(), 'workflow-'));
  vi.stubEnv('AUTH_ENABLED', 'true');
  vi.stubEnv('DB_TYPE', 'sqlite');
  vi.stubEnv('STORAGE_TYPE', 'local');
  vi.stubEnv('DB_PATH', join(root, 'workflow.db'));
  vi.stubEnv('UPLOAD_DIR', join(root, 'uploads'));
  vi.stubEnv('WORKSPACES_DIR', join(root, 'workspaces'));
  const { config } = await import('./src/config/index.ts');
  expect(config.db.type).toBe('sqlite');
  expect(config.db.path).toBe(join(root, 'workflow.db'));
  expect(config.auth.enabled).toBe(true);
  database = await import('./src/db/index.ts');
  const { default: app } = await import('./src/app.ts');
  await database.ensureDatabaseReady();
  const { authService } = await import('./src/auth/service.ts');
  const { api } = await import('../web/src/services/api.ts');
  const responses = localTransport(app);
  const email = 'workflow@example.invalid';
  const password = 'Aa1!' + randomUUID();
  const account = await authService.createUser(email, password, 'auditor');
  expect((await api.login(email, password)).user.id).toBe(account.id);
  expect((await api.getCurrentUser())?.id).toBe(account.id);
  const audit = await api.createAuditUrlOnly({
    input_mode: 'url_only', project_name: 'Workflow fixture',
    target_url: 'https://workflow.example.invalid/private?token=PRIVATE_MARKER',
    authorization_confirmed: true, scope_description: 'Synthetic local review',
  });
  expect((await api.getAudit(audit.id)).project_name).toBe('Workflow fixture');
  const query = { search: 'Workflow fixture', limit: 10, offset: 0 };
  const page = await api.getAuditsPage(query);
  expect(page.meta.total).toBe(1);
  expect(page.data.map(item => item.id)).toEqual([audit.id]);
  expect(await api.listSavedReports(audit.id)).toEqual([]);
  for (const format of ['json', 'markdown']) {
    const record = await api.saveReport(audit.id, format);
    expect(record.format).toBe(format);
    expect(record.audit_id).toBe(audit.id);
    expect(record.size_bytes).toBeGreaterThan(0);
    const { blob, filename } = await api.downloadSavedReport(audit.id, record.id, format);
    expect(responses.at(-1).cache).toContain('no-store');
    expect(blob.size).toBe(record.size_bytes);
    expect(filename.endsWith(format === 'json' ? '.json' : '.md')).toBe(true);
    const text = await blob.text();
    expect(text.includes('workflow.example.invalid')).toBe(true);
    expect(text.includes('PRIVATE_MARKER')).toBe(false);
    expect(text.includes('workflow.example.invalid/private')).toBe(false);
    if (format === 'json') expect(JSON.parse(text)).toBeTypeOf('object');
  }
  const saved = await api.listSavedReports(audit.id);
  expect(saved.map(item => item.format).sort()).toEqual(['json', 'markdown']);
  expect(await api.deleteAudit(audit.id)).toEqual({ id: audit.id, deleted: true });
  expect((await api.getAuditsPage(query)).meta.total).toBe(0);
  await expect(api.listSavedReports(audit.id)).rejects.toMatchObject({ status: 404 });
  await api.logout();
  expect(await api.getCurrentUser()).toBeNull();
  expect(responses.at(-1).status).toBe(401);
});
