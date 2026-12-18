import { afterAll, beforeAll, expect, it } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import { randomUUID, randomBytes } from 'node:crypto';
import { mkdtempSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import { runMigrations } from './db/migrations.js';
import { authoritySQLite, authorityPostgres, profileRevision } from './db/authority-migration.js';
import { allowedWrite, origin } from './auth-local-policy.js';

const dir = mkdtempSync(join(tmpdir(), 'authority-'));
const file = join(dir, 'fixture.db');
let app: typeof import('./app.js').default;
let db: typeof import('./db/index.js');
let config: typeof import('./config/index.js').config;
const tokens: Record<string, string> = {};
const ids: Record<string, string> = {};
const destination = 'https://lab.invalid/';
const payload = { action: 'request', destination, days: 30, custodian: 'lab-1', evidence: 'doc-1' };
const path = (audit: string) => '/api/audits/' + audit + '/authority';
const post = (audit: string, role: string, body: object) =>
  request(app).post(path(audit)).set('Authorization', 'Bearer ' + tokens[role]).send(body);
const read = (audit: string, role = 'auditor') =>
  request(app).get(path(audit)).set('Authorization', 'Bearer ' + tokens[role]);
async function audit(role = 'auditor') {
  const { createAudit } = await import('./services/audit.js');
  return (await createAudit({ project_name: 'Fixture', input_mode: 'url_only', target_url: destination,
    authorization_confirmed: true, scope_description: '', user_id: ids[role] })).id;
}
async function pending(role = 'auditor') {
  const key = await audit(role);
  await post(key, role, payload).expect(201);
  const id = (await read(key, role)).body.data.records[0].id as string;
  return { key, id };
}

beforeAll(async () => {
  Object.assign(process.env, { DB_TYPE: 'sqlite', DB_PATH: file, DATABASE_URL: '', AUTH_ENABLED: 'true',
    STORAGE_TYPE: 'local', UPLOAD_DIR: join(dir, 'uploads'), AUTH_BOOTSTRAP_SECRET: '' });
  config = (await import('./config/index.js')).config;
  expect(config.db.path).toBe(file);
  db = await import('./db/index.js');
  app = (await import('./app.js')).default;
  app.use('/api', (await import('./routes/authority.js')).authorityRoutes);
  const { authService } = await import('./auth/service.js');
  for (const name of ['admin','auditor','other','viewer'] as const) {
    const password = randomBytes(32).toString('hex');
    const email = name + '@example.invalid';
    ids[name] = (name === 'admin' ? await authService.bootstrapAdmin(email, password) :
      await authService.createUser(email, password, name === 'other' ? 'auditor' : name)).id;
    tokens[name] = (await authService.authenticate(email, password)).token;
  }
  const before = await audit();
  const raw = db.getDb();
  expect(profileRevision(raw)).toBe('base');
  for (let i = 0; i < 2; i++) runMigrations(raw, { migrations: authoritySQLite, runRecovery: false });
  expect(profileRevision(raw)).toBe('register');
  expect(raw.prepare('SELECT user_id FROM audits WHERE id=?').get(before)?.user_id).toBe(ids.auditor);
});
afterAll(() => db?.closeDb());

it.each(['DELETE FROM schema_migrations WHERE version=3',
  'UPDATE schema_migrations SET version=42 WHERE version=4',
  "UPDATE schema_migrations SET name='wrong' WHERE version=2",
  "INSERT INTO schema_migrations VALUES(10,'010_target_authorizations','x')",
])('refuses inconsistent migration history %#', sql => {
  const raw = new DatabaseSync(':memory:');
  try {
    runMigrations(raw, { runRecovery: false });
    raw.exec(sql);
    expect(() => profileRevision(raw)).toThrow();
  } finally { raw.close(); }
});

it('uses an opt-in adapter revision and checks same-origin write policy', () => {
  expect(authorityPostgres.at(-1)?.version).toBe(10);
  expect(allowedWrite('POST', path(randomUUID()), origin)).toBe(true);
  expect(allowedWrite('POST', path(randomUUID()), 'http://127.0.0.1:5173')).toBe(false);
});

it('requires authenticated owner or administrator and denies viewer and cross-account access', async () => {
  const { key, id } = await pending();
  await request(app).get(path(key)).expect(401);
  await request(app).post(path(key)).send(payload).expect(401);
  await read(key, 'other').expect(404);
  await post(key, 'other', payload).expect(404);
  await read(key, 'viewer').expect(403);
  await post(key, 'viewer', payload).expect(403);
  for (const action of ['approve','deny','revoke']) {
    for (const role of ['viewer','auditor']) await post(key, role, { action, id }).expect(403);
  }
  await post(key, 'admin', payload).expect(403);
  expect((await read(key, 'admin')).body.data.records[0].requester_id).toBe(ids.auditor);
});

it('rejects the development bypass even with an authenticated cookie or token', async () => {
  const key = await audit();
  const auth = config.auth as { enabled: boolean };
  auth.enabled = false;
  try {
    await read(key, 'admin').expect(403);
    await post(key, 'admin', payload).expect(403);
    await request(app).get(path(key)).expect(403);
  } finally { auth.enabled = true; }
});

it('rejects self-approval and decisions against another audit', async () => {
  const { key, id } = await pending('admin');
  await post(key, 'admin', { action: 'approve', id }).expect(403);
  await post(await audit(), 'admin', { action: 'approve', id }).expect(404);
});

it.each([{ days: 0 }, { days: 31 }, { days: 1.5 }, { evidence: '' }, { custodian: 'raw text' },
  { evidence: 'https://lab.invalid/' }, { requester_id: randomUUID() }, { activity: 'other' },
  { expires_at: Date.now() }])('rejects malformed or client-assigned data %#', async change => {
  await post(await audit(), 'auditor', { ...payload, ...change }).expect(400);
});

it('refuses missing acknowledgement, non-URL modes and stale scope', async () => {
  const { key, id } = await pending();
  db.getDb().prepare("UPDATE audits SET target_url='https://other.invalid/' WHERE id=?").run(key);
  expect((await read(key)).body.data.records[0].status).toBe('invalid');
  await post(key, 'admin', { action: 'approve', id }).expect(409);
  for (const set of ["input_mode='source_code'", 'authorization_confirmed=0', "target_url='invalid'"]) {
    const other = await audit();
    db.getDb().prepare('UPDATE audits SET ' + set + ' WHERE id=?').run(other);
    await post(other, 'auditor', payload).expect(409);
  }
});

it('keeps private authority references out of reports and saves only metadata to SQLite', async () => {
  const { key } = await pending();
  const { reportService } = await import('./services/report.js');
  const stored = await reportService.saveReport(key, 'json', ids.auditor);
  const record = db.getDb().prepare('SELECT stored_key,size_bytes FROM reports WHERE audit_id=?').get(key);
  expect(record?.stored_key).toBe(stored);
  expect(statSync(join(dir, 'uploads', stored)).size).toBe(record?.size_bytes);
  const json = JSON.stringify(await reportService.getReportData(key));
  expect(json.includes(payload.evidence) || json.includes(payload.custodian)).toBe(false);
});

it('invalidates scope drift without losing the administrator revocation path', async () => {
  const { key, id } = await pending();
  await post(key, 'admin', { action: 'approve', id }).expect(200);
  db.getDb().prepare("UPDATE audits SET target_url='https://changed.invalid/' WHERE id=?").run(key);
  expect((await read(key)).body.data.records[0].status).toBe('invalid');
  await post(key, 'admin', { action: 'revoke', id }).expect(200);
  expect((await read(key)).body.data.records[0].status).toBe('revoked');
});

it('preserves denial and requires a new request', async () => {
  const { key, id } = await pending();
  await post(key, 'admin', { action: 'deny', id }).expect(200);
  await post(key, 'admin', { action: 'approve', id }).expect(409);
  await post(key, 'auditor', payload).expect(201);
  expect((await read(key)).body.data.records.map((r: {status: string}) => r.status).sort()).toEqual(['denied','pending']);
});

it('serializes approvals, bounds the validity interval and persists revocation across readers', async () => {
  const { key, id } = await pending();
  const responses = await Promise.all([1,2].map(() => post(key, 'admin', { action: 'approve', id })));
  expect(responses.map(r => r.status).sort()).toEqual([200,409]);
  const item = (await read(key)).body.data.records[0];
  expect(item.status).toBe('approved');
  expect(item.expires_at - item.decided_at).toBe(30 * 86400000);
  await post(key, 'auditor', payload).expect(409);
  await post(key, 'admin', { action: 'revoke', id }).expect(200);
  await post(key, 'admin', { action: 'revoke', id }).expect(409);
  await post(key, 'admin', { action: 'approve', id }).expect(409);
  expect((await read(key)).body.data.records[0].status).toBe('revoked');
  const reader = new DatabaseSync(file, { readOnly: true });
  try {
    expect(reader.prepare('SELECT revoked_by FROM target_authorizations WHERE id=?').get(id)?.revoked_by).toBe(ids.admin);
    expect(reader.prepare('SELECT count(*) n FROM audit_scans').get()?.n).toBe(0);
  } finally { reader.close(); }
});

it('expires at the end of the approved interval without automatic renewal', async () => {
  const { key, id } = await pending();
  await post(key, 'admin', { action: 'approve', id }).expect(200);
  const now = Date.now();
  db.getDb().prepare('UPDATE target_authorizations SET requested_at=?, decided_at=?, expires_at=? WHERE id=?')
    .run(now-2592000000, now-2592000000, now, id);
  const history = (await read(key)).body.data;
  expect(history.records[0].status).toBe('expired');
  expect(history.canRequest).toBe(true);
  await post(key, 'admin', { action: 'revoke', id }).expect(409);
});

it('rejects invalid SQL transitions and fails closed on inconsistent stored identities', async () => {
  const { key, id } = await pending();
  const raw = db.getDb();
  for (const set of ['days=31','days=0','revoked_at=1',"decision='approved'",'decided_by=requester_id']) {
    expect(() => raw.prepare('UPDATE target_authorizations SET ' + set + ' WHERE id=?').run(id)).toThrow();
  }
  await post(key, 'admin', { action: 'approve', id }).expect(200);
  raw.prepare('UPDATE target_authorizations SET decided_by=? WHERE id=?').run(ids.viewer, id);
  await read(key).expect(503);
  await post(key, 'admin', { action: 'revoke', id }).expect(503);
});
