// Inactive until adopted. Stage at apps/api/rollback.integration.test.mjs.
import { expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import request from 'supertest';

it('rolls back the upload and audit when pending inspection insertion fails', async () => {
  expect(process.env.NODE_ENV).toBe('test');
  expect(process.env.SCANNER_NETWORK_EGRESS).toBe('false');
  expect(tmpdir()).toBe(resolve('../..', '.m5-tmp'));
  const root = mkdtempSync(join(tmpdir(), 'rollback-'));
  const uploads = join(root, 'uploads');
  let db;
  try {
    for (const [key,value] of Object.entries({
      AUTH_ENABLED:'true', DB_TYPE:'sqlite', STORAGE_TYPE:'local',
      DB_PATH:join(root,'test.db'), UPLOAD_DIR:uploads, WORKSPACES_DIR:join(root,'workspaces')
    })) vi.stubEnv(key,value);
    const {config} = await import('./src/config/index.ts');
    expect(config.auth.enabled).toBe(true);
    expect(config.db.type).toBe('sqlite');
    expect(config.db.path).toBe(join(root,'test.db'));
    expect(config.storage.type).toBe('local');
    expect(config.uploads.dir).toBe(uploads);
    db = await import('./src/db/index.ts');
    const {default:app} = await import('./src/app.ts');
    await db.ensureDatabaseReady();
    const {authService} = await import('./src/auth/service.ts');
    const email = 'rollback@example.invalid';
    const password = 'Aa1!' + randomUUID();
    await authService.createUser(email,password,'auditor');
    const agent = request.agent(app);
    expect((await agent.post('/api/auth/login').send({email,password})).status).toBe(200);
    const adapter = db.getDatabaseAdapter();
    const checkEmpty = async () => {
      for (const table of ['audits','audit_inspections','inspection_jobs']) {
        expect((await adapter.get('SELECT COUNT(*) AS n FROM ' + table)).n).toBe(0);
      }
      expect(readdirSync(uploads).length).toBe(0);
    };
    await checkEmpty();
    db.getDb().exec("CREATE TRIGGER reject_pending BEFORE INSERT ON audit_inspections WHEN NEW.inspection_status='pending' AND EXISTS (SELECT 1 FROM audits WHERE id=NEW.audit_id) BEGIN SELECT RAISE(ABORT,'SYNTHETIC_PENDING_FAILURE'); END;");
    let injected = false;
    const transaction = adapter.transaction.bind(adapter);
    vi.spyOn(adapter,'transaction').mockImplementation(async fn => {
      try { return await transaction(fn); }
      catch (err) {
        if (err instanceof Error && err.message.includes('SYNTHETIC_PENDING_FAILURE')) injected = true;
        throw err;
      }
    });
    const response = await agent.post('/api/audits/upload')
      .field('project_name','Rollback fixture').field('input_mode','source_code')
      .field('authorization_confirmed','true').field('scope_description','Synthetic local review')
      .attach('file',Buffer.from('504b03041400000000000000210000000000000000000000000005000000612e747874504b0102140014000000000000002100000000000000000000000000050000000000000000000000000000000000612e747874504b0506000000000100010033000000230000000000','hex'),{filename:'empty.zip',contentType:'application/zip'});
    expect(injected).toBe(true);
    expect(response.status).toBe(500);
    expect(Object.keys(response.body).length === 1 && response.body.error === 'Internal server error.').toBe(true);
    await checkEmpty();
  } finally {
    vi.restoreAllMocks();
    db?.closeDb();
    vi.unstubAllEnvs();
  }
});
