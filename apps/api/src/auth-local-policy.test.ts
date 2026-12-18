import { expect, it } from 'vitest';
import { allowedWrite, database, origin, profileEnvironment } from './auth-local-policy.js';

it('selects private SQLite, loopback, local storage and enforced authentication', () => {
  expect(profileEnvironment({})).toMatchObject({
    DB_TYPE: 'sqlite', DB_PATH: 'D:\\SentinelAudit-qualification\\data\\sentinelaudit-auth.db',
    AUTH_ENABLED: 'true', API_HOST: '127.0.0.1', API_PORT: '5273', STORAGE_TYPE: 'local',
  });
  expect(profileEnvironment({ DB_PATH: database }).DB_PATH).toBe(database);
});

it.each([
  { DB_PATH: 'data/sentinelaudit.db' }, { DB_TYPE: 'postgres' },
  { STORAGE_TYPE: 'vercel_blob' }, { AUTH_ENABLED: 'false' }, { NODE_ENV: 'production' },
  { DATABASE_URL: 'set' }, { VERCEL: '1' }, { AUTH_BOOTSTRAP_SECRET: 'set' },
  { BLOB_READ_WRITE_TOKEN: 'set' }, { VITE_API_BASE_URL: 'http://127.0.0.1:4170' },
])('rejects conflicting configuration %#', env => {
  expect(() => profileEnvironment(env)).toThrow();
});

it('allows only same-origin identity and audit form submissions', () => {
  for (const path of ['/api/auth/login', '/api/auth/logout', '/api/audits']) {
    expect(allowedWrite('POST', path, origin)).toBe(true);
    expect(allowedWrite('POST', path)).toBe(false);
    expect(allowedWrite('POST', path, 'http://127.0.0.1:5173')).toBe(false);
    expect(allowedWrite('DELETE', path, origin)).toBe(false);
  }
  for (const path of ['/api/auth/bootstrap', '/api/audits/upload', '/api/audits/id/scan']) {
    expect(allowedWrite('POST', path, origin)).toBe(false);
  }
});
