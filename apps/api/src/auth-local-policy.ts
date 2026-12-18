import { join } from 'node:path';

export const root = 'D:\\SentinelAudit-qualification';
export const data = join(root, 'data');
export const database = join(data, 'sentinelaudit-auth.db');
export const host = '127.0.0.1';
export const port = 5273;
export const origin = 'http://' + host + ':' + port;
export const roles = ['admin', 'auditor', 'viewer'] as const;

export function profileEnvironment(env: NodeJS.ProcessEnv) {
  if ((env.NODE_ENV && env.NODE_ENV !== 'development') ||
      env.VERCEL || env.DATABASE_URL || env.BLOB_READ_WRITE_TOKEN ||
      env.AUTH_BOOTSTRAP_SECRET || env.VITE_API_BASE_URL ||
      (env.DB_TYPE && env.DB_TYPE !== 'sqlite') ||
      (env.STORAGE_TYPE && env.STORAGE_TYPE !== 'local') ||
      (env.DB_PATH && env.DB_PATH !== database) ||
      (env.AUTH_ENABLED && env.AUTH_ENABLED !== 'true')) {
    throw new Error('Conflicting qualification settings');
  }
  return {
    NODE_ENV: 'development', AUTH_ENABLED: 'true', API_HOST: host, API_PORT: String(port),
    DB_TYPE: 'sqlite', DB_PATH: database, STORAGE_TYPE: 'local', CORS_ORIGIN: origin,
    TRUST_PROXY_HOPS: '0', SESSION_EXPIRY_DAYS: '7', SCAN_EXECUTION_MODE: 'local',
    UPLOAD_DIR: join(root, 'uploads'), QUARANTINE_DIR: join(root, 'quarantine'),
    WORKSPACES_DIR: join(root, 'workspaces'), TEMP: join(root, 'temp'), TMP: join(root, 'temp'),
  };
}

// The profile has no upload, job, inspection or scan mutation surface.
export function allowedWrite(method: string, path: string, requestOrigin?: string) {
  return method === 'POST' && requestOrigin === origin &&
    (['/api/auth/login', '/api/auth/logout', '/api/audits'].includes(path) ||
      /^\/api\/audits\/[a-f0-9-]{36}\/authority$/.test(path));
}
