import type { DatabaseSync } from 'node:sqlite';
import { SQLITE_MIGRATIONS, type Migration } from './migrations.js';
import { POSTGRES_MIGRATIONS, type PostgresMigration } from './postgres-migrations.js';

// Explicit opt-in revision. Keep both normal startup migration lists unchanged.
const revision = { version: 10, name: '010_target_authorizations' };
const sql = `CREATE TABLE target_authorizations (
  id VARCHAR(64) PRIMARY KEY NOT NULL,
  audit_id VARCHAR(64) NOT NULL REFERENCES audits(id),
  owner_id VARCHAR(64) NOT NULL REFERENCES users(id),
  requester_id VARCHAR(64) NOT NULL REFERENCES users(id) CHECK (requester_id = owner_id),
  destination TEXT NOT NULL CHECK (length(destination) BETWEEN 1 AND 2048),
  mode TEXT NOT NULL CHECK (mode IN ('url_only','source_and_url')),
  activity TEXT NOT NULL CHECK (activity = 'http_tls'),
  custodian TEXT NOT NULL CHECK (length(custodian) BETWEEN 3 AND 48),
  evidence TEXT NOT NULL CHECK (length(evidence) BETWEEN 3 AND 48),
  days INTEGER NOT NULL CHECK (days BETWEEN 1 AND 30 AND days = CAST(days AS INTEGER)),
  requested_at BIGINT NOT NULL CHECK (requested_at > 0),
  decision TEXT NOT NULL DEFAULT 'pending' CHECK (decision IN ('pending','approved','denied')),
  decided_by VARCHAR(64) REFERENCES users(id) CHECK (decided_by <> requester_id),
  decided_at BIGINT,
  expires_at BIGINT,
  revoked_by VARCHAR(64) REFERENCES users(id),
  revoked_at BIGINT,
  CHECK ((decision = 'pending' AND decided_by IS NULL AND decided_at IS NULL)
    OR (decision <> 'pending' AND decided_by IS NOT NULL AND decided_at IS NOT NULL AND decided_at >= requested_at)),
  CHECK ((decision <> 'approved' AND expires_at IS NULL)
    OR (decision = 'approved' AND expires_at IS NOT NULL AND expires_at = decided_at + CAST(days AS BIGINT) * 86400000)),
  CHECK ((revoked_by IS NULL AND revoked_at IS NULL) OR
    (decision = 'approved' AND revoked_by IS NOT NULL AND revoked_at IS NOT NULL
      AND revoked_at >= decided_at AND revoked_at < expires_at))
)`;
const index = 'CREATE INDEX authority_by_audit ON target_authorizations(audit_id, requested_at)';
export const authoritySQLite: Migration[] = [...SQLITE_MIGRATIONS, {
  ...revision, up(db) { db.exec(sql); db.exec(index); },
}];
export const authorityPostgres: PostgresMigration[] = [...POSTGRES_MIGRATIONS, {
  ...revision, statements: [sql, index],
}];

export function profileRevision(db: DatabaseSync): 'base' | 'register' {
  const actual = db.prepare('SELECT version, name FROM schema_migrations ORDER BY version').all();
  const matches = (expected: Migration[]) => actual.length === expected.length &&
    expected.every(({ version, name }, i) => actual[i].version === version && actual[i].name === name);
  const table = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='target_authorizations'").get();
  if (matches(SQLITE_MIGRATIONS) && !table) return 'base';
  if (matches(authoritySQLite) && table) return 'register';
  throw new Error('Unexpected migration history');
}
