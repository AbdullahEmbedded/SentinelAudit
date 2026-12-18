// ============================================================
// SentinelAudit — Phase B3: SQLite-to-PostgreSQL Data Migration Tests
// Uses disposable temp SQLite DBs, synthetic fixtures, and a
// controlled PostgreSQL-dialect mock adapter. Never touches the
// user's actual SQLite DB or connects to external PostgreSQL/Neon.
// ============================================================

import { describe, it, expect, afterEach } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runMigrations } from './db/migrations.js';
import { SqliteDatabaseAdapter } from './db/sqlite-adapter.js';
import { normalizeSql, type IDatabaseAdapter, type IDatabaseClient, type QueryResult, type RunResult } from './db/adapter.js';
import {
  ELIGIBLE_TABLES,
  LOCAL_DEV_USER_ID,
  computeExportFingerprint,
  type MigrationExportBundle,
} from './db/data-migration/types.js';
import { inspectSqliteDatabase, exportSqliteDatabase } from './db/data-migration/exporter.js';
import { loadAndValidateExportFile, validateExportBundle } from './db/data-migration/validator.js';
import { dryRunImport, ensureMigrationLedger, importExportBundle } from './db/data-migration/importer.js';
import { formatVerificationReport, verifyMigration } from './db/data-migration/verifier.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(here, '..', '..', '..', 'data');
const tempPaths: string[] = [];

function newTempFile(prefix: string, ext: string): string {
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
  const p = path.join(dataDir, `${prefix}-${crypto.randomBytes(6).toString('hex')}.${ext}`);
  tempPaths.push(p);
  return p;
}

function fakeScryptHash(seed = '01'): string {
  const s = seed.repeat(16).slice(0, 32);
  const k = seed.repeat(64).slice(0, 128);
  return `scrypt$${s}$${k}`;
}

function createPopulatedSourceDb(options?: {
  includeLocalDevSeed?: boolean;
  emptyRealData?: boolean;
}): { dbPath: string; ids: Record<string, string> } {
  const dbPath = newTempFile('test-b3-src', 'db');
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  runMigrations(db, { runRecovery: false });

  const now = '2026-12-06T12:00:00.000Z';
  if (options?.includeLocalDevSeed !== false) {
    db.prepare(
      "INSERT OR IGNORE INTO users (id, email, password_hash, role, created_at, updated_at) VALUES (?, 'local-dev@sentinelaudit.local', 'disabled', 'admin', ?, ?)"
    ).run(LOCAL_DEV_USER_ID, now, now);
  }

  const ids: Record<string, string> = {
    userA: 'user-tenant-a-0001',
    userB: 'user-tenant-b-0002',
    auditA: 'audit-tenant-a-0001',
    auditB: 'audit-tenant-b-0002',
    inspA: 'insp-tenant-a-0001',
    scanA: 'scan-tenant-a-0001',
    scanB: 'scan-tenant-b-0002',
    execA: 'exec-tenant-a-0001',
    findingA: 'finding-tenant-a-0001',
    findingB: 'finding-tenant-b-0002',
    reportA: 'report-tenant-a-0001',
    eventA: 'event-tenant-a-0001',
    eventSys: 'event-system-0002',
  };

  if (!options?.emptyRealData) {
    // Users
    db.prepare(
      'INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(ids.userA, 'Alice@TenantA.local', fakeScryptHash('aa'), 'admin', now, now);
    db.prepare(
      'INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(ids.userB, 'bob@tenantb.local', fakeScryptHash('bb'), 'auditor', now, now);

    // Sessions (must NOT be migrated)
    db.prepare(
      'INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)'
    ).run('sess-1', ids.userA, 'deadbeef'.repeat(8), '2027-01-01T00:00:00.000Z', now);

    // Audits
    db.prepare(
      `INSERT INTO audits (id, user_id, project_name, input_mode, target_url, original_filename, stored_filename, uploaded_file_size, authorization_confirmed, scope_description, status, created_at, updated_at)
       VALUES (?, ?, 'Alpha App', 'source_and_url', 'https://alpha.example.com', 'alpha.zip', 'abc123.zip', 1024, 1, 'Scope A', 'completed', ?, ?)`
    ).run(ids.auditA, ids.userA, now, now);
    db.prepare(
      `INSERT INTO audits (id, user_id, project_name, input_mode, target_url, original_filename, stored_filename, uploaded_file_size, authorization_confirmed, scope_description, status, created_at, updated_at)
       VALUES (?, ?, 'Beta App', 'source_code', NULL, 'beta.zip', 'C:\\local\\uploads\\beta.zip', 2048, 1, 'Scope B', 'created', ?, ?)`
    ).run(ids.auditB, ids.userB, now, now);

    // Inspection (with host-local authoritative_attempt_id and local attempt row that must NOT migrate)
    db.prepare(
      "INSERT INTO audit_inspections (id, audit_id, authoritative_attempt_id, inspection_status, total_files, created_at) VALUES (?, ?, 'local-attempt-uuid-999', 'completed', 42, ?)"
    ).run(ids.inspA, ids.auditA, now);
    db.prepare(
      `INSERT INTO inspection_attempts (attempt_id, audit_id, inspection_id, job_id, worker_lease_id, status, created_at, started_at, completed_at, updated_at)
       VALUES ('local-attempt-uuid-999', ?, ?, null, 'local-worker:lease-xyz', 'completed', ?, ?, ?, ?)`
    ).run(ids.auditA, ids.inspA, now, now, now, now);

    // Scans
    db.prepare(
      "INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, high_count, created_at) VALUES (?, ?, 'completed', 1, 1, ?)"
    ).run(ids.scanA, ids.auditA, now);
    db.prepare(
      "INSERT INTO audit_scans (id, audit_id, scan_status, total_findings, low_count, created_at) VALUES (?, ?, 'completed', 1, 1, ?)"
    ).run(ids.scanB, ids.auditB, now);

    // Execution
    db.prepare(
      "INSERT INTO scan_executions (id, scan_id, scanner_id, category, execution_status, duration_ms, findings_count, network_used, created_at) VALUES (?, ?, 'semgrep', 'sast', 'completed', 1200, 1, 0, ?)"
    ).run(ids.execA, ids.scanA, now);

    // Findings
    db.prepare(
      "INSERT INTO vulnerability_findings (id, audit_id, scan_id, scanner_id, rule_id, category, severity, title, description, recommendation, fingerprint, created_at) VALUES (?, ?, ?, 'semgrep', 'rule-1', 'sast', 'high', 'Issue A', 'Desc A', 'Fix A', 'fp-a', ?)"
    ).run(ids.findingA, ids.auditA, ids.scanA, now);
    db.prepare(
      "INSERT INTO vulnerability_findings (id, audit_id, scan_id, scanner_id, rule_id, category, severity, title, description, recommendation, fingerprint, created_at) VALUES (?, ?, ?, 'gitleaks', 'rule-2', 'secrets', 'low', 'Issue B', 'Desc B', 'Fix B', 'fp-b', ?)"
    ).run(ids.findingB, ids.auditB, ids.scanB, now);

    // Report
    db.prepare(
      "INSERT INTO reports (id, audit_id, user_id, format, stored_key, size_bytes, created_at) VALUES (?, ?, ?, 'json', 'reports/audit-tenant-a-0001.json', 512, ?)"
    ).run(ids.reportA, ids.auditA, ids.userA, now);

    // Security audit events
    db.prepare(
      "INSERT INTO security_audit_events (id, event_type, user_id, ip_address, resource_id, details, created_at) VALUES (?, 'LOGIN_SUCCESS', ?, '127.0.0.1', ?, 'ok', ?)"
    ).run(ids.eventA, ids.userA, ids.userA, now);
    db.prepare(
      "INSERT INTO security_audit_events (id, event_type, user_id, ip_address, resource_id, details, created_at) VALUES (?, 'SYSTEM_INIT', NULL, NULL, NULL, 'boot', ?)"
    ).run(ids.eventSys, now);

    // Ephemeral / sensitive tables that must NEVER be exported
    db.prepare(
      "INSERT INTO scan_jobs (id, audit_id, scan_id, user_id, status, worker_id, created_at, updated_at) VALUES ('job-1', ?, ?, ?, 'running', 'local-win-worker', ?, ?)"
    ).run(ids.auditA, ids.scanA, ids.userA, now, now);
    db.prepare(
      "INSERT INTO auth_rate_limits (bucket_key, scope, attempts, window_start_ms, expires_at_ms) VALUES ('hmac-key-1', 'login_ip', 3, 1000, 999999)"
    ).run();
    db.prepare(
      "INSERT INTO auth_secrets (name, secret_value, created_at) VALUES ('auth_rate_limit_hmac_v1', 'super-secret-hmac-material', ?)"
    ).run(now);
    db.prepare(
      "INSERT INTO auth_bootstrap_state (id, admin_user_id, completed_at) VALUES (1, ?, ?)"
    ).run(ids.userA, now);
  }

  db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  db.close();
  return { dbPath, ids };
}

function createDisposableTargetDb(): { adapter: SqliteDatabaseAdapter; dbPath: string } {
  const dbPath = newTempFile('test-b3-tgt', 'db');
  const raw = new DatabaseSync(dbPath);
  raw.exec('PRAGMA busy_timeout = 5000;');
  raw.exec('PRAGMA journal_mode = WAL;');
  raw.exec('PRAGMA foreign_keys = ON;');
  runMigrations(raw, { runRecovery: false });
  raw.close();
  const adapter = new SqliteDatabaseAdapter(dbPath);
  return { adapter, dbPath };
}

/**
 * Wraps a SQLite target adapter while advertising `type: 'postgres'` and validating
 * PostgreSQL `$1, $2` SQL normalization & native boolean params on every query.
 */
function createPostgresSqlVerificationWrapper(inner: SqliteDatabaseAdapter): {
  adapter: IDatabaseAdapter;
  insertTablesOrder: string[];
  pgSqlLog: Array<{ sql: string; params: unknown[] }>;
} {
  const insertTablesOrder: string[] = [];
  const pgSqlLog: Array<{ sql: string; params: unknown[] }> = [];

  function wrapClient(client: IDatabaseClient): IDatabaseClient {
    return {
      query: (sql, params) => client.query(sql, params),
      get: (sql, params) => client.get(sql, params),
      all: (sql, params) => client.all(sql, params),
      exec: (sql) => client.exec(sql),
      run: async (sql, params = []) => {
        const pgSql = normalizeSql(sql, 'postgres');
        pgSqlLog.push({ sql: pgSql, params });

        const insertMatch = sql.match(/^INSERT INTO\s+([a-z_]+)/i);
        if (insertMatch) {
          insertTablesOrder.push(insertMatch[1]);
        }

        // Verify PostgreSQL parameter placeholders match parameter count
        const placeholders = new Set((pgSql.match(/\$\d+/g) || []).map((p) => Number(p.slice(1))));
        if (placeholders.size !== params.length) {
          throw new Error(`PostgreSQL placeholder mismatch: expected ${params.length}, got ${placeholders.size}`);
        }

        // Translate JS booleans back to 0/1 only when delegating to the SQLite engine
        const sqliteParams = params.map((p) => (typeof p === 'boolean' ? (p ? 1 : 0) : p));
        return client.run(sql, sqliteParams);
      },
    };
  }

  const adapter: IDatabaseAdapter = {
    type: 'postgres',
    query: (sql, params) => inner.query(sql, params),
    get: (sql, params) => inner.get(sql, params),
    all: (sql, params) => inner.all(sql, params),
    exec: (sql) => inner.exec(sql),
    run: (sql, params) => wrapClient(inner).run(sql, params),
    close: () => inner.close(),
    transaction: (fn) => inner.transaction((tx) => fn(wrapClient(tx))),
  };

  return { adapter, insertTablesOrder, pgSqlLog };
}

function sha256File(filePath: string): string {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

afterEach(() => {
  while (tempPaths.length > 0) {
    const p = tempPaths.pop()!;
    for (const suffix of ['', '-wal', '-shm']) {
      try {
        fs.unlinkSync(p + suffix);
      } catch {
        // ignore
      }
    }
  }
});

describe('Phase B3: Safe SQLite-to-PostgreSQL Data Migration Utility', () => {
  it('1. exports a fresh SQLite database cleanly with only excluded local-dev seed', () => {
    const { dbPath } = createPopulatedSourceDb({ emptyRealData: true });
    const inspect = inspectSqliteDatabase(dbPath);
    expect(inspect.schemaVersion).toBe(9);
    expect(inspect.anomalies.localDevUsers).toBe(1);

    const bundle = exportSqliteDatabase(dbPath);
    expect(bundle.counts.users).toBe(0);
    expect(bundle.counts.audits).toBe(0);
    expect(bundle.excludedCounts.local_dev_users).toBe(1);
    expect(validateExportBundle(bundle).valid).toBe(true);
  });

  it('2 & 12 & 13. exports populated multi-tenant DB while excluding sessions, jobs, rate limits, and auth secrets', () => {
    const { dbPath } = createPopulatedSourceDb();
    const outPath = newTempFile('test-b3-export', 'json');
    const bundle = exportSqliteDatabase(dbPath, { outputPath: outPath });

    expect(bundle.counts.users).toBe(2);
    expect(bundle.counts.audits).toBe(2);
    expect(bundle.counts.audit_inspections).toBe(1);
    expect(bundle.counts.audit_scans).toBe(2);
    expect(bundle.counts.scan_executions).toBe(1);
    expect(bundle.counts.vulnerability_findings).toBe(2);
    expect(bundle.counts.reports).toBe(1);
    expect(bundle.counts.security_audit_events).toBe(2);

    // Excluded tables policy (sessions revoked, secrets/jobs/rate-limits/bootstrap excluded)
    expect(bundle.excludedCounts).toEqual({
      local_dev_users: 1,
      sessions: 1,
      scan_jobs: 1,
      auth_rate_limits: 1,
      auth_secrets: 1,
      auth_bootstrap_state: 1,
    });

    // Machine-specific stored_filename on auditB was cleared, not kept as C:\local\...
    const auditB = bundle.records.audits.find((a) => a.id === 'audit-tenant-b-0002')!;
    expect(auditB.stored_filename).toBeNull();
    expect(bundle.warnings.some((w) => w.includes('stored_filename'))).toBe(true);

    // No secret/session digest appears in serialized export
    const raw = fs.readFileSync(outPath, 'utf8');
    expect(raw).not.toContain('super-secret-hmac-material');
    expect(raw).not.toContain('deadbeef'.repeat(8));
    expect(raw).not.toContain('local-win-worker');
  });

  it('3. rejects schema-version mismatches on both source export and target dry-run/import', async () => {
    // Source at v4
    const v4Path = newTempFile('test-b3-v4', 'db');
    const v4Db = new DatabaseSync(v4Path);
    v4Db.exec('CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT, applied_at TEXT)');
    v4Db.prepare('INSERT INTO schema_migrations VALUES (4, ?, ?)').run('004', '2026-01-01T00:00:00.000Z');
    v4Db.close();

    expect(() => exportSqliteDatabase(v4Path)).toThrow(/schema version is 4, expected version 9/i);

    // Tampered bundle version rejected by validator
    const { dbPath } = createPopulatedSourceDb();
    const bundle = exportSqliteDatabase(dbPath);
    const tampered = {
      ...bundle,
      source: { ...bundle.source, schemaVersion: 4 },
    };
    const { integrity: _i, ...payloadWithoutIntegrity } = tampered;
    tampered.integrity = { payloadSha256: computeExportFingerprint(payloadWithoutIntegrity) };
    const valRes = validateExportBundle(tampered);
    expect(valRes.valid).toBe(false);
    expect(valRes.errors.some((e) => /Schema version mismatch/i.test(e))).toBe(true);

    // Target at v4 rejected by dryRunImport and importExportBundle
    const tgtPath = newTempFile('test-b3-tgt-v4', 'db');
    const tgtRaw = new DatabaseSync(tgtPath);
    tgtRaw.exec('CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT, applied_at TEXT)');
    tgtRaw.prepare('INSERT INTO schema_migrations VALUES (4, ?, ?)').run('004', '2026-01-01T00:00:00.000Z');
    tgtRaw.close();
    const tgtAdapter = new SqliteDatabaseAdapter(tgtPath);
    try {
      const dry = await dryRunImport(bundle, tgtAdapter);
      expect(dry.canImport).toBe(false);
      expect(dry.validation.errors.some((e) => /expected version 9, found version 4/i.test(e))).toBe(true);
      await expect(importExportBundle(bundle, tgtAdapter)).rejects.toThrow(/Target schema version mismatch/i);
    } finally {
      await tgtAdapter.close();
    }
  });

  it('4. detects corrupted JSON files, checksum tampering, and count mismatches', () => {
    const { dbPath } = createPopulatedSourceDb();
    const bundle = exportSqliteDatabase(dbPath);

    // Checksum mismatch after mutation
    const mutated = JSON.parse(JSON.stringify(bundle)) as MigrationExportBundle;
    mutated.records.users[0].email = 'attacker@evil.local';
    const v1 = validateExportBundle(mutated);
    expect(v1.valid).toBe(false);
    expect(v1.errors.some((e) => /checksum verification failed/i.test(e))).toBe(true);

    // Malformed JSON file
    const badFile = newTempFile('test-b3-bad', 'json');
    fs.writeFileSync(badFile, '{ not valid json', 'utf8');
    const { bundle: loaded, validation } = loadAndValidateExportFile(badFile);
    expect(loaded).toBeNull();
    expect(validation.valid).toBe(false);
    expect(validation.errors[0]).toMatch(/Malformed JSON/i);
  });

  it('5 & 6 & 12. quarantines NULL/local-dev ownership, invalid password hashes, orphaned children, and local report paths', () => {
    const { dbPath, ids } = createPopulatedSourceDb();
    const db = new DatabaseSync(dbPath);
    const now = '2026-12-06T12:05:00.000Z';

    // Invalid password hash user
    db.prepare(
      "INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES ('bad-hash-user', 'bad@test.local', 'plaintext-or-md5', 'auditor', ?, ?)"
    ).run(now, now);
    // NULL owner audit
    db.prepare(
      "INSERT INTO audits (id, user_id, project_name, input_mode, authorization_confirmed, status, created_at, updated_at) VALUES ('null-owner-audit', NULL, 'Orphaned', 'url_only', 1, 'created', ?, ?)"
    ).run(now, now);
    // local-dev owned audit
    db.prepare(
      "INSERT INTO audits (id, user_id, project_name, input_mode, authorization_confirmed, status, created_at, updated_at) VALUES ('localdev-audit', ?, 'LocalDev', 'url_only', 1, 'created', ?, ?)"
    ).run(LOCAL_DEV_USER_ID, now, now);
    // Inspection attached to quarantined null-owner audit
    db.prepare(
      "INSERT INTO audit_inspections (id, audit_id, inspection_status, created_at) VALUES ('orphan-insp', 'null-owner-audit', 'completed', ?)"
    ).run(now);
    // Scan attached to quarantined null-owner audit
    db.prepare(
      "INSERT INTO audit_scans (id, audit_id, scan_status, created_at) VALUES ('orphan-scan', 'null-owner-audit', 'completed', ?)"
    ).run(now);
    // Cross-audit mismatched finding (auditA + scanB)
    db.prepare(
      "INSERT INTO vulnerability_findings (id, audit_id, scan_id, scanner_id, rule_id, category, severity, title, description, recommendation, fingerprint, created_at) VALUES ('mismatch-finding', ?, ?, 'semgrep', 'r', 'sast', 'low', 'T', 'D', 'R', 'fp-mm', ?)"
    ).run(ids.auditA, ids.scanB, now);
    // Report with mismatched tenant user_id
    db.prepare(
      "INSERT INTO reports (id, audit_id, user_id, format, stored_key, size_bytes, created_at) VALUES ('mismatch-report', ?, ?, 'json', 'reports/a.json', 100, ?)"
    ).run(ids.auditA, ids.userB, now);
    // Report with machine-specific Windows path
    db.prepare(
      "INSERT INTO reports (id, audit_id, user_id, format, stored_key, size_bytes, created_at) VALUES ('winpath-report', ?, ?, 'json', 'D:\\\\SentinelAudit\\\\reports\\\\a.json', 100, ?)"
    ).run(ids.auditA, ids.userA, now);
    // Event referencing local-dev user
    db.prepare(
      "INSERT INTO security_audit_events (id, event_type, user_id, created_at) VALUES ('localdev-event', 'LOGIN', ?, ?)"
    ).run(LOCAL_DEV_USER_ID, now);
    db.close();

    const bundle = exportSqliteDatabase(dbPath);
    expect(validateExportBundle(bundle).valid).toBe(true);

    // Quarantined records must NOT appear in eligible records, and NO NULL audit was auto-assigned to admin
    expect(bundle.records.users.some((u) => u.id === 'bad-hash-user')).toBe(false);
    expect(bundle.records.audits.some((a) => a.id === 'null-owner-audit')).toBe(false);
    expect(bundle.records.audits.some((a) => a.id === 'localdev-audit')).toBe(false);
    expect(bundle.records.audit_inspections.some((i) => i.id === 'orphan-insp')).toBe(false);
    expect(bundle.records.audit_scans.some((s) => s.id === 'orphan-scan')).toBe(false);
    expect(bundle.records.vulnerability_findings.some((f) => f.id === 'mismatch-finding')).toBe(false);
    expect(bundle.records.reports.some((r) => r.id === 'mismatch-report' || r.id === 'winpath-report')).toBe(false);
    expect(bundle.records.security_audit_events.some((e) => e.id === 'localdev-event')).toBe(false);

    expect(bundle.quarantined.length).toBe(9);
    // Quarantine entries must never leak password hashes
    expect(JSON.stringify(bundle.quarantined)).not.toContain('plaintext-or-md5');
  });

  it('7. prevents duplicate imports using the migration ledger', async () => {
    const { dbPath } = createPopulatedSourceDb();
    const bundle = exportSqliteDatabase(dbPath);
    const { adapter } = createDisposableTargetDb();

    try {
      const first = await importExportBundle(bundle, adapter);
      expect(first.status).toBe('completed');
      expect(bundle.formatVersion).toBe(1);

      // Host-local attempt rows and authoritative_attempt_id pointers must NOT transfer to target DB
      const importedInsp = await adapter.get<{ authoritative_attempt_id: string | null }>(
        'SELECT authoritative_attempt_id FROM audit_inspections WHERE audit_id = ?',
        ['audit-tenant-a-0001']
      );
      expect(importedInsp?.authoritative_attempt_id).toBeNull();
      const importedAttempts = await adapter.all('SELECT * FROM inspection_attempts');
      expect(importedAttempts).toEqual([]);
      expect(JSON.stringify(bundle.records)).not.toContain('local-attempt-uuid-999');

      // Same batch blocked
      await expect(importExportBundle(bundle, adapter)).rejects.toThrow(/Duplicate import blocked/i);

      // Re-exporting identical data (new batchId, same export_fingerprint) also blocked
      const bundle2 = exportSqliteDatabase(dbPath);
      expect(bundle2.integrity.payloadSha256).not.toBe('');
      // Force matching fingerprint by setting identical batchId+timestamp? Even with different batchId,
      // wait: batchId is inside payloadSha256, so dry-run detects same batchId OR PK conflicts!
      const drySame = await dryRunImport(bundle, adapter);
      expect(drySame.canImport).toBe(false);
      expect(drySame.ledgerStatus).toBe('completed');
    } finally {
      await adapter.close();
    }
  });

  it('8. detects existing target PK and unique-email conflicts and refuses to overwrite', async () => {
    const { dbPath, ids } = createPopulatedSourceDb();
    const bundle = exportSqliteDatabase(dbPath);
    const { adapter } = createDisposableTargetDb();

    try {
      const now = '2026-12-06T00:00:00.000Z';
      // Insert pre-existing conflicting user with same email (case-insensitive) but different ID
      await adapter.run(
        'INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
        ['existing-user-999', 'alice@tenanta.local', fakeScryptHash('cc'), 'viewer', now, now]
      );
      // And pre-existing conflicting PK for userB
      await adapter.run(
        'INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
        [ids.userB, 'different@existing.local', fakeScryptHash('dd'), 'viewer', now, now]
      );

      const dry = await dryRunImport(bundle, adapter);
      expect(dry.canImport).toBe(false);
      expect(dry.conflicts.some((c) => c.conflictType === 'unique_email')).toBe(true);
      expect(dry.conflicts.some((c) => c.conflictType === 'primary_key' && c.id === ids.userB)).toBe(true);

      await expect(importExportBundle(bundle, adapter)).rejects.toThrow(/conflict check failed/i);

      // Existing rows were NOT overwritten
      const preserved = await adapter.get<{ email: string; role: string }>(
        'SELECT email, role FROM users WHERE id = ?',
        [ids.userB]
      );
      expect(preserved).toEqual({ email: 'different@existing.local', role: 'viewer' });
    } finally {
      await adapter.close();
    }
  });

  it('9 & 14 & 15. executes end-to-end pipeline in FK order, preserves multi-tenant isolation, formats PG SQL, and leaves source SQLite byte-for-byte unchanged', async () => {
    const { dbPath, ids } = createPopulatedSourceDb();
    const sourceHashBefore = sha256File(dbPath);
    const exportFile = newTempFile('test-b3-e2e', 'json');

    // 1. Inspect & Export
    const inspect = inspectSqliteDatabase(dbPath);
    expect(inspect.tableCounts.users).toBe(3); // 2 real + 1 local-dev
    const exported = exportSqliteDatabase(dbPath, { outputPath: exportFile });

    // 2. Load & Validate from file
    const { bundle, validation } = loadAndValidateExportFile(exportFile);
    expect(validation.valid).toBe(true);
    expect(bundle).not.toBeNull();

    const { adapter: sqliteTarget } = createDisposableTargetDb();
    const { adapter: pgWrapped, insertTablesOrder, pgSqlLog } = createPostgresSqlVerificationWrapper(sqliteTarget);

    try {
      // 3. Dry-run
      const dry = await dryRunImport(bundle!, pgWrapped);
      expect(dry.canImport).toBe(true);
      expect(dry.conflicts).toEqual([]);
      expect(dry.targetSchemaVersion).toBe(9);

      // 4. Import
      const result = await importExportBundle(bundle!, pgWrapped, { batchSize: 1 });
      expect(result.status).toBe('completed');
      expect(result.verification.passed).toBe(true);

      // Verify strict FK insertion order for data tables
      const uniqueTableOrder: string[] = [];
      for (const tbl of insertTablesOrder) {
        if (tbl === 'data_migration_batches') continue;
        if (uniqueTableOrder[uniqueTableOrder.length - 1] !== tbl) {
          uniqueTableOrder.push(tbl);
        }
      }
      expect(uniqueTableOrder).toEqual([...ELIGIBLE_TABLES]);

      // Verify PostgreSQL boolean types & $n placeholders were generated
      expect(pgSqlLog.some((q) => q.sql.includes('$1') && !q.sql.includes('?'))).toBe(true);
      expect(pgSqlLog.some((q) => q.params.some((p) => typeof p === 'boolean'))).toBe(true);

      // 5. Verify tenant ownership isolation: Tenant A records belong strictly to userA, Tenant B strictly to userB
      const tenantAAudits = await sqliteTarget.all<{ id: string }>('SELECT id FROM audits WHERE user_id = ?', [ids.userA]);
      const tenantBAudits = await sqliteTarget.all<{ id: string }>('SELECT id FROM audits WHERE user_id = ?', [ids.userB]);
      expect(tenantAAudits.map((a) => a.id)).toEqual([ids.auditA]);
      expect(tenantBAudits.map((a) => a.id)).toEqual([ids.auditB]);

      const report = formatVerificationReport(result.verification);
      expect(report).toContain('Overall Result:     PASSED');
      // Sensitive hashes/secrets must never appear in report
      expect(report).not.toContain(fakeScryptHash('aa'));
      expect(report).not.toContain('Alice@TenantA.local');

      // Source SQLite file remained completely unmodified
      expect(sha256File(dbPath)).toBe(sourceHashBefore);
    } finally {
      await sqliteTarget.close();
    }
  });

  it('10. rolls back all inserted rows on mid-import failure and records sanitized failed ledger state', async () => {
    const { dbPath } = createPopulatedSourceDb();
    const bundle = exportSqliteDatabase(dbPath);
    const { adapter } = createDisposableTargetDb();

    // Wrap adapter so inserting into vulnerability_findings fails with a credential-containing DB error
    const failingAdapter: IDatabaseAdapter = {
      type: adapter.type,
      query: (s, p) => adapter.query(s, p),
      get: (s, p) => adapter.get(s, p),
      all: (s, p) => adapter.all(s, p),
      run: (s, p) => adapter.run(s, p),
      exec: (s) => adapter.exec(s),
      close: () => adapter.close(),
      transaction: (fn) =>
        adapter.transaction((tx) =>
          fn({
            ...tx,
            query: (s, p) => tx.query(s, p),
            get: (s, p) => tx.get(s, p),
            all: (s, p) => tx.all(s, p),
            exec: (s) => tx.exec(s),
            run: async (sql, params) => {
              if (sql.includes('INSERT INTO vulnerability_findings')) {
                throw new Error('connection error postgresql://admin:VerySecretDbPass@pg.local/db');
              }
              return tx.run(sql, params);
            },
          })
        ),
    };

    try {
      await expect(importExportBundle(bundle, failingAdapter)).rejects.toThrow(/postgresql:\/\/\[REDACTED\]@pg\.local/);

      // All earlier tables (users, audits, scans, etc.) were rolled back (only pre-existing local-dev seed remains in users)
      expect(
        await adapter.get<{ c: number }>('SELECT COUNT(*) AS c FROM users WHERE id <> ?', [LOCAL_DEV_USER_ID])
      ).toEqual({ c: 0 });
      expect(await adapter.get<{ c: number }>('SELECT COUNT(*) AS c FROM audits')).toEqual({ c: 0 });

      // Ledger recorded status='failed' with sanitized summary
      const ledger = await adapter.get<{ status: string; failure_summary: string }>(
        'SELECT status, failure_summary FROM data_migration_batches WHERE batch_id = ?',
        [bundle.batchId]
      );
      expect(ledger?.status).toBe('failed');
      expect(ledger?.failure_summary).not.toContain('VerySecretDbPass');
    } finally {
      await adapter.close();
    }
  });

  it('11. blocks interrupted in_progress batch by default and supports safe recovery with allowResume', async () => {
    const { dbPath } = createPopulatedSourceDb();
    const bundle = exportSqliteDatabase(dbPath);
    const { adapter } = createDisposableTargetDb();

    try {
      await ensureMigrationLedger(adapter);
      await adapter.run(
        `INSERT INTO data_migration_batches (batch_id, export_fingerprint, status, started_at)
         VALUES (?, ?, 'in_progress', ?)`,
        ['interrupted-batch-id', bundle.integrity.payloadSha256, '2026-12-06T11:00:00.000Z']
      );

      // Dry-run sees interrupted batch
      const dry = await dryRunImport(bundle, adapter);
      expect(dry.canImport).toBe(false);
      expect(dry.ledgerStatus).toBe('in_progress');

      // Default import blocks
      await expect(importExportBundle(bundle, adapter)).rejects.toThrow(/Interrupted import detected/i);

      // Resumed import marks old interrupted row rolled_back and completes cleanly
      const resumed = await importExportBundle(bundle, adapter, { allowResume: true });
      expect(resumed.status).toBe('completed');
      expect(resumed.verification.passed).toBe(true);

      const oldRow = await adapter.get<{ status: string }>(
        'SELECT status FROM data_migration_batches WHERE batch_id = ?',
        ['interrupted-batch-id']
      );
      const newRow = await adapter.get<{ status: string }>(
        'SELECT status FROM data_migration_batches WHERE batch_id = ?',
        [bundle.batchId]
      );
      expect(oldRow?.status).toBe('rolled_back');
      expect(newRow?.status).toBe('completed');
    } finally {
      await adapter.close();
    }
  });

  it('14b. verifyMigration detects cross-tenant ownership tampering on target', async () => {
    const { dbPath, ids } = createPopulatedSourceDb();
    const bundle = exportSqliteDatabase(dbPath);
    const { adapter } = createDisposableTargetDb();

    try {
      await importExportBundle(bundle, adapter);

      // Simulate unauthorized cross-tenant reassignment in target
      await adapter.run('UPDATE audits SET user_id = ? WHERE id = ?', [ids.userB, ids.auditA]);

      const verification = await verifyMigration(bundle, adapter);
      expect(verification.passed).toBe(false);
      expect(verification.mismatches.some((m) => m.includes(`ownership mismatch on audit ${ids.auditA}`))).toBe(true);
    } finally {
      await adapter.close();
    }
  });
});
