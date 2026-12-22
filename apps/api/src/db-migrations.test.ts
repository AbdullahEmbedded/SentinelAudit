// ============================================================
// SentinelAudit — Phase B2: Versioned Migration Runner Tests
// Covers SQLite locking/rollback/history, PostgreSQL mock
// transactions/advisory lock/baseline adoption, and startup
// fail-closed behavior. Never connects to external PostgreSQL/Neon.
// ============================================================

import { describe, it, expect, afterEach, vi } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
import type { Express } from 'express';
import { normalizeSql } from './db/adapter.js';
import type { IDatabaseAdapter, IDatabaseClient, QueryResult, RunResult } from './db/adapter.js';
import { runMigrations, SQLITE_MIGRATIONS, type Migration } from './db/migrations.js';
import {
  runPostgresMigrations,
  POSTGRES_MIGRATIONS,
  POSTGRES_MIGRATION_LOCK_KEY,
  MigrationError,
  sanitizeMigrationErrorMessage,
  type PostgresMigration,
} from './db/postgres-migrations.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.resolve(here, '..', '..', '..', 'data');
const tempDbPaths: string[] = [];
const origEnv = {
  DB_PATH: process.env.DB_PATH,
  DATABASE_URL: process.env.DATABASE_URL,
  DB_TYPE: process.env.DB_TYPE,
};

function newTempDbPath(prefix = 'test-b2-mig'): string {
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
  const p = path.join(dataDir, `${prefix}-${crypto.randomBytes(6).toString('hex')}.db`);
  tempDbPaths.push(p);
  return p;
}

function openSqlite(dbPath: string): DatabaseSync {
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  return db;
}

afterEach(() => {
  vi.doUnmock('./db/index.js');
  vi.restoreAllMocks();
  vi.resetModules();
  if (origEnv.DB_PATH === undefined) delete process.env.DB_PATH;
  else process.env.DB_PATH = origEnv.DB_PATH;
  if (origEnv.DATABASE_URL === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = origEnv.DATABASE_URL;
  if (origEnv.DB_TYPE === undefined) delete process.env.DB_TYPE;
  else process.env.DB_TYPE = origEnv.DB_TYPE;

  while (tempDbPaths.length > 0) {
    const p = tempDbPaths.pop()!;
    for (const suffix of ['', '-wal', '-shm']) {
      try {
        fs.unlinkSync(p + suffix);
      } catch {
        // ignore cleanup errors
      }
    }
  }
});

// ------------------------------------------------------------
// Controlled in-memory PostgreSQL adapter mock
// ------------------------------------------------------------
interface MockPgState {
  applied: Map<number, { version: number; name: string; applied_at: string }>;
  existingTables: Map<string, string[]>;
  lockHeld: boolean;
  lockWaiters: Array<() => void>;
}

function createControlledPostgresAdapter(options?: {
  initialState?: Partial<MockPgState>;
  failOnSql?: (sql: string) => Error | null;
}) {
  const state: MockPgState = {
    applied: options?.initialState?.applied ?? new Map(),
    existingTables: options?.initialState?.existingTables ?? new Map(),
    lockHeld: false,
    lockWaiters: [],
  };

  const events: string[] = [];
  let txCounter = 0;

  async function acquireAdvisoryLock(txId: number): Promise<void> {
    events.push(`tx${txId}:lock_wait`);
    while (state.lockHeld) {
      await new Promise<void>((resolve) => state.lockWaiters.push(resolve));
    }
    state.lockHeld = true;
    events.push(`tx${txId}:lock_acquired`);
  }

  function releaseAdvisoryLock(txId: number): void {
    if (state.lockHeld) {
      state.lockHeld = false;
      events.push(`tx${txId}:lock_released`);
      const next = state.lockWaiters.shift();
      if (next) next();
    }
  }

  const adapter: IDatabaseAdapter = {
    type: 'postgres',
    async query() {
      return { rows: [], rowCount: 0 };
    },
    async get() {
      return null;
    },
    async all() {
      return [];
    },
    async run() {
      return { changes: 0 };
    },
    async exec() {},
    async close() {},
    async transaction<T>(fn: (client: IDatabaseClient) => Promise<T>): Promise<T> {
      const txId = ++txCounter;
      events.push(`tx${txId}:BEGIN`);

      // Stage transactional state (refreshed on advisory lock acquisition to match READ COMMITTED)
      let stagedApplied = new Map(state.applied);
      let stagedTables = new Map(
        Array.from(state.existingTables.entries()).map(([k, cols]) => [k, [...cols]])
      );
      let schemaMigrationsCreated = state.applied.size > 0;
      let acquiredLockInThisTx = false;

      const txClient: IDatabaseClient = {
        async query<R = any>(sql: string, params: unknown[] = []): Promise<QueryResult<R>> {
          const normalized = normalizeSql(sql, 'postgres');
          events.push(`tx${txId}:query:${normalized.slice(0, 60)}`);
          const err = options?.failOnSql?.(normalized);
          if (err) throw err;
          return { rows: [], rowCount: 0 };
        },
        async get<R = any>(sql: string, params: unknown[] = []): Promise<R | null> {
          const normalized = normalizeSql(sql, 'postgres');
          if (normalized.includes('pg_advisory_xact_lock')) {
            events.push(`tx${txId}:pg_advisory_xact_lock(${params.join(',')})`);
            await acquireAdvisoryLock(txId);
            acquiredLockInThisTx = true;
            // Read latest committed snapshot once lock is acquired
            stagedApplied = new Map(state.applied);
            stagedTables = new Map(
              Array.from(state.existingTables.entries()).map(([k, cols]) => [k, [...cols]])
            );
            schemaMigrationsCreated = state.applied.size > 0;
            return { pg_advisory_xact_lock: '' } as R;
          }
          const err = options?.failOnSql?.(normalized);
          if (err) throw err;
          return null;
        },
        async all<R = any>(sql: string, _params: unknown[] = []): Promise<R[]> {
          const normalized = normalizeSql(sql, 'postgres');
          events.push(`tx${txId}:all:${normalized.slice(0, 60)}`);
          const err = options?.failOnSql?.(normalized);
          if (err) throw err;

          if (normalized.includes('FROM schema_migrations')) {
            if (!schemaMigrationsCreated) throw new Error('relation "schema_migrations" does not exist');
            return Array.from(stagedApplied.values()).sort((a, b) => a.version - b.version) as R[];
          }
          if (normalized.includes('FROM information_schema.tables')) {
            return Array.from(stagedTables.keys()).map((table_name) => ({ table_name })) as R[];
          }
          if (normalized.includes('FROM information_schema.columns')) {
            const rows: Array<{ table_name: string; column_name: string }> = [];
            for (const [table_name, cols] of stagedTables.entries()) {
              for (const column_name of cols) {
                rows.push({ table_name, column_name });
              }
            }
            return rows as R[];
          }
          return [];
        },
        async run(sql: string, params: unknown[] = []): Promise<RunResult> {
          const normalized = normalizeSql(sql, 'postgres');
          events.push(`tx${txId}:run:${normalized.slice(0, 60)}`);
          const err = options?.failOnSql?.(normalized);
          if (err) throw err;

          if (normalized.startsWith('INSERT INTO schema_migrations')) {
            const version = Number(params[0]);
            const name = String(params[1]);
            if (stagedApplied.has(version)) {
              throw new Error(`duplicate key value violates unique constraint "schema_migrations_pkey" (${version})`);
            }
            stagedApplied.set(version, { version, name, applied_at: new Date().toISOString() });
            return { changes: 1 };
          }
          return { changes: 0 };
        },
        async exec(sql: string): Promise<void> {
          const normalized = sql.trim();
          events.push(`tx${txId}:exec:${normalized.slice(0, 60)}`);
          const err = options?.failOnSql?.(normalized);
          if (err) throw err;

          if (normalized.includes('CREATE TABLE IF NOT EXISTS schema_migrations')) {
            schemaMigrationsCreated = true;
            return;
          }
          const createMatch = normalized.match(/CREATE TABLE IF NOT EXISTS\s+([a-z_]+)/i);
          if (createMatch) {
            const table = createMatch[1];
            if (!stagedTables.has(table)) {
              stagedTables.set(table, []);
            }
          }
          if (normalized.includes('ALTER TABLE audits ADD COLUMN IF NOT EXISTS user_id')) {
            const cols = stagedTables.get('audits') ?? [];
            if (!cols.includes('user_id')) cols.push('user_id');
            stagedTables.set('audits', cols);
          }
        },
      };

      try {
        const result = await fn(txClient);
        state.applied = stagedApplied;
        state.existingTables = stagedTables;
        events.push(`tx${txId}:COMMIT`);
        return result;
      } catch (err) {
        events.push(`tx${txId}:ROLLBACK`);
        throw err;
      } finally {
        if (acquiredLockInThisTx) {
          releaseAdvisoryLock(txId);
        }
      }
    },
  };

  return { adapter, state, events };
}

describe('SQLite versioned migrations', () => {
  it('1. initializes a fresh SQLite database with versions 1-8 in ascending order', () => {
    const dbPath = newTempDbPath();
    const db = openSqlite(dbPath);
    try {
      runMigrations(db);

      const history = db
        .prepare('SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC')
        .all() as Array<{ version: number; name: string; applied_at: string }>;

      expect(history.map((h) => h.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      expect(history.map((h) => h.name)).toEqual(SQLITE_MIGRATIONS.map((m) => m.name));
      for (const row of history) {
        expect(Number.isNaN(Date.parse(row.applied_at))).toBe(false);
      }

      const tables = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .all() as Array<{ name: string }>;
      const tableNames = new Set(tables.map((t) => t.name));

      for (const expected of [
        'schema_migrations',
        'audits',
        'audit_inspections',
        'audit_scans',
        'scan_executions',
        'vulnerability_findings',
        'users',
        'sessions',
        'scan_jobs',
        'reports',
        'security_audit_events',
        'auth_rate_limits',
        'auth_secrets',
        'auth_bootstrap_state',
        'upload_intents',
        'inspection_jobs',
        'inspection_attempts',
      ]) {
        expect(tableNames.has(expected)).toBe(true);
      }
      const inspCols = db.prepare('PRAGMA table_info(audit_inspections)').all() as Array<{ name: string }>;
      expect(inspCols.some((c) => c.name === 'authoritative_attempt_id')).toBe(true);
      expect(inspCols.some((c) => c.name === 'active_run_id')).toBe(true);
    } finally {
      db.close();
    }
  });

  it('2 & 3. preserves existing SQLite migrations 1-6, existing records, and is idempotent on repeated runs', () => {
    const dbPath = newTempDbPath();
    const db = openSqlite(dbPath);
    try {
      runMigrations(db);

      // Insert records across v1, v4, and v5 tables
      const now = new Date().toISOString();
      db.prepare(
        "INSERT INTO users (id, email, password_hash, role, created_at, updated_at) VALUES (?, ?, 'hash', 'admin', ?, ?)"
      ).run('u-1', 'keep@test.local', now, now);
      db.prepare(
        "INSERT INTO audits (id, user_id, project_name, input_mode, authorization_confirmed, status, created_at, updated_at) VALUES (?, ?, 'KeepProj', 'url_only', 1, 'created', ?, ?)"
      ).run('a-1', 'u-1', now, now);
      db.prepare(
        'INSERT INTO auth_rate_limits (bucket_key, scope, attempts, window_start_ms, expires_at_ms) VALUES (?, ?, 2, ?, ?)'
      ).run('b-1', 'login_ip', 1000, 9999999);

      const historyBefore = db
        .prepare('SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC')
        .all();

      // Re-run migrations repeatedly
      runMigrations(db);
      runMigrations(db);

      const historyAfter = db
        .prepare('SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC')
        .all();
      expect(historyAfter).toEqual(historyBefore);

      // Verify existing data untouched
      expect(db.prepare('SELECT email FROM users WHERE id = ?').get('u-1')).toEqual({ email: 'keep@test.local' });
      expect(db.prepare('SELECT project_name FROM audits WHERE id = ?').get('a-1')).toEqual({
        project_name: 'KeepProj',
      });
      expect(db.prepare('SELECT attempts FROM auth_rate_limits WHERE bucket_key = ?').get('b-1')).toEqual({
        attempts: 2,
      });
    } finally {
      db.close();
    }
  });

  it('4. handles concurrent SQLite initialization across separate processes without duplicate migration errors', async () => {
    const dbPath = newTempDbPath('test-b2-concurrent');
    const require = createRequire(import.meta.url);
    const tsxCli = require.resolve('tsx/cli');
    const migrationsUrl = new URL('./db/migrations.ts', import.meta.url).href;

    const workerScript = `
      import { DatabaseSync } from 'node:sqlite';
      import { runMigrations } from ${JSON.stringify(migrationsUrl)};
      const db = new DatabaseSync(${JSON.stringify(dbPath)});
      db.exec('PRAGMA busy_timeout = 5000;');
      const mode = db.prepare('PRAGMA journal_mode').get();
      if (String(mode?.journal_mode || '').toLowerCase() !== 'wal') {
        try {
          db.exec('PRAGMA journal_mode = WAL;');
        } catch {
          // Concurrent opener may already be switching to WAL
        }
      }
      db.exec('PRAGMA foreign_keys = ON;');
      try {
        runMigrations(db);
      } finally {
        db.close();
      }
    `;

    const spawnWorker = () =>
      new Promise<{ code: number | null; stderr: string }>((resolve) => {
        const child = spawn(process.execPath, [tsxCli, '-e', workerScript], {
          cwd: path.resolve(here, '..'),
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stderr = '';
        child.stderr.on('data', (chunk) => {
          stderr += String(chunk);
        });
        child.on('close', (code) => resolve({ code, stderr }));
      });

    const results = await Promise.all([spawnWorker(), spawnWorker(), spawnWorker(), spawnWorker()]);
    for (const r of results) {
      expect(r.stderr).not.toMatch(/UNIQUE constraint failed/i);
      expect(r.code).toBe(0);
    }

    const verifyDb = openSqlite(dbPath);
    try {
      const rows = verifyDb
        .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
        .all() as Array<{ version: number }>;
      expect(rows.map((r) => r.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    } finally {
      verifyDb.close();
    }
  });

  it('5. sorts out-of-order migrations ascending and rejects duplicate versions', () => {
    const dbPath = newTempDbPath();
    const db = openSqlite(dbPath);
    const executionOrder: number[] = [];

    try {
      const custom: Migration[] = [
        {
          version: 3,
          name: 'third',
          up: (d) => {
            executionOrder.push(3);
            d.exec('CREATE TABLE t3 (id INTEGER PRIMARY KEY)');
          },
        },
        {
          version: 1,
          name: 'first',
          up: (d) => {
            executionOrder.push(1);
            d.exec('CREATE TABLE t1 (id INTEGER PRIMARY KEY)');
          },
        },
        {
          version: 2,
          name: 'second',
          up: (d) => {
            executionOrder.push(2);
            d.exec('CREATE TABLE t2 (id INTEGER PRIMARY KEY)');
          },
        },
      ];

      runMigrations(db, { migrations: custom, runRecovery: false });
      expect(executionOrder).toEqual([1, 2, 3]);

      expect(() =>
        runMigrations(db, {
          migrations: [
            { version: 1, name: 'a', up: () => {} },
            { version: 1, name: 'b', up: () => {} },
          ],
          runRecovery: false,
        })
      ).toThrow(MigrationError);
    } finally {
      db.close();
    }
  });

  it('6 & 7. rolls back failed SQLite migration DDL without recording the failed version', () => {
    const dbPath = newTempDbPath();
    const db = openSqlite(dbPath);
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    try {
      const custom: Migration[] = [
        {
          version: 1,
          name: 'good_table',
          up: (d) => {
            d.exec("CREATE TABLE good_tbl (id TEXT PRIMARY KEY); INSERT INTO good_tbl VALUES ('ok');");
          },
        },
        {
          version: 2,
          name: 'broken_migration',
          up: (d) => {
            d.exec('CREATE TABLE partial_tbl (id TEXT PRIMARY KEY);');
            d.exec('THIS IS INVALID SQL FOR postgresql://admin:SuperSecretPass@db.internal/prod;');
          },
        },
      ];

      let thrown: unknown;
      try {
        runMigrations(db, { migrations: custom, runRecovery: false });
      } catch (err) {
        thrown = err;
      }

      expect(thrown).toBeInstanceOf(MigrationError);
      expect((thrown as MigrationError).message).not.toContain('SuperSecretPass');
      expect(errSpy.mock.calls.flat().join(' ')).not.toContain('SuperSecretPass');

      // Version 1 remains applied; version 2 must NOT be recorded
      const versions = db
        .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
        .all() as Array<{ version: number }>;
      expect(versions.map((v) => v.version)).toEqual([1]);

      // Partial DDL from migration 2 must be rolled back
      const partialTbl = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'partial_tbl'")
        .get();
      expect(partialTbl).toBeUndefined();

      // Migration 1 table & row remain intact
      expect(db.prepare('SELECT id FROM good_tbl').get()).toEqual({ id: 'ok' });

      // schema_migrations PRIMARY KEY enforces unique versions
      expect(() =>
        db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, ?, ?)').run('dup', new Date().toISOString())
      ).toThrow();
    } finally {
      db.close();
    }
  });
});

describe('PostgreSQL versioned migrations (controlled mock)', () => {
  it('8. executes inside one transaction, acquires pg_advisory_xact_lock first, applies 1-8 ascending, and commits', async () => {
    const { adapter, state, events } = createControlledPostgresAdapter();

    const res = await runPostgresMigrations(adapter);

    expect(res.applied).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    expect(res.adopted).toEqual([]);
    expect(res.skipped).toEqual([]);
    expect(Array.from(state.applied.keys()).sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);

    // Single transaction wrapping advisory lock, DDL, and COMMIT
    expect(events[0]).toBe('tx1:BEGIN');
    expect(events[1]).toBe(
      `tx1:pg_advisory_xact_lock(${POSTGRES_MIGRATION_LOCK_KEY[0]},${POSTGRES_MIGRATION_LOCK_KEY[1]})`
    );
    expect(events[2]).toBe('tx1:lock_wait');
    expect(events[3]).toBe('tx1:lock_acquired');
    expect(events[events.length - 2]).toBe('tx1:COMMIT');
    expect(events[events.length - 1]).toBe('tx1:lock_released');

    // Second invocation skips all 9 migrations idempotently
    const res2 = await runPostgresMigrations(adapter);
    expect(res2.applied).toEqual([]);
    expect(res2.skipped).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
  });

  it('8b. rolls back PostgreSQL transaction on failure, never records failed version, and sanitizes credentials', async () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const { adapter, state, events } = createControlledPostgresAdapter({
      failOnSql: (sql) => {
        if (sql.includes('CREATE TABLE IF NOT EXISTS auth_rate_limits')) {
          return new Error('connection lost to postgresql://svc:MyDbPassword123@pg.example.com:5432/sentinel');
        }
        return null;
      },
    });

    await expect(runPostgresMigrations(adapter)).rejects.toThrow(MigrationError);

    expect(events).toContain('tx1:ROLLBACK');
    expect(events).not.toContain('tx1:COMMIT');
    // Entire transaction rolled back: version 5 (and 1-4 in this single-tx batch) not recorded
    expect(state.applied.size).toBe(0);

    const logged = errSpy.mock.calls.flat().join(' ');
    expect(logged).not.toContain('MyDbPassword123');
    expect(sanitizeMigrationErrorMessage('postgresql://u:Secret99@host/db password=OtherSecret')).toBe(
      'postgresql://[REDACTED]@host/db password=[REDACTED]'
    );
  });

  it('9. protects against concurrent PostgreSQL migrations using pg_advisory_xact_lock', async () => {
    const { adapter, state, events } = createControlledPostgresAdapter();

    const [r1, r2] = await Promise.all([runPostgresMigrations(adapter), runPostgresMigrations(adapter)]);

    // Exactly one runner applies 1-9; the second waits on lock and skips all 9
    const appliedCounts = [r1.applied.length, r2.applied.length].sort();
    expect(appliedCounts).toEqual([0, 9]);
    expect(Array.from(state.applied.keys()).sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);

    const lock1ReleaseIdx = events.indexOf('tx1:lock_released');
    const lock2AcquireIdx = events.indexOf('tx2:lock_acquired');
    expect(lock1ReleaseIdx).toBeGreaterThan(-1);
    expect(lock2AcquireIdx).toBeGreaterThan(lock1ReleaseIdx);
  });

  it('10a. safely adopts verified v1-v4 unversioned PostgreSQL baseline and applies migration 5', async () => {
    const v4Tables = new Map<string, string[]>([
      ['audits', ['id', 'user_id', 'project_name', 'input_mode', 'authorization_confirmed', 'status', 'created_at', 'updated_at']],
      ['audit_inspections', ['id', 'audit_id', 'inspection_status', 'created_at']],
      ['audit_scans', ['id', 'audit_id', 'scan_status', 'created_at']],
      ['scan_executions', ['id', 'scan_id', 'scanner_id', 'execution_status']],
      ['vulnerability_findings', ['id', 'audit_id', 'scan_id', 'scanner_id', 'rule_id', 'severity', 'fingerprint']],
      ['users', ['id', 'email', 'password_hash', 'role', 'created_at', 'updated_at']],
      ['sessions', ['id', 'user_id', 'token_hash', 'expires_at', 'created_at']],
      ['scan_jobs', ['id', 'audit_id', 'scan_id', 'status', 'retry_count', 'max_retries']],
      ['reports', ['id', 'audit_id', 'user_id', 'format', 'stored_key', 'size_bytes']],
      ['security_audit_events', ['id', 'event_type', 'created_at']],
    ]);
    const { adapter, state, events } = createControlledPostgresAdapter({
      initialState: { existingTables: v4Tables },
    });

    const res = await runPostgresMigrations(adapter);
    expect(res.adopted).toEqual([1, 2, 3, 4]);
    expect(res.applied).toEqual([5, 6, 7, 8, 9]);
    expect(Array.from(state.applied.keys()).sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    expect(events.some((e) => /DROP TABLE/i.test(e))).toBe(false);
  });

  it('10b. safely adopts verified v1-v5 unversioned PostgreSQL baseline and applies migrations 6-8 without altering v1-v5 DDL', async () => {
    const v5Tables = new Map<string, string[]>([
      ['audits', ['id', 'user_id', 'project_name', 'input_mode', 'authorization_confirmed', 'status', 'created_at', 'updated_at']],
      ['audit_inspections', ['id', 'audit_id', 'inspection_status', 'created_at']],
      ['audit_scans', ['id', 'audit_id', 'scan_status', 'created_at']],
      ['scan_executions', ['id', 'scan_id', 'scanner_id', 'execution_status']],
      ['vulnerability_findings', ['id', 'audit_id', 'scan_id', 'scanner_id', 'rule_id', 'severity', 'fingerprint']],
      ['users', ['id', 'email', 'password_hash', 'role', 'created_at', 'updated_at']],
      ['sessions', ['id', 'user_id', 'token_hash', 'expires_at', 'created_at']],
      ['scan_jobs', ['id', 'audit_id', 'scan_id', 'status', 'retry_count', 'max_retries']],
      ['reports', ['id', 'audit_id', 'user_id', 'format', 'stored_key', 'size_bytes']],
      ['security_audit_events', ['id', 'event_type', 'created_at']],
      ['auth_rate_limits', ['bucket_key', 'scope', 'attempts', 'window_start_ms', 'expires_at_ms']],
      ['auth_secrets', ['name', 'secret_value', 'created_at']],
      ['auth_bootstrap_state', ['id', 'admin_user_id', 'completed_at']],
    ]);
    const { adapter, state } = createControlledPostgresAdapter({
      initialState: { existingTables: v5Tables },
    });

    const res = await runPostgresMigrations(adapter);
    expect(res.adopted).toEqual([1, 2, 3, 4, 5]);
    expect(res.applied).toEqual([6, 7, 8, 9]);
    expect(Array.from(state.applied.keys()).sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
  });

  it('10c. fails closed with actionable error on unverified/partial unversioned PostgreSQL schema', async () => {
    const partialTables = new Map<string, string[]>([
      ['audits', ['id', 'project_name', 'input_mode', 'authorization_confirmed', 'status', 'created_at', 'updated_at']], // missing user_id!
      ['users', ['id', 'email', 'password_hash', 'role', 'created_at', 'updated_at']],
    ]);
    const { adapter, state } = createControlledPostgresAdapter({
      initialState: { existingTables: partialTables },
    });

    let err: unknown;
    try {
      await runPostgresMigrations(adapter);
    } catch (e) {
      err = e;
    }

    expect(err).toBeInstanceOf(MigrationError);
    expect((err as MigrationError).message).toMatch(/cannot be safely adopted/i);
    expect((err as MigrationError).message).toMatch(/missing tables/i);
    expect((err as MigrationError).message).toMatch(/audits\.user_id/i);
    expect(state.applied.size).toBe(0);
  });

  it('keeps PostgreSQL and SQLite migration versions aligned (1-6) and valid', () => {
    expect(POSTGRES_MIGRATIONS.map((m: PostgresMigration) => m.version)).toEqual(
      SQLITE_MIGRATIONS.map((m) => m.version)
    );
    expect(POSTGRES_MIGRATIONS.map((m) => m.name)).toEqual(SQLITE_MIGRATIONS.map((m) => m.name));
  });
});

describe('Fail-closed startup and auth/rate-limit compatibility', () => {
  it('11. app readiness guard rejects requests with HTTP 503 and sanitized error when DB init fails', async () => {
    vi.resetModules();
    const initErr = new MigrationError('PostgreSQL migration failed: postgresql://[REDACTED]@db/prod');
    vi.doMock('./db/index.js', () => ({
      initializeDatabase: vi.fn(),
      ensureDatabaseReady: vi.fn().mockRejectedValue(initErr),
      getDatabaseInitError: vi.fn().mockReturnValue(initErr),
      getDb: vi.fn(),
      getDatabaseAdapter: vi.fn(),
      closeDb: vi.fn(),
    }));

    const mockedApp = (await import('./app.js')).default as unknown as Express;
    const res = await request(mockedApp).get('/api/health');
    expect(res.status).toBe(503);
    expect(res.body.error).toBe('Database initialization failed. Service unavailable.');
    expect(JSON.stringify(res.body)).not.toMatch(/postgresql:|@db/i);
  });

  it('12. migration 5 rate-limit and bootstrap tables function properly after fresh SQLite migration', async () => {
    const dbPath = newTempDbPath('test-b2-compat');
    process.env.DB_PATH = dbPath;
    delete process.env.DATABASE_URL;
    process.env.DB_TYPE = 'sqlite';
    vi.resetModules();

    const dbMod = await import('./db/index.js');
    try {
      await dbMod.ensureDatabaseReady();
      const { AuthRateLimiter } = await import('./auth/rate-limit.js');
      const { authService } = await import('./auth/service.js');

      const limiter = new AuthRateLimiter(() => dbMod.getDatabaseAdapter());
      const d1 = await limiter.consume('login_ip', '127.0.0.1', 2, 60_000);
      expect(d1.allowed).toBe(true);
      expect(d1.attempts).toBe(1);

      const admin = await authService.bootstrapAdmin('b2-admin@test.local', 'StrongBootstrap123!');
      expect(admin.role).toBe('admin');

      await expect(authService.bootstrapAdmin('b2-admin2@test.local', 'StrongBootstrap123!')).rejects.toThrow(
        /FORBIDDEN/i
      );
    } finally {
      dbMod.closeDb();
    }
  });
});
