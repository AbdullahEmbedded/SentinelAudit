// ============================================================
// SentinelAudit — Database Access Entrypoint
// Supports both SQLite (local development) and Neon PostgreSQL (cloud deployment)
// ============================================================

import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { config } from '../config/index.js';
import { runMigrations } from './migrations.js';
import {
  runPostgresMigrations,
  POSTGRES_MIGRATIONS,
  MigrationError,
  sanitizeMigrationErrorMessage,
} from './postgres-migrations.js';
import type { IDatabaseAdapter } from './adapter.js';
import { SqliteDatabaseAdapter } from './sqlite-adapter.js';
import { PostgresDatabaseAdapter } from './postgres-adapter.js';

let sqliteDb: DatabaseSync | null = null;
let databaseAdapter: IDatabaseAdapter | null = null;
let dbReady = false;
let dbInitPromise: Promise<void> | null = null;
let dbInitError: Error | null = null;

/**
 * Returns raw synchronous SQLite database connection.
 * Retained for backwards compatibility with local services and synchronous test suites.
 */
export function getDb(): DatabaseSync {
  if (!sqliteDb) {
    const dbDir = path.dirname(config.db.path);
    if (!fs.existsSync(dbDir)) {
      fs.mkdirSync(dbDir, { recursive: true });
    }

    sqliteDb = new DatabaseSync(config.db.path);

    // Set busy_timeout BEFORE checking/enabling WAL mode so concurrent opens wait cleanly
    sqliteDb.exec('PRAGMA busy_timeout = 5000;');
    const modeRow = sqliteDb.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined;
    if (String(modeRow?.journal_mode || '').toLowerCase() !== 'wal') {
      sqliteDb.exec('PRAGMA journal_mode = WAL;');
    }
    sqliteDb.exec('PRAGMA foreign_keys = ON;');
  }
  return sqliteDb;
}

/**
 * Returns the unified asynchronous database adapter (SQLite or Neon PostgreSQL).
 */
export function getDatabaseAdapter(): IDatabaseAdapter {
  if (databaseAdapter) {
    return databaseAdapter;
  }

  if (config.db.type === 'postgres') {
    if (!config.db.url) {
      throw new Error('DB_MISCONFIGURED: DATABASE_URL is required when DB_TYPE=postgres.');
    }
    databaseAdapter = new PostgresDatabaseAdapter({
      connectionString: config.db.url,
      ssl: config.db.ssl,
      maxConnections: config.db.maxConnections,
    });
  } else {
    // Default to SQLite adapter owning a dedicated local SQLite connection
    const adapter = new SqliteDatabaseAdapter(config.db.path);
    databaseAdapter = adapter;
  }

  return databaseAdapter;
}

export function closeDb(): void {
  if (sqliteDb) {
    try {
      sqliteDb.close();
    } catch {
      // Ignore
    }
    sqliteDb = null;
  }
  if (databaseAdapter) {
    databaseAdapter.close().catch(() => {});
    databaseAdapter = null;
  }
  dbReady = false;
  dbInitPromise = null;
  dbInitError = null;
}

/**
 * Returns any fatal initialization/migration error recorded during startup.
 */
export function getDatabaseInitError(): Error | null {
  return dbInitError;
}

/**
 * Executes versioned migrations on the active database (SQLite or PostgreSQL).
 *
 * In SQLite mode, migrations run synchronously and throw immediately on failure.
 * In PostgreSQL mode, returns a shared Promise; callers must await `ensureDatabaseReady()`
 * before serving requests or claiming jobs. Failures are never swallowed.
 */
export function initializeDatabase(): Promise<void> {
  if (process.env.SA_UNIVERSITY==='1' && process.env.NODE_ENV==='production' && config.db.type!=='postgres') throw Error('Hosted PostgreSQL required');
  if (config.db.type === 'sqlite') {
    try {
      const database = getDb();
      runMigrations(database);
      database.exec(`
        INSERT OR IGNORE INTO users (id, email, password_hash, role, created_at, updated_at)
        VALUES ('00000000-0000-0000-0000-000000000001', 'local-dev@sentinelaudit.local', 'disabled', 'admin', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
      `);
      dbReady = true;
      dbInitError = null;
      dbInitPromise = Promise.resolve();
      return dbInitPromise;
    } catch (err) {
      dbReady = false;
      const wrapped = err instanceof MigrationError ? err : new MigrationError(sanitizeMigrationErrorMessage(err), undefined, err);
      dbInitError = wrapped;
      dbInitPromise = Promise.reject(wrapped);
      dbInitPromise.catch(() => {});
      throw wrapped;
    }
  }

  if (dbInitPromise && !dbInitError) {
    return dbInitPromise;
  }

  dbReady = false;
  dbInitError = null;

  try {
    const adapter = getDatabaseAdapter();
    const hosted=process.env.SA_UNIVERSITY==='1' && process.env.NODE_ENV==='production';
    const readiness=hosted ? checkHostedLedger(adapter) : runPostgresMigrations(adapter);
    const promise = readiness
      .then(() => {
        dbReady = true;
      })
      .catch((err) => {
        dbReady = false;
        const wrapped = err instanceof MigrationError ? err : new MigrationError(sanitizeMigrationErrorMessage(err), undefined, err);
        dbInitError = wrapped;
        throw wrapped;
      });

    // Avoid spurious UnhandledPromiseRejection before callers await ensureDatabaseReady()
    promise.catch(() => {});
    dbInitPromise = promise;
    return promise;
  } catch (err) {
    dbReady = false;
    const wrapped = err instanceof MigrationError ? err : new MigrationError(sanitizeMigrationErrorMessage(err), undefined, err);
    dbInitError = wrapped;
    const rejected = Promise.reject(wrapped);
    rejected.catch(() => {});
    dbInitPromise = rejected;
    return rejected;
  }
}

/**
 * Awaits database initialization / versioned migrations and throws if initialization failed.
 */
export async function ensureDatabaseReady(): Promise<void> {
  if (dbInitError) {
    throw dbInitError;
  }
  if (dbReady && dbInitPromise) {
    return dbInitPromise;
  }
  if (dbInitPromise) {
    return dbInitPromise;
  }
  await initializeDatabase();
}

export * from './adapter.js';
export * from './sqlite-adapter.js';
export * from './postgres-adapter.js';
export { runPostgresMigrations, POSTGRES_MIGRATIONS, MigrationError };

async function checkHostedLedger(adapter:IDatabaseAdapter):Promise<void>{
  if(adapter.type!=='postgres')throw Error('Hosted database unavailable');
  const rows=await adapter.all<{version:number;name:string}>(
    'SELECT version,name FROM public.schema_migrations ORDER BY version'
  );
  if(rows.length!==9||POSTGRES_MIGRATIONS.length!==9||
    rows.some((row,i)=>row.version!==i+1||row.version!==POSTGRES_MIGRATIONS[i].version||
    row.name!==POSTGRES_MIGRATIONS[i].name))throw Error('Hosted migration ledger mismatch');
}