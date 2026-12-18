// ============================================================
// SentinelAudit — SQLite Database Adapter (using node:sqlite)
// ============================================================

import { AsyncLocalStorage } from 'node:async_hooks';
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import type { IDatabaseAdapter, IDatabaseClient, QueryResult, RunResult } from './adapter.js';

export class NestedSqliteTransactionError extends Error {
  constructor(message = 'Nested SQLite transactions are not supported on the same adapter instance') {
    super(message);
    this.name = 'NestedSqliteTransactionError';
  }
}

export class SqliteTransactionReentrancyError extends Error {
  constructor(
    message = 'Top-level SQLite adapter operations cannot be called inside an active transaction; use the transaction-bound client instead'
  ) {
    super(message);
    this.name = 'SqliteTransactionReentrancyError';
  }
}

export class SqliteConnectionPoisonedError extends Error {
  public readonly causeError?: unknown;
  public readonly closeError?: unknown;

  constructor(
    message = 'SQLite connection has been poisoned after an uncertain transaction or rollback failure and can no longer be used',
    causeError?: unknown,
    closeError?: unknown
  ) {
    super(message);
    this.name = 'SqliteConnectionPoisonedError';
    this.causeError = causeError;
    this.closeError = closeError;
  }
}

export class SqliteAdapterClosedError extends Error {
  constructor(message = 'SQLite database adapter has been closed') {
    super(message);
    this.name = 'SqliteAdapterClosedError';
  }
}

interface ActiveTransactionContext {
  active: boolean;
}

export class SqliteClient implements IDatabaseClient {
  constructor(protected readonly db: DatabaseSync) {}

  public async query<T = any>(sql: string, params?: unknown[]): Promise<QueryResult<T>> {
    const rows = this.allSync<T>(sql, params);
    return {
      rows,
      rowCount: rows.length,
    };
  }

  public async get<T = any>(sql: string, params?: unknown[]): Promise<T | null> {
    const stmt = this.db.prepare(sql);
    const row = params && params.length > 0 ? (stmt.get as any)(...params) : stmt.get();
    return (row as T) ?? null;
  }

  public async all<T = any>(sql: string, params?: unknown[]): Promise<T[]> {
    return this.allSync<T>(sql, params);
  }

  public async run(sql: string, params?: unknown[]): Promise<RunResult> {
    const stmt = this.db.prepare(sql);
    const res = params && params.length > 0 ? (stmt.run as any)(...params) : stmt.run();
    return {
      changes: Number(res.changes || 0),
      lastInsertRowid: res.lastInsertRowid,
    };
  }

  public async exec(sql: string): Promise<void> {
    this.db.exec(sql);
  }

  private allSync<T>(sql: string, params?: unknown[]): T[] {
    const stmt = this.db.prepare(sql);
    const rows = params && params.length > 0 ? (stmt.all as any)(...params) : stmt.all();
    return (rows as T[]) || [];
  }
}

class SqliteTransactionClient extends SqliteClient {
  constructor(
    db: DatabaseSync,
    private readonly isActive: () => boolean,
    private readonly getPoisonedError: () => SqliteConnectionPoisonedError | null
  ) {
    super(db);
  }

  private assertActive(): void {
    const poisoned = this.getPoisonedError();
    if (poisoned) {
      throw poisoned;
    }
    if (!this.isActive()) {
      throw new Error('SQLite transaction client cannot be used after transaction completion');
    }
  }

  public override async query<T = any>(sql: string, params?: unknown[]): Promise<QueryResult<T>> {
    this.assertActive();
    return super.query<T>(sql, params);
  }

  public override async get<T = any>(sql: string, params?: unknown[]): Promise<T | null> {
    this.assertActive();
    return super.get<T>(sql, params);
  }

  public override async all<T = any>(sql: string, params?: unknown[]): Promise<T[]> {
    this.assertActive();
    return super.all<T>(sql, params);
  }

  public override async run(sql: string, params?: unknown[]): Promise<RunResult> {
    this.assertActive();
    return super.run(sql, params);
  }

  public override async exec(sql: string): Promise<void> {
    this.assertActive();
    return super.exec(sql);
  }
}

export class SqliteDatabaseAdapter extends SqliteClient implements IDatabaseAdapter {
  public readonly type = 'sqlite' as const;
  private connectionGate: Promise<void> = Promise.resolve();
  private readonly txContext = new AsyncLocalStorage<ActiveTransactionContext>();
  private poisonedError: SqliteConnectionPoisonedError | null = null;
  private closed = false;
  private closePromise: Promise<void> | null = null;
  private pendingOperations = 0;

  constructor(private readonly dbPath: string) {
    const dbDir = path.dirname(dbPath);
    if (!fs.existsSync(dbDir)) {
      fs.mkdirSync(dbDir, { recursive: true });
    }

    const database = new DatabaseSync(dbPath);
    database.exec('PRAGMA busy_timeout = 5000;');
    const modeRow = database.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined;
    if (String(modeRow?.journal_mode || '').toLowerCase() !== 'wal') {
      database.exec('PRAGMA journal_mode = WAL;');
    }
    database.exec('PRAGMA foreign_keys = ON;');

    super(database);
  }

  private assertUsable(): void {
    if (this.poisonedError) {
      throw this.poisonedError;
    }
    if (this.closed) {
      throw new SqliteAdapterClosedError();
    }
  }

  private safeIsInTransaction(): boolean | 'unknown' {
    try {
      const dbWithState = this.db as DatabaseSync & { isTransaction?: unknown };
      if (typeof dbWithState.isTransaction === 'boolean') {
        return dbWithState.isTransaction;
      }
      return 'unknown';
    } catch {
      return 'unknown';
    }
  }

  private attachErrorProperty(target: unknown, key: string, value: unknown): void {
    if (target !== null && typeof target === 'object') {
      try {
        Object.defineProperty(target, key, {
          value,
          writable: true,
          configurable: true,
          enumerable: true,
        });
      } catch {
        // Never allow metadata attachment failure to mask the original error
      }
    }
  }

  private poisonConnection(reason: string, causeError?: unknown): SqliteConnectionPoisonedError {
    if (this.poisonedError) {
      return this.poisonedError;
    }

    let closeError: unknown;
    try {
      this.db.close();
    } catch (err) {
      closeError = err;
      const detail = err instanceof Error ? err.message : String(err);
      console.error('[SqliteDatabaseAdapter] Defensive db.close() failed while poisoning connection:', detail);
    }

    const poisoned = new SqliteConnectionPoisonedError(reason, causeError, closeError);
    this.poisonedError = poisoned;
    return poisoned;
  }

  private async withConnectionGate<T>(fn: () => Promise<T> | T): Promise<T> {
    this.pendingOperations += 1;
    const prev = this.connectionGate;
    let release!: () => void;
    this.connectionGate = new Promise<void>((resolve) => {
      release = resolve;
    });

    await prev;
    try {
      this.assertUsable();
      return await fn();
    } finally {
      this.pendingOperations -= 1;
      release();
    }
  }

  private async runGatedOperation<T>(fn: () => Promise<T>): Promise<T> {
    this.assertUsable();
    const currentTx = this.txContext.getStore();
    if (currentTx?.active) {
      throw new SqliteTransactionReentrancyError();
    }
    return this.withConnectionGate(fn);
  }

  public override async query<T = any>(sql: string, params?: unknown[]): Promise<QueryResult<T>> {
    return this.runGatedOperation(() => super.query<T>(sql, params));
  }

  public override async get<T = any>(sql: string, params?: unknown[]): Promise<T | null> {
    return this.runGatedOperation(() => super.get<T>(sql, params));
  }

  public override async all<T = any>(sql: string, params?: unknown[]): Promise<T[]> {
    return this.runGatedOperation(() => super.all<T>(sql, params));
  }

  public override async run(sql: string, params?: unknown[]): Promise<RunResult> {
    return this.runGatedOperation(() => super.run(sql, params));
  }

  public override async exec(sql: string): Promise<void> {
    return this.runGatedOperation(() => super.exec(sql));
  }

  public async transaction<T>(fn: (client: IDatabaseClient) => Promise<T>): Promise<T> {
    this.assertUsable();
    const currentTx = this.txContext.getStore();
    if (currentTx?.active) {
      throw new NestedSqliteTransactionError();
    }

    return this.withConnectionGate(async () => {
      if (this.safeIsInTransaction() !== false) {
        throw this.poisonConnection(
          'Cannot begin SQLite transaction: connection is already in a transaction or state is unknown'
        );
      }

      this.db.exec('BEGIN IMMEDIATE');
      let txClientActive = true;
      const txState: ActiveTransactionContext = { active: true };
      const txClient = new SqliteTransactionClient(
        this.db,
        () => txClientActive,
        () => this.poisonedError
      );

      try {
        let result: T;
        try {
          result = await this.txContext.run(txState, () => fn(txClient));
        } finally {
          txState.active = false;
          txClientActive = false;
        }

        this.db.exec('COMMIT');

        if (this.safeIsInTransaction() !== false) {
          throw this.poisonConnection(
            'SQLite COMMIT returned while connection remained in an uncertain or active transaction state'
          );
        }

        return result;
      } catch (err) {
        txState.active = false;
        txClientActive = false;

        if (err instanceof SqliteConnectionPoisonedError && this.poisonedError === err) {
          throw err;
        }

        try {
          this.db.exec('ROLLBACK');
        } catch (rollbackErr) {
          const detail = rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr);
          console.error('[SqliteDatabaseAdapter] ROLLBACK failed after transaction error:', detail);
          this.attachErrorProperty(err, 'rollbackError', rollbackErr);
          const poisoned = this.poisonConnection(
            'SQLite connection poisoned after ROLLBACK failed',
            rollbackErr
          );
          this.attachErrorProperty(err, 'poisonedError', poisoned);
          throw err;
        }

        if (this.safeIsInTransaction() !== false) {
          const poisoned = this.poisonConnection(
            'SQLite connection poisoned because transaction remained active or unknown after ROLLBACK',
            err
          );
          this.attachErrorProperty(err, 'poisonedError', poisoned);
        }

        throw err;
      }
    });
  }

  public async close(): Promise<void> {
    if (this.txContext.getStore()?.active) {
      throw new SqliteTransactionReentrancyError('SQLite adapter close() cannot be awaited inside an active transaction');
    }

    if (this.closePromise) {
      return this.closePromise;
    }

    this.closed = true;

    const closeRawConnection = () => {
      if (this.poisonedError) {
        return;
      }
      try {
        this.db.close();
      } catch {
        // Ignore if already closed
      }
    };

    if (this.pendingOperations === 0) {
      closeRawConnection();
      this.closePromise = Promise.resolve();
      return this.closePromise;
    }

    this.closePromise = this.connectionGate.then(() => {
      closeRawConnection();
    });
    return this.closePromise;
  }
}
