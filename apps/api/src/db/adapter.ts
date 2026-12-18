// ============================================================
// SentinelAudit — Database Abstraction Layer Interface
// Supports both SQLite (local development) and Neon PostgreSQL (cloud deployment)
// ============================================================

export interface QueryResult<T = any> {
  rows: T[];
  rowCount: number;
}

export interface RunResult {
  changes: number;
  lastInsertRowid?: number | bigint;
}

export interface IDatabaseClient {
  /** Execute a query and return all matching rows */
  query<T = any>(sql: string, params?: unknown[]): Promise<QueryResult<T>>;

  /** Fetch a single record, or null if not found */
  get<T = any>(sql: string, params?: unknown[]): Promise<T | null>;

  /** Fetch all matching rows as an array */
  all<T = any>(sql: string, params?: unknown[]): Promise<T[]>;

  /** Execute an INSERT/UPDATE/DELETE statement returning affected rows count */
  run(sql: string, params?: unknown[]): Promise<RunResult>;

  /** Execute a raw SQL DDL or batch statement without parameters */
  exec(sql: string): Promise<void>;
}

export interface IDatabaseAdapter extends IDatabaseClient {
  readonly type: 'sqlite' | 'postgres';

  /** Execute operations inside an isolated database transaction */
  transaction<T>(fn: (client: IDatabaseClient) => Promise<T>): Promise<T>;

  /** Gracefully close connections/pools */
  close(): Promise<void>;
}

/**
 * Normalizes parameterized SQL statements.
 * Converts positional `?` placeholders into PostgreSQL `$1, $2, ...` placeholders
 * when targeting PostgreSQL, while leaving them unchanged for SQLite.
 */
export function normalizeSql(sql: string, dialect: 'sqlite' | 'postgres'): string {
  if (dialect === 'sqlite') {
    return sql;
  }

  let paramIndex = 1;
  return sql.replace(/\?/g, () => `$${paramIndex++}`);
}
