import {hostedSettings} from './hosted-pg.mjs';
// ============================================================
// SentinelAudit — PostgreSQL Database Adapter (Neon Cloud Compatible)
// ============================================================

import pg from 'pg';
import type { IDatabaseAdapter, IDatabaseClient, QueryResult, RunResult } from './adapter.js';
import { normalizeSql } from './adapter.js';

const { Pool } = pg;

export class PostgresClient implements IDatabaseClient {
  constructor(protected readonly client: pg.PoolClient | pg.Pool) {}

  public async query<T = any>(sql: string, params?: unknown[]): Promise<QueryResult<T>> {
    const normalized = normalizeSql(sql, 'postgres');
    const res = await this.client.query(normalized, (params as any[]) || []);
    return {
      rows: res.rows as T[],
      rowCount: res.rowCount ?? res.rows.length,
    };
  }

  public async get<T = any>(sql: string, params?: unknown[]): Promise<T | null> {
    const res = await this.query<T>(sql, params);
    return res.rows[0] ?? null;
  }

  public async all<T = any>(sql: string, params?: unknown[]): Promise<T[]> {
    const res = await this.query<T>(sql, params);
    return res.rows;
  }

  public async run(sql: string, params?: unknown[]): Promise<RunResult> {
    const normalized = normalizeSql(sql, 'postgres');
    const res = await this.client.query(normalized, (params as any[]) || []);
    return {
      changes: res.rowCount ?? 0,
    };
  }

  public async exec(sql: string): Promise<void> {
    await this.client.query(sql);
  }
}

export class PostgresDatabaseAdapter extends PostgresClient implements IDatabaseAdapter {
  public readonly type = 'postgres' as const;
  private readonly pool: pg.Pool;

  constructor(options: {
    connectionString: string;
    ssl?: boolean;
    maxConnections?: number;
  }) {
    const poolConfig: pg.PoolConfig = {
      connectionString: options.connectionString,
      max: options.maxConnections || 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000,
    };

    if (options.ssl) {
      poolConfig.ssl = {
        rejectUnauthorized: true,
      };
    }

    if(process.env.SA_UNIVERSITY==='1' && process.env.NODE_ENV==='production'){
      if(!options.ssl || options.maxConnections!==5)throw Error('Hosted policy unavailable');
      delete poolConfig.connectionString;
      Object.assign(poolConfig,hostedSettings(options.connectionString,process.env));
    }
    const pool = new Pool(poolConfig);
    super(pool);
    this.pool = pool;

    this.pool.on('error', (err) => {
      console.error('[SentinelAudit Postgres Pool Error]');
    });
  }

  public async transaction<T>(fn: (client: IDatabaseClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    const txClient = new PostgresClient(client); let discard = false;

    try {
      await client.query('BEGIN');
      const result = await fn(txClient);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        discard = true;
      }
      throw err;
    } finally {
      client.release(discard);
    }
  }

  public async close(): Promise<void> {
    await this.pool.end();
  }
}
