// ============================================================
// SentinelAudit — SqliteDatabaseAdapter Concurrency & Fail-Closed Tests (C1.1 + C1.2)
// ============================================================

import type { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  NestedSqliteTransactionError,
  SqliteAdapterClosedError,
  SqliteConnectionPoisonedError,
  SqliteDatabaseAdapter,
  SqliteTransactionReentrancyError,
} from './db/sqlite-adapter.js';

interface Deferred<T = void> {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
}

function createDeferred<T = void>(): Deferred<T> {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(turns = 12): Promise<void> {
  for (let i = 0; i < turns; i++) {
    await Promise.resolve();
  }
}

/**
 * Test-only helper inspecting the private DatabaseSync handle inside SqliteDatabaseAdapter.
 */
function getInternalDb(adapter: SqliteDatabaseAdapter): DatabaseSync {
  return (adapter as unknown as { db: DatabaseSync }).db;
}

function isInTransaction(db: DatabaseSync): boolean {
  return Boolean((db as DatabaseSync & { isTransaction?: boolean }).isTransaction);
}

describe('SqliteDatabaseAdapter poisoned-connection & fail-closed safety (C1.2)', () => {
  const tempDirs: string[] = [];
  const adapters: SqliteDatabaseAdapter[] = [];

  async function createTestAdapter(): Promise<SqliteDatabaseAdapter> {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelaudit-sqlite-c12-'));
    tempDirs.push(dir);
    const adapter = new SqliteDatabaseAdapter(path.join(dir, 'test.sqlite'));
    adapters.push(adapter);
    await adapter.exec('CREATE TABLE items (id TEXT PRIMARY KEY, value TEXT NOT NULL)');
    return adapter;
  }

  afterEach(async () => {
    vi.restoreAllMocks();
    while (adapters.length > 0) {
      const adapter = adapters.pop()!;
      const rawDb = getInternalDb(adapter);
      try {
        await adapter.close();
      } catch {
        // Ignore close errors during cleanup
      }
      try {
        if ((rawDb as DatabaseSync & { isOpen?: boolean }).isOpen !== false) {
          rawDb.close();
        }
      } catch {
        // Ignore if already closed during poisoning or adapter.close()
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('C1.2 Test 1: failed rollback leaving db.isTransaction === true poisons adapter and rejects waiting & subsequent ops', async () => {
    const adapter = await createTestAdapter();
    const internalDb = getInternalDb(adapter);
    const origExec = internalDb.exec.bind(internalDb);

    let rollbackAttempted = false;
    let isTxBeforeRollbackFailed = false;
    vi.spyOn(internalDb, 'exec').mockImplementation((sql: string) => {
      if (sql === 'ROLLBACK' && !rollbackAttempted) {
        rollbackAttempted = true;
        isTxBeforeRollbackFailed = isInTransaction(internalDb);
        throw new Error('simulated ROLLBACK I/O failure');
      }
      return origExec(sql);
    });

    const txEntered = createDeferred();
    const txRelease = createDeferred();
    const primaryError = new Error('callback exploded');

    const failingTx = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['abandoned', 'uncommitted']);
      txEntered.resolve();
      await txRelease.promise;
      throw primaryError;
    });

    await txEntered.promise;

    // Queue ordinary operations behind the failing transaction BEFORE it rolls back
    const waitingGet = adapter.get('SELECT * FROM items');
    const waitingRun = adapter.run('INSERT INTO items (id, value) VALUES (?, ?)', ['waiter-write', 'x']);
    const waitingTx = adapter.transaction(async () => 'never');

    txRelease.resolve();

    let caught: unknown;
    try {
      await failingTx;
    } catch (err) {
      caught = err;
    }

    expect(rollbackAttempted).toBe(true);
    expect(isTxBeforeRollbackFailed).toBe(true);
    expect(caught).toBe(primaryError);
    expect((caught as Error & { rollbackError?: Error }).rollbackError?.message).toBe('simulated ROLLBACK I/O failure');
    expect((caught as Error & { poisonedError?: SqliteConnectionPoisonedError }).poisonedError).toBeInstanceOf(
      SqliteConnectionPoisonedError
    );

    // Waiting operations must reject with SqliteConnectionPoisonedError instead of running in orphaned tx
    await expect(waitingGet).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
    await expect(waitingRun).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
    await expect(waitingTx).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);

    // Later operations across every entry point must continue failing closed
    await expect(adapter.get('SELECT 1')).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
    await expect(adapter.all('SELECT 1')).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
    await expect(adapter.run('INSERT INTO items (id, value) VALUES (?, ?)', ['after', 'no'])).rejects.toBeInstanceOf(
      SqliteConnectionPoisonedError
    );
    await expect(adapter.query('SELECT 1')).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
    await expect(adapter.exec('SELECT 1')).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
    await expect(adapter.transaction(async () => 'never')).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
  });

  it('C1.2 Test 2: COMMIT failure followed by ROLLBACK failure preserves COMMIT error, retains rollbackError, and poisons adapter', async () => {
    const adapter = await createTestAdapter();
    const internalDb = getInternalDb(adapter);
    const origExec = internalDb.exec.bind(internalDb);

    vi.spyOn(internalDb, 'exec').mockImplementation((sql: string) => {
      if (sql === 'COMMIT') {
        throw new Error('simulated COMMIT failure');
      }
      if (sql === 'ROLLBACK') {
        throw new Error('simulated secondary ROLLBACK failure');
      }
      return origExec(sql);
    });

    const txEntered = createDeferred();
    const txRelease = createDeferred();

    const txPromise = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['commit-rb-fail', 'val']);
      txEntered.resolve();
      await txRelease.promise;
      return 'must-not-succeed';
    });

    await txEntered.promise;
    const queuedOp = adapter.get('SELECT id FROM items');
    txRelease.resolve();

    let caught: unknown;
    try {
      await txPromise;
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).toBe('simulated COMMIT failure');
    expect((caught as Error & { rollbackError?: Error }).rollbackError?.message).toBe(
      'simulated secondary ROLLBACK failure'
    );

    await expect(queuedOp).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
    await expect(adapter.run('INSERT INTO items (id, value) VALUES (?, ?)', ['blocked', 'v'])).rejects.toBeInstanceOf(
      SqliteConnectionPoisonedError
    );
  });

  it('C1.2 Test 3: successful rollback after callback failure propagates primary error, resets isTransaction, and keeps adapter usable', async () => {
    const adapter = await createTestAdapter();
    const internalDb = getInternalDb(adapter);

    await expect(
      adapter.transaction(async (tx) => {
        expect(isInTransaction(internalDb)).toBe(true);
        await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['rolled-back', 'no']);
        throw new Error('domain validation error');
      })
    ).rejects.toThrow('domain validation error');

    expect(isInTransaction(internalDb)).toBe(false);
    await expect(adapter.run('INSERT INTO items (id, value) VALUES (?, ?)', ['usable', 'yes'])).resolves.toMatchObject({
      changes: 1,
    });
    await expect(adapter.get<{ value: string }>('SELECT value FROM items WHERE id = ?', ['usable'])).resolves.toEqual({
      value: 'yes',
    });
  });

  it('C1.2 Test 4: successful commit verifies isTransaction === false, and COMMIT leaving isTransaction === true poisons adapter', async () => {
    const adapter = await createTestAdapter();
    const internalDb = getInternalDb(adapter);

    await adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['committed', 'ok']);
    });

    expect(isInTransaction(internalDb)).toBe(false);
    await expect(adapter.get<{ value: string }>('SELECT value FROM items WHERE id = ?', ['committed'])).resolves.toEqual({
      value: 'ok',
    });

    // Case 5: COMMIT returns without throwing while SQLite natively remains in a transaction (isTransaction === true)
    const origExec = internalDb.exec.bind(internalDb);
    vi.spyOn(internalDb, 'exec').mockImplementation((sql: string) => {
      if (sql === 'COMMIT') {
        return; // Simulate SQLite leaving transaction unexpectedly active after COMMIT
      }
      return origExec(sql);
    });

    await expect(
      adapter.transaction(async (tx) => {
        await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['uncertain', 'val']);
        expect(isInTransaction(internalDb)).toBe(true);
        return 'must-never-return-success';
      })
    ).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);

    await expect(adapter.get('SELECT 1')).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
  });

  it('C1.2 Test 5: poisoned adapter remains permanently poisoned even if defensive db.close() throws', async () => {
    const adapter = await createTestAdapter();
    const internalDb = getInternalDb(adapter);
    const origExec = internalDb.exec.bind(internalDb);

    vi.spyOn(internalDb, 'exec').mockImplementation((sql: string) => {
      if (sql === 'ROLLBACK') {
        throw new Error('rollback failed');
      }
      return origExec(sql);
    });
    vi.spyOn(internalDb, 'close').mockImplementation(() => {
      throw new Error('defensive close failed');
    });
    const errorLogSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    let caught: unknown;
    try {
      await adapter.transaction(async (tx) => {
        await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['x', 'y']);
        throw new Error('primary failure');
      });
    } catch (err) {
      caught = err;
    }

    expect((caught as Error).message).toBe('primary failure');
    const poisoned = (caught as Error & { poisonedError?: SqliteConnectionPoisonedError }).poisonedError;
    expect(poisoned).toBeInstanceOf(SqliteConnectionPoisonedError);
    expect((poisoned?.closeError as Error)?.message).toBe('defensive close failed');
    expect(errorLogSpy).toHaveBeenCalledWith(
      '[SqliteDatabaseAdapter] Defensive db.close() failed while poisoning connection:',
      'defensive close failed'
    );

    await expect(adapter.get('SELECT 1')).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
    await expect(adapter.transaction(async () => 'never')).rejects.toBeInstanceOf(SqliteConnectionPoisonedError);
  });

  it('C1.2 Test 6: detached async task spawned in a transaction rejects while active and serializes cleanly after tx exit', async () => {
    const adapter = await createTestAdapter();
    const afterCommitTrigger = createDeferred();
    const detachedResult = createDeferred<{ value: string } | null>();
    let inTxError: unknown;

    await adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['detached-key', 'committed-val']);

      // Re-entrant top-level call while tx is actively open MUST fail immediately
      try {
        await adapter.get('SELECT 1');
      } catch (err) {
        inTxError = err;
      }

      // Detached async continuation inheriting the transaction's AsyncLocalStorage token
      void afterCommitTrigger.promise.then(async () => {
        try {
          const row = await adapter.get<{ value: string }>('SELECT value FROM items WHERE id = ?', ['detached-key']);
          detachedResult.resolve(row);
        } catch (err) {
          detachedResult.reject(err);
        }
      });
    });

    expect(inTxError).toBeInstanceOf(SqliteTransactionReentrancyError);

    // Even with a concurrent transaction paused on the gate, the detached task must serialize normally, NOT reject as re-entrant
    const otherTxEntered = createDeferred();
    const otherTxRelease = createDeferred();
    const otherTx = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['other-tx', 'v2']);
      otherTxEntered.resolve();
      await otherTxRelease.promise;
    });

    await otherTxEntered.promise;
    afterCommitTrigger.resolve();

    let detachedSettled = false;
    void detachedResult.promise.then(() => {
      detachedSettled = true;
    });
    await flushMicrotasks();
    expect(detachedSettled).toBe(false);

    otherTxRelease.resolve();
    await otherTx;

    await expect(detachedResult.promise).resolves.toEqual({ value: 'committed-val' });
  });

  it('C1.2 Test 7: adapter exposes no public raw DatabaseSync escape hatch (getRawDb removed)', async () => {
    const adapter = await createTestAdapter();
    expect('getRawDb' in adapter).toBe(false);
    expect((adapter as unknown as Record<string, unknown>).getRawDb).toBeUndefined();
  });

  it('C1.2 Close Lifecycle: close() rejects new operations and already-queued operations after drain', async () => {
    const adapter = await createTestAdapter();
    const txEntered = createDeferred();
    const txRelease = createDeferred();

    const activeTx = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['before-close', 'ok']);
      txEntered.resolve();
      await txRelease.promise;
    });

    await txEntered.promise;
    const queuedGet = adapter.get('SELECT * FROM items');

    const closePromise = adapter.close();

    // New operations issued after close() immediately reject
    await expect(adapter.get('SELECT 1')).rejects.toBeInstanceOf(SqliteAdapterClosedError);
    await expect(adapter.transaction(async () => 'never')).rejects.toBeInstanceOf(SqliteAdapterClosedError);

    txRelease.resolve();
    await activeTx;
    await expect(queuedGet).rejects.toBeInstanceOf(SqliteAdapterClosedError);
    await closePromise;
  });

  // ------------------------------------------------------------------
  // Retained C1.1 Concurrency Regression Suite (all 9 behaviors)
  // ------------------------------------------------------------------

  it('Regression 1: ordinary read cannot execute inside or observe uncommitted transaction data', async () => {
    const adapter = await createTestAdapter();
    const txEntered = createDeferred();
    const txRelease = createDeferred();

    const txPromise = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['item-1', 'uncommitted-until-commit']);
      txEntered.resolve();
      await txRelease.promise;
    });

    await txEntered.promise;

    let readSettled = false;
    const readPromise = adapter
      .get<{ id: string; value: string }>('SELECT id, value FROM items WHERE id = ?', ['item-1'])
      .then((row) => {
        readSettled = true;
        return row;
      });

    await flushMicrotasks();
    expect(readSettled).toBe(false);

    txRelease.resolve();
    await txPromise;

    const committedRow = await readPromise;
    expect(readSettled).toBe(true);
    expect(committedRow).toEqual({ id: 'item-1', value: 'uncommitted-until-commit' });
  });

  it('Regression 2: ordinary write cannot join an unrelated transaction and survives its rollback', async () => {
    const adapter = await createTestAdapter();
    const txEntered = createDeferred();
    const txRelease = createDeferred();

    const txPromise = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['tx-a', 'should-roll-back']);
      txEntered.resolve();
      await txRelease.promise;
      throw new Error('force txA rollback');
    });

    await txEntered.promise;

    let ordinarySettled = false;
    const ordinaryWritePromise = adapter
      .run('INSERT INTO items (id, value) VALUES (?, ?)', ['ordinary-write', 'must-persist'])
      .then((res) => {
        ordinarySettled = true;
        return res;
      });

    await flushMicrotasks();
    expect(ordinarySettled).toBe(false);

    txRelease.resolve();
    await expect(txPromise).rejects.toThrow('force txA rollback');

    const writeResult = await ordinaryWritePromise;
    expect(ordinarySettled).toBe(true);
    expect(writeResult.changes).toBe(1);

    const rows = await adapter.all<{ id: string; value: string }>('SELECT id, value FROM items ORDER BY id ASC');
    expect(rows).toEqual([{ id: 'ordinary-write', value: 'must-persist' }]);
  });

  it('Regression 3: concurrent transactions serialize strictly with zero callback overlap', async () => {
    const adapter = await createTestAdapter();
    const gates = [createDeferred(), createDeferred(), createDeferred()];
    const entered = [createDeferred(), createDeferred(), createDeferred()];
    const trace: string[] = [];
    let activeCount = 0;
    let maxConcurrent = 0;

    const runTx = (idx: number) =>
      adapter.transaction(async (tx) => {
        activeCount += 1;
        maxConcurrent = Math.max(maxConcurrent, activeCount);
        trace.push(`start:${idx}`);
        entered[idx].resolve();

        await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', [`tx-${idx}`, `val-${idx}`]);
        await gates[idx].promise;
        await tx.run('UPDATE items SET value = ? WHERE id = ?', [`done-${idx}`, `tx-${idx}`]);

        trace.push(`end:${idx}`);
        activeCount -= 1;
        return idx;
      });

    const p0 = runTx(0);
    const p1 = runTx(1);
    const p2 = runTx(2);

    await entered[0].promise;
    await flushMicrotasks();
    expect(trace).toEqual(['start:0']);
    expect(maxConcurrent).toBe(1);

    gates[0].resolve();
    await entered[1].promise;
    await flushMicrotasks();
    expect(trace).toEqual(['start:0', 'end:0', 'start:1']);

    gates[1].resolve();
    await entered[2].promise;
    await flushMicrotasks();
    expect(trace).toEqual(['start:0', 'end:0', 'start:1', 'end:1', 'start:2']);

    gates[2].resolve();
    await expect(Promise.all([p0, p1, p2])).resolves.toEqual([0, 1, 2]);
    expect(maxConcurrent).toBe(1);
    expect(trace).toEqual(['start:0', 'end:0', 'start:1', 'end:1', 'start:2', 'end:2']);
  });

  it('Regression 4 & 5: clean rollback and clean commit-error rollback release gate for queued work', async () => {
    const adapter = await createTestAdapter();
    const internalDb = getInternalDb(adapter);
    const origExec = internalDb.exec.bind(internalDb);

    // Subcase A: callback fails, rollback cleans up & releases gate
    const txEntered = createDeferred();
    const txRelease = createDeferred();
    const failingTx = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['doomed', 'val']);
      txEntered.resolve();
      await txRelease.promise;
      throw new Error('tx callback failed');
    });

    await txEntered.promise;
    const queuedRead = adapter.get('SELECT id FROM items WHERE id = ?', ['doomed']);
    const queuedTx = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['after-rb', 'ok']);
      return 'committed';
    });

    txRelease.resolve();
    await expect(failingTx).rejects.toThrow('tx callback failed');
    await expect(queuedRead).resolves.toBeNull();
    await expect(queuedTx).resolves.toBe('committed');

    // Subcase B: COMMIT fails once, real ROLLBACK succeeds, adapter remains usable
    let failCommitOnce = true;
    const spy = vi.spyOn(internalDb, 'exec').mockImplementation((sql: string) => {
      if (failCommitOnce && sql === 'COMMIT') {
        failCommitOnce = false;
        throw new Error('transient commit failure');
      }
      return origExec(sql);
    });

    await expect(
      adapter.transaction(async (tx) => {
        await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['commit-err', 'no']);
      })
    ).rejects.toThrow('transient commit failure');

    spy.mockRestore();
    expect(isInTransaction(internalDb)).toBe(false);
    await expect(adapter.get('SELECT id FROM items WHERE id = ?', ['commit-err'])).resolves.toBeNull();
    await expect(adapter.run('INSERT INTO items (id, value) VALUES (?, ?)', ['recovered', 'yes'])).resolves.toMatchObject({
      changes: 1,
    });
  });

  it('Regression 6: transaction-bound client executes without deadlock and rejects post-commit & post-rollback reuse', async () => {
    const adapter = await createTestAdapter();
    let committedClient!: Parameters<Parameters<SqliteDatabaseAdapter['transaction']>[0]>[0];

    const output = await adapter.transaction(async (tx) => {
      committedClient = tx;
      await tx.exec('CREATE TABLE IF NOT EXISTS tx_notes (id TEXT PRIMARY KEY, body TEXT NOT NULL)');
      await Promise.resolve();
      const inserted = await tx.run('INSERT INTO tx_notes (id, body) VALUES (?, ?)', ['n1', 'hello']);
      await Promise.resolve();
      const got = await tx.get<{ id: string; body: string }>('SELECT id, body FROM tx_notes WHERE id = ?', ['n1']);
      const allRows = await tx.all<{ id: string }>('SELECT id FROM tx_notes');
      const queried = await tx.query<{ body: string }>('SELECT body FROM tx_notes WHERE id = ?', ['n1']);
      return { inserted, got, allRows, queried };
    });

    expect(output.inserted.changes).toBe(1);
    expect(output.got).toEqual({ id: 'n1', body: 'hello' });
    expect(output.allRows).toEqual([{ id: 'n1' }]);
    expect(output.queried).toEqual({ rows: [{ body: 'hello' }], rowCount: 1 });

    await expect(committedClient.get('SELECT 1')).rejects.toThrow(
      'SQLite transaction client cannot be used after transaction completion'
    );

    let rolledBackClient!: Parameters<Parameters<SqliteDatabaseAdapter['transaction']>[0]>[0];
    await expect(
      adapter.transaction(async (tx) => {
        rolledBackClient = tx;
        throw new Error('abort');
      })
    ).rejects.toThrow('abort');

    await expect(rolledBackClient.run('SELECT 1')).rejects.toThrow(
      'SQLite transaction client cannot be used after transaction completion'
    );
  });

  it('Regression 7: queued transactions and ordinary operations preserve strict FIFO execution order', async () => {
    const adapter = await createTestAdapter();
    const internalDb = getInternalDb(adapter);
    const origPrepare = internalDb.prepare.bind(internalDb);
    const executionOrder: string[] = [];

    vi.spyOn(internalDb, 'prepare').mockImplementation(((sql: string) => {
      const match = /-- TAG:(\S+)/.exec(sql);
      if (match) {
        executionOrder.push(match[1]);
      }
      return origPrepare(sql);
    }) as typeof internalDb.prepare);

    const tx1Entered = createDeferred();
    const tx1Release = createDeferred();

    const p1 = adapter.transaction(async (tx) => {
      await tx.run("INSERT INTO items (id, value) VALUES ('k1', 'v1') -- TAG:op1-tx");
      tx1Entered.resolve();
      await tx1Release.promise;
    });

    await tx1Entered.promise;

    const p2 = adapter.run("INSERT INTO items (id, value) VALUES ('k2', 'v2') -- TAG:op2-run");
    const p3 = adapter.get('SELECT id FROM items WHERE id = ? -- TAG:op3-get', ['k1']);
    const p4 = adapter.transaction(async (tx) => {
      await tx.run("INSERT INTO items (id, value) VALUES ('k4', 'v4') -- TAG:op4-tx");
    });
    const p5 = adapter.all('SELECT id FROM items ORDER BY id -- TAG:op5-all');
    const p6 = adapter.query('SELECT id FROM items WHERE id = ? -- TAG:op6-query', ['k4']);

    await flushMicrotasks();
    expect(executionOrder).toEqual(['op1-tx']);

    tx1Release.resolve();
    await Promise.all([p1, p2, p3, p4, p5, p6]);

    expect(executionOrder).toEqual(['op1-tx', 'op2-run', 'op3-get', 'op4-tx', 'op5-all', 'op6-query']);
  });

  it('Regression 8: nested transaction and top-level re-entrancy inside transaction reject deterministically without deadlock', async () => {
    const adapter = await createTestAdapter();

    await expect(
      adapter.transaction(async (tx) => {
        await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['outer-1', 'rolled-back']);
        await Promise.resolve();
        await adapter.transaction(async () => 'should-reject');
      })
    ).rejects.toBeInstanceOf(NestedSqliteTransactionError);

    await expect(adapter.get('SELECT id FROM items WHERE id = ?', ['outer-1'])).resolves.toBeNull();

    await expect(
      adapter.transaction(async (tx) => {
        await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['outer-2', 'rolled-back']);
        await Promise.resolve();
        await adapter.get('SELECT 1');
      })
    ).rejects.toBeInstanceOf(SqliteTransactionReentrancyError);

    await expect(adapter.run('INSERT INTO items (id, value) VALUES (?, ?)', ['healthy', 'yes'])).resolves.toMatchObject({
      changes: 1,
    });
  });

  it('Regression 9: independent concurrent callers serialize safely and never misclassify as nested', async () => {
    const adapter = await createTestAdapter();
    const txEntered = createDeferred();
    const txRelease = createDeferred();

    const txPromise = adapter.transaction(async (tx) => {
      await tx.run('INSERT INTO items (id, value) VALUES (?, ?)', ['from-tx', 'committed']);
      txEntered.resolve();
      await txRelease.promise;
    });

    await txEntered.promise;

    const getP = (async () => adapter.get<{ value: string }>('SELECT value FROM items WHERE id = ?', ['from-tx']))();
    const runP = (async () => adapter.run('INSERT INTO items (id, value) VALUES (?, ?)', ['from-concurrent', 'ok']))();
    const allP = (async () => adapter.all<{ id: string }>('SELECT id FROM items ORDER BY id ASC'))();

    await flushMicrotasks();
    txRelease.resolve();

    const [, got, ran, all] = await Promise.all([txPromise, getP, runP, allP]);
    expect(got).toEqual({ value: 'committed' });
    expect(ran.changes).toBe(1);
    expect(all).toEqual([{ id: 'from-concurrent' }, { id: 'from-tx' }]);
  });
});
