// ============================================================
// SentinelAudit — SQLite Database (using node:sqlite built into Node.js 26)
// ============================================================

import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { config } from '../config/index.js';
import { runMigrations } from './migrations.js';

let db: DatabaseSync | null = null;

export function getDb(): DatabaseSync {
  if (!db) {
    // Ensure directory exists
    const dbDir = path.dirname(config.db.path);
    fs.mkdirSync(dbDir, { recursive: true });

    db = new DatabaseSync(config.db.path);

    // Enable WAL mode for better concurrent read performance
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA foreign_keys = ON;');
    db.exec('PRAGMA busy_timeout = 5000;');
  }
  return db;
}

export function closeDb(): void {
  if (db) {
    db.close();
    db = null;
  }
}

export function initializeDatabase(): void {
  const database = getDb();
  runMigrations(database);
}
