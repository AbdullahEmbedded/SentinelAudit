// ============================================================
// SentinelAudit — Database Initialization Script
// ============================================================

import { ensureDatabaseReady, closeDb } from './index.js';
import { sanitizeMigrationErrorMessage } from './postgres-migrations.js';

async function main(): Promise<void> {
  console.log('[SentinelAudit] Initializing database...');
  await ensureDatabaseReady();
  console.log('[SentinelAudit] Database initialized successfully.');
  closeDb();
}

main().catch((err) => {
  console.error(`[SentinelAudit] Database initialization failed: ${sanitizeMigrationErrorMessage(err)}`);
  closeDb();
  process.exit(1);
});
