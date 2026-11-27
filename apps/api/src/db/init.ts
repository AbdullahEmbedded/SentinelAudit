// ============================================================
// SentinelAudit — Database Initialization Script
// ============================================================

import { initializeDatabase, closeDb } from './index.js';

console.log('[SentinelAudit] Initializing database...');
initializeDatabase();
console.log('[SentinelAudit] Database initialized successfully.');
closeDb();
