// ============================================================
// SentinelAudit — Versioned Database Migrations
// ============================================================

import type { DatabaseSync } from 'node:sqlite';
import {
  MigrationError,
  sanitizeMigrationErrorMessage,
  validateAndSortMigrations,
} from './postgres-migrations.js';

export interface Migration {
  version: number;
  name: string;
  up: (db: DatabaseSync) => void;
}

export const SQLITE_MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: '001_initial_audits_table',
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS audits (
          id TEXT PRIMARY KEY NOT NULL,
          project_name TEXT NOT NULL,
          input_mode TEXT NOT NULL CHECK (input_mode IN ('source_code', 'url_only', 'source_and_url')),
          target_url TEXT,
          original_filename TEXT,
          stored_filename TEXT,
          uploaded_file_size INTEGER,
          authorization_confirmed INTEGER NOT NULL DEFAULT 0,
          scope_description TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'created',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audits_status ON audits(status);
        CREATE INDEX IF NOT EXISTS idx_audits_created_at ON audits(created_at);
        CREATE INDEX IF NOT EXISTS idx_audits_input_mode ON audits(input_mode);
      `);
    },
  },
  {
    version: 2,
    name: '002_phase2_project_inspections',
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS audit_inspections (
          id TEXT PRIMARY KEY NOT NULL,
          audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
          inspection_status TEXT NOT NULL DEFAULT 'pending',
          project_root_count INTEGER NOT NULL DEFAULT 0,
          total_files INTEGER NOT NULL DEFAULT 0,
          total_directories INTEGER NOT NULL DEFAULT 0,
          total_uncompressed_bytes INTEGER NOT NULL DEFAULT 0,
          total_extracted_bytes INTEGER NOT NULL DEFAULT 0,
          detected_languages TEXT NOT NULL DEFAULT '[]',
          detected_frameworks TEXT NOT NULL DEFAULT '[]',
          detected_components TEXT NOT NULL DEFAULT '[]',
          detected_technologies TEXT NOT NULL DEFAULT '[]',
          dependency_manifests TEXT NOT NULL DEFAULT '[]',
          lockfiles TEXT NOT NULL DEFAULT '[]',
          configuration_files TEXT NOT NULL DEFAULT '[]',
          api_specifications TEXT NOT NULL DEFAULT '[]',
          skipped_entries TEXT NOT NULL DEFAULT '[]',
          error_code TEXT,
          error_message TEXT,
          started_at TEXT,
          completed_at TEXT,
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audit_inspections_audit_id ON audit_inspections(audit_id);
        CREATE INDEX IF NOT EXISTS idx_audit_inspections_status ON audit_inspections(inspection_status);
      `);
    },
  },
  {
    version: 3,
    name: '003_phase3_security_scans',
    up: (db) => {
      db.exec(`
        -- 1. Main scan run record per audit
        CREATE TABLE IF NOT EXISTS audit_scans (
          id TEXT PRIMARY KEY NOT NULL,
          audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
          scan_status TEXT NOT NULL DEFAULT 'queued' CHECK (scan_status IN ('queued', 'scanning', 'completed', 'failed')),
          total_findings INTEGER NOT NULL DEFAULT 0,
          critical_count INTEGER NOT NULL DEFAULT 0,
          high_count INTEGER NOT NULL DEFAULT 0,
          medium_count INTEGER NOT NULL DEFAULT 0,
          low_count INTEGER NOT NULL DEFAULT 0,
          info_count INTEGER NOT NULL DEFAULT 0,
          scanners_run TEXT NOT NULL DEFAULT '[]',
          scanners_failed TEXT NOT NULL DEFAULT '[]',
          scanners_skipped TEXT NOT NULL DEFAULT '[]',
          isolation_type TEXT NOT NULL DEFAULT 'windows_job_object',
          error_message TEXT,
          started_at TEXT,
          completed_at TEXT,
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audit_scans_audit_id ON audit_scans(audit_id);
        CREATE INDEX IF NOT EXISTS idx_audit_scans_status ON audit_scans(scan_status);

        -- 2. Individual scanner execution log
        CREATE TABLE IF NOT EXISTS scan_executions (
          id TEXT PRIMARY KEY NOT NULL,
          scan_id TEXT NOT NULL REFERENCES audit_scans(id) ON DELETE CASCADE,
          scanner_id TEXT NOT NULL,
          category TEXT NOT NULL,
          execution_status TEXT NOT NULL CHECK (execution_status IN ('pending', 'running', 'completed', 'failed', 'timed_out', 'skipped')),
          duration_ms INTEGER NOT NULL DEFAULT 0,
          findings_count INTEGER NOT NULL DEFAULT 0,
          network_used INTEGER NOT NULL DEFAULT 0,
          error_message TEXT,
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_scan_executions_scan_id ON scan_executions(scan_id);

        -- 3. Normalized vulnerability findings (Redacted Secrets, Deterministic Fingerprint)
        CREATE TABLE IF NOT EXISTS vulnerability_findings (
          id TEXT PRIMARY KEY NOT NULL,
          audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
          scan_id TEXT NOT NULL REFERENCES audit_scans(id) ON DELETE CASCADE,
          scanner_id TEXT NOT NULL,
          rule_id TEXT NOT NULL,
          category TEXT NOT NULL,
          severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
          title TEXT NOT NULL,
          description TEXT NOT NULL,
          file_path TEXT,
          line_number INTEGER,
          end_line_number INTEGER,
          cve_id TEXT,
          cwe_ids TEXT NOT NULL DEFAULT '[]',
          evidence TEXT,
          recommendation TEXT NOT NULL,
          confidence TEXT NOT NULL DEFAULT 'medium',
          fingerprint TEXT NOT NULL,
          correlated_findings TEXT NOT NULL DEFAULT '[]',
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_audit_id ON vulnerability_findings(audit_id);
        CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_scan_id ON vulnerability_findings(scan_id);
        CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_severity ON vulnerability_findings(severity);
        CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_fingerprint ON vulnerability_findings(fingerprint);
      `);
    },
  },
  {
    version: 4,
    name: '004_cloud_auth_tenancy_jobs',
    up: (db) => {
      db.exec(`
        -- 1. Users table
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY NOT NULL,
          email TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'auditor' CHECK (role IN ('admin', 'auditor', 'viewer')),
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

        -- Seed local development administrator account (used when AUTH_ENABLED=false)
        INSERT OR IGNORE INTO users (id, email, password_hash, role, created_at, updated_at)
        VALUES ('00000000-0000-0000-0000-000000000001', 'local-dev@sentinelaudit.local', 'disabled', 'admin', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');

        -- 2. Sessions table
        CREATE TABLE IF NOT EXISTS sessions (
          id TEXT PRIMARY KEY NOT NULL,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          token_hash TEXT UNIQUE NOT NULL,
          expires_at TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
        CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

        -- 3. Add user_id column to audits if not present
        -- In SQLite 3.35+, ADD COLUMN IF NOT EXISTS is not standard, so check via pragma
      `);

      // Safe column add
      try {
        const columns = db.prepare("PRAGMA table_info('audits')").all() as { name: string }[];
        const hasUserId = columns.some((col) => col.name === 'user_id');
        if (!hasUserId) {
          db.exec('ALTER TABLE audits ADD COLUMN user_id TEXT REFERENCES users(id) ON DELETE SET NULL;');
          db.exec('CREATE INDEX IF NOT EXISTS idx_audits_user_id ON audits(user_id);');
        }
      } catch {
        // Column may already exist
      }

      db.exec(`
        -- 4. Persistent scan jobs queue
        CREATE TABLE IF NOT EXISTS scan_jobs (
          id TEXT PRIMARY KEY NOT NULL,
          audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
          scan_id TEXT NOT NULL REFERENCES audit_scans(id) ON DELETE CASCADE,
          user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
          status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'claimed', 'running', 'completed', 'failed', 'cancelled', 'timed_out')),
          worker_id TEXT,
          environment TEXT NOT NULL DEFAULT 'local_windows',
          retry_count INTEGER NOT NULL DEFAULT 0,
          max_retries INTEGER NOT NULL DEFAULT 2,
          timeout_seconds INTEGER NOT NULL DEFAULT 300,
          claimed_at TEXT,
          started_at TEXT,
          completed_at TEXT,
          heartbeat_at TEXT,
          error_message TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);
        CREATE INDEX IF NOT EXISTS idx_scan_jobs_audit_id ON scan_jobs(audit_id);
        CREATE INDEX IF NOT EXISTS idx_scan_jobs_claimed_at ON scan_jobs(claimed_at);

        -- 5. Private reports metadata
        CREATE TABLE IF NOT EXISTS reports (
          id TEXT PRIMARY KEY NOT NULL,
          audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
          user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
          format TEXT NOT NULL CHECK (format IN ('json', 'markdown', 'pdf')),
          stored_key TEXT NOT NULL,
          size_bytes INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_reports_audit_id ON reports(audit_id);

        -- 6. Security audit events
        CREATE TABLE IF NOT EXISTS security_audit_events (
          id TEXT PRIMARY KEY NOT NULL,
          event_type TEXT NOT NULL,
          user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
          ip_address TEXT,
          resource_id TEXT,
          details TEXT,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_audit_events(event_type);
      `);
    },
  },
  {
    version: 5,
    name: '005_auth_rate_limits_and_bootstrap_state',
    up: (db) => {
      db.exec(`
        -- Shared, persistent authentication rate-limit buckets.
        -- bucket_key is an HMAC-SHA256 pseudonym; no raw IPs, emails, passwords or tokens are stored.
        CREATE TABLE IF NOT EXISTS auth_rate_limits (
          bucket_key TEXT PRIMARY KEY NOT NULL,
          scope TEXT NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          window_start_ms INTEGER NOT NULL,
          expires_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_expires ON auth_rate_limits(expires_at_ms);
        CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_scope_expires ON auth_rate_limits(scope, expires_at_ms);

        -- Per-deployment random key material (used only when AUTH_RATE_LIMIT_SECRET is not configured).
        CREATE TABLE IF NOT EXISTS auth_secrets (
          name TEXT PRIMARY KEY NOT NULL,
          secret_value TEXT NOT NULL,
          created_at TEXT NOT NULL
        );

        -- Single-row latch: once set, unauthenticated (secret-less) bootstrap is permanently disabled.
        CREATE TABLE IF NOT EXISTS auth_bootstrap_state (
          id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
          admin_user_id TEXT,
          completed_at TEXT NOT NULL
        );
      `);
    },
  },
  {
    version: 6,
    name: '006_upload_intents_and_inspection_jobs',
    up: (db) => {
      db.exec(`
        -- Upload intents for future server-authorized private presigned uploads.
        -- Never stores presigned URLs, delegation tokens, client signing keys, or raw Blob URLs.
        CREATE TABLE IF NOT EXISTS upload_intents (
          id TEXT PRIMARY KEY NOT NULL,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          expected_key TEXT UNIQUE NOT NULL,
          project_name TEXT NOT NULL,
          input_mode TEXT NOT NULL CHECK (input_mode IN ('source_code', 'source_and_url')),
          target_url TEXT,
          original_filename TEXT NOT NULL,
          declared_size_bytes INTEGER NOT NULL CHECK (declared_size_bytes > 0),
          authorization_confirmed INTEGER NOT NULL CHECK (authorization_confirmed IN (0, 1)),
          scope_description TEXT DEFAULT '',
          status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'expired', 'failed')),
          cleanup_status TEXT NOT NULL DEFAULT 'none' CHECK (cleanup_status IN ('none', 'pending', 'completed', 'failed')),
          cleanup_attempts INTEGER NOT NULL DEFAULT 0,
          cleanup_error TEXT,
          cleanup_updated_at TEXT,
          audit_id TEXT REFERENCES audits(id) ON DELETE SET NULL,
          expires_at TEXT NOT NULL,
          completed_at TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_upload_intents_expected_key ON upload_intents(expected_key);
        CREATE INDEX IF NOT EXISTS idx_upload_intents_user_status ON upload_intents(user_id, status, expires_at);
        CREATE INDEX IF NOT EXISTS idx_upload_intents_expiry_cleanup ON upload_intents(status, expires_at, cleanup_status);
        CREATE INDEX IF NOT EXISTS idx_upload_intents_audit_id ON upload_intents(audit_id);

        -- Durable background queue for source archive extraction & technology inspection.
        CREATE TABLE IF NOT EXISTS inspection_jobs (
          id TEXT PRIMARY KEY NOT NULL,
          audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
          user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
          status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'claimed', 'running', 'completed', 'failed', 'timed_out')),
          worker_id TEXT,
          retry_count INTEGER NOT NULL DEFAULT 0,
          max_retries INTEGER NOT NULL DEFAULT 2,
          timeout_seconds INTEGER NOT NULL DEFAULT 300,
          claimed_at TEXT,
          started_at TEXT,
          completed_at TEXT,
          heartbeat_at TEXT,
          error_message TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_inspection_jobs_claim ON inspection_jobs(status, created_at);
        CREATE INDEX IF NOT EXISTS idx_inspection_jobs_stale ON inspection_jobs(status, heartbeat_at, claimed_at);
        CREATE INDEX IF NOT EXISTS idx_inspection_jobs_audit_id ON inspection_jobs(audit_id);
        CREATE INDEX IF NOT EXISTS idx_inspection_jobs_user_audit ON inspection_jobs(user_id, audit_id, created_at);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_inspection_jobs_one_active_per_audit
          ON inspection_jobs(audit_id)
          WHERE status IN ('queued', 'claimed', 'running');
      `);
    },
  },
  {
    version: 7,
    name: '007_inspection_attempts',
    up: (db) => {
      db.exec(`
        -- Persists which immutable per-attempt workspace directory is authoritative for an inspection.
        -- Remains NULL for legacy local inspections using workspaces/<auditId>/source.
        ALTER TABLE audit_inspections ADD COLUMN authoritative_attempt_id TEXT;

        -- Durable lifecycle record for individual extraction/inspection attempts.
        CREATE TABLE IF NOT EXISTS inspection_attempts (
          attempt_id TEXT PRIMARY KEY NOT NULL,
          audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
          inspection_id TEXT NOT NULL REFERENCES audit_inspections(id) ON DELETE CASCADE,
          job_id TEXT REFERENCES inspection_jobs(id) ON DELETE SET NULL,
          worker_lease_id TEXT,
          status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed', 'abandoned')),
          error_code TEXT,
          error_message TEXT,
          created_at TEXT NOT NULL,
          started_at TEXT NOT NULL,
          completed_at TEXT,
          updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_inspection_attempts_audit_created
          ON inspection_attempts(audit_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_inspection_attempts_job_id
          ON inspection_attempts(job_id);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_inspection_attempts_one_active_per_audit
          ON inspection_attempts(audit_id)
          WHERE status = 'running';
      `);
    },
  },
  {
    version: 8,
    name: '008_inspection_run_fencing',
    up: (db) => {
      db.exec(`
        -- Tracks the newest active/latest inspection run identity across local and durable processes
        -- so superseded executions can never overwrite newer authoritative inspection state.
        ALTER TABLE audit_inspections ADD COLUMN active_run_id TEXT;
      `);
    },
  },
  {
    version: 9,
    name: '009_local_inspection_attempts',
    up: (db) => {
      db.exec(`
        -- Persists the per-run ownership token on every inspection attempt (both local with job_id=NULL and durable).
        ALTER TABLE inspection_attempts ADD COLUMN run_id TEXT;
      `);
    },
  },
];

function isSqliteBusyError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err || '');
  return /SQLITE_BUSY|database is locked|cannot start a transaction/i.test(msg);
}

function sleepSync(ms: number): void {
  const buf = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buf, 0, 0, ms);
}

function withImmediateTransaction<T>(db: DatabaseSync, fn: () => T): T {
  const maxAttempts = 25;
  for (let attempt = 1; ; attempt++) {
    try {
      db.exec('BEGIN IMMEDIATE');
      break;
    } catch (err) {
      if (isSqliteBusyError(err) && attempt < maxAttempts) {
        sleepSync(Math.min(50, attempt * 10));
        continue;
      }
      throw err;
    }
  }

  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback failure if already rolled back
    }
    throw err;
  }
}

export function runMigrations(
  db: DatabaseSync,
  options?: { migrations?: readonly Migration[]; runRecovery?: boolean }
): void {
  const migrations = validateAndSortMigrations(options?.migrations ?? SQLITE_MIGRATIONS);

  try {
    db.exec('PRAGMA busy_timeout = 5000;');
  } catch {
    // Ignore if called in a context where PRAGMA cannot be changed
  }

  // 1. Ensure migrations tracking table exists under write lock
  try {
    withImmediateTransaction(db, () => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY NOT NULL,
          name TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );
      `);
    });
  } catch (err) {
    const sanitized = sanitizeMigrationErrorMessage(err);
    console.error(`[SentinelAudit DB] Failed to initialize schema_migrations table: ${sanitized}`);
    throw err instanceof MigrationError ? err : new MigrationError(`SQLite schema_migrations initialization failed: ${sanitized}`, undefined, err);
  }

  // 2. Apply pending migrations one-by-one under BEGIN IMMEDIATE write locks
  for (const migration of migrations) {
    try {
      withImmediateTransaction(db, () => {
        const alreadyApplied = db
          .prepare('SELECT version FROM schema_migrations WHERE version = ?')
          .get(migration.version) as { version: number } | undefined;

        if (alreadyApplied) {
          return;
        }

        console.log(`[SentinelAudit DB] Applying migration ${migration.version}: ${migration.name}`);
        migration.up(db);
        db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)').run(
          migration.version,
          migration.name,
          new Date().toISOString()
        );
      });
    } catch (err) {
      const sanitized = sanitizeMigrationErrorMessage(err);
      console.error(`[SentinelAudit DB] SQLite migration ${migration.version} (${migration.name}) failed: ${sanitized}`);
      throw err instanceof MigrationError
        ? err
        : new MigrationError(`SQLite migration ${migration.version} (${migration.name}) failed: ${sanitized}`, migration.version, err);
    }
  }

  // ============================================================
  // Interrupted Scan & Inspection Recovery (Transactional)
  // ============================================================
  if (options?.runRecovery !== false) {
    const now = new Date().toISOString();
    withImmediateTransaction(db, () => {
      // 1. Recover interrupted inspections
      db.prepare(`
        UPDATE audit_inspections
        SET inspection_status = 'failed',
            error_code = 'INTERRUPTED_BY_RESTART',
            error_message = 'Inspection was interrupted by an application restart. Please retry.',
            completed_at = COALESCE(completed_at, ?)
        WHERE inspection_status = 'inspecting'
      `).run(now);

      // 1b. Recover interrupted local inspection attempts (job_id IS NULL) so they cannot block future runs
      db.prepare(`
        UPDATE inspection_attempts
        SET status = 'abandoned',
            error_code = 'INTERRUPTED_BY_RESTART',
            error_message = 'Local inspection attempt was interrupted by an application restart.',
            completed_at = COALESCE(completed_at, ?),
            updated_at = ?
        WHERE status = 'running' AND job_id IS NULL
      `).run(now, now);

      // 2. Recover interrupted scan executions
      db.prepare(`
        UPDATE scan_executions
        SET execution_status = 'failed',
            error_message = 'Scanner execution was interrupted by an application restart.'
        WHERE execution_status IN ('pending', 'running')
      `).run();

      // 3. Recover interrupted scans
      db.prepare(`
        UPDATE audit_scans
        SET scan_status = 'failed',
            error_message = 'Security scan was interrupted by an application restart. Please retry.',
            completed_at = COALESCE(completed_at, ?)
        WHERE scan_status = 'scanning'
      `).run(now);

      // 4. Update parent audit status so it does not remain stuck at scanning
      db.prepare(`
        UPDATE audits
        SET status = 'failed',
            updated_at = ?
        WHERE status = 'scanning'
      `).run(now);
    });
  }
}
