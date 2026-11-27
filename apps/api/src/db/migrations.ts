// ============================================================
// SentinelAudit — Versioned Database Migrations
// ============================================================

import type { DatabaseSync } from 'node:sqlite';

interface Migration {
  version: number;
  name: string;
  up: (db: DatabaseSync) => void;
}

const migrations: Migration[] = [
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
];

export function runMigrations(db: DatabaseSync): void {
  // Create migrations tracking table
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY NOT NULL,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = db.prepare('SELECT version FROM schema_migrations ORDER BY version ASC').all() as { version: number }[];
  const appliedVersions = new Set(appliedRows.map((r) => r.version));

  for (const migration of migrations) {
    if (!appliedVersions.has(migration.version)) {
      console.log(`[SentinelAudit DB] Applying migration ${migration.version}: ${migration.name}`);
      migration.up(db);
      const stmt = db.prepare('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)');
      stmt.run(migration.version, migration.name, new Date().toISOString());
    }
  }

  // ============================================================
  // Interrupted Scan & Inspection Recovery (Transactional)
  // ============================================================
  const now = new Date().toISOString();
  db.exec('BEGIN IMMEDIATE');
  try {
    // 1. Recover interrupted inspections
    db.prepare(`
      UPDATE audit_inspections
      SET inspection_status = 'failed',
          error_code = 'INTERRUPTED_BY_RESTART',
          error_message = 'Inspection was interrupted by an application restart. Please retry.',
          completed_at = COALESCE(completed_at, ?)
      WHERE inspection_status = 'inspecting'
    `).run(now);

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

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}
