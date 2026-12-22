// ============================================================
// SentinelAudit — PostgreSQL Versioned Migration Runner
//
// Guarantees:
// - Executes inside a single transaction on a single PoolClient.
// - Acquires pg_advisory_xact_lock first so concurrent API instances
//   serialize cleanly and never apply the same migration twice.
// - Applies migrations strictly in ascending version order.
// - Safe baseline adoption for pre-existing unversioned schemas.
// - Rolls back automatically and fails closed on any error.
// - Sanitizes connection credentials from logs and thrown errors.
// ============================================================

import type { IDatabaseAdapter } from './adapter.js';

export const POSTGRES_MIGRATION_LOCK_KEY = [1399156338, 1] as const;

export interface PostgresMigration {
  version: number;
  name: string;
  statements: string[];
}

export interface MigrationRunResult {
  applied: number[];
  adopted: number[];
  skipped: number[];
}

export class MigrationError extends Error {
  public readonly version?: number;

  constructor(message: string, version?: number, cause?: unknown) {
    super(sanitizeMigrationErrorMessage(message), cause !== undefined ? { cause } : undefined);
    this.name = 'MigrationError';
    this.version = version;
  }
}

/**
 * Strips database connection credentials (URLs and key=value password fields)
 * so error messages and server logs never leak secrets.
 */
export function sanitizeMigrationErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err || 'Unknown database migration error');
  return raw
    .replace(/(postgres(?:ql)?:\/\/)([^\s:@/]+):([^\s@/]+)@/gi, '$1[REDACTED]@')
    .replace(/(postgres(?:ql)?:\/\/)([^\s@/]+)@/gi, '$1[REDACTED]@')
    .replace(/(\b(?:password|pwd|secret|token)\s*=\s*)([^\s;'"]+)/gi, '$1[REDACTED]');
}

/**
 * Validates that all migrations have positive integer versions without duplicates
 * and returns a copy sorted in ascending version order.
 */
export function validateAndSortMigrations<T extends { version: number; name: string }>(migrations: readonly T[]): T[] {
  const seen = new Set<number>();
  for (const m of migrations) {
    if (!Number.isInteger(m.version) || m.version <= 0) {
      throw new MigrationError(`Invalid migration version "${String(m.version)}" for "${m.name}". Must be a positive integer.`);
    }
    if (seen.has(m.version)) {
      throw new MigrationError(`Duplicate migration version ${m.version} detected ("${m.name}").`);
    }
    seen.add(m.version);
  }
  return [...migrations].sort((a, b) => a.version - b.version);
}

export const POSTGRES_MIGRATIONS: PostgresMigration[] = [
  {
    version: 1,
    name: '001_initial_audits_table',
    statements: [
      `CREATE TABLE IF NOT EXISTS audits (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        project_name VARCHAR(255) NOT NULL,
        input_mode VARCHAR(32) NOT NULL CHECK (input_mode IN ('source_code', 'url_only', 'source_and_url')),
        target_url TEXT,
        original_filename VARCHAR(255),
        stored_filename VARCHAR(255),
        uploaded_file_size BIGINT,
        authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
        scope_description TEXT NOT NULL DEFAULT '',
        status VARCHAR(32) NOT NULL DEFAULT 'created' CHECK (status IN ('created', 'scanning', 'scan_complete', 'reviewing', 'fixing', 'completed', 'failed')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_audits_status ON audits(status);',
      'CREATE INDEX IF NOT EXISTS idx_audits_created_at ON audits(created_at);',
      'CREATE INDEX IF NOT EXISTS idx_audits_input_mode ON audits(input_mode);',
    ],
  },
  {
    version: 2,
    name: '002_phase2_project_inspections',
    statements: [
      `CREATE TABLE IF NOT EXISTS audit_inspections (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
        inspection_status VARCHAR(32) NOT NULL DEFAULT 'pending',
        project_root_count INTEGER NOT NULL DEFAULT 0,
        total_files INTEGER NOT NULL DEFAULT 0,
        total_directories INTEGER NOT NULL DEFAULT 0,
        total_uncompressed_bytes BIGINT NOT NULL DEFAULT 0,
        total_extracted_bytes BIGINT NOT NULL DEFAULT 0,
        detected_languages TEXT NOT NULL DEFAULT '[]',
        detected_frameworks TEXT NOT NULL DEFAULT '[]',
        detected_components TEXT NOT NULL DEFAULT '[]',
        detected_technologies TEXT NOT NULL DEFAULT '[]',
        dependency_manifests TEXT NOT NULL DEFAULT '[]',
        lockfiles TEXT NOT NULL DEFAULT '[]',
        configuration_files TEXT NOT NULL DEFAULT '[]',
        api_specifications TEXT NOT NULL DEFAULT '[]',
        skipped_entries TEXT NOT NULL DEFAULT '[]',
        error_code VARCHAR(64),
        error_message TEXT,
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_audit_inspections_audit_id ON audit_inspections(audit_id);',
      'CREATE INDEX IF NOT EXISTS idx_audit_inspections_status ON audit_inspections(inspection_status);',
    ],
  },
  {
    version: 3,
    name: '003_phase3_security_scans',
    statements: [
      `CREATE TABLE IF NOT EXISTS audit_scans (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
        scan_status VARCHAR(32) NOT NULL DEFAULT 'queued' CHECK (scan_status IN ('queued', 'scanning', 'completed', 'failed')),
        total_findings INTEGER NOT NULL DEFAULT 0,
        critical_count INTEGER NOT NULL DEFAULT 0,
        high_count INTEGER NOT NULL DEFAULT 0,
        medium_count INTEGER NOT NULL DEFAULT 0,
        low_count INTEGER NOT NULL DEFAULT 0,
        info_count INTEGER NOT NULL DEFAULT 0,
        scanners_run TEXT NOT NULL DEFAULT '[]',
        scanners_failed TEXT NOT NULL DEFAULT '[]',
        scanners_skipped TEXT NOT NULL DEFAULT '[]',
        isolation_type VARCHAR(64) NOT NULL DEFAULT 'windows_job_object',
        error_message TEXT,
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_audit_scans_audit_id ON audit_scans(audit_id);',
      'CREATE INDEX IF NOT EXISTS idx_audit_scans_status ON audit_scans(scan_status);',
      `CREATE TABLE IF NOT EXISTS scan_executions (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        scan_id VARCHAR(64) NOT NULL REFERENCES audit_scans(id) ON DELETE CASCADE,
        scanner_id VARCHAR(64) NOT NULL,
        category VARCHAR(32) NOT NULL,
        execution_status VARCHAR(32) NOT NULL CHECK (execution_status IN ('pending', 'running', 'completed', 'failed', 'timed_out', 'skipped')),
        duration_ms INTEGER NOT NULL DEFAULT 0,
        findings_count INTEGER NOT NULL DEFAULT 0,
        network_used BOOLEAN NOT NULL DEFAULT FALSE,
        error_message TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_scan_executions_scan_id ON scan_executions(scan_id);',
      `CREATE TABLE IF NOT EXISTS vulnerability_findings (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
        scan_id VARCHAR(64) NOT NULL REFERENCES audit_scans(id) ON DELETE CASCADE,
        scanner_id VARCHAR(64) NOT NULL,
        rule_id VARCHAR(128) NOT NULL,
        category VARCHAR(32) NOT NULL,
        severity VARCHAR(32) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
        title VARCHAR(512) NOT NULL,
        description TEXT NOT NULL,
        file_path TEXT,
        line_number INTEGER,
        end_line_number INTEGER,
        cve_id VARCHAR(64),
        cwe_ids TEXT NOT NULL DEFAULT '[]',
        evidence TEXT,
        recommendation TEXT NOT NULL,
        confidence VARCHAR(32) NOT NULL DEFAULT 'medium',
        fingerprint VARCHAR(128) NOT NULL,
        correlated_findings TEXT NOT NULL DEFAULT '[]',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_audit_id ON vulnerability_findings(audit_id);',
      'CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_scan_id ON vulnerability_findings(scan_id);',
      'CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_severity ON vulnerability_findings(severity);',
      'CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_fingerprint ON vulnerability_findings(fingerprint);',
    ],
  },
  {
    version: 4,
    name: '004_cloud_auth_tenancy_jobs',
    statements: [
      `CREATE TABLE IF NOT EXISTS users (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        email VARCHAR(255) UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role VARCHAR(32) NOT NULL DEFAULT 'auditor' CHECK (role IN ('admin', 'auditor', 'viewer')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);',
      `CREATE TABLE IF NOT EXISTS sessions (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash VARCHAR(128) UNIQUE NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);',
      'CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);',
      'CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);',
      'ALTER TABLE audits ADD COLUMN IF NOT EXISTS user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL;',
      'CREATE INDEX IF NOT EXISTS idx_audits_user_id ON audits(user_id);',
      `CREATE TABLE IF NOT EXISTS scan_jobs (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
        scan_id VARCHAR(64) NOT NULL REFERENCES audit_scans(id) ON DELETE CASCADE,
        user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL,
        status VARCHAR(32) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'claimed', 'running', 'completed', 'failed', 'cancelled', 'timed_out')),
        worker_id VARCHAR(128),
        environment VARCHAR(64) NOT NULL DEFAULT 'cloud_linux',
        retry_count INTEGER NOT NULL DEFAULT 0,
        max_retries INTEGER NOT NULL DEFAULT 2,
        timeout_seconds INTEGER NOT NULL DEFAULT 300,
        claimed_at TIMESTAMPTZ,
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        heartbeat_at TIMESTAMPTZ,
        error_message TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);',
      'CREATE INDEX IF NOT EXISTS idx_scan_jobs_audit_id ON scan_jobs(audit_id);',
      'CREATE INDEX IF NOT EXISTS idx_scan_jobs_claimed_at ON scan_jobs(claimed_at);',
      `CREATE TABLE IF NOT EXISTS reports (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
        user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL,
        format VARCHAR(32) NOT NULL CHECK (format IN ('json', 'markdown', 'pdf')),
        stored_key TEXT NOT NULL,
        size_bytes BIGINT NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_reports_audit_id ON reports(audit_id);',
      'CREATE INDEX IF NOT EXISTS idx_reports_user_id ON reports(user_id);',
      `CREATE TABLE IF NOT EXISTS security_audit_events (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        event_type VARCHAR(64) NOT NULL,
        user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL,
        ip_address VARCHAR(64),
        resource_id VARCHAR(64),
        details TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_security_events_event_type ON security_audit_events(event_type);',
      'CREATE INDEX IF NOT EXISTS idx_security_events_created_at ON security_audit_events(created_at);',
    ],
  },
  {
    version: 5,
    name: '005_auth_rate_limits_and_bootstrap_state',
    statements: [
      `CREATE TABLE IF NOT EXISTS auth_rate_limits (
        bucket_key VARCHAR(128) PRIMARY KEY NOT NULL,
        scope VARCHAR(32) NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        window_start_ms BIGINT NOT NULL,
        expires_at_ms BIGINT NOT NULL
      );`,
      'CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_expires ON auth_rate_limits(expires_at_ms);',
      'CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_scope_expires ON auth_rate_limits(scope, expires_at_ms);',
      `CREATE TABLE IF NOT EXISTS auth_secrets (
        name VARCHAR(64) PRIMARY KEY NOT NULL,
        secret_value TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      `CREATE TABLE IF NOT EXISTS auth_bootstrap_state (
        id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
        admin_user_id VARCHAR(64),
        completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
    ],
  },
  {
    version: 6,
    name: '006_upload_intents_and_inspection_jobs',
    statements: [
      `CREATE TABLE IF NOT EXISTS upload_intents (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        expected_key VARCHAR(512) UNIQUE NOT NULL,
        project_name VARCHAR(255) NOT NULL,
        input_mode VARCHAR(32) NOT NULL CHECK (input_mode IN ('source_code', 'source_and_url')),
        target_url TEXT,
        original_filename VARCHAR(255) NOT NULL,
        declared_size_bytes BIGINT NOT NULL CHECK (declared_size_bytes > 0),
        authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
        scope_description TEXT DEFAULT '',
        status VARCHAR(32) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'expired', 'failed')),
        cleanup_status VARCHAR(32) NOT NULL DEFAULT 'none' CHECK (cleanup_status IN ('none', 'pending', 'completed', 'failed')),
        cleanup_attempts INTEGER NOT NULL DEFAULT 0,
        cleanup_error TEXT,
        cleanup_updated_at TIMESTAMPTZ,
        audit_id VARCHAR(64) REFERENCES audits(id) ON DELETE SET NULL,
        expires_at TIMESTAMPTZ NOT NULL,
        completed_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE UNIQUE INDEX IF NOT EXISTS idx_upload_intents_expected_key ON upload_intents(expected_key);',
      'CREATE INDEX IF NOT EXISTS idx_upload_intents_user_status ON upload_intents(user_id, status, expires_at);',
      'CREATE INDEX IF NOT EXISTS idx_upload_intents_expiry_cleanup ON upload_intents(status, expires_at, cleanup_status);',
      'CREATE INDEX IF NOT EXISTS idx_upload_intents_audit_id ON upload_intents(audit_id);',
      `CREATE TABLE IF NOT EXISTS inspection_jobs (
        id VARCHAR(64) PRIMARY KEY NOT NULL,
        audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
        user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL,
        status VARCHAR(32) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'claimed', 'running', 'completed', 'failed', 'timed_out')),
        worker_id VARCHAR(128),
        retry_count INTEGER NOT NULL DEFAULT 0,
        max_retries INTEGER NOT NULL DEFAULT 2,
        timeout_seconds INTEGER NOT NULL DEFAULT 300,
        claimed_at TIMESTAMPTZ,
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        heartbeat_at TIMESTAMPTZ,
        error_message TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_inspection_jobs_claim ON inspection_jobs(status, created_at);',
      'CREATE INDEX IF NOT EXISTS idx_inspection_jobs_stale ON inspection_jobs(status, heartbeat_at, claimed_at);',
      'CREATE INDEX IF NOT EXISTS idx_inspection_jobs_audit_id ON inspection_jobs(audit_id);',
      'CREATE INDEX IF NOT EXISTS idx_inspection_jobs_user_audit ON inspection_jobs(user_id, audit_id, created_at);',
      `CREATE UNIQUE INDEX IF NOT EXISTS idx_inspection_jobs_one_active_per_audit ON inspection_jobs(audit_id) WHERE status IN ('queued', 'claimed', 'running');`,
    ],
  },
  {
    version: 7,
    name: '007_inspection_attempts',
    statements: [
      `ALTER TABLE audit_inspections ADD COLUMN IF NOT EXISTS authoritative_attempt_id VARCHAR(64);`,
      `CREATE TABLE IF NOT EXISTS inspection_attempts (
        attempt_id VARCHAR(64) PRIMARY KEY NOT NULL,
        audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
        inspection_id VARCHAR(64) NOT NULL REFERENCES audit_inspections(id) ON DELETE CASCADE,
        job_id VARCHAR(64) REFERENCES inspection_jobs(id) ON DELETE SET NULL,
        worker_lease_id VARCHAR(128),
        status VARCHAR(32) NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed', 'abandoned')),
        error_code VARCHAR(64),
        error_message TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        completed_at TIMESTAMPTZ,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`,
      'CREATE INDEX IF NOT EXISTS idx_inspection_attempts_audit_created ON inspection_attempts(audit_id, created_at DESC);',
      'CREATE INDEX IF NOT EXISTS idx_inspection_attempts_job_id ON inspection_attempts(job_id);',
      `CREATE UNIQUE INDEX IF NOT EXISTS idx_inspection_attempts_one_active_per_audit ON inspection_attempts(audit_id) WHERE status = 'running';`,
    ],
  },
  {
    version: 8,
    name: '008_inspection_run_fencing',
    statements: [
      `ALTER TABLE audit_inspections ADD COLUMN IF NOT EXISTS active_run_id VARCHAR(64);`,
    ],
  },
  {
    version: 9,
    name: '009_local_inspection_attempts',
    statements: [
      `ALTER TABLE inspection_attempts ADD COLUMN IF NOT EXISTS run_id VARCHAR(64);`,
    ],
  },
];

/** Required tables and critical columns for verifying unversioned pre-existing PostgreSQL baselines. */
const V4_TABLE_REQUIREMENTS: Record<string, readonly string[]> = {
  audits: ['id', 'user_id', 'project_name', 'input_mode', 'authorization_confirmed', 'status', 'created_at', 'updated_at'],
  audit_inspections: ['id', 'audit_id', 'inspection_status', 'created_at'],
  audit_scans: ['id', 'audit_id', 'scan_status', 'created_at'],
  scan_executions: ['id', 'scan_id', 'scanner_id', 'execution_status'],
  vulnerability_findings: ['id', 'audit_id', 'scan_id', 'scanner_id', 'rule_id', 'severity', 'fingerprint'],
  users: ['id', 'email', 'password_hash', 'role', 'created_at', 'updated_at'],
  sessions: ['id', 'user_id', 'token_hash', 'expires_at', 'created_at'],
  scan_jobs: ['id', 'audit_id', 'scan_id', 'status', 'retry_count', 'max_retries'],
  reports: ['id', 'audit_id', 'user_id', 'format', 'stored_key', 'size_bytes'],
  security_audit_events: ['id', 'event_type', 'created_at'],
};

const V5_TABLE_REQUIREMENTS: Record<string, readonly string[]> = {
  auth_rate_limits: ['bucket_key', 'scope', 'attempts', 'window_start_ms', 'expires_at_ms'],
  auth_secrets: ['name', 'secret_value', 'created_at'],
  auth_bootstrap_state: ['id', 'admin_user_id', 'completed_at'],
};

const ALL_APP_TABLES = [...Object.keys(V4_TABLE_REQUIREMENTS), ...Object.keys(V5_TABLE_REQUIREMENTS)];

function verifyBaselineGroup(
  existingTables: Set<string>,
  columnsByTable: Map<string, Set<string>>,
  requirements: Record<string, readonly string[]>
): { complete: boolean; presentCount: number; missingTables: string[]; missingColumns: string[] } {
  const missingTables: string[] = [];
  const missingColumns: string[] = [];
  let presentCount = 0;

  for (const [table, requiredCols] of Object.entries(requirements)) {
    if (!existingTables.has(table)) {
      missingTables.push(table);
      continue;
    }
    presentCount++;
    const cols = columnsByTable.get(table) ?? new Set<string>();
    for (const col of requiredCols) {
      if (!cols.has(col)) {
        missingColumns.push(`${table}.${col}`);
      }
    }
  }

  return {
    complete: missingTables.length === 0 && missingColumns.length === 0,
    presentCount,
    missingTables,
    missingColumns,
  };
}

/**
 * Runs PostgreSQL migrations atomically inside a single database transaction
 * protected by a transaction-scoped advisory lock (`pg_advisory_xact_lock`).
 */
export async function runPostgresMigrations(
  adapter: IDatabaseAdapter,
  options?: { migrations?: readonly PostgresMigration[] }
): Promise<MigrationRunResult> {
  const isCustomMigrations = options?.migrations !== undefined;
  const migrations = validateAndSortMigrations(options?.migrations ?? POSTGRES_MIGRATIONS);

  try {
    return await adapter.transaction(async (tx) => {
      // 1. Serialize concurrent API/worker startups on this single transaction connection.
      await tx.get('SELECT pg_advisory_xact_lock(?, ?)', [
        POSTGRES_MIGRATION_LOCK_KEY[0],
        POSTGRES_MIGRATION_LOCK_KEY[1],
      ]);

      // 2. Ensure versioned migration history table exists.
      await tx.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY NOT NULL,
          name VARCHAR(255) NOT NULL,
          applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
      `);

      const appliedRows = await tx.all<{ version: number | string }>(
        'SELECT version FROM schema_migrations ORDER BY version ASC'
      );
      const appliedVersions = new Set(appliedRows.map((r) => Number(r.version)));

      const result: MigrationRunResult = {
        applied: [],
        adopted: [],
        skipped: [],
      };

      // 3. Safe baseline verification/adoption for pre-existing unversioned databases.
      if (appliedVersions.size === 0 && !isCustomMigrations) {
        const tableRows = await tx.all<{ table_name: string }>(
          `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`
        );
        const existingAppTables = new Set(
          tableRows.map((r) => r.table_name).filter((name) => ALL_APP_TABLES.includes(name))
        );

        if (existingAppTables.size > 0) {
          const columnRows = await tx.all<{ table_name: string; column_name: string }>(
            `SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema()`
          );
          const columnsByTable = new Map<string, Set<string>>();
          for (const row of columnRows) {
            if (!existingAppTables.has(row.table_name)) continue;
            let set = columnsByTable.get(row.table_name);
            if (!set) {
              set = new Set<string>();
              columnsByTable.set(row.table_name, set);
            }
            set.add(row.column_name);
          }

          const v4Check = verifyBaselineGroup(existingAppTables, columnsByTable, V4_TABLE_REQUIREMENTS);
          const v5Check = verifyBaselineGroup(existingAppTables, columnsByTable, V5_TABLE_REQUIREMENTS);

          if (v4Check.complete && v5Check.complete) {
            // Verified v1-v5 schema already exists; adopt without altering tables or data.
            for (const m of migrations.filter((mig) => mig.version <= 5)) {
              await tx.run('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, NOW())', [
                m.version,
                m.name,
              ]);
              appliedVersions.add(m.version);
              result.adopted.push(m.version);
            }
          } else if (v4Check.complete && v5Check.presentCount === 0) {
            // Verified v1-v4 schema exists (pre-Batch B1); adopt 1-4 so migration 5 runs cleanly.
            for (const m of migrations.filter((mig) => mig.version <= 4)) {
              await tx.run('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, NOW())', [
                m.version,
                m.name,
              ]);
              appliedVersions.add(m.version);
              result.adopted.push(m.version);
            }
          } else {
            const issues: string[] = [];
            const missingTables = [...v4Check.missingTables, ...(v5Check.presentCount > 0 ? v5Check.missingTables : [])];
            const missingColumns = [...v4Check.missingColumns, ...(v5Check.presentCount > 0 ? v5Check.missingColumns : [])];
            if (missingTables.length > 0) {
              issues.push(`missing tables: ${missingTables.join(', ')}`);
            }
            if (missingColumns.length > 0) {
              issues.push(`missing required columns: ${missingColumns.join(', ')}`);
            }
            throw new MigrationError(
              `Unversioned PostgreSQL schema detected (${existingAppTables.size} application tables present) and cannot be safely adopted as a baseline (${issues.join('; ')}). Verify or reconcile the database schema manually before retrying.`
            );
          }
        }
      }

      // 4. Apply pending migrations strictly in ascending order.
      for (const migration of migrations) {
        if (appliedVersions.has(migration.version)) {
          result.skipped.push(migration.version);
          continue;
        }

        console.log(`[SentinelAudit DB] Applying PostgreSQL migration ${migration.version}: ${migration.name}`);
        try {
          for (const stmt of migration.statements) {
            await tx.exec(stmt);
          }
          await tx.run('INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, NOW())', [
            migration.version,
            migration.name,
          ]);
          appliedVersions.add(migration.version);
          result.applied.push(migration.version);
        } catch (err) {
          const sanitized = sanitizeMigrationErrorMessage(err);
          throw new MigrationError(
            `PostgreSQL migration ${migration.version} (${migration.name}) failed: ${sanitized}`,
            migration.version,
            err
          );
        }
      }

      return result;
    });
  } catch (err) {
    const wrapped = err instanceof MigrationError ? err : new MigrationError(sanitizeMigrationErrorMessage(err), undefined, err);
    console.error(`[SentinelAudit DB] PostgreSQL migration failed: ${wrapped.message}`);
    throw wrapped;
  }
}
