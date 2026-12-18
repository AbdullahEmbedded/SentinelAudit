-- ============================================================
-- SentinelAudit — Complete PostgreSQL / Neon Cloud Schema
-- Version: 4.0.0
-- Compatible with Neon Serverless PostgreSQL and standard PostgreSQL 15+
-- ============================================================

-- Schema version tracking
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY NOT NULL,
  name VARCHAR(255) NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1. Users and multi-tenant authentication
CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(64) PRIMARY KEY NOT NULL,
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role VARCHAR(32) NOT NULL DEFAULT 'auditor' CHECK (role IN ('admin', 'auditor', 'viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

-- 2. User sessions (cryptographic token hash)
CREATE TABLE IF NOT EXISTS sessions (
  id VARCHAR(64) PRIMARY KEY NOT NULL,
  user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash VARCHAR(128) UNIQUE NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

-- 3. Core audits table
CREATE TABLE IF NOT EXISTS audits (
  id VARCHAR(64) PRIMARY KEY NOT NULL,
  user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL,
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
);

CREATE INDEX IF NOT EXISTS idx_audits_user_id ON audits(user_id);
CREATE INDEX IF NOT EXISTS idx_audits_status ON audits(status);
CREATE INDEX IF NOT EXISTS idx_audits_created_at ON audits(created_at);
CREATE INDEX IF NOT EXISTS idx_audits_input_mode ON audits(input_mode);

-- 4. Project inspections
CREATE TABLE IF NOT EXISTS audit_inspections (
  id VARCHAR(64) PRIMARY KEY NOT NULL,
  audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
  authoritative_attempt_id VARCHAR(64),
  active_run_id VARCHAR(64),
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
);

CREATE INDEX IF NOT EXISTS idx_audit_inspections_audit_id ON audit_inspections(audit_id);
CREATE INDEX IF NOT EXISTS idx_audit_inspections_status ON audit_inspections(inspection_status);

-- 5. Audit scans
CREATE TABLE IF NOT EXISTS audit_scans (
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
);

CREATE INDEX IF NOT EXISTS idx_audit_scans_audit_id ON audit_scans(audit_id);
CREATE INDEX IF NOT EXISTS idx_audit_scans_status ON audit_scans(scan_status);

-- 6. Individual scanner executions
CREATE TABLE IF NOT EXISTS scan_executions (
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
);

CREATE INDEX IF NOT EXISTS idx_scan_executions_scan_id ON scan_executions(scan_id);

-- 7. Normalized vulnerability findings
CREATE TABLE IF NOT EXISTS vulnerability_findings (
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
);

CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_audit_id ON vulnerability_findings(audit_id);
CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_scan_id ON vulnerability_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_severity ON vulnerability_findings(severity);
CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_fingerprint ON vulnerability_findings(fingerprint);

-- 8. Persistent scan jobs queue
CREATE TABLE IF NOT EXISTS scan_jobs (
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
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_audit_id ON scan_jobs(audit_id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_claimed_at ON scan_jobs(claimed_at);

-- 9. Private generated reports metadata
CREATE TABLE IF NOT EXISTS reports (
  id VARCHAR(64) PRIMARY KEY NOT NULL,
  audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
  user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL,
  format VARCHAR(32) NOT NULL CHECK (format IN ('json', 'markdown', 'pdf')),
  stored_key TEXT NOT NULL,
  size_bytes BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reports_audit_id ON reports(audit_id);
CREATE INDEX IF NOT EXISTS idx_reports_user_id ON reports(user_id);

-- 10. Security and compliance audit events
CREATE TABLE IF NOT EXISTS security_audit_events (
  id VARCHAR(64) PRIMARY KEY NOT NULL,
  event_type VARCHAR(64) NOT NULL,
  user_id VARCHAR(64) REFERENCES users(id) ON DELETE SET NULL,
  ip_address VARCHAR(64),
  resource_id VARCHAR(64),
  details TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_event_type ON security_audit_events(event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_created_at ON security_audit_events(created_at);

-- 11. Shared authentication rate-limit buckets (HMAC-pseudonymized keys only)
CREATE TABLE IF NOT EXISTS auth_rate_limits (
  bucket_key VARCHAR(128) PRIMARY KEY NOT NULL,
  scope VARCHAR(32) NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  window_start_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_expires ON auth_rate_limits(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_scope_expires ON auth_rate_limits(scope, expires_at_ms);

-- 12. Per-deployment random key material (used only when AUTH_RATE_LIMIT_SECRET is not configured)
CREATE TABLE IF NOT EXISTS auth_secrets (
  name VARCHAR(64) PRIMARY KEY NOT NULL,
  secret_value TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 13. Single-row bootstrap latch
CREATE TABLE IF NOT EXISTS auth_bootstrap_state (
  id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
  admin_user_id VARCHAR(64),
  completed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 14. Upload intents (server-authorized private presigned uploads; no tokens/URLs persisted)
CREATE TABLE IF NOT EXISTS upload_intents (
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
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_upload_intents_expected_key ON upload_intents(expected_key);
CREATE INDEX IF NOT EXISTS idx_upload_intents_user_status ON upload_intents(user_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_upload_intents_expiry_cleanup ON upload_intents(status, expires_at, cleanup_status);
CREATE INDEX IF NOT EXISTS idx_upload_intents_audit_id ON upload_intents(audit_id);

-- 15. Durable background inspection jobs queue
CREATE TABLE IF NOT EXISTS inspection_jobs (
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
);

CREATE INDEX IF NOT EXISTS idx_inspection_jobs_claim ON inspection_jobs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_inspection_jobs_stale ON inspection_jobs(status, heartbeat_at, claimed_at);
CREATE INDEX IF NOT EXISTS idx_inspection_jobs_audit_id ON inspection_jobs(audit_id);
CREATE INDEX IF NOT EXISTS idx_inspection_jobs_user_audit ON inspection_jobs(user_id, audit_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_inspection_jobs_one_active_per_audit
  ON inspection_jobs(audit_id)
  WHERE status IN ('queued', 'claimed', 'running');

-- 16. Durable per-attempt inspection lifecycle records
CREATE TABLE IF NOT EXISTS inspection_attempts (
  attempt_id VARCHAR(64) PRIMARY KEY NOT NULL,
  audit_id VARCHAR(64) NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
  inspection_id VARCHAR(64) NOT NULL REFERENCES audit_inspections(id) ON DELETE CASCADE,
  job_id VARCHAR(64) REFERENCES inspection_jobs(id) ON DELETE SET NULL,
  worker_lease_id VARCHAR(128),
  run_id VARCHAR(64),
  status VARCHAR(32) NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed', 'abandoned')),
  error_code VARCHAR(64),
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_inspection_attempts_audit_created ON inspection_attempts(audit_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inspection_attempts_job_id ON inspection_attempts(job_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_inspection_attempts_one_active_per_audit
  ON inspection_attempts(audit_id)
  WHERE status = 'running';
