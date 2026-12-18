// ============================================================
// SentinelAudit — Shared Type Contracts
// ============================================================

/** Audit input modes */
export type AuditInputMode = 'source_code' | 'url_only' | 'source_and_url';

/** Audit status lifecycle */
export type AuditStatus =
  | 'created'
  | 'scanning'
  | 'scan_complete'
  | 'reviewing'
  | 'fixing'
  | 'completed'
  | 'failed';

/** User roles for multi-tenant cloud authentication */
export type UserRole = 'admin' | 'auditor' | 'viewer';

/** User record */
export interface User {
  id: string;
  email: string;
  role: UserRole;
  created_at: string;
  updated_at: string;
}

/** User session */
export interface Session {
  id: string;
  user_id: string;
  token_hash: string;
  expires_at: string;
  created_at: string;
}

/** Core audit record */
export interface Audit {
  id: string;
  user_id?: string | null;
  project_name: string;
  input_mode: AuditInputMode;
  target_url: string | null;
  original_filename: string | null;
  stored_filename: string | null;
  uploaded_file_size: number | null;
  authorization_confirmed: boolean;
  scope_description: string;
  status: AuditStatus;
  created_at: string;
  updated_at: string;
}

/** Request to create an audit (JSON body, no file) */
export interface CreateAuditRequest {
  project_name: string;
  input_mode: AuditInputMode;
  target_url?: string;
  authorization_confirmed: boolean;
  scope_description: string;
}

/** API error response */
export interface ApiError {
  error: string;
  details?: string;
}

/** API success wrapper */
export interface ApiResponse<T> {
  data: T;
}

/** Health check response */
export interface HealthResponse {
  status: 'ok';
  version: string;
  timestamp: string;
}

// ============================================================
// Phase 2: Secure Archive Inspection & Technology Detection
// ============================================================

/** Inspection lifecycle status */
export type InspectionStatus = 'pending' | 'inspecting' | 'completed' | 'failed';

/** Detection confidence level */
export type DetectionConfidence = 'high' | 'medium' | 'low';

/** Technology categorization */
export type TechnologyCategory =
  | 'language'
  | 'frontend_framework'
  | 'backend_framework'
  | 'cms'
  | 'database'
  | 'build_tool'
  | 'deployment'
  | 'api_spec';

/** Architecture classification */
export type ArchitectureClassification =
  | 'Frontend'
  | 'Backend'
  | 'Full-stack'
  | 'API'
  | 'Static website'
  | 'CMS'
  | 'Monorepo'
  | 'Containerized application';

/** Detected technology entry */
export interface DetectedTechnology {
  name: string;
  category: TechnologyCategory;
  version?: string | null;
  confidence: DetectionConfidence;
  evidence: string;
}

/** Detected project sub-component / application */
export interface DetectedComponent {
  name: string;
  path: string;
  architecture: ArchitectureClassification;
  technologies: string[];
  confidence: DetectionConfidence;
  evidence: string;
}

/** Complete project inspection record */
export interface ProjectInspection {
  id: string;
  audit_id: string;
  authoritative_attempt_id?: string | null;
  inspection_status: InspectionStatus;
  project_root_count: number;
  total_files: number;
  total_directories: number;
  total_uncompressed_bytes: number;
  total_extracted_bytes: number;
  detected_languages: string[];
  detected_frameworks: string[];
  detected_components: DetectedComponent[];
  detected_technologies: DetectedTechnology[];
  dependency_manifests: string[];
  lockfiles: string[];
  configuration_files: string[];
  api_specifications: string[];
  skipped_entries: string[];
  error_code?: string | null;
  error_message?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

// ============================================================
// Phase 3: Static Security Analysis & Vulnerability Detection
// ============================================================

/** Scanner category */
export type ScannerCategory =
  | 'sast'
  | 'secrets'
  | 'sca'
  | 'iac'
  | 'dast'
  | 'network'
  | 'ai';

/** Vulnerability severity levels */
export type VulnerabilitySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** Scan lifecycle status */
export type ScanStatus = 'queued' | 'scanning' | 'completed' | 'failed';

/** Individual scanner execution status */
export type ScannerExecutionStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'failed'
  | 'timed_out'
  | 'skipped';

/** Result finding outcome distinct from execution lifecycle status */
export type ScanFindingOutcome =
  | 'vulnerability_found'
  | 'no_vulnerabilities_found'
  | 'unknown';

/** Specific coverage and execution limitation reasons */
export type ScanCoverageLimitation =
  | 'unsupported_ecosystem'
  | 'missing_lockfile'
  | 'db_unavailable'
  | 'db_stale'
  | 'scanner_unavailable'
  | 'scanner_execution_failure'
  | 'partial_coverage';

/** Aggregate coverage classification for an execution or audit scan */
export type ScanCoverageStatus =
  | 'complete'
  | 'partial_coverage'
  | 'unsupported_ecosystem'
  | 'missing_lockfile'
  | 'db_unavailable'
  | 'scanner_unavailable'
  | 'scanner_execution_failure';

/** Advisory database freshness & provenance metadata (for offline/local DB scanners) */
export interface AdvisoryDatabaseMetadata {
  version?: string | null;
  updatedAt?: string | null;
  isStale?: boolean;
  stalePolicy?: 'allow' | 'fail';
  /** Defaults to false/unverified unless checksum/signature verification succeeded */
  verified?: boolean;
}

/** Per-scanner truthful outcome & coverage metadata */
export interface ScannerOutcomeMetadata {
  scannerId: string;
  scannerVersion?: string | null;
  executionCompleted: boolean;
  findingOutcome: ScanFindingOutcome;
  coverageStatus: ScanCoverageStatus;
  coverageReason?: ScanCoverageLimitation | null;
  limitations: ScanCoverageLimitation[];
  advisoryDb?: AdvisoryDatabaseMetadata | null;
}

/** Aggregate scan coverage summary across all applicable scanners */
export interface ScanCoverageSummary {
  findingOutcome: ScanFindingOutcome;
  coverageStatus: ScanCoverageStatus;
  limitations: ScanCoverageLimitation[];
  applicableScanners: string[];
  completedScanners: string[];
  failedScanners: string[];
  skippedScanners: string[];
  scanners: ScannerOutcomeMetadata[];
  partialCoverage: boolean;
}

/** Reference to secondary corroborated finding */
export interface CorrelatedFindingRef {
  scanner_id: string;
  execution_id?: string;
  detected_at?: string;
}

/** Standardized, normalized vulnerability finding */
export interface NormalizedFinding {
  id: string;
  audit_id: string;
  scan_id: string;
  scanner_id: string;
  rule_id: string;
  category: ScannerCategory;
  severity: VulnerabilitySeverity;
  title: string;
  description: string;
  file_path: string | null;
  line_number: number | null;
  end_line_number: number | null;
  cve_id: string | null;
  package_name?: string | null;
  advisory_id?: string | null;
  cwe_ids: string[];
  evidence: string | null; // Strictly sanitized / redacted code or match snippet
  recommendation: string;
  confidence: DetectionConfidence;
  fingerprint: string;
  correlated_findings: CorrelatedFindingRef[];
  created_at: string;
}

/** Complete audit scan record */
export interface AuditScan {
  id: string;
  audit_id: string;
  scan_status: ScanStatus;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  scanners_run: string[];
  scanners_failed: string[];
  scanners_skipped: string[];
  isolation_type: string;
  error_message?: string | null;
  finding_outcome?: ScanFindingOutcome;
  coverage_status?: ScanCoverageStatus;
  coverage_summary?: ScanCoverageSummary | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

/** Individual scanner execution record */
export interface ScanExecution {
  id: string;
  scan_id: string;
  scanner_id: string;
  category: ScannerCategory;
  execution_status: ScannerExecutionStatus;
  duration_ms: number;
  findings_count: number;
  network_used: boolean;
  error_message?: string | null;
  outcome?: ScannerOutcomeMetadata | null;
  created_at: string;
}

/** Scanner tool host availability probe result */
export interface ScannerAvailability {
  available: boolean;
  version?: string;
  binaryPath?: string;
  networkRequired: boolean;
  offlineSupported: boolean;
  missingReason?: string;
  installationGuide?: string;
}

/** Context provided to a scanner adapter during execution */
export interface ScannerExecutionContext {
  auditId: string;
  scanId: string;
  workspacePath: string;
  scratchPath: string;
  inspection: ProjectInspection;
  timeoutMs: number;
  networkAllowed: boolean;
  signal?: AbortSignal;
}

/** Result returned by a scanner adapter execution */
export interface ScannerExecutionResult {
  scannerId: string;
  scannerVersion?: string;
  status: ScannerExecutionStatus;
  executionTimeMs: number;
  rawFindingsCount: number;
  findings: NormalizedFinding[];
  networkUsed: boolean;
  errorMessage?: string;
  coverageReason?: ScanCoverageLimitation;
  limitations?: ScanCoverageLimitation[];
  advisoryDb?: AdvisoryDatabaseMetadata | null;
}

/** Contract implemented by all modular scanner adapters */
export interface ScannerAdapter {
  readonly id: string;
  readonly name: string;
  readonly category: ScannerCategory;
  readonly version: string;

  /** Checks whether the scanner binary or tool is available on the host */
  checkAvailability(): Promise<ScannerAvailability>;

  /** Determines if this scanner is applicable given the project inspection inventory */
  isApplicable(inspection: ProjectInspection): boolean;

  /** Executes scanning against the isolated workspace */
  scan(context: ScannerExecutionContext): Promise<ScannerExecutionResult>;
}

// ============================================================
// Phase 4: Cloud-Readiness & Multi-Tenant Architecture
// ============================================================

/** Scan job lifecycle states for database-backed queue */
export type ScanJobStatus =
  | 'queued'
  | 'claimed'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'timed_out';

/** Execution environment target for worker execution */
export type ExecutionEnvironment = 'local_windows' | 'cloud_linux' | 'simulated';

/** Persistent scan job record */
export interface ScanJob {
  id: string;
  audit_id: string;
  scan_id: string;
  user_id?: string | null;
  status: ScanJobStatus;
  worker_id?: string | null;
  environment: ExecutionEnvironment;
  retry_count: number;
  max_retries: number;
  timeout_seconds: number;
  claimed_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  heartbeat_at?: string | null;
  error_message?: string | null;
  created_at: string;
  updated_at: string;
}

/** Storage metadata */
export interface StorageFileMetadata {
  key: string;
  size: number;
  contentType: string;
  uploadedAt: string;
  ownerId?: string | null;
  storageType: 'local' | 'vercel_blob';
}

/** Signed client upload authorization */
export interface SignedUploadResult {
  uploadUrl: string;
  key: string;
  maxBytes: number;
  expiresAt: string;
}

/** Security audit event */
export interface SecurityAuditEvent {
  id: string;
  event_type: string;
  user_id?: string | null;
  ip_address?: string | null;
  resource_id?: string | null;
  details?: string | null;
  created_at: string;
}

/** Free-tier quota & usage limits */
export interface TenantQuota {
  dailyScansLimit: number;
  maxStorageBytes: number;
  concurrentScansLimit: number;
  activeScansCount: number;
  dailyScansUsed: number;
  storageBytesUsed: number;
}

