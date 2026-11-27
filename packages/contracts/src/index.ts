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

/** Core audit record */
export interface Audit {
  id: string;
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
}

/** Result returned by a scanner adapter execution */
export interface ScannerExecutionResult {
  scannerId: string;
  status: ScannerExecutionStatus;
  executionTimeMs: number;
  rawFindingsCount: number;
  findings: NormalizedFinding[];
  networkUsed: boolean;
  errorMessage?: string;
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
