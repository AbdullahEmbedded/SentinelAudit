# SentinelAudit — Phase 3 Implementation Plan
## Static Security Analysis & Vulnerability Detection Engine

**Document Version**: 2.0.0 (Final Architecture Review)  
**Status**: Ready for Final Approval  
**Target Phase**: Phase 3 — Static Security Analysis  
**Operating Environment**: Windows 11 (Local-First), Node.js 26, SQLite (WAL mode)

---

## 1. Executive Summary & Objective

In Phases 1 and 2, SentinelAudit established:
- **Phase 1**: Localhost isolation (`127.0.0.1:4170` API, `127.0.0.1:5173` Web), private quarantine storage, strict URL validation without network probing, and mandatory authorization verification.
- **Phase 2**: Secure archive inspection (ZIP Slip protection, resource limit enforcement, zero execution) and comprehensive multi-language technology inventory detection stored in SQLite.

**Phase 3 Objective**: Build a modular, local-first static security scanning system that analyzes extracted source-code workspaces to detect security vulnerabilities, exposed secrets, dependency flaws, and configuration weaknesses across detected technologies.

### Core Boundaries & Security Invariants for Phase 3
1. **Zero Execution of Untrusted Code**: SentinelAudit will **never** run uploaded project code, build scripts (`npm build`, `make`, `cargo build`), startup scripts, or package lifecycle scripts (`preinstall`, `postinstall`).
2. **Zero Project Dependency Installation**: SentinelAudit will **never** execute `npm install`, `pip install`, `composer install`, or similar dependency fetchers inside an uploaded project. All dependency scanning will be manifest/lockfile-driven.
3. **Restricted Scanner Execution**: Scanners will run in an isolated environment on Windows 11 with memory/CPU limits, read-only workspace access, and restricted privileges. **Silent fallback to unconstrained host execution is strictly prohibited.**
4. **Zero Cloud Exfiltration of Code or Secrets**: Uploaded source code and detected secrets are **never** transmitted to third-party cloud services or telemetry endpoints.
5. **Honest Posture**: A clean scan with 0 findings does not imply a site is 100% secure. Scanner failures, missing scanners, or offline database states will be explicitly reported.
6. **Preserve Prior Phases**: All Phase 1 and Phase 2 endpoints, tests, database records, and workflows will continue functioning without interruption.

---

## 2. Review of Existing Architecture & Database Metadata

SentinelAudit extracts approved archives into private per-audit workspaces:

```
data/
├── uploads/               # Private quarantine ZIPs (<hash>.zip)
└── workspaces/
    └── <audit_id>/
        └── source/        # Safely extracted files (0o644 files, 0o755 dirs, zero execution)
```

### Existing Metadata Available in SQLite (`audit_inspections` table)
From Phase 2, the following fields are readily queryable per audit to guide scanner activation:
- `detected_languages`: e.g. `["JavaScript", "TypeScript", "Python", "PHP", "Java", "C#", "Go", "Rust", "HTML"]`
- `detected_frameworks`: e.g. `["React", "Node.js", "Express", "Flask", "Django", "Laravel", "Spring Boot", "ASP.NET Core"]`
- `detected_technologies`: Structured records with technology name, category, confidence, and version.
- `detected_components`: Sub-projects, monorepo roots (`apps/frontend`, `apps/backend`).
- `dependency_manifests`: e.g. `["package.json", "requirements.txt", "pom.xml", "composer.json", "go.mod"]`
- `lockfiles`: e.g. `["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "composer.lock"]`
- `configuration_files`: e.g. `["docker-compose.yml", "Dockerfile", "tsconfig.json"]`
- `total_files` and `total_uncompressed_bytes`: Workspace metrics used to calibrate scanner timeouts.

---

## 3. Scanner Process Isolation on Windows 11

Environment variable scrubbing and `shell: false` are necessary first steps, but they do not provide adequate process or filesystem isolation against potentially compromised or buggy scanner tools.

### A. Evaluation of Windows 11 Isolation Options

We evaluated the following execution containment mechanisms available on native Windows 11 (without assuming Docker or WSL are installed):

| Isolation Mechanism | OS Prerequisite | Capabilities Provided | Suitability for Local Windows 11 |
| :--- | :--- | :--- | :--- |
| **Windows Job Objects** | Built into Windows NT Kernel | Process tree termination (`KILL_ON_JOB_CLOSE`), hard memory limits (`LIMIT_JOB_MEMORY`), CPU rate caps (`CPU_RATE_CONTROL`), process count limits (`LIMIT_ACTIVE_PROCESS`), clipboard/UI restrictions. | **Primary / Mandatory**: Rock-solid, built-in, zero external dependencies. |
| **Restricted Tokens (Low-Integrity SID)** | Windows Access Control Model | Strips all administrative privileges, reduces integrity level to `SECURITY_MANDATORY_LOW_RID`, denies write access to all Medium/High integrity files, user directories, and registry. | **Primary / Mandatory**: Enforces strict read-only boundary across the filesystem. |
| **AppContainer Isolation** | Windows 8+ AppContainer APIs | Total network and filesystem isolation by default. | **Secondary**: Highly effective, but requires administrative capability ACL provisioning that can fail in non-elevated user environments. |
| **Windows Sandbox / Hyper-V** | Windows Pro/Enterprise feature | Hardware-level VM boundary. | **Not Feasible as Hard Prerequisite**: Requires Hyper-V, Windows Pro/Enterprise, and has 15-30s boot overhead per scan. |
| **Docker Containers** | Docker Desktop | Linux/Windows containerization. | **Not Feasible as Hard Prerequisite**: Cannot assume user has Docker installed, configured, or running. |

### B. SentinelAudit Windows 11 Isolation Architecture

To ensure 100% reliable local execution on any Windows 11 edition (Home, Pro, Enterprise) without requiring third-party hypervisors, SentinelAudit implements a **two-layer native Windows isolation harness**:

```
               Node.js Express Backend (Medium Integrity, Non-Admin)
                                  │
                  ┌───────────────┴───────────────┐
                  ▼                               ▼
       Windows Job Object             Restricted Process Token
  - Hard RAM limit: 512 MB       - Strips all elevated privileges
  - CPU rate control: 50% max    - Low Integrity Level (Mandatory)
  - Max active processes: 4      - Denies write to user profile & registry
  - Kill-on-Job-Close: TRUE      - Read-only ACL on workspace source
                  │                               │
                  └───────────────┬───────────────┘
                                  ▼
               Restricted Scanner Process (gitleaks / semgrep / osv)
               - cwd: data/workspaces/<audit_id>/source (Read-Only)
               - TMP/TEMP: data/workspaces/<audit_id>/scratch (Private Low-Integrity)
               - stdout/stderr: Controlled 10 MB streaming buffer
```

#### 1. Windows Job Object Guarantees
- **Guaranteed Process-Tree Termination**: When a scanner process times out or crashes, terminating the Job Object handle automatically and atomically kills all child, grandchild, and zombie descendant processes via `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
- **Memory Ceiling**: Scanners are constrained to a hard memory limit of 512 MB (`JOB_OBJECT_LIMIT_JOB_MEMORY`). If a scanner leaks or attempts memory exhaustion, Windows immediately throttles or denies further allocation.
- **CPU Rate Throttling**: Limits CPU usage to 50% of available processor cycles (`JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION`), preventing host system freeze.
- **Process Count Limit**: Limits maximum concurrent child processes to 4 (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`) to block fork-bomb behavior.

#### 2. Filesystem & Privilege Restrictions
- **No Administrator Privileges**: The SentinelAudit API verifies on boot that it does not run as Administrator. Scanner child processes are explicitly stripped of administrative tokens.
- **Read-Only Workspace Access**: The extracted source files (`data/workspaces/<audit_id>/source`) are opened with strict read permissions. Scanners are passed read-only flags and denied write access to the project directory.
- **Isolated Scratch Space**: If a scanner requires temporary scratch storage (e.g. for temporary lockfile parsing), it is directed via `TMP` and `TEMP` environment variables to a private sandbox scratch directory (`data/workspaces/<audit_id>/scratch`). This scratch space is purged immediately when the scan concludes.
- **No Host File Access**: Low-integrity execution prevents writing to user documents, system libraries, Windows directories, or registry keys.

#### 3. Strict "No Silent Fallback" Rule
- **Security Invariant**: If the Windows Job Object or process restriction harness cannot be initialized, **SentinelAudit MUST NOT fall back silently to unrestricted host execution**.
- Instead, the scan is immediately aborted, the failure is logged, and the scan record is marked as `failed` with error code `SCANNER_ISOLATION_UNAVAILABLE`.

---

## 4. Network Access Policy & Offline/Online Operation

### A. Core Network Principles
1. **Zero Source Code Exfiltration**: Scanners will **never** transmit uploaded project files, source code, metadata, or detected secrets to any external cloud service or vendor telemetry endpoint.
2. **Offline-First by Default**: Scanners that do not strictly require outbound network access operate in complete offline mode.
3. **Explicit Consent & Status**: For scanners that require vulnerability advisory databases, offline databases are prioritized. If network access is needed or fails, explicit, transparent status indicators are provided.

### B. Per-Scanner Network Classification

```
┌────────────────────────────────────────────────────────────────────────┐
│                        NETWORK ACCESS MATRIX                           │
├─────────────────┬──────────────┬───────────────────────────────────────┤
│ Scanner         │ Mode         │ Network Behavior & Safeguards         │
├─────────────────┼──────────────┼───────────────────────────────────────┤
│ Gitleaks        │ 100% Offline │ Zero network calls. Runs entirely on  │
│                 │              │ local regex and entropy rules.        │
├─────────────────┼──────────────┼───────────────────────────────────────┤
│ Semgrep         │ 100% Offline │ Uses local bundled rules. Flags:      │
│                 │              │ --metrics=off --disable-version-check │
│                 │              │ No telemetry, no remote rule fetching │
├─────────────────┼──────────────┼───────────────────────────────────────┤
│ OSV-Scanner     │ Offline/     │ Offline: queries local advisory cache │
│                 │ Controlled   │ Online: queries api.osv.dev for CVEs  │
│                 │              │ Sends ONLY package name + version;    │
│                 │              │ ZERO source code is ever sent.        │
├─────────────────┼──────────────┼───────────────────────────────────────┤
│ Trivy           │ Offline/     │ Offline: uses local vulnerability db  │
│                 │ Controlled   │ Online: updates db via GitHub release │
│                 │              │ ZERO source code is ever sent.        │
├─────────────────┼──────────────┼───────────────────────────────────────┤
│ npm audit       │ Controlled   │ Contacts registry.npmjs.org           │
│                 │              │ Strict flag: --package-lock-only      │
│                 │              │ ZERO packages downloaded, ZERO scripts│
└─────────────────┴──────────────┴───────────────────────────────────────┘
```

#### 1. Gitleaks (Secrets) — 100% Local & Offline
- Runs entirely on local rule definitions bundled in `tools/rules/gitleaks.toml`.
- Bounded to `cwd: workspacePath` with zero outbound sockets.

#### 2. Semgrep (SAST) — Local Rule Sets Only
- Runs with flags `--config=<local_rule_dir>`, `--metrics=off`, `--disable-version-check`.
- Bundled with approved local rules for OWASP Top 10, security audit, and common injection patterns.
- Remote rule downloads and Semgrep Cloud Platform integrations are explicitly disabled.

#### 3. OSV-Scanner (SCA) — Manifest-Only Matching
- **Never installs dependencies**: Parses `package-lock.json`, `requirements.txt`, `composer.lock`, `pom.xml`, `go.mod`, etc.
- **Offline Cache**: Checks local advisory database cached in `data/advisories/osv/`.
- If the offline cache is outdated and network access is disabled, the scanner runs against the existing cache and reports `ADVISORY_CACHE_OFFLINE`.

#### 4. Trivy (SCA & Misconfigurations) — Offline File System Mode
- Runs in `trivy fs --offline-scan --format json` mode.
- Uses local vulnerability database cache in `data/advisories/trivy/`.
- Updates to the database are separated into an explicit maintenance task and never executed during user audit flows.

#### 5. npm audit (Node.js Lockfile SCA) — Strict Lockfile Only
- **Execution Command**: `npm audit --package-lock-only --json`
- **Safety Guarantee**: `--package-lock-only` forces npm to evaluate only the dependency tree recorded in `package-lock.json`. It will **never** fetch tarballs, install packages, or trigger lifecycle scripts (`preinstall`, `postinstall`).
- If an audit has `package.json` but **no** `package-lock.json`, `npm audit` is automatically skipped (`SKIPPED_NO_LOCKFILE`) to prevent generating or installing untrusted dependencies. OSV-Scanner will analyze the manifest instead.

---

## 5. Secrets Protection & Zero-Leakage Pipeline

Raw credentials, API keys, database passwords, and private tokens detected during scanning must **never** be exposed or stored in plain text.

### A. Immediate In-Memory Redaction Pipeline

```
  Raw Scanner Output (STDOUT)
              │
              ▼
  ┌─────────────────────────────────────────────────────────┐
  │         In-Memory Secret Sanitizer & Redactor           │
  │  1. Extract raw secret token                            │
  │  2. Compute one-way hash: SHA-256(secret_salt + token)  │
  │  3. Mask secret string: 'AKIA****************'          │
  │  4. Redact line evidence: 'key = "[REDACTED_SECRET]"'   │
  │  5. Immediately wipe raw token from memory buffer       │
  └───────────────────────────┬─────────────────────────────┘
                              ▼
    Sanitized Finding Object (Zero Plaintext Secrets)
     ├── SQLite Database (vulnerability_findings)
     ├── Backend Server Logs (console / winston)
     ├── REST API Responses (/api/audits/:id/findings)
     ├── Frontend UI (AuditDetail findings table)
     └── Error Messages & Audit Reports
```

### B. Redaction Rules & Information Minimization
1. **Masking Format**:
   - For structured keys (e.g. AWS `AKIA...`): Retains the first 4 characters and masks the remainder with asterisks: `AKIA****************`.
   - For generic tokens/passwords: Fully masked as `********` or `[REDACTED_SECRET]`.
2. **Context Line Redaction**:
   - In code snippets displayed as `evidence`, the secret literal is replaced with `[REDACTED_SECRET]`. Surrounding variable names and structural context (e.g. `const DB_PASS = "[REDACTED_SECRET]";`) are preserved so developers can locate the issue.
3. **Information Stored in Database**:
   - Finding Title (e.g. "Hardcoded AWS Access Key")
   - File Path (e.g. `config/database.js`)
   - Line Number (e.g. 14)
   - Redacted Evidence (e.g. `password: "[REDACTED_SECRET]"`)
   - Secret Fingerprint: Cryptographic hash `SHA-256(auditId + ":" + filePath + ":" + lineNumber + ":" + secretType)` used solely for deduplication.
   - **The raw secret is NEVER written to SQLite, logs, or API payloads.**

---

## 6. Finding Deduplication & Traceability Architecture

### A. Rejection of Loose Distance Heuristics
- **Explicit Rule**: Findings from different scanners **must NOT** be merged simply because they share a CWE and are located within two lines of code.
- Merging disparate findings based on loose line proximity obscures scanner-specific detection logic and creates false correlations.

### B. Stable Finding Fingerprint Algorithm

Every finding is assigned a deterministic, collision-resistant fingerprint based on exact semantic identity:

```typescript
function computeFindingFingerprint(finding: {
  category: 'sast' | 'secrets' | 'sca';
  scannerId: string;
  ruleId: string;
  filePath: string;
  lineNumber?: number;
  cveId?: string;
  packageName?: string;
}): string {
  if (finding.category === 'sca' && finding.cveId && finding.packageName) {
    // SCA findings: canonicalized by package + CVE on the same manifest file
    return sha256(`SCA:${finding.filePath.toLowerCase()}:${finding.packageName.toLowerCase()}:${finding.cveId.toUpperCase()}`);
  }

  if (finding.category === 'secrets') {
    // Secret findings: canonicalized by rule ID + exact file + exact line
    return sha256(`SECRET:${finding.filePath.toLowerCase()}:${finding.lineNumber}:${finding.ruleId}`);
  }

  // SAST findings: canonicalized by scanner + rule ID + exact file + exact line
  return sha256(`SAST:${finding.scannerId}:${finding.ruleId}:${finding.filePath.toLowerCase()}:${finding.lineNumber}`);
}
```

### C. Corroboration & Audit Traceability
When multiple scanners report on the same underlying vulnerability (e.g., both OSV-Scanner and Trivy detect `CVE-2023-45133` in `package-lock.json`):
1. **Primary Finding**: Created for the first scanner with the highest severity and most complete description.
2. **Secondary Corroboration**: Rather than deleting or overwriting the secondary report, the secondary finding ID and scanner name are recorded in `correlated_findings`:
   ```json
   {
     "id": "find-001",
     "scanner_id": "osv_scanner",
     "cve_id": "CVE-2023-45133",
     "title": "Prototype Pollution in @babel/traverse",
     "correlated_findings": [
       { "scanner_id": "trivy", "execution_id": "exec-002", "detected_at": "..." }
     ]
   }
   ```
3. Full audit trails are preserved in `scan_executions` and `vulnerability_findings`, ensuring developers can verify which scanner produced each piece of evidence.

---

## 7. Modular Scanner Adapter Architecture

```
apps/api/src/modules/scanners/
├── base-adapter.ts            # Abstract BaseScannerAdapter (Job Object, low-integrity, timeout)
├── isolation/
│   ├── job-object.ts          # Windows Job Object controller (RAM/CPU/kill-on-close)
│   ├── restricted-token.ts    # Low-integrity process token launcher
│   └── environment.ts         # Sanitized environment variable builder
├── registry.ts                # ScannerRegistry (probing, lookup, capability checks)
├── orchestrator.ts            # ScanOrchestrator (parallel execution, aggregation, error recovery)
├── normalizer.ts              # Unified finding converter & secret redactor
├── deduplicator.ts            # Deterministic fingerprint & correlation engine
└── adapters/
    ├── gitleaks-adapter.ts    # Secrets scanner (100% offline)
    ├── semgrep-adapter.ts     # SAST scanner (local rules only)
    ├── osv-adapter.ts         # OSV-Scanner (manifest SCA)
    ├── trivy-adapter.ts       # Trivy (SCA & Misconfig)
    └── npm-audit-adapter.ts   # npm audit (--package-lock-only)
```

### Adapter Interface (`@sentinelaudit/contracts`)

```typescript
export interface ScannerAdapter {
  readonly id: string;
  readonly name: string;
  readonly category: ScannerCategory; // 'sast' | 'secrets' | 'sca'
  readonly version: string;

  /** Probes host to check if binary is installed and operational */
  checkAvailability(): Promise<ScannerAvailability>;

  /** Verifies if scanner applies to the detected project inventory */
  isApplicable(inspection: ProjectInspection): boolean;

  /** Executes scan under restricted isolation */
  scan(context: ScannerExecutionContext): Promise<ScannerExecutionResult>;
}

export interface ScannerAvailability {
  available: boolean;
  version?: string;
  binaryPath?: string;
  networkRequired: boolean;
  offlineSupported: boolean;
  missingReason?: string;
  installationGuide?: string;
}

export interface ScannerExecutionContext {
  auditId: string;
  workspacePath: string;
  scratchPath: string;
  inspection: ProjectInspection;
  timeoutMs: number;
  networkAllowed: boolean;
}

export interface ScannerExecutionResult {
  scannerId: string;
  status: 'completed' | 'failed' | 'timed_out' | 'skipped';
  executionTimeMs: number;
  rawFindingsCount: number;
  findings: NormalizedFinding[];
  networkUsed: boolean;
  errorMessage?: string;
  rawOutput?: string;
}
```

---

## 8. Database Schema (Migration v3)

Add Migration `003_phase3_security_scans` in `apps/api/src/db/migrations.ts`:

```sql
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
  scanners_run TEXT NOT NULL DEFAULT '[]',       -- JSON array of scanner IDs
  scanners_failed TEXT NOT NULL DEFAULT '[]',    -- JSON array of failed scanner IDs
  scanners_skipped TEXT NOT NULL DEFAULT '[]',   -- JSON array of skipped scanner IDs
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
  cwe_ids TEXT NOT NULL DEFAULT '[]',            -- JSON array of CWE IDs
  evidence TEXT,                                 -- Strictly REDACTED code snippet (no plain secrets)
  recommendation TEXT NOT NULL,
  confidence TEXT NOT NULL DEFAULT 'medium',
  fingerprint TEXT NOT NULL,                     -- Deterministic SHA-256 fingerprint
  correlated_findings TEXT NOT NULL DEFAULT '[]',-- JSON array of secondary corroborated scanners
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_audit_id ON vulnerability_findings(audit_id);
CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_severity ON vulnerability_findings(severity);
CREATE INDEX IF NOT EXISTS idx_vulnerability_findings_fingerprint ON vulnerability_findings(fingerprint);
```

---

## 9. Proposed REST API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/audits/:id/scan` | Initiates static security scan for an audit (prevents concurrent duplicate scans) |
| `GET` | `/api/audits/:id/scan` | Retrieves scan status, scanner progress breakdown, and severity counts |
| `GET` | `/api/audits/:id/findings` | Retrieves paginated and filtered findings (`severity`, `category`, `scanner`, `cwe`, `search`) |
| `GET` | `/api/audits/:id/findings/:findingId` | Retrieves complete detail and correlated findings for a vulnerability |
| `GET` | `/api/scanners` | Returns list of configured scanner adapters, their host availability, and network requirements |

---

## 10. Frontend Presentation & UI Design

In `apps/web/src/pages/AuditDetail.tsx`:
1. **Security Scan Control Ribbon**:
   - Status `"Not Scanned"`: Shows prominent `"Run Security Scan"` action button.
   - Status `"scanning"`: Shows live progress indicator per scanner (`Gitleaks: Completed (2 secrets)`, `Semgrep: Scanning...`, `OSV-Scanner: Queued`).
2. **Scanner Readiness & Availability Card**:
   - Shows badge for each scanner: `Available (Offline)`, `Available (Network Required)`, or `Missing on Host`.
   - If missing, provides clean copy-paste local setup instructions without blocking available scanners.
3. **Severity Breakdown Summary**:
   - High-contrast cyberpunk count cards: `Critical` (Red), `High` (Orange), `Medium` (Yellow), `Low` (Cyan), `Info` (Blue).
4. **Vulnerability Findings List / Detail**:
   - Filterable by Severity, Scanner Type, and Search query.
   - Finding Card includes:
     - Title, Severity Badge, and Category Tag (SAST, Secrets, SCA)
     - File path and line number
     - CWE / CVE badges
     - Redacted code evidence box (with `[REDACTED_SECRET]` masking)
     - Actionable remediation advice
     - Corroborated scanner badges if corroborated by multiple tools
5. **Honest Security Stance**:
   - If 0 findings are detected, the UI explicitly displays:
     > *"No vulnerabilities detected by installed scanners [List of Scanners Run]. This confirms no known patterns were matched, but does not guarantee absolute security."*
   - Distinguishes between successful zero-finding scans and scanner execution errors.

---

## 11. Test Strategy for Phase 3

An automated Vitest test suite (`apps/api/src/scan.test.ts`) will verify:
1. **Isolation & Sandboxing Tests**:
   - Verifies scanner process is assigned to Windows Job Object with RAM and CPU limits.
   - Verifies scanner cannot write to files outside its designated scratch directory.
   - Verifies process tree is killed on timeout (simulated 2s timeout).
   - **Verifies system rejects execution if isolation cannot be established (No Silent Fallback)**.
2. **Zero Code Execution Tests**:
   - Uploads archive with malicious `package.json` containing `scripts.preinstall: "node -e 'process.exit(1)'"`.
   - Confirms `npm audit` with `--package-lock-only` **never runs preinstall script**.
3. **Secrets Redaction Tests**:
   - Tests Gitleaks parser with genuine AWS key `AKIAIOSFODNN7EXAMPLE`.
   - Confirms database, logs, and API output contain `AKIA****************` and `[REDACTED_SECRET]`.
   - Confirms raw secret is never present in any persisted record.
4. **Deterministic Deduplication Tests**:
   - Verifies exact rule/file/line fingerprints match.
   - Verifies findings with identical CWE on nearby lines are **not** mistakenly collapsed.
   - Verifies identical CVE across OSV-Scanner and Trivy correlates properly.
5. **Network Policy & Offline Tests**:
   - Verifies Gitleaks and Semgrep execute with network disabled.
   - Verifies clear status message when offline cache is used.
6. **Recovery Tests**:
   - Simulates server restart with active `scanning` audit; confirms migration safely marks it as `failed` (`INTERRUPTED_BY_RESTART`).

---

## 12. Implementation Phasing & Step-by-Step Order

```mermaid
flowchart TD
    Step1["Step 1: Contracts & DB Migration v3<br>(Shared types, audit_scans, vulnerability_findings)"] --> Step2["Step 2: Windows Isolation & Base Adapter<br>(Job Object, Low-Integrity runner, no-fallback rule)"]
    Step2 --> Step3["Step 3: Gitleaks & Secret Redaction<br>(100% offline secrets detection & in-memory redaction)"]
    Step3 --> Step4["Step 4: Lockfile SCA Adapters<br>(npm audit --package-lock-only, OSV-Scanner)"]
    Step4 --> Step5["Step 5: SAST & Misconfig Adapters<br>(Semgrep with local rules, Trivy)"]
    Step5 --> Step6["Step 6: Normalizer & Deduplication Correlator<br>(Deterministic fingerprints, corroboration)"]
    Step6 --> Step7["Step 7: Orchestrator & API Endpoints<br>(POST /api/audits/:id/scan, GET /findings)"]
    Step7 --> Step8["Step 8: Web UI Implementation<br>(Scan ribbon, findings cards, severity breakdown)"]
    Step8 --> Step9["Step 9: End-to-End Automated Verification<br>(Vitest suite, typecheck, build, regression tests)"]
```

---

## 13. Summary of Key Architectural Decisions

1. **Isolation Engine**: Windows Job Objects + Low-Integrity restricted process tokens enforce 512 MB RAM limit, 50% CPU limit, read-only workspace access, and guaranteed process-tree termination. **No silent fallback to unconstrained execution.**
2. **Network Policy**: Gitleaks and Semgrep operate 100% offline. OSV-Scanner and Trivy use local advisory caches. `npm audit` operates strictly with `--package-lock-only`. No project code or secrets are ever sent to external clouds.
3. **Secret Redaction**: Raw credentials are immediately masked in memory before SQLite persistence, logging, or API output. Only sanitized tokens (`AKIA****************`), `[REDACTED_SECRET]` evidence, and one-way hashes are retained.
4. **Deterministic Deduplication**: Loose line-distance merging is rejected. Fingerprints are deterministically derived from `rule_id`, canonical CVE, normalized file path, and exact line/node, with full cross-scanner corroboration preserved.

---

**Awaiting final user approval before beginning Phase 3 implementation.**
