# Phase 3 Stage 3 – Semgrep SAST Integration Implementation Plan (Final Sign‑Off Corrections)

## Purpose
Provide a read‑only, technically‑validated planning document for integrating Semgrep as a static application security testing (SAST) scanner into SentinelAudit. No source‑code changes, installations, builds, or scans are performed.

---

## Evidence Legend
| Tag | Meaning |
|-----|----------|
| **VERIFIED** | Confirmed by official documentation, source inspection, or release notes. |
| **TEST REQUIRED** | Needs runtime verification (e.g., flag behaviour, hash values) before production use. |
| **NOT IMPLEMENTED** | Feature not yet present in the codebase; will be added later. |
| **BLOCKER** | Prevents safe integration until resolved (e.g., licensing, missing fix). |

---

## 1. Semgrep Distribution Details
- **Pinned version**: `1.186.0` (published release, not a release candidate). **[VERIFIED]** (PyPI release page).
- **Exact wheel filename**: `semgrep-1.186.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-win_amd64.whl`. **[VERIFIED]** (upstream PyPI metadata only).
- **SHA‑256 checksum**: `6f776a581d2e6598d149b6f67e65accb8f9809218a9ab59515a2bd96d5029900` (hash of the *entire wheel*). **[VERIFIED]** (upstream PyPI metadata only).
- **Supported Python runtimes**: Python 3.10 through 3.14 on Windows x86‑64. The wheel provides a binary for each of those versions; support for newer versions is **not** claimed. **[VERIFIED]** (upstream PyPI/release documentation only).
- **Runtime dependencies**: The wheel bundles the `semgrep` package and its compiled dependencies. The full list can be extracted from the wheel’s `METADATA` file and must be verified on the target system. **[TEST REQUIRED]**.
- **Entry point**: The console script `semgrep` is invoked via `python -m semgrep`. Exact Windows semantics (handling of `-m`) need validation. **[TEST REQUIRED]**.
- **Windows executable‑lookup fix**: Introduced in Semgrep v1.185.0; the selected v1.186.0 wheel includes this fix. **[VERIFIED]** (upstream release documentation only), but **[TEST REQUIRED]** on Windows 11.
- **Local wheel verification status**: The exact wheel has **not** yet been downloaded and independently verified locally, the pinned SHA‑256 hash has **not** yet been checked against a locally obtained wheel, and exact‑wheel runtime behavior remains subject to testing. **[TEST REQUIRED]**.
- **Verification process**: The wheel will be downloaded over TLS, its SHA‑256 compared to the pinned value, and stored in a read‑only release‑artifact directory. The hash will be hard‑coded in `TRUSTED_HASHES.SEMGREP_WHEEL_SHA256` and verified before installation. **[NOT IMPLEMENTED]**.
- **Complete offline dependency closure (BLOCKER)**:
  - Extract all `Requires‑Dist` entries from the wheel's `METADATA`.
  - Evaluate any Python version or platform markers.
  - Recursively resolve all transitive dependencies.
  - Pin exact versions for every dependency.
  - Maintain a full local wheelhouse containing every required wheel.
  - Verify SHA‑256 for each dependency wheel.
  - Install using `pip install --no-index --find-links <wheelhouse>` (package‑index access disabled).
  - Verify the complete installed runtime (imports succeed, CLI flags behave as expected).
  This offline closure remains a **BLOCKER** until fully implemented.

---

## 2. Launcher \& Job Object Limits (Stage 1)
The native launcher (`win‑job‑launcher.cs`) and the TypeScript isolation runner (`isolation‑runner.ts`) define the Job Object configuration.

- **Source evidence**:
  - `apps/api/src/modules/scanners/isolation/win-job-launcher.cs` – lines 192‑194 define default limits and lines 243‑277 configure and apply them.
  - `apps/api/src/modules/scanners/isolation/isolation-runner.ts` – lines 197‑218 apply default limits and pass them to the launcher.
- **CPU cap**: **50 %** hard cap (`JOBOBJECT_CPU_RATE_CONTROL_INFORMATION.CpuRate = cpuPercent * 100`, default `cpuPercent = 50`). **[VERIFIED]**.
- **Job‑wide committed‑memory limit**: **512 MiB** (`JOBOBJECT_EXTENDED_LIMIT_INFORMATION.JobMemoryLimit`, default `memoryMb = 512`). **[VERIFIED]**.
- **Maximum active processes**: **4** (`JOBOBJECT_BASIC_LIMIT_INFORMATION.ActiveProcessLimit = 4`). **[VERIFIED]**.
- **Timeout watchdog**: Default **60 seconds** (`60,000` milliseconds; `timeoutMs = 60000`), configurable per‑scan. **[VERIFIED]**.
- **Terminology correction**: The CPU setting is a hard cap on CPU usage; the memory limit is a job‑wide committed‑memory limit, not a physical working‑set limit.
- **Restricted process‑launch sequence** (**NOT IMPLEMENTED**):
  1. A dedicated Windows service account `SentinelAuditScannerSvc` will be created with the minimum privileges required to read the trusted interpreter, wheel, and runtime files and to execute the scanner binary. The account will have **log on as a batch job** rights and no interactive logon rights.
  2. The scanner process will be created **in a suspended state** using `CreateProcessAsUser` (or `CreateProcessWithTokenW`) with the restricted token.
  3. Immediately after creation, the process will be **assigned to the Job Object** that enforces the CPU, memory, process‑count, and timeout limits.
  4. If Job Object assignment fails, the suspended process will be terminated before it can run.
  5. Only after successful Job Object assignment will the process be **resumed**.
  6. At runtime, the launched process will verify that its effective token matches the intended restricted token; any mismatch will cause the process to abort.
  7. Child processes inherit the same Job Object and token restrictions.
  8. No claim is made that the API functions `CreateProcessAsUser` or `CreateProcessWithTokenW` alone provide a full sandbox; the combination of restricted token, suspended launch, Job Object assignment, and verification is required.
- **Restricted token details (NOT IMPLEMENTED)**:
  - **Service account privileges**: Log on as batch job, read/execute rights on the trusted Python interpreter and Semgrep wheel, no interactive logon, no admin rights.
  - **Token privileges & groups**: Minimal token with `S-1-5-32-545` (BUILTIN\Users) group, **not** `S-1-5-32-544`. Group `S-1-5-32-544` is BUILTIN\Administrators. Low integrity level is applied, but group membership and Low integrity **alone do not constitute** a complete restricted token.
  - **Design review**: Exact restricted‑group composition, privilege removal, token construction method, and independent verification of the effective token require a separate Windows security design review before implementation.
  - **Filesystem permissions**: Read/execute on trusted runtime directories, no write access anywhere else.
  - **Registry permissions**: Read‑only access to required HKLM/HKCU keys; no write.
  - **Network policy**: Outbound network blocked by firewall rule enforced externally; token does not grant network capability.
  - **Verification**: The trusted launcher (or supervising service) must query the process token after creation and confirm it matches the expected restricted token **before** resuming the process.
- **Semgrep feasibility**: The same Job Object limits will be applied to the Semgrep process. A feasibility test (CPU, memory, process‑count, timeout) is required. **[TEST REQUIRED]**.

---

## 3. Python Execution Hardening (Isolated Mode)
The scanner will be launched using a dedicated, trusted Python interpreter in isolated mode.

- **Command template** (baseline; omits `-S` pending exact‑interpreter and Semgrep runtime testing — `-S` is neither implemented nor runtime‑verified):
  ```
  C:\\Path\\To\\trusted\\python.exe -I -m semgrep scan --config <trusted‑rules‑dir> <temp‑scan‑dir>
  ```
- **Trusted interpreter**: Fixed absolute path (e.g., `C:\Program Files\SentinelAudit\python.exe`). The interpreter binary’s SHA‑256 will be pinned in `TRUSTED_HASHES.PYTHON_EXE_SHA256` and verified before use. **[NOT IMPLEMENTED]**.
- **Interpreter verification**: Same hash‑pinning approach as the wheel (see Section 1). **[NOT IMPLEMENTED]**.
- **Package installation**: The Semgrep wheel will be installed into the interpreter’s site‑packages directory *offline* from a trusted wheelhouse. No network download occurs during an audit. **[NOT IMPLEMENTED]**.
- **Isolation mode `-I`**: Guarantees that user site‑packages are ignored and that `PYTHONPATH` and other `PYTHON*` environment variables are ignored. **It does NOT guarantee that all trusted startup modules (e.g., `sitecustomize.py`, `usercustomize.py`) are disabled**, because those modules are part of the standard library and may still be imported unless the interpreter is started with `-S`.
- **`-S` proposal**: Starting the interpreter with `-S` suppresses automatic import of the `site` module, which in turn prevents `sitecustomize.py` and `usercustomize.py` from being imported. This control is **TEST REQUIRED** and must be verified against the exact Semgrep runtime to ensure required standard‑library modules remain available. No claim is made that it is safe until such testing is performed.
- **Runtime test requirement**: A test must demonstrate that any `sitecustomize.py` or `usercustomize.py` supplied in the uploaded project cannot execute during scanner startup, even when the scan‑copy directory is excluded from `sys.path`.
- **Environment sanitisation**: All `PYTHONPATH`, `PYTHONHOME`, `PYTHONUSERBASE`, and related variables will be cleared before launch. **[NOT IMPLEMENTED]**.
- **Working directory**: A temporary clean directory containing only the controlled scan copy (Section 4) will be set as CWD. **[NOT IMPLEMENTED]**.
- **Import‑path protection (proposed)**: The uploaded project directory is **not** added to `sys.path`; only the interpreter’s standard library and its site‑packages are on the import path. This alone does **not** prove that uploaded startup modules cannot run; the `-S` test is required. **[TEST REQUIRED]**.
- **Dependency isolation (proposed)**: Restricting Python module import paths does not make other filesystem directories unreachable. Other directories may still be accessed via normal OS‑level file‑system access. **[NOT IMPLEMENTED]**.
- **Distinguishing import mechanisms**: Python import paths are controlled by `sys.path`; Windows executable lookup (e.g., searching `PATH`) and DLL loading follow separate OS mechanisms and are not constrained by the Python `-I` flag. **[TEST REQUIRED]**.

All items above are proposals pending runtime validation.

---

## 4. Controlled Scan‑Copy Policy
To ensure no uploader‑controlled Semgrep configuration influences the scan while preserving all source files for analysis:
1. Create a temporary working directory `<temp‑scan‑dir>`.
2. Recursively copy the extracted project **excluding**:
   - Files named `.semgrep.yml`, `.semgrep.yaml`, `.semgrepignore`, or any future `.semgrep*` at any depth.
   - The entire `.git` directory.
   - **Symbolic links, junctions, mount points, and any Windows reparse points** – these are **rejected** outright.
   - Paths that resolve **outside** `<temp‑scan‑dir>` (prevent path traversal).
3. Preserve `sitecustomize.py` and `usercustomize.py` in the copy for static analysis. Their inability to execute during scanner startup must be demonstrated through runtime tests using the exact selected Python interpreter and Semgrep runtime. Excluding the scan-copy directory from sys.path alone does not guarantee execution prevention; **[TEST REQUIRED]**.
4. Record in scan metadata **every excluded file** together with the reason for exclusion (e.g., "symbolic link", "reparse point", "outside allowed root").
5. The original extracted project remains unchanged.
6. **Required control (NOT IMPLEMENTED):** The scanner must receive read-only access to the copied source directory. This must be enforced through appropriate Windows permissions and verified at runtime. Merely documenting read-only access does not enforce it.
7. **Protected copying procedure (NOT IMPLEMENTED)**:
   - Validate that the source‑root lies within the allowed upload area.
   - Validate that the destination‑root lies within a dedicated staging area.
   - Reject reparse points without following them.
   - Perform path‑substitution checks to ensure no malicious path tricks.
   - Open each source file through a handle-based procedure that validates the opened file object and prevents unauthorized replacement or modification during copying. Explicitly define and test Windows file-sharing modes, reparse-point handling, and protection against directory substitution. Do not assume that opening a file with an exclusive handle alone prevents every path-substitution or TOCTOU attack. **[NOT IMPLEMENTED] [TEST REQUIRED]**
   - Copy files using safe APIs that do **not** automatically preserve source ACLs as a security guarantee; destination ACLs must be explicitly set by SentinelAudit.
   - Apply restrictive ACLs on both staging and final destination directories (read‑only for the scanner, writeable only by the API service).
   - After copying, perform a final integrity check (hash comparison) before exposing the scan copy to Semgrep.
8. **TOCTOU mitigation (NOT IMPLEMENTED):** Enumeration and copying are separate operations. The protected copying procedure described above is intended to mitigate race conditions, but its effectiveness must be established through implementation and security testing. No TOCTOU protection is currently claimed.
---

## 5. CLI Command Specification (Final)
The exact command the isolation runner will invoke (subject to the hardening steps) is:
```bash
C:\\Path\\To\\trusted\\python.exe -I -m semgrep scan \
  --config "<trusted‑rules‑dir>" \
  --json \
  --quiet \
  --strict \
  --metrics=off \
  --disable-version-check \
  --no-git-ignore \
  "<temp‑scan‑dir>"
```
- `--json`: Emit a single JSON document with a `results` array. **[VERIFIED]** (upstream documentation only); **[TEST REQUIRED]** on exact selected Windows wheel.
- `--quiet`: Suppress non‑essential stdout; JSON remains. **[VERIFIED]** (upstream documentation only); **[TEST REQUIRED]** on exact selected Windows wheel.
- `--strict`: Treat configuration errors as failures. **[VERIFIED]** (upstream documentation only); **[TEST REQUIRED]** on exact selected Windows wheel.
- `--metrics=off`: Disable telemetry. **[VERIFIED]** (upstream documentation only); **[TEST REQUIRED]** on exact selected Windows wheel.
- `--disable-version-check`: Skip the remote version‑check request. **[VERIFIED]** (upstream documentation only); **[TEST REQUIRED]** on exact selected Windows wheel.
- `--no-git-ignore`: Prevent `.gitignore` from influencing file selection. **[TEST REQUIRED]**.
- No `--no-config` or `--exclude` for ignore‑file neutralisation; configuration is supplied only via `--config`.
- No automatic fixing (`--autofix`).
- No CLI flags have been runtime‑tested against the exact selected Windows wheel yet. All CLI flags remain **TEST REQUIRED** until individually verified on that exact wheel and target Windows environment. Upstream documentation or source‑code inspection does not count as exact‑wheel runtime verification.

---

## 6. Output Schema \& Severity Mapping
Semgrep's native severity levels are expected values requiring runtime verification against the exact selected Windows wheel:
`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `ERROR`, `WARNING`.
**[TEST REQUIRED]** The exact set of severity values emitted by the selected wheel has not yet been established through runtime testing. Do not assume that every listed severity is emitted.
The JSON schema includes top‑level keys: `results`, `errors`, `paths` (required), `paths.scanned` (required), `paths.skipped` (optional), and `skipped_rules` (optional).
**[TEST REQUIRED]** These fields are an expected upstream/documentation-based schema. Their presence, required/optional status, and actual behavior must be verified against the exact selected Windows wheel using controlled runtime tests. Do not treat this schema as runtime-verified.

**Mapping to SentinelAudit severity (for findings only)**:
| Semgrep | SentinelAudit |
|---------|---------------|
| **CRITICAL** | **CRITICAL** |
| **HIGH**     | **HIGH** |
| **MEDIUM**   | **MEDIUM** |
| **LOW**      | **LOW** |
| **INFO**     | **INFO** |
| **ERROR**    | **HIGH** |
| **WARNING**  | **MEDIUM** |

- **Finding severity** is used for vulnerability classification.
- **Scanner‑error severity** (e.g., JSON parse errors, timeout, internal failures) is reported separately and never mapped to a vulnerability finding.
- **Unknown future severity values**: **preserve verbatim** and flag for review. All such cases are **TEST REQUIRED** to verify handling.
- **Upstream‑documented severity values** are listed above; the exact values observed in the selected Windows wheel have not been independently verified at runtime. No claim of exact‑wheel verification is made until tests are performed.
- Malformed, truncated, or missing JSON will be treated as a scanner failure (`SCANNER_RUN_FAILURE`). **[NOT IMPLEMENTED]**.

---

## 7. File‑Size and Binary Handling
- **Default `--max-target-bytes`**: `1,000,000` bytes (≈ 1 MiB). **[VERIFIED]** (upstream documentation only); **[TEST REQUIRED]** on the exact selected Windows wheel.
- **Binary exclusion**: Semgrep excludes files whose initial bytes match known binary magic numbers (e.g., PE, ELF, PDF) rather than relying solely on MIME‑type detection. **[VERIFIED]** (upstream documentation only); **[TEST REQUIRED]** on the exact selected Windows wheel.
- Upstream‑documented behavior is not equivalent to verification against the selected Windows wheel. Files exceeding the size limit or identified as binaries are expected to be recorded in `paths.skipped` (runtime verification required on the selected wheel). Until verified, the plan proposes recording such files in scan metadata as `skipped‑size` or `skipped‑binary`. **[TEST REQUIRED]**.

---

## 8. Fingerprint Design
Primary fingerprint = SHA‑256 of the string:
```
semgrep|<rule_id>|<normalized_relative_path>|<finding_location_signature>
```
- `semgrep` = fixed scanner ID.
- `<rule_id>` = rule identifier from Semgrep output.
- `<normalized_relative_path>` = lower‑cased path relative to the scan root.
- `<finding_location_signature>` = **location‑based** identifier (e.g., `start_line:start_col:end_line:end_col`). This is **potentially unstable** after line insertions.
- **AST‑hash generation** is a **future enhancement** and currently not required for the initial implementation.
- Line/column numbers are stored separately for UI display but are **not** part of the primary fingerprint.
- **Compatibility with existing normalizer**: The proposed Semgrep fingerprint format above must be reconciled with `apps/api/src/modules/scanners/normalizer.ts`, where `FindingNormalizer.computeFingerprint` currently uses the `SAST:` prefix and colon‑separated components. The final Semgrep fingerprint design must be decided and tested before implementation to avoid inconsistent deduplication. **[TEST REQUIRED]**.

---

## 9. Secret Handling \& Sanitisation
- `stdout`/`stderr` from Semgrep will remain in memory only and never be written to disk. **[NOT IMPLEMENTED]**.
- **Existing shared sanitization infrastructure**:
  - `FindingNormalizer.sanitizeErrorMessage` (`apps/api/src/modules/scanners/normalizer.ts`, lines 87–125) exists as shared infrastructure for scrubbing error messages and `stderr` (AWS keys, GitHub tokens, private keys, embedded URL credentials, key‑value credential assignments, `Bearer`/`Basic` header tokens, and 32–64‑character hex strings; truncates at 500 characters by default). It does **not** establish guaranteed standalone JWT redaction.
  - `FindingNormalizer.sanitizeEvidence` (`apps/api/src/modules/scanners/normalizer.ts`, lines 58–75) exists as shared infrastructure for redacting detected secret tokens and generic credential assignments in finding evidence.
  - Gitleaks already uses this shared infrastructure (`apps/api/src/modules/scanners/adapters/gitleaks-adapter.ts`, lines 304, 368, and 474).
- **Semgrep adapter & finding sanitization**: No Semgrep adapter (`semgrep-adapter.ts`) currently exists, and `FindingNormalizer.sanitizeErrorMessage` has **not** been wired to Semgrep finding `extra.message` or other free‑text fields. All Semgrep‑specific finding/message sanitization and any additional secret‑pattern redaction (including JWT handling) are **NOT IMPLEMENTED** and **[TEST REQUIRED]**.
- **Whitelisted fields**: The full `extra` object will **not** be stored; only whitelisted fields (`severity`, `message`, `metadata` without secrets) are proposed for persistence. **[NOT IMPLEMENTED]**.
- No source snippets, matched lines, metavariable values, or automatic fix suggestions will be stored. **[NOT IMPLEMENTED]**.
- **Output size limits**:
  - *Existing isolation runner behavior*: `apps/api/src/modules/scanners/isolation/isolation-runner.ts` (lines 223 and 231–241) currently enforces a `10 MiB` (`10 * 1024 * 1024` bytes) `stdout`/`stderr` cap and **truncates** output rather than failing closed.
  - *Proposed Semgrep requirement*: A strict maximum size for captured `stdout`/`stderr` (e.g., `2 MiB`) where exceeding the limit causes the scan to fail rather than truncate. **[NOT IMPLEMENTED]** / **[TEST REQUIRED]**.

---

## 10. Database \& API Integration Evidence
- **Findings table definition**: `apps/api/src/db/migrations.ts` (lines 121–142) defines the `vulnerability_findings` table with columns: `id`, `audit_id`, `scan_id`, `scanner_id`, `rule_id`, `category`, `severity`, `title`, `description`, `file_path`, `line_number`, `end_line_number`, `cve_id`, `cwe_ids`, `evidence`, `recommendation`, `confidence`, `fingerprint`, `correlated_findings`, `created_at`. **[VERIFIED]**.
- **Scanner identification**: The `scanner_id` column stores the scanner identifier string (planned value `"semgrep"` for Semgrep findings). **[NOT IMPLEMENTED]** for Semgrep.
- **Persistence & service layer**: Existing scan service functions `getAuditFindings` and `getScanFindings` exist in `apps/api/src/services/scan.ts` (lines 20–26). No Semgrep adapter or Semgrep‑specific persistence code exists yet; a future Semgrep integration is **NOT IMPLEMENTED**.
- **HTTP findings endpoint**: No `GET /api/audits/:id/findings` route is mounted in `apps/api/src/app.ts` or `apps/api/src/routes/audit.ts`. The HTTP findings endpoint is **NOT IMPLEMENTED**.

---

## 11. Licensing
- **Published Semgrep engine licensing**: The upstream Semgrep engine source is published under LGPL-2.1-or-later according to official repository and project documentation. **[VERIFIED]** (published documentation only).
- **Selected Windows wheel license and notices (unverified)**: The exact license text, bundled third-party dependency licenses, and required notices contained within the selected Windows wheel artifact have not been inspected and remain unverified. Published engine licensing does not automatically verify the exact bundled wheel's compliance or notice contents. **[TEST REQUIRED]** / **[BLOCKER]**.
- **Semgrep Rules License (SRL)**: A separate proprietary/source-available license governing the official community rule set; redistribution, commercial bundling, and SaaS offerings are prohibited without explicit permission. **[VERIFIED]**.
- **Compliance review**: Distribution of the Semgrep wheel with SentinelAudit must satisfy LGPL-2.1 requirements (including source distribution or written offer). A formal legal compliance review is required before redistribution. **[BLOCKER]** until completed.
- **Community rules**: **Will not be bundled** until written permission or a licensing arrangement is obtained.
- **SentinelAudit rules**: Independently authored YAML files with clear provenance (e.g., MIT or Apache-2.0). **[NOT IMPLEMENTED]**.

---

## 12. Stage 2 Dependency
Stage 2 Gitleaks implementation is **ACCEPTED WITH LIMITATIONS**. Its two unresolved release requirements are:
1. **OS-level network isolation** – a guaranteed host-level block ensuring no outbound traffic during offline scanning.
2. **Exact license and notice verification** – the exact license governing the bundled Gitleaks binary and all applicable third-party notices remain pending independent verification. The MIT license is not confirmed until the binary and its applicable notices have been directly inspected.
These requirements remain unresolved. Semgrep implementation remains **BLOCKED** until all applicable release blockers and prerequisite security requirements are resolved.

---

## 13. Test Matrix (Planned)
| Category | Description | Status |
|----------|-------------|--------|
| Configuration attacks | Verify that uploader‑provided `.semgrep.yml`, `.semgrep.yaml`, `.semgrepignore` are omitted by the controlled copy. | **NOT IMPLEMENTED** |
| `.gitignore` handling | Ensure `--no-git-ignore` prevents `.gitignore` from affecting file selection. | **TEST REQUIRED** |
| Executable‑lookup protection | Place malicious executables (`semgrep.exe`, `git.exe`, etc.) in the uploaded project; confirm they are never executed. | **TEST REQUIRED** |
| PATH sanitisation | Launch with a minimal PATH containing only system directories (`C:\Windows\System32`, `C:\Windows`); verify no uploaded paths are reachable. | **TEST REQUIRED** |
| Wheel & ruleset hash mismatch | Corrupt wheel or ruleset; confirm distinct error codes (`SCANNER_BINARY_INTEGRITY_FAILURE`, `SCANNER_RULESET_INTEGRITY_FAILURE`). | **TEST REQUIRED** |
| JSON robustness | Feed malformed, truncated, or empty JSON; verify `SCANNER_RUN_FAILURE`. | **TEST REQUIRED** |
| Zero‑finding vs. failure | Distinguish a successful scan with zero results from a scanner error. | **TEST REQUIRED** |
| Secret redaction | Insert secret‑like strings; ensure they are redacted in persisted findings and logs. | **TEST REQUIRED** |
| Oversized / binary files | Include files >1 MiB or binary files; verify they appear in `paths.skipped`. | **TEST REQUIRED** |
| Job Object limits | Run Semgrep under the Stage 1 limits (CPU 50 %, 512 MiB memory, max 4 processes, timeout) and confirm enforcement. | **TEST REQUIRED** |
| Network egress | Confirm `--metrics=off` disables telemetry and that no other outbound connections occur (requires external monitoring). | **TEST REQUIRED** |
| Stage 1 regression | Existing launcher tests must continue to pass. | **NOT IMPLEMENTED** |
| Stage 2 regression | Gitleaks tests executed only after Stage 2 verification. | **BLOCKER** |

---

## 14. ACL Permission Matrix (**NOT IMPLEMENTED**)
- **Trusted runtime**: API cannot modify; scanner has read/execute only.
- **Trusted rules**: Read‑only for both API and scanner.
- **Original uploads**: Scanner has no access; API reads raw upload only.
- **Controlled scan copy**: API creates and manages; scanner has read‑only access.
- **Scanner temporary/cache directories**: API controls creation and cleanup; scanner has read/write access.
- **Database**: API read/write; scanner has no access.
- **Manifest / public key**: Neither API nor scanner may modify; integrity is verified by a separate trusted process.
All of the above architecture is **NOT IMPLEMENTED** and requires a dedicated design and implementation effort.

---

## 15. Security Boundaries (Preserved)
- Job Objects enforce **process‑lifetime** and **resource** limits (CPU 50 %, 512 MiB job‑wide memory, max 4 processes, configurable timeout). They **do not** provide filesystem isolation or network blocking. **[VERIFIED]**.
- No uploaded source code is executed, compiled, or sent to external services.
- Disabling telemetry (`--metrics=off`) does **not** constitute network isolation; any required egress blocking must be enforced externally (e.g., firewall rules). **[VERIFIED]**.

---

## 16. Release Blockers
The following items must be resolved before proceeding to a production integration of Semgrep:
1. **Restricted scanner identity and access controls** – separate Windows service account with minimal privileges, enforced ACLs, and runtime verification of the process token.
2. **Complete offline dependency closure** – full enumeration of transitive dependencies, locally cached wheels, SHA‑256 verification, and guarantee of offline installation.
3. **Runtime integrity verification** – signed manifest, public‑key verification, TOCTOU protection, and fail‑closed handling.
4. **Safe controlled scan‑copy implementation** – rejection of symlinks/reparse points, path‑traversal protection, read‑only access for the scanner, and exhaustive exclusion logging.
5. **Exact CLI and JSON runtime verification** – ensure all proposed flags behave as documented on the selected wheel, and that output handling (success, findings, errors, malformed JSON, timeouts, partial results) conforms to the exact‑wheel runtime.
6. **Licensing compliance** – LGPL‑2.1‑or‑later compliance review for the Semgrep wheel, explicit verification of the wheel’s license and notices, and a documented assessment before redistribution.
7. **OS‑level network isolation** where offline execution is required – firewall or other host‑level policies that guarantee no outbound traffic.

---

## 17. Final Implementation‑Readiness Decision
- **Documented/static facts**: version, exact wheel filename, checksum, Python version range, wheel fix, actual Stage 1 Job Object limits, licensing statements. (These are documented; runtime verification has not been performed for Semgrep JSON schema, native severity levels, or wheel licensing.)
- **Runtime tests still required**: wheel installation, isolated‑mode execution, all CLI flags (`--no-git-ignore`, `--strict`, etc.), environment sanitisation, hash verification, fingerprint stability, secret redaction, resource‑limit enforcement, network‑egress checks.
- **Licensing blockers**: LGPL compliance review, inspection of the exact bundled wheel's license and notices, and SRL restrictions on community rules. **[BLOCKER]**
- **Security blockers**: Stage 2 Gitleaks verification – OS‑level network isolation and exact license/notice verification remain unresolved; full integrity‑verification implementation; protected scan‑copy implementation; PATH/executable‑lookup protection tests.
- **Dependencies**: Stage 2 Gitleaks has already been **ACCEPTED WITH LIMITATIONS**. Its two unresolved release requirements are OS‑level network isolation and exact license/notice verification. Semgrep implementation remains **BLOCKED** until all applicable release blockers and prerequisite security requirements are resolved.
- **Authorization status**: Semgrep implementation remains **NOT AUTHORIZED**.

**Conclusion**: The plan now reflects accurate technical details, removes unsupported assumptions, and clearly identifies all **BLOCKER**, **TEST REQUIRED**, and **NOT IMPLEMENTED** items. No source code, installations, or runtime actions have been performed.

---

*Prepared by Antigravity agent (Google DeepMind) – technical analysis*