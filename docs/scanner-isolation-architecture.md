# SentinelAudit — Scanner Isolation Architecture & Security Policy

**Document Version**: 2.0.0  
**Phase**: Phase 3 (Static Security Analysis)  
**Target Environment**: Windows 11 (64-bit)  
**Status**: Architecture Evaluation, Security Policy & Stage 2 Readiness

---

## 1. Executive Summary & Core Principle

SentinelAudit executes static security analysis tools (e.g. Gitleaks, Semgrep, Trivy, OSV-Scanner, npm audit) against uploaded source code archives.

**Fundamental Security Invariants**:
1. **Never Execute Uploaded Code**: SentinelAudit NEVER executes uploaded project code, package lifecycle scripts (`preinstall`, `postinstall`, `prepare`), build tools, or container startup scripts.
2. **Untrusted Input**: All uploaded source files, archives, and manifests are treated strictly as **untrusted, inert data** to be parsed by security tools.
3. **Truthful Isolation Disclosure**: The system explicitly reports its execution boundary as `windows_job_object_process_restricted` (process lifecycle and resource limits). It NEVER claims to provide filesystem virtualization or kernel network sandboxing.
4. **Zero Unrestricted Fallback**: If process isolation initialization or launcher integrity verification fails, execution halts immediately with `SCANNER_ISOLATION_UNAVAILABLE`.

---

## 2. Threat Model for Static Analysis

| Threat Vector | Mechanism / Attack Description | Implemented Mitigation |
|---|---|---|
| **Resource Exhaustion (DoS)** | Malicious archive containing regex bombs, deep AST recursion, or fork bombs causing OOM/CPU lockup. | Hard 512 MB RAM limit (`JOB_OBJECT_LIMIT_JOB_MEMORY`), 50% CPU hard cap, 4-process cap (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`), strict timeout with process tree kill. |
| **Orphan Process Leaks** | Scanner subprocesses lingering after parent crash or timeout. | `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` ensures the Windows kernel automatically terminates all processes in the job object when handles close. |
| **Desktop / Session Tampering** | Scanner attempting to read/write clipboard, window hooks, or desktop state. | `JobObjectBasicUIRestrictions` blocks clipboard read/write, global atoms, system parameters, display settings, and desktop switching. |
| **Secret Exfiltration / Egress** | Scanner telemetry, version checks, or external API communication. | Environment sanitized; proxy variables set to `http://127.0.0.1:0`; offline scanner flags enforced (`--no-git`, `--metrics=off`). |
| **Credential & Secret Leakage** | Scanner output or error messages logging raw detected credentials. | In-memory token redaction (`FindingNormalizer`), regex code evidence scrubbing, sanitized error messages, and removal of raw output persistence. |
| **Launcher Binary Tampering** | Rogue binary substituted for `win-job-launcher.exe`. | Cryptographic SHA-256 verification of both C# source code and compiled executable before execution. |

---

## 3. Comprehensive Isolation Architecture Comparison for Windows 11

| Evaluation Criterion | Approach A: Native Job Object (Phase 3 Implemented) | Approach B: Windows Sandbox / WSL2 MicroVM | Approach C: Dedicated Disposable Windows VM |
|---|---|---|---|
| **Security Boundary** | Process lifecycle, CPU/RAM/process caps, and Win32 UI restrictions enforced by Windows kernel. | Hardware-assisted hypervisor container or Linux kernel namespace boundary. | Full hardware-assisted hypervisor boundary (complete OS kernel isolation). |
| **Filesystem Isolation** | **Process-level only**. Working directory set to workspace and `TEMP` redirected to scratch. **Does NOT block reads** to other files accessible by the current user. | **Strong**. Mapped folder shared as read-only (`<ReadOnly>true</ReadOnly>`). Host filesystem outside share is inaccessible. | **Complete**. Host filesystem completely inaccessible; files exchanged solely via controlled host-guest RPC or temporary share. |
| **Network Isolation** | **Advisory only**. Proxies set to `127.0.0.1:0`. Raw TCP/UDP sockets are NOT blocked at kernel packet level. | **Complete**. `<Networking>Disable</Networking>` removes network adapters at the hypervisor level. | **Complete**. Disconnected virtual switch (Internal/Private) blocks all external egress. |
| **Resource Overhead** | **Negligible**. < 10 MB RAM overhead; zero boot time; sub-second process launch. | **Moderate**. ~1-2 GB RAM footprint; 15-30s session startup (WSB) or 2-4s (WSL2). | **Heavy**. 20-40 GB disk image; 4-8 GB RAM allocation; 30-60s cold boot time. |
| **Setup & Dependencies** | **Zero dependencies**. Works on all Windows 11 editions (Home, Pro, Enterprise) via native Win32 APIs. | **Requires Windows 11 Pro/Enterprise** + BIOS virtualization (VT-x/AMD-V) + Hyper-V. (WSB unavailable on Windows 11 Home). | **Complex**. Requires Hyper-V/VirtualBox, guest provisioning, snapshot management, and guest agent daemon. |
| **Headless CLI Compatibility** | **100% Native**. Standard stdio pipe redirection for stdout, stderr, and exit codes. | **Poor for WSB** (GUI desktop app; requires brittle RDP/logon automation). **Good for WSL2** (`wsl --exec`). | **Requires Guest RPC**. Stdio must be proxied over TCP socket or named pipe to host agent. |
| **Scanner Tooling Support** | Native Windows binaries for Gitleaks, Semgrep, Trivy, OSV-Scanner, npm audit. | High for Linux binaries in WSL2; WSB requires re-copying scanner binaries on every session. | Complete, but all scanner binaries must be pre-baked into guest base image. |
| **Suitability for Phase 3** | **Optimal for Static Scanning**. High efficiency, zero friction, robust resource caps for trusted static parsers. | High barrier for zero-dependency local dev; incompatible with Windows 11 Home users. | **Mandatory for Phase 4** (dynamic analysis / untrusted code execution). Overkill for static parsing. |

---

## 4. Launcher Integrity Verification Specification

To ensure SentinelAudit does not blindly execute an untrusted binary named `win-job-launcher.exe`:

### 4.1. Cryptographic Pinned Hashes
The C# source code and reference compiled binary must have their canonical SHA-256 hashes pinned in configuration:
- **Canonical Source File**: `apps/api/src/modules/scanners/isolation/win-job-launcher.cs`
- **Canonical Binary Target**: `tools/bin/win-job-launcher.exe`

### 4.2. Integrity Verification Workflow
1. **Pre-Execution Binary Validation**:
   - Before spawning `win-job-launcher.exe`, compute its SHA-256 hash.
   - If the hash matches the pinned trusted hash, execute.
   - If the hash does not match, treat the binary as tampered: purge the file and trigger recompilation from source.
2. **Pre-Compilation Source Code Validation**:
   - Before compiling `win-job-launcher.cs` via `csc.exe`, compute the SHA-256 of the source file.
   - If the source hash does not match the pinned canonical source hash, **ABORT IMMEDIATELY** with `SCANNER_ISOLATION_UNAVAILABLE`. Refuse to compile modified or untrusted C# source.
3. **Compiler Safety (`csc.exe`)**:
   - `csc.exe` is loaded strictly from the system-protected path: `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`.
   - On Windows, this directory is ACL-protected by `TrustedInstaller`. Standard users cannot modify or hijack `csc.exe`.
### 4.4. Launcher Update Approval & Hash Refreshing Procedure
To maintain strict supply-chain security, legitimate updates to `win-job-launcher` follow this mandatory governance process:
1. **Security Review**: Any changes to `win-job-launcher.cs` must undergo independent security code review before integration.
2. **Compute Canonical Source Hash**:
   ```powershell
   (Get-FileHash -Algorithm SHA256 apps/api/src/modules/scanners/isolation/win-job-launcher.cs).Hash.ToLower()
   ```
3. **Deterministic Reference Compilation**:
   ```powershell
   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /optimize+ /out:tools/bin/win-job-launcher.exe apps/api/src/modules/scanners/isolation/win-job-launcher.cs
   ```
4. **Compute Canonical Binary Hash**:
   ```powershell
   (Get-FileHash -Algorithm SHA256 tools/bin/win-job-launcher.exe).Hash.ToLower()
   ```
5. **Update Pinned Trusted Hashes**:
   Update `TRUSTED_HASHES.WIN_JOB_LAUNCHER_CS` and `TRUSTED_HASHES.WIN_JOB_LAUNCHER_EXE` in `apps/api/src/modules/scanners/isolation/trusted-hashes.ts`.
6. **Automated Verification**:
   Run full API test suite (`npm test --workspace=apps/api`) to verify that the binary launches cleanly under the updated hash.

---

## 5. Formal Phase 3 Security Policy

1. **Inert Data Processing**: Source code files are parsed as text, tokens, or AST structures. No interpreter (`node`, `python`, `php`) or runtime is ever invoked against the target source files.
2. **No Build or Dependency Installs**: Commands such as `npm install`, `npm build`, `pip install`, `mvn package`, or `docker build` are strictly prohibited.
3. **Mandatory Scope & Authorization**: Every audit requires an explicit `authorization_confirmed: true` flag recorded in SQLite.
4. **Secret Redaction Pipeline**:
   - All detected credentials (AWS keys, GitHub tokens, database passwords, private keys) are redacted in memory by `FindingNormalizer`.
   - Stored evidence in SQLite contains only masked tokens (`[REDACTED_SECRET]`).
   - Scanner error messages and exception traces are passed through `sanitizeErrorMessage` and truncated to 500 characters.
   - Raw stdout/stderr streams are never written to database tables or persistent logs.
5. **Accurate User Disclosure**: The user interface and API metadata must clearly state the isolation boundary: `windows_job_object_process_restricted (Resource limits & process lifetime enforced; filesystem & network unvirtualized)`.

---

## 6. Stage 2 Readiness & Recommendation for Gitleaks

### Recommendation: **APPROVE PROCEEDING WITH STAGE 2 UNDER NATIVE JOB OBJECT PROCESS ISOLATION**

### Technical Trade-Off Analysis:
1. **Nature of Gitleaks**:
   - Gitleaks is an official, statically compiled Go binary that performs regex-based pattern matching and Shannon entropy calculations on inert text files.
   - It runs strictly with `--no-git`, `--report-format json`, and `--source <workspace>`.
   - It does not compile code, execute scripts, or require network access.
2. **Risk vs Friction Assessment**:
   - **Risk of Host Compromise via Gitleaks**: Negligible. Gitleaks does not parse complex executable formats or execute build logic. The only realistic risks are resource exhaustion (handled by Job Object RAM/CPU/process caps) or process hang (handled by Job Object timeout tree kill).
   - **Cost of Requiring a VM for Stage 2**: Imposing a mandatory Hyper-V VM or Windows Sandbox requirement would block all Windows 11 Home users, introduce 20-30s latency per scan, and require external hypervisor setup—without providing practical security benefit for an inert regex scanner.
3. **Explicit Boundary Agreement**:
   - Stage 2 proceeds under native Job Object isolation.
   - SentinelAudit discloses this boundary truthfully in API/UI.
   - True hypervisor microVM isolation remains scoped for Phase 4 dynamic testing.
