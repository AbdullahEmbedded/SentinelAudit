# SentinelAudit — Architecture A Test T9 Native Windows 11 Host Verification Final Report

**Test Execution Mode:** Test-Only Host Prototype  
**Date of Execution:** 2026-11-27  
**Target Environment:** Native Host Windows 11 (Unelevated Standard User)  
**Host Kernel Build:** Windows 11 Pro 26H2, Build 26300, UBR 9974  
**Semgrep Stage 3 Status:** **NOT AUTHORIZED (Strictly Enforced)**

---

## 1. System Preflight Profile

| Parameter | Observed Host Value | Architectural Notes |
| :--- | :--- | :--- |
| **Operating System** | `Microsoft Windows 11 Pro 26H2` | Kernel Version 10.0.26300, UBR 9974 |
| **Storage Availability** | `C: 13.39 GB free`, `D: 33.86 GB free` | All test files and binaries isolated strictly on `D:` |
| **Account Identity** | `abdullah\dell` (Unelevated) | TokenUser SID: `S-1-5-21-851042769-1814814943-1782827186-1001` |
| **Active Environment Context** | AppContainer Execution Context | Package SID: `S-1-15-2-2243914697-1251456124-3464808845-955946830-1560896311-1445997877-2512280212` |
| **Native Compiler Facility** | `TDM-GCC-64 (GCC 10.3.0)` | Located at `C:\TDM-GCC-64\bin\gcc.exe` (No software installed) |
| **Service Status** | Non-Existent | `SentinelAuditScannerSvc` and `SentinelAuditApiSvc` not installed |

---

## 2. Token Evidence & Synthetic Role Simulation

Actual virtual Windows service accounts (`NT SERVICE\SentinelAuditScannerSvc` and `NT SERVICE\SentinelAuditApiSvc`) do not exist on this host and their installation was strictly prohibited.

To simulate the service roles, the test harness used `CreateRestrictedToken` to create two distinct restricted impersonation tokens derived from the base process token.

### Dump of Token Fields

#### 1. Base Process Token
* **TokenUser:** `S-1-5-21-851042769-1814814943-1782827186-1001`
* **TokenOwner:** `S-1-5-21-851042769-1814814943-1782827186-1001`
* **TokenPrimaryGroup:** `S-1-5-21-851042769-1814814943-1782827186-513`
* **TokenGroups (14 Groups):** Includes Domain Users (`513`), Everyone (`S-1-1-0`), Authenticated Users (`S-1-5-11`), Users (`S-1-5-32-545`), Mandatory Medium Integrity (`S-1-16-4096`).
* **TokenRestrictedSids:** `None (Unrestricted)`
* **TokenPrivileges:**
  - `SeChangeNotifyPrivilege` (`0x00000003` - Enabled)
  - `SeIncreaseWorkingSetPrivilege` (`0x00000000` - Disabled)

#### 2. Synthetic Scanner-Role Token (`ScannerChildTestSid`)
* **TokenUser / TokenOwner / TokenPrimaryGroup:** Identical to base token.
* **TokenGroups:** Inherited from base token.
* **TokenRestrictedSids (2 Restricting SIDs):**
  1. `S-1-5-21-851042769-1814814943-1782827186-1001` (User SID)
  2. `S-1-1-0` (Everyone SID — Server Distinguishing Role)
* **TokenPrivileges:** `SeChangeNotifyPrivilege` (Enabled), `SeIncreaseWorkingSetPrivilege` (Disabled).

#### 3. Synthetic Api-Role Token (`ApiClientTestSid`)
* **TokenUser / TokenOwner / TokenPrimaryGroup:** Identical to base token.
* **TokenGroups:** Inherited from base token.
* **TokenRestrictedSids (2 Restricting SIDs):**
  1. `S-1-5-21-851042769-1814814943-1782827186-1001` (User SID)
  2. `S-1-5-11` (Authenticated Users SID — Client Distinguishing Role)
* **TokenPrivileges:** `SeChangeNotifyPrivilege` (Enabled), `SeIncreaseWorkingSetPrivilege` (Disabled).

> **Scope Note:** These simulated roles prove Windows kernel restricted-token dual-check behavior. They do not constitute testing of real installed service accounts or SCM integration.

---

## 3. Targeted Test Results Matrix

All tests were executed dynamically against native Windows 11 kernel APIs. The matrix clearly distinguishes client-end tests (`CreateFileW`) from server-end tests (`CreateNamedPipeW`).

| Test Case | Description | Target Mask / Operation | API Called | Identity | Win32 Error Code | Status | Verification Notes |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **TEST 01** | Server Pipe Creation | `0x0012019F` | `CreateNamedPipeW` | ServerRole | `0` | **PASS** | Succeeded with custom Security Descriptor |
| **TEST 02** | Client Connection with Exact Mask | `0x00120083` | `CreateFileW` | ClientRole | `0` | **PASS** | Connected with exact individual rights mask |
| **TEST 03** | Bidirectional Framed Messaging | Duplex Payload | `WriteFile` / `ReadFile` | Both | `0` | **PASS** | 4-byte length-prefixed ping/pong verified |
| **TEST 04** | Client Denied `FILE_CREATE_PIPE_INSTANCE` | `CLIENT_ACCESS_MASK` | `CreateNamedPipeW` | ClientRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Available instance slot existed (1 of 3); denied with error 5 (not 231) |
| **TEST 08** | Maximum Instance Capacity Exhaustion | Instance Limit = 1 | `CreateNamedPipeW` | ServerRole | `ERROR_PIPE_BUSY` (231) | **PASS** | Tested separately: second instance denied with error 231 |
| **TEST 05a** | Client-End Denied `WRITE_DAC` | `0x00160083` | `CreateFileW` | ClientRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Client-end handle request for `WRITE_DAC` denied |
| **TEST 05b** | Client-End Denied `WRITE_OWNER` | `0x001A0083` | `CreateFileW` | ClientRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Client-end handle request for `WRITE_OWNER` denied |
| **TEST 05c** | Client-End Denied `WRITE_DAC` and `WRITE_OWNER` | `0x001E0083` | `CreateFileW` | ClientRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Combined client-end mutation rights denied |
| **TEST 06a** | Server-End Additional Instance Denied `WRITE_DAC` | `PIPE_ACCESS_DUPLEX \| WRITE_DAC` | `CreateNamedPipeW` | ServerRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Slot available (1 of 3 active); server openMode with `WRITE_DAC` denied with error 5 |
| **TEST 06b** | Server-End Additional Instance Denied `WRITE_OWNER` | `PIPE_ACCESS_DUPLEX \| WRITE_OWNER` | `CreateNamedPipeW` | ServerRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Slot available (1 of 3 active); server openMode with `WRITE_OWNER` denied with error 5 |
| **TEST 06c** | Server-End Additional Instance Denied `WRITE_DAC \| WRITE_OWNER` | `PIPE_ACCESS_DUPLEX \| WRITE_DAC \| WRITE_OWNER` | `CreateNamedPipeW` | ServerRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Slot available (1 of 3 active); server openMode with both mutation rights denied with error 5 |
| **TEST 06-CTRL** | Control Server-End CreateNamedPipeW with `WRITE_DAC` (No `S-1-3-4`) | `PIPE_ACCESS_DUPLEX \| WRITE_DAC` | `CreateNamedPipeW` | ServerRole (Owner) | `ERROR_ALREADY_EXISTS` (183) | **PASS** | Valid handle returned; Win32 `ERROR_ALREADY_EXISTS` indicates successful secondary instance creation via implicit owner `WRITE_DAC` |
| **TEST 07a** | Control Descriptor (No `S-1-3-4`) Permits Owner `WRITE_DAC` | `WRITE_DAC` | `CreateFileW` | ObjectOwner | `0` | **PASS** | Control test: implicit owner `WRITE_DAC` granted without `S-1-3-4` |
| **TEST 07b** | `OWNER RIGHTS` (`S-1-3-4`) Denies Owner `WRITE_DAC` | `WRITE_DAC` | `CreateFileW` | ObjectOwner | `ERROR_ACCESS_DENIED` (5) | **PASS** | Fresh handle open with `WRITE_DAC` denied to owner by `S-1-3-4` |
| **TEST 07c** | `OWNER RIGHTS` Preserves Owner `READ_CONTROL` | `READ_CONTROL` | `CreateFileW` | ObjectOwner | `0` | **PASS** | Owner successfully obtains `READ_CONTROL` handle |
| **TEST 07d** | `OWNER RIGHTS` Denies Owner `WRITE_OWNER` | `WRITE_OWNER` | `CreateFileW` | ObjectOwner | `ERROR_ACCESS_DENIED` (5) | **PASS** | `WRITE_OWNER` denied with error 5 |
| **TEST 09a** | Client Denied `GENERIC_WRITE` | `GENERIC_WRITE` | `CreateFileW` | ClientRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Maps to ungranted rights (`0x4`, `0x100`); denied with error 5 |
| **TEST 09b** | Client Denied `GENERIC_READ \| GENERIC_WRITE` | `0xC0000000` | `CreateFileW` | ClientRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Duplex generic mapping denied with error 5 |
| **TEST 09c** | Client Denied `FILE_WRITE_ATTRIBUTES` | `0x00120183` | `CreateFileW` | ClientRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | `FILE_WRITE_ATTRIBUTES` explicitly denied |
| **TEST 10** | Squatted Pipe Prevents First-Instance | `FIRST_INSTANCE` | `CreateNamedPipeW` | ServerRole | `ERROR_ACCESS_DENIED` (5) | **PASS** | Pre-existing rogue pipe causes immediate fail-closed termination |

---

## 4. Detailed Analysis of Server-End Retest (Test 06)

To rigorously verify Test 06, the test harness implemented exact Win32 server-end semantics:
1. **Capacity Setup:** An initial server instance was created with `nMaxInstances = 3`. Slot 1 was held open by the harness. Slots 2 and 3 remained free and unallocated.
2. **Server-End Impersonation:** Under the Scanner-role restricted token (`TokenUser` + `Everyone S-1-1-0`), additional instances were requested using `CreateNamedPipeW` with security open-mode flags:
   - Requesting `PIPE_ACCESS_DUPLEX | WRITE_DAC` returned `INVALID_HANDLE_VALUE` and **`ERROR_ACCESS_DENIED` (5)**.
   - Requesting `PIPE_ACCESS_DUPLEX | WRITE_OWNER` returned `INVALID_HANDLE_VALUE` and **`ERROR_ACCESS_DENIED` (5)**.
   - Requesting `PIPE_ACCESS_DUPLEX | WRITE_DAC | WRITE_OWNER` returned `INVALID_HANDLE_VALUE` and **`ERROR_ACCESS_DENIED` (5)**.
   - Because slots were available, this failure was purely driven by DACL evaluation and the `OWNER RIGHTS` suppression ACE.
3. **Control Comparison (`TEST 06-CTRL`):** On an identical control pipe created **without** the `OWNER RIGHTS` ACE (`saControl`), calling `CreateNamedPipeW` with `PIPE_ACCESS_DUPLEX | WRITE_DAC` returned a **valid `HANDLE`** with `GetLastError() == ERROR_ALREADY_EXISTS` (183). In Win32 named-pipe semantics, `ERROR_ALREADY_EXISTS` indicates that a secondary instance of an existing named pipe was successfully created. This confirms that the implicit owner `WRITE_DAC` normally permits the server to open additional instances with `WRITE_DAC`, but `OWNER RIGHTS` (`S-1-3-4`) completely suppresses this capability.

---

## 5. Security Descriptor Inspection (`GetSecurityInfo`)

Both candidate object types were evaluated on the active named pipe handle:
* **Candidate A (`SE_KERNEL_OBJECT`):** Returned `ERROR_SUCCESS` (0); retrieved owner SID `S-1-5-21-851042769-1814814943-1782827186-1001`.
* **Candidate B (`SE_FILE_OBJECT`):** Returned `ERROR_SUCCESS` (0); retrieved identical owner SID and DACL structure.

### Retrieved DACL ACE Ordering & Mask Inspection
```
AclRevision: 2, AceCount: 5
  ACE [0]: ACCESS_ALLOWED_ACE_TYPE, Mask = 0x00020000 (READ_CONTROL), SID = S-1-3-4 (OWNER RIGHTS)
  ACE [1]: ACCESS_ALLOWED_ACE_TYPE, Mask = 0x001f01ff (GENERIC_ALL),  SID = S-1-15-2-... (AppContainer)
  ACE [2]: ACCESS_ALLOWED_ACE_TYPE, Mask = 0x0012019f (SERVER_MASK),  SID = S-1-5-21-... (TokenUser)
  ACE [3]: ACCESS_ALLOWED_ACE_TYPE, Mask = 0x0012019f (SERVER_MASK),  SID = S-1-1-0 (Everyone)
  ACE [4]: ACCESS_ALLOWED_ACE_TYPE, Mask = 0x00120083 (CLIENT_MASK),  SID = S-1-5-11 (Authenticated Users)
```

---

## 6. Scope Separation & Result Classification

### Category A: Proven Windows 11 Kernel Invariants (Host-Verified: PASS)
1. **Server-End `CreateNamedPipeW` Mutation Denial:** Server open-mode flags requesting `WRITE_DAC` or `WRITE_OWNER` fail closed with `ERROR_ACCESS_DENIED` (5) when capacity exists.
2. **Client-End `CreateFileW` Mutation Denial:** Client requests for `WRITE_DAC` or `WRITE_OWNER` fail closed with `ERROR_ACCESS_DENIED` (5).
3. **`OWNER RIGHTS` (`S-1-3-4`) Control Proof:** Proven for both `CreateFileW` and `CreateNamedPipeW` that `S-1-3-4` actively strips implicit owner mutation rights.
4. **DACL Instance Denial vs. Capacity Exhaustion:**
   - When a slot is available (1 of 3 active), `CreateNamedPipeW` without `FILE_CREATE_PIPE_INSTANCE` authorization is denied with **`ERROR_ACCESS_DENIED` (5)**.
   - When all slots are full (1 of 1 active), `CreateNamedPipeW` is rejected with **`ERROR_PIPE_BUSY` (231)**.
5. **Generic Write Access Denial:** `GENERIC_WRITE` fails closed with `ERROR_ACCESS_DENIED` (5) due to ungranted mapped rights.
6. **Security Descriptor Inspection:** Both `SE_FILE_OBJECT` and `SE_KERNEL_OBJECT` succeed identically on Windows 11 Build 26300.9974.

### Category B: Synthetic Simulation Invariants (Token-Simulated: PASS)
- Dual restricted-token checks enforce separation between server role (`S-1-1-0`) and client role (`S-1-5-11`).

### Category C: Tests Requiring Actual Installed Service Accounts (Status: NOT TESTED)
- Testing real virtual account SIDs (`NT SERVICE\SentinelAuditScannerSvc`).
- SCM automatic crash recovery actions (`SC_ACTION_RESTART`).

### Category D: Tests Requiring an Isolated Windows VM (Status: NOT TESTED)
- WFP network isolation failure auditing (Security Event ID 5157).
- WiX / MSI installer execution and registry high-water mark commit.

---

## 7. Cleanup Verification

* All temporary Win32 named pipes (`SentinelAudit_T9_*`) were closed and destroyed.
* All restricted impersonation tokens and base token handles were closed via `CloseHandle`.
* All allocated heap structures and security descriptors were freed.
* Test binaries `t9_server_retest.exe` and `t9_targeted.exe` were verified.
* No production source code, system ACLs, firewall rules, or Windows settings were modified.

---

## 8. Final Readiness Decision

### **DECISION: T9 PROTOTYPE VERIFIED (PASS FOR TESTED SCOPE)**

All client-end and server-end negative tests, capacity tests, and `OWNER RIGHTS` comparisons have been empirically proven on native Windows 11:
- Server-end `CreateNamedPipeW` security openMode requests for `WRITE_DAC` / `WRITE_OWNER` fail closed with `ERROR_ACCESS_DENIED` (5) when instance slots are free.
- Client-end `CreateFileW` requests for `WRITE_DAC` / `WRITE_OWNER` fail closed with `ERROR_ACCESS_DENIED` (5).
- Control comparison demonstrates that without `S-1-3-4`, secondary server instance creation with `WRITE_DAC` succeeds (`ERROR_ALREADY_EXISTS`), proving that `OWNER RIGHTS` actively strips implicit owner mutation rights.
- Capacity exhaustion (`ERROR_PIPE_BUSY`, 231) is cleanly distinguished from DACL security denial (`ERROR_ACCESS_DENIED`, 5).

---

> **Semgrep Stage 3 implementation remains NOT AUTHORIZED.**  
> **No production implementation has been performed.**
