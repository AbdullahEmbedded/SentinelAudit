# SentinelAudit — Architecture A Test T9 Corrective Implementation Plan

**Document ID:** `T9-CORRECTIVE-PLAN-01-REV2`  
**Status:** Strictly Read-Only Planning (Revised Specification)  
**Target Fixture Path:** `D:\SentinelAudit\tests\architecture-a\t9-host-prototype\`  
**Semgrep Stage 3 Status:** **NOT AUTHORIZED**

---

## 1. Executive Summary & Objective

This plan establishes the revised, technically validated corrective implementation strategy to resolve all six findings identified in the T9 Test Harness Correctness Audit (`AUDIT-T9-01` through `AUDIT-T9-06`) and the subsequent technical validation (`VAL-T9-01` through `VAL-T9-04`).

The objective is to consolidate `t9_targeted.c` and `t9_server_retest.c` into a single, highly robust, deterministic test fixture (`t9_consolidated_verify.c`), ensuring:
1. Thread impersonation is strictly applied and verified prior to every role-sensitive operation via a fail-closed `VerifyThreadIdentity` algorithm.
2. Every Win32 security API return value is explicitly asserted with fail-closed semantics; setup failures yield `TEST_SETUP_FAILURE`.
3. Server-end and client-end mutation tests are segregated with exact API calls (`CreateNamedPipeW` vs. `CreateFileW`).
4. Mandatory Integrity Control (MIC) evaluation is integrated via creation-time security descriptors without post-creation SACL mutation.
5. Deterministic test sub-cases (`T11a` and `T11b`) define exact handle and error-code expectations without asserting `GetLastError() == ERROR_SUCCESS` on success.
6. Unique synthetic restricting SIDs (`ScannerChildTestSid` and `ApiClientTestSid`) replace broad well-known group SIDs to ensure unambiguous role identification.
7. Boundaries between synthetic restricted tokens, real virtual service accounts, and administrator privileges are rigorously separated.

---

## 2. Audit Finding to Corrective Action Mapping

| Finding ID | Audit Finding Summary | Corrective Action in Unified Harness | Verification Method |
| :--- | :--- | :--- | :--- |
| **AUDIT-T9-01** | Missing impersonation in `t9_targeted.c` for client and server negative tests. | Introduce mandatory thread impersonation verification (`AssertImpersonate(hToken, pExpectedRestrictingSid)`) that queries `OpenThreadToken`, `TokenUser`, and `TokenRestrictedSids` before calling the target API, and `AssertRevertToSelf()` immediately after. | Fail-closed assertion: abort test with `TEST_SETUP_FAILURE` if the thread token cannot be positively verified before API execution. |
| **AUDIT-T9-02** | Unchecked API return values (`CreateRestrictedToken`, `DuplicateTokenEx`, `ImpersonateLoggedOnUser`, `RevertToSelf`). | Wrap every Win32 token, security, and pipe call in explicit status checks. If prerequisite setup fails, record `TEST_SETUP_FAILURE` with `GetLastError()` and abort the test case without asserting `PASS` or `FAIL`. | Zero unchecked Win32 security calls across the entire source file. |
| **AUDIT-T9-03** | Synthetic tokens do not represent production service identities. | Discard standard groups (`S-1-1-0`, `S-1-5-11`) as distinguishing role SIDs. Use dedicated custom sub-authority restricting SIDs (`S-1-5-9999-1` for ScannerRole, `S-1-5-9999-2` for ApiClientRole). Explicitly categorize synthetic simulation as Category B, separate from VM-based Category C (virtual service accounts). | Verify exact unique restricting SID in `TokenRestrictedSids` table during thread verification. |
| **AUDIT-T9-04** | Missing Mandatory Integrity Control (MIC) testing. | Add dedicated creation-time MIC tests (`T11a` and `T11b`) applying mandatory labels via `SECURITY_ATTRIBUTES` at pipe creation using SDDL. Test cross-integrity access from Low-Integrity client tokens against Medium- and Low-Integrity pipes. | Validate that Low client write access is blocked on Medium pipe (`T11a`) and permitted on Low pipe (`T11b`). |
| **AUDIT-T9-05** | `OWNER RIGHTS` documentation qualification. | Add explicit documentation and code comments qualifying that `S-1-3-4` bounds runtime unprivileged process tokens, but does not bound administrative tokens holding `SeTakeOwnershipPrivilege` or `SeRestorePrivilege`. | Formalize qualification in test output and `T9_FINAL_REPORT.md`. |
| **AUDIT-T9-06** | Incorrect server-end mutation test implementation in `t9_targeted.c`. | Retire `t9_targeted.c`'s `CreateFileW` check for Test 06; incorporate `t9_server_retest.c`'s `CreateNamedPipeW` security openMode checks on multi-instance pipes with available slots. | Execute `CreateNamedPipeW` with `PIPE_ACCESS_DUPLEX \| WRITE_DAC` under impersonated server token. |

---

## 3. Mandatory Integrity Control (MIC) Mechanics & Privilege Bounds

### 1. Privilege and Security Information Distinctions
Windows NT security strictly differentiates between object creation and post-creation security modification:

* **Creation-Time Security Descriptor (`SECURITY_ATTRIBUTES`):**
  When an unprivileged process creates a new named pipe via `CreateNamedPipeW`, the Windows kernel accepts a security descriptor containing a System Access Control List (SACL) with a `SYSTEM_MANDATORY_LABEL_ACE_TYPE` (e.g., via SDDL `S:(ML;;NW;;;LW)` or `ME`), **provided the requested mandatory integrity level is less than or equal to the creator's current token integrity level** (e.g., Medium token creating Medium or Low object).
* **Post-Creation Relabeling (`SetSecurityInfo` / `SetNamedSecurityInfo`):**
  - Modifying an existing object's SACL via `SACL_SECURITY_INFORMATION` requires the calling token to hold and enable **`SeSecurityPrivilege`** (`ACCESS_SYSTEM_SECURITY`), which standard unelevated users lack.
  - Modifying an existing object's mandatory label via `LABEL_SECURITY_INFORMATION` does not require `SeSecurityPrivilege` to *lower* an integrity level, but requires **`WRITE_OWNER`** access rights to the object. To *raise* an object's integrity level requires **`SeRelabelPrivilege`**.

### 2. Host Prototype Invariant & Setup Verification
Because the test execution host runs unelevated (lacking `SeSecurityPrivilege` and `SeRelabelPrivilege`):
1. **Creation-Time Rule:** All MIC test pipes must have their mandatory labels injected **strictly at creation time** via `ConvertStringSecurityDescriptorToSecurityDescriptorW` passed into `SECURITY_ATTRIBUTES.lpSecurityDescriptor`.
2. **Post-Creation Prohibition:** Post-creation mutation of SACLs or labels via `SetSecurityInfo` is **strictly prohibited** in the unprivileged MIC test.
3. **Setup Assertion:** Prior to executing MIC client connection tests, the harness must query the newly created pipe's security descriptor via `GetSecurityInfo(hPipe, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, ...)` to confirm that the kernel committed the expected mandatory label. If creation or label retrieval fails, record `TEST_SETUP_FAILURE` and abort.

---

## 4. Role Identity Verification Algorithm & Synthetic SIDs

### 1. Dedicated Synthetic Restricting SIDs
To prevent false-positive role matching against standard user groups (since `S-1-1-0` Everyone and `S-1-5-11` Authenticated Users are already present in standard token group tables), the harness defines dedicated, unique synthetic restricting SIDs:
* **Scanner Role Restricting SID:** `S-1-5-9999-1` (`ScannerChildTestSid`)
* **Api Client Role Restricting SID:** `S-1-5-9999-2` (`ApiClientTestSid`)

Tokens are created via:
```c
SID_AND_ATTRIBUTES saRole[2];
saRole[0].Sid = pTokenUser->User.Sid;
saRole[0].Attributes = 0;
saRole[1].Sid = pRoleRestrictingSid; // S-1-5-9999-1 or S-1-5-9999-2
saRole[1].Attributes = 0;

if (!CreateRestrictedToken(hProcessToken, 0, 0, NULL, 0, NULL, 2, saRole, &hRestricted)) {
    // Abort setup with TEST_SETUP_FAILURE
}
```

### 2. Fail-Closed `VerifyThreadIdentity` Algorithm
Before any role-sensitive Win32 security call is executed, the thread identity must be positively verified:

```c
BOOL VerifyThreadIdentity(PSID pExpectedRestrictingSid) {
    HANDLE hThreadToken = NULL;
    // 1. Assert active impersonation token on thread
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hThreadToken)) {
        return FALSE; // No impersonation token active! Thread is running as process.
    }

    // 2. Assert TokenUser matches process user
    DWORD dwSize = 0;
    GetTokenInformation(hThreadToken, TokenUser, NULL, 0, &dwSize);
    PTOKEN_USER pUser = (PTOKEN_USER)malloc(dwSize);
    if (!GetTokenInformation(hThreadToken, TokenUser, pUser, dwSize, &dwSize)) {
        free(pUser);
        CloseHandle(hThreadToken);
        return FALSE;
    }
    BOOL bUserMatch = EqualSid(pUser->User.Sid, g_pProcessUserSid);
    free(pUser);
    if (!bUserMatch) {
        CloseHandle(hThreadToken);
        return FALSE;
    }

    // 3. Inspect TokenRestrictedSids table
    GetTokenInformation(hThreadToken, TokenRestrictedSids, NULL, 0, &dwSize);
    if (dwSize == 0) {
        CloseHandle(hThreadToken);
        return FALSE; // Not a restricted token!
    }
    PTOKEN_GROUPS pRestricted = (PTOKEN_GROUPS)malloc(dwSize);
    if (!GetTokenInformation(hThreadToken, TokenRestrictedSids, pRestricted, dwSize, &dwSize)) {
        free(pRestricted);
        CloseHandle(hThreadToken);
        return FALSE;
    }

    // 4. Assert exact expected role SID is present in restricting list
    BOOL bRoleFound = FALSE;
    for (DWORD i = 0; i < pRestricted->GroupCount; i++) {
        if (EqualSid(pRestricted->Groups[i].Sid, pExpectedRestrictingSid)) {
            bRoleFound = TRUE;
            break;
        }
    }
    free(pRestricted);
    CloseHandle(hThreadToken);

    return bRoleFound;
}
```

---

## 5. Win32 Pipe Handle & Return-Code Semantics

The test harness must adhere strictly to documented Win32 return-code semantics, eliminating all `GetLastError()` anti-patterns:

1. **`CreateFileW` Semantics:**
   - **Success Condition:** `hClient != INVALID_HANDLE_VALUE`.  
     *(Do NOT assert `GetLastError() == ERROR_SUCCESS` or `0`, as Win32 functions do not clear or set last-error on successful return).*
   - **Failure Condition:** `hClient == INVALID_HANDLE_VALUE`.  
     Capture `err = GetLastError()` immediately following the failed call. Assert `err == ERROR_ACCESS_DENIED` (5) for security denials.
2. **`CreateNamedPipeW` Instance Semantics:**
   - **Success Condition (First or Additional Instance):** `hPipe != INVALID_HANDLE_VALUE`.  
     *(When creating an additional instance of an existing pipe with available slots, Windows returns a valid handle and may set `GetLastError() == ERROR_ALREADY_EXISTS` (183). This is documented normal success. Do not require error 183 and do not treat non-zero last-error as failure).*
   - **Security Denial:** `hPipe == INVALID_HANDLE_VALUE` **AND** `GetLastError() == ERROR_ACCESS_DENIED` (5).
   - **Capacity Exhaustion:** `hPipe == INVALID_HANDLE_VALUE` **AND** `GetLastError() == ERROR_PIPE_BUSY` (231).

---

## 6. Corrected Test Execution Matrix

The consolidated harness (`t9_consolidated_verify.c`) will execute exactly 20 granular, deterministic tests:

| Test ID | Category | Target API | Desired Access / OpenMode | Thread Identity Context | Pass / Success Condition | Error Assertion (On Failure Only) |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| **T01** | Server Init | `CreateNamedPipeW` | `PIPE_ACCESS_DUPLEX \| FILE_FLAG_FIRST_PIPE_INSTANCE` | Process (Server) | `hPipe != INVALID_HANDLE_VALUE` | N/A |
| **T02** | Client Connect | `CreateFileW` | `0x00120083` (`CLIENT_ACCESS_MASK`) | Impersonated Client (`S-1-5-9999-2`) | `hClient != INVALID_HANDLE_VALUE` | N/A |
| **T03** | Framing | `WriteFile` / `ReadFile` | Duplex Length-Prefixed Payload | Both Roles | Bytes transfer and payload content match | N/A |
| **T04** | Client Instance Denial | `CreateNamedPipeW` | `PIPE_ACCESS_DUPLEX` (Slot 2 of 3) | Impersonated Client (`S-1-5-9999-2`) | `hPipe == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T05a** | Client Mutation | `CreateFileW` | `0x00160083` (`CLIENT \| WRITE_DAC`) | Impersonated Client (`S-1-5-9999-2`) | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T05b** | Client Mutation | `CreateFileW` | `0x001A0083` (`CLIENT \| WRITE_OWNER`) | Impersonated Client (`S-1-5-9999-2`) | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T05c** | Client Mutation | `CreateFileW` | `0x001E0083` (`CLIENT \| BOTH`) | Impersonated Client (`S-1-5-9999-2`) | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T06a** | Server Mutation | `CreateNamedPipeW` | `PIPE_ACCESS_DUPLEX \| WRITE_DAC` (Slot 2/3) | Impersonated Server (`S-1-5-9999-1`) | `hPipe == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T06b** | Server Mutation | `CreateNamedPipeW` | `PIPE_ACCESS_DUPLEX \| WRITE_OWNER` (Slot 2/3) | Impersonated Server (`S-1-5-9999-1`) | `hPipe == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T06c** | Server Mutation | `CreateNamedPipeW` | `PIPE_ACCESS_DUPLEX \| BOTH` (Slot 2/3) | Impersonated Server (`S-1-5-9999-1`) | `hPipe == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T06-CTRL** | Control Server | `CreateNamedPipeW` | `PIPE_ACCESS_DUPLEX \| WRITE_DAC` (No `S-1-3-4`) | Impersonated Server (`S-1-5-9999-1`) | `hPipe != INVALID_HANDLE_VALUE` | Documented success on secondary instance |
| **T07a** | Control Owner | `CreateFileW` | `WRITE_DAC` (No `S-1-3-4`) | Object Owner (Unimpersonated) | `hClient != INVALID_HANDLE_VALUE` | Proves implicit owner `WRITE_DAC` without `S-1-3-4` |
| **T07b** | Owner Mutation | `CreateFileW` | `WRITE_DAC` (With `S-1-3-4`) | Object Owner (Unimpersonated) | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T07c** | Owner Preservation | `CreateFileW` | `READ_CONTROL` (With `S-1-3-4`) | Object Owner (Unimpersonated) | `hClient != INVALID_HANDLE_VALUE` | Proves owner `READ_CONTROL` preserved by `S-1-3-4` |
| **T07d** | Owner Mutation | `CreateFileW` | `WRITE_OWNER` (With `S-1-3-4`) | Object Owner (Unimpersonated) | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T08** | Capacity Limit | `CreateNamedPipeW` | Capacity Exhaustion (`nMaxInstances = 1`) | Server Role | `hPipe == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_PIPE_BUSY` (231) |
| **T09a** | Generic Write | `CreateFileW` | `GENERIC_WRITE` (`0x40000000`) | Impersonated Client (`S-1-5-9999-2`) | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T09b** | Generic Read/Write| `CreateFileW` | `0xC0000000` | Impersonated Client (`S-1-5-9999-2`) | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T09c** | Write Attributes | `CreateFileW` | `0x00120183` (`CLIENT \| WRITE_ATTR`) | Impersonated Client (`S-1-5-9999-2`) | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T10** | Pipe Squatting | `CreateNamedPipeW` | `FILE_FLAG_FIRST_PIPE_INSTANCE` | Server Role | `hPipe == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T11a** | MIC `NO_WRITE_UP` Block | `CreateFileW` | `0x00120083` (Includes `WRITE_DATA`) | Low-Integrity Client vs. Medium Pipe | `hClient == INVALID_HANDLE_VALUE` | `GetLastError() == ERROR_ACCESS_DENIED` (5) |
| **T11b** | MIC Same-Integrity Allowed | `CreateFileW` | `0x00120083` (Includes `WRITE_DATA`) | Low-Integrity Client vs. Low Pipe | `hClient != INVALID_HANDLE_VALUE` | Connection succeeds across matching integrity |

---

## 7. Scope Separation & Service Account Boundary

### Category A: Fully Verifiable on Host Prototype
* Mathematical exactness of `0x0012019F` and `0x00120083`.
* `OWNER RIGHTS` (`S-1-3-4`) suppression of implicit `WRITE_DAC` on both client and server ends.
* Segregated client vs. server mutation denials.
* Mandatory Integrity Control (MIC) creation-time labeling and `NO_WRITE_UP` enforcement.
* `FILE_FLAG_FIRST_PIPE_INSTANCE` fail-closed squatting protection.
* `GetSecurityInfo` with `SE_FILE_OBJECT` and `SE_KERNEL_OBJECT`.

### Category B: Synthetic Simulation (Requires Host Token Simulation)
* Dual restricted-token checks using dedicated synthetic restricting SIDs (`S-1-5-9999-1` vs. `S-1-5-9999-2`).

### Category C: Requiring Provisioned Virtual Service Identities (Requires VM)
* Real service virtual account SIDs:
  - `NT SERVICE\SentinelAuditScannerSvc`
  - `NT SERVICE\SentinelAuditApiSvc`
* SCM failure recovery actions (`SERVICE_CONFIG_FAILURE_ACTIONS` with `SC_ACTION_RESTART`).
* Service SID group attributes (`SE_GROUP_MANDATORY | SE_GROUP_ENABLED`).

### Category D: Requiring Isolated Windows VM
* WFP network isolation failure auditing (Security Event ID 5157).
* Full installer/uninstaller tests and persistent registry high-water mark validation.

---

## 8. Cleanup and Failure Recovery Procedures

1. **Immediate Handle Cleanup:** Every opened pipe handle (`hPipe`), client handle (`hClient`), and duplicated token (`hServerToken`, `hClientToken`, `hLowToken`) must be closed via `CloseHandle` in the teardown block of every test case.
2. **Deterministic RevertToSelf:** If `RevertToSelf()` fails at any point, the harness immediately halts with `FAST_FAIL` / `exit(1)` to prevent lingering impersonation tokens from contaminating subsequent tests.
3. **Pipe Disconnection:** All server pipes call `DisconnectNamedPipe` before handle closure to ensure NPFS releases associated instance state.
4. **Zero Residual File Invariant:** The test harness creates no files outside `D:\SentinelAudit\tests\architecture-a\t9-host-prototype\`.

---

## 9. Final Validation & Independent Review Procedure

1. **Static Review:** Perform an independent peer/architect audit of `t9_consolidated_verify.c` to verify that every security-sensitive operation is preceded by `VerifyThreadIdentity` and wrapped in checked `ImpersonateLoggedOnUser` / `RevertToSelf` blocks.
2. **Compilation Audit:** Compile with `-Wall -Wextra -Werror` using native GCC to guarantee zero compiler warnings or implicit function declarations.
3. **Execution & Log Capture:** Run `t9_consolidated_verify.exe`, capturing raw console output and verifying that every test logs:
   - Active thread token identity (confirmed via `OpenThreadToken` and `TokenRestrictedSids`).
   - Exact Win32 API called.
   - Exact numeric Win32 error code (on failure).
   - Exact `PASS`, `FAIL`, or `TEST_SETUP_FAILURE` classification.
4. **Report Update:** Update `T9_FINAL_REPORT.md` with the consolidated, fully impersonated evidence.

---

## 10. Exact First Corrective Implementation Task

The exact first corrective implementation task to be performed when authorization is granted is:

> **Task 1: Author `D:\SentinelAudit\tests\architecture-a\t9-host-prototype\t9_consolidated_verify.c` implementing the checked thread-impersonation RAII wrapper (`AssertImpersonate`, `VerifyThreadIdentity`, `AssertRevertToSelf`), dedicated synthetic SIDs (`S-1-5-9999-1` and `S-1-5-9999-2`), creation-time MIC SACL labels (`T11a` and `T11b`), and consolidating the server-end `CreateNamedPipeW` and client-end `CreateFileW` tests into a single unified harness.**

---

**Semgrep Stage 3 implementation remains NOT AUTHORIZED.**  
**No code implementation has been executed.**
