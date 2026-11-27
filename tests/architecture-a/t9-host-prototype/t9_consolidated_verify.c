#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>

/*
 * ============================================================================
 * SentinelAudit Architecture A — T9 Native Host Security Verification Harness
 * ============================================================================
 * Governing Document: T9_CORRECTIVE_IMPLEMENTATION_PLAN.md (T9-CORRECTIVE-PLAN-01-REV2)
 * File: t9_consolidated_verify.c
 * Target: Native Windows 11 Host IPC Pipe Access Control, OWNER RIGHTS & MIC Verification
 *
 * NOTE: Synthetic restricted tokens simulate least-privilege security roles
 * for local harness verification; they do not constitute cryptographic proof
 * of complete isolation between real decoupled Windows service accounts.
 * ============================================================================
 */

/* Baseline Access Masks */
#define SERVER_ACCESS_MASK   0x0012019F  /* Full server named-pipe access (RW + FILE_CREATE_PIPE_INSTANCE + SYNCHRONIZE + READ_CONTROL) */
#define CLIENT_ACCESS_MASK   0x00120083  /* Standard client pipe access (GENERIC_READ | GENERIC_WRITE subset without WRITE_DAC/WRITE_OWNER/CREATE_PIPE_INSTANCE) */

/* Granular Access Masks */
#define CLIENT_WRITE_DAC     0x00160083  /* CLIENT_ACCESS_MASK | WRITE_DAC (0x00040000) */
#define CLIENT_WRITE_OWNER   0x001A0083  /* CLIENT_ACCESS_MASK | WRITE_OWNER (0x00080000) */
#define CLIENT_WRITE_BOTH    0x001E0083  /* CLIENT_ACCESS_MASK | WRITE_DAC | WRITE_OWNER */

#define SERVER_WRITE_DAC     0x0016019F  /* SERVER_ACCESS_MASK | WRITE_DAC */
#define SERVER_WRITE_OWNER   0x001A019F  /* SERVER_ACCESS_MASK | WRITE_OWNER */
#define SERVER_WRITE_BOTH    0x001E019F  /* SERVER_ACCESS_MASK | WRITE_DAC | WRITE_OWNER */

/* Granular Denial Masks (T09 Suite) */
#define CLIENT_GENERIC_WRITE 0x40000000  /* GENERIC_WRITE requested bare */
#define CLIENT_READ_WRITE    0xC0000000  /* GENERIC_READ | GENERIC_WRITE */
#define CLIENT_WRITE_ATTR    0x00120183  /* CLIENT_ACCESS_MASK | FILE_WRITE_ATTRIBUTES (0x0100) */

/* Pipe Names */
#define PIPE_T01             L"\\\\.\\pipe\\SentinelAudit_T9_T01_ServerInit"
#define PIPE_T02             L"\\\\.\\pipe\\SentinelAudit_T9_T02_ClientConnect"
#define PIPE_T03             L"\\\\.\\pipe\\SentinelAudit_T9_T03_Framing"
#define PIPE_T04             L"\\\\.\\pipe\\SentinelAudit_T9_T04_ClientDeny"
#define PIPE_T05             L"\\\\.\\pipe\\SentinelAudit_T9_T05_ClientMutation"
#define PIPE_T06_MAIN        L"\\\\.\\pipe\\SentinelAudit_T9_T06_ServerMutation"
#define PIPE_T06_CTRL        L"\\\\.\\pipe\\SentinelAudit_T9_T06_ServerControl"
#define PIPE_T07_MAIN        L"\\\\.\\pipe\\SentinelAudit_T9_T07_OwnerRights"
#define PIPE_T07_CTRL        L"\\\\.\\pipe\\SentinelAudit_T9_T07_OwnerControl"
#define PIPE_T08             L"\\\\.\\pipe\\SentinelAudit_T9_T08_Capacity"
#define PIPE_T09             L"\\\\.\\pipe\\SentinelAudit_T9_T09_GranularDeny"
#define PIPE_T10             L"\\\\.\\pipe\\SentinelAudit_T9_T10_Squatting"
#define PIPE_T11A            L"\\\\.\\pipe\\SentinelAudit_T9_T11a_MicMedium"
#define PIPE_T11B            L"\\\\.\\pipe\\SentinelAudit_T9_T11b_MicLow"
#define PIPE_EXTRA01         L"\\\\.\\pipe\\SentinelAudit_T9_Extra01_ProcessSlot"
#define PIPE_EXTRA02         L"\\\\.\\pipe\\SentinelAudit_T9_Extra02_SddlRoundtrip"

/* Synthetic Role Sub-Authority Identifiers */
#define SCANNER_ROLE_SID_STR "S-1-5-9999-1"
#define CLIENT_ROLE_SID_STR  "S-1-5-9999-2"

/* T03 Framing Wire Protocol Constants */
#define T03_PAYLOAD_LEN      32
#define T03_FRAME_TOTAL_LEN  (4 + T03_PAYLOAD_LEN) /* 36 bytes */
#define T03_MAX_FRAME_LEN    4096

static const char T03_REQ_PAYLOAD[32]  = "SentinelAudit_T9_Frame_Req_0123!";
static const char T03_RESP_PAYLOAD[32] = "SentinelAudit_T9_Frame_Resp_456!";

/* Test Status Classifications */
typedef enum _TEST_STATUS {
    STATUS_PASS,
    STATUS_FAIL,
    STATUS_TEST_SETUP_FAILURE,
    STATUS_NOT_TESTED,
    STATUS_PARTIAL
} TEST_STATUS;

const char *StatusToString(TEST_STATUS status) {
    switch (status) {
        case STATUS_PASS: return "PASS";
        case STATUS_FAIL: return "FAIL";
        case STATUS_TEST_SETUP_FAILURE: return "TEST_SETUP_FAILURE";
        case STATUS_NOT_TESTED: return "NOT_TESTED";
        case STATUS_PARTIAL: return "PARTIAL";
        default: return "UNKNOWN";
    }
}

/* Structured Test Result Record */
typedef struct _TEST_RESULT {
    int test_num;
    const char *id_str;
    const char *name;
    const char *api_called;
    const char *identity;
    DWORD requested_mask;
    DWORD win32_err;
    TEST_STATUS status;
    const char *notes;
} TEST_RESULT;

static TEST_RESULT g_results[40];
static int g_result_count = 0;

void RecordResult(int num, const char *id, const char *name, const char *api,
                  const char *ident, DWORD mask, DWORD err, TEST_STATUS status, const char *notes) {
    if (g_result_count < 40) {
        g_results[g_result_count].test_num = num;
        g_results[g_result_count].id_str = id;
        g_results[g_result_count].name = name;
        g_results[g_result_count].api_called = api;
        g_results[g_result_count].identity = ident;
        g_results[g_result_count].requested_mask = mask;
        g_results[g_result_count].win32_err = err;
        g_results[g_result_count].status = status;
        g_results[g_result_count].notes = notes;
        g_result_count++;
    }
    printf("[%s] %-48s -> %-18s (err=%5lu) [%s]\n",
           id, name, StatusToString(status), err, notes);
}

/* Global Test Environment State */
typedef struct _ENV_STATE {
    HANDLE hProcessToken;
    PSID pProcessUserSid;
    PSID pProcessOwnerSid;
    PSID pAppContainerSid;
    PSID pScannerRoleSid;
    PSID pClientRoleSid;
    PSID pOwnerRightsSid;
    PSID pLowIntegritySid;
    PSID pMedIntegritySid;

    HANDLE hScannerRestrictedToken;
    HANDLE hScannerImpersonationToken;

    HANDLE hClientRestrictedToken;
    HANDLE hClientImpersonationToken;

    HANDLE hLowIntegrityToken;
    HANDLE hLowIntegrityImpersonationToken;

    bool env_initialized;
    bool fatal_quarantine_active;
} ENV_STATE;

static ENV_STATE g_env = { 0 };

/* Forward Declarations of Helpers */
bool AssertImpersonate(HANDLE hToken, const char *role_label);
bool VerifyThreadIdentity(PSID expectedUserSid, PSID expectedRoleSid);
bool AssertRevertToSelf(void);
void CleanupEnvironment(void);
PSID GetEffectiveTokenOwner(void);
bool VerifyPipeOwner(HANDLE hPipe, PSID expectedOwnerSid);
PACL CreateDacl(bool includeOwnerRights);
bool VerifyPipeMandatoryLabel(HANDLE hPipe, DWORD expectedRid);

/*
 * ----------------------------------------------------------------------------
 * Helper: Securely Allocate and Initialize SID from String
 * ----------------------------------------------------------------------------
 */
static PSID InitSidFromString(const char *sidStr) {
    PSID pSid = NULL;
    if (!ConvertStringSidA(sidStr, &pSid)) {
        printf("[!] Failed to parse SID string: %s (Error %lu)\n", sidStr, GetLastError());
        return NULL;
    }
    return pSid;
}

/*
 * ----------------------------------------------------------------------------
 * Effective Token Owner Query & Pipe Owner Verification
 * ----------------------------------------------------------------------------
 */
PSID GetEffectiveTokenOwner(void) {
    HANDLE hToken = NULL;
    DWORD dwSize = 0;
    PSID pOwnerSid = NULL;

    /* 1. Try to open current thread token */
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hToken)) {
        DWORD err = GetLastError();
        if (err == ERROR_NO_TOKEN) {
            /* Thread is not impersonating; query process primary token */
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
                printf("[!] OpenProcessToken failed in GetEffectiveTokenOwner: %lu\n", GetLastError());
                return NULL;
            }
        } else {
            printf("[!] OpenThreadToken failed with unexpected error: %lu\n", err);
            return NULL;
        }
    }

    /* 2. Query TokenOwner */
    GetTokenInformation(hToken, TokenOwner, NULL, 0, &dwSize);
    if (dwSize > 0) {
        PTOKEN_OWNER pOwner = (PTOKEN_OWNER)malloc(dwSize);
        if (pOwner && GetTokenInformation(hToken, TokenOwner, pOwner, dwSize, &dwSize)) {
            DWORD sidLen = GetLengthSid(pOwner->Owner);
            pOwnerSid = (PSID)malloc(sidLen);
            if (pOwnerSid) {
                if (!CopySid(sidLen, pOwnerSid, pOwner->Owner)) {
                    free(pOwnerSid);
                    pOwnerSid = NULL;
                }
            }
        }
        if (pOwner) free(pOwner);
    }

    CloseHandle(hToken);
    return pOwnerSid;
}

bool VerifyPipeOwner(HANDLE hPipe, PSID expectedOwnerSid) {
    if (!expectedOwnerSid) return false;
    PSECURITY_DESCRIPTOR pSD = NULL;
    PSID pActualOwner = NULL;

    DWORD res = GetSecurityInfo(
        hPipe,
        SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION,
        &pActualOwner,
        NULL, NULL, NULL,
        &pSD
    );

    if (res != ERROR_SUCCESS || !pActualOwner) {
        if (pSD) LocalFree(pSD);
        return false;
    }

    bool match = EqualSid(pActualOwner, expectedOwnerSid);
    LocalFree(pSD);
    return match;
}

/*
 * ----------------------------------------------------------------------------
 * Impersonation Management and Verification
 * ----------------------------------------------------------------------------
 */
bool AssertImpersonate(HANDLE hToken, const char *role_label) {
    if (!hToken || hToken == INVALID_HANDLE_VALUE) {
        printf("[!] AssertImpersonate failed: invalid token handle for %s\n", role_label);
        return false;
    }
    if (!ImpersonateLoggedOnUser(hToken)) {
        DWORD err = GetLastError();
        printf("[!] ImpersonateLoggedOnUser failed for %s (Error %lu)\n", role_label, err);
        return false;
    }
    return true;
}

bool VerifyThreadIdentity(PSID expectedUserSid, PSID expectedRoleSid) {
    HANDLE hThreadToken = NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hThreadToken)) {
        printf("[!] VerifyThreadIdentity: OpenThreadToken failed (Error %lu)\n", GetLastError());
        return false;
    }

    bool userMatches = false;
    bool roleMatches = false;
    DWORD dwSize = 0;

    /* 1. Verify User SID */
    GetTokenInformation(hThreadToken, TokenUser, NULL, 0, &dwSize);
    if (dwSize > 0) {
        PTOKEN_USER pUser = (PTOKEN_USER)malloc(dwSize);
        if (pUser && GetTokenInformation(hThreadToken, TokenUser, pUser, dwSize, &dwSize)) {
            if (EqualSid(pUser->User.Sid, expectedUserSid)) {
                userMatches = true;
            }
        }
        if (pUser) free(pUser);
    }

    /* 2. Verify Restricting SIDs */
    if (expectedRoleSid != NULL) {
        dwSize = 0;
        GetTokenInformation(hThreadToken, TokenRestrictedSids, NULL, 0, &dwSize);
        if (dwSize > 0) {
            PTOKEN_GROUPS pGroups = (PTOKEN_GROUPS)malloc(dwSize);
            if (pGroups && GetTokenInformation(hThreadToken, TokenRestrictedSids, pGroups, dwSize, &dwSize)) {
                for (DWORD i = 0; i < pGroups->GroupCount; i++) {
                    if (EqualSid(pGroups->Groups[i].Sid, expectedRoleSid)) {
                        roleMatches = true;
                        break;
                    }
                }
            }
            if (pGroups) free(pGroups);
        }
    } else {
        /* No specific restricting role SID required */
        roleMatches = true;
    }

    CloseHandle(hThreadToken);
    return (userMatches && roleMatches);
}

bool AssertRevertToSelf(void) {
    if (!RevertToSelf()) {
        DWORD err = GetLastError();
        printf("[FATAL] RevertToSelf failed! Thread remains in compromised/impersonated state! (Error %lu)\n", err);
        ExitProcess(STATUS_TEST_SETUP_FAILURE);
        return false;
    }

    /* Verify thread token is completely stripped */
    HANDLE hCheckToken = NULL;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hCheckToken)) {
        CloseHandle(hCheckToken);
        printf("[FATAL] OpenThreadToken succeeded after RevertToSelf! Impersonation did not drop.\n");
        ExitProcess(STATUS_TEST_SETUP_FAILURE);
        return false;
    }

    return true;
}

/*
 * ----------------------------------------------------------------------------
 * Helper: Query Security Descriptor Mandatory Label via Win32 API
 * ----------------------------------------------------------------------------
 */
bool VerifyPipeMandatoryLabel(HANDLE hPipe, DWORD expectedRid) {
    PSECURITY_DESCRIPTOR pSD = NULL;
    PACL pSacl = NULL;
    DWORD res = GetSecurityInfo(
        hPipe,
        SE_FILE_OBJECT,
        LABEL_SECURITY_INFORMATION,
        NULL,
        NULL,
        NULL,
        &pSacl,
        &pSD
    );

    if (res != ERROR_SUCCESS) {
        printf("[!] GetSecurityInfo failed for pipe: Error %lu\n", res);
        return false;
    }

    if (!pSacl) {
        printf("[!] GetSecurityInfo returned NULL SACL\n");
        if (pSD) LocalFree(pSD);
        return false;
    }

    bool foundExpectedLabel = false;
    for (WORD i = 0; i < pSacl->AceCount; i++) {
        PACE_HEADER pAce = NULL;
        if (GetAce(pSacl, i, (LPVOID*)&pAce)) {
            if (pAce->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE) {
                PSYSTEM_MANDATORY_LABEL_ACE pLabelAce = (PSYSTEM_MANDATORY_LABEL_ACE)pAce;
                PSID pSid = (PSID)(&pLabelAce->SidStart);
                PUCHAR pSubAuthCount = GetSidSubAuthorityCount(pSid);
                if (pSubAuthCount && *pSubAuthCount > 0) {
                    DWORD rid = *GetSidSubAuthority(pSid, *pSubAuthCount - 1);
                    if (rid == expectedRid) {
                        foundExpectedLabel = true;
                    }
                }
            }
        }
    }

    if (pSD) LocalFree(pSD);
    return foundExpectedLabel;
}

/*
 * ----------------------------------------------------------------------------
 * Environment & Token Initialization
 * ----------------------------------------------------------------------------
 */
bool InitializeTestEnvironment(void) {
    printf("===============================================================================\n");
    printf("SentinelAudit T9 Consolidated Harness: Initializing Environment & Tokens\n");
    printf("===============================================================================\n");

    /* 1. Open Current Process Token */
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT, &g_env.hProcessToken)) {
        printf("[!] OpenProcessToken failed: Error %lu\n", GetLastError());
        return false;
    }

    /* 2. Retrieve Process User SID */
    DWORD dwSize = 0;
    GetTokenInformation(g_env.hProcessToken, TokenUser, NULL, 0, &dwSize);
    if (dwSize == 0) return false;
    PTOKEN_USER pUser = (PTOKEN_USER)malloc(dwSize);
    if (!pUser || !GetTokenInformation(g_env.hProcessToken, TokenUser, pUser, dwSize, &dwSize)) {
        if (pUser) free(pUser);
        return false;
    }
    DWORD userSidLen = GetLengthSid(pUser->User.Sid);
    g_env.pProcessUserSid = (PSID)malloc(userSidLen);
    if (!g_env.pProcessUserSid || !CopySid(userSidLen, g_env.pProcessUserSid, pUser->User.Sid)) {
        free(pUser);
        return false;
    }
    free(pUser);

    /* 3. Retrieve Process Default TokenOwner SID */
    dwSize = 0;
    GetTokenInformation(g_env.hProcessToken, TokenOwner, NULL, 0, &dwSize);
    if (dwSize > 0) {
        PTOKEN_OWNER pOwner = (PTOKEN_OWNER)malloc(dwSize);
        if (pOwner && GetTokenInformation(g_env.hProcessToken, TokenOwner, pOwner, dwSize, &dwSize)) {
            DWORD ownerSidLen = GetLengthSid(pOwner->Owner);
            g_env.pProcessOwnerSid = (PSID)malloc(ownerSidLen);
            if (g_env.pProcessOwnerSid) {
                CopySid(ownerSidLen, g_env.pProcessOwnerSid, pOwner->Owner);
            }
        }
        if (pOwner) free(pOwner);
    }

    LPSTR sUser = NULL, sOwner = NULL;
    ConvertSidToStringSidA(g_env.pProcessUserSid, &sUser);
    ConvertSidToStringSidA(g_env.pProcessOwnerSid, &sOwner);
    printf("[+] Host Process User SID:  %s\n", sUser ? sUser : "(unknown)");
    printf("[+] Host Default Owner SID: %s\n", sOwner ? sOwner : "(unknown)");
    if (!EqualSid(g_env.pProcessUserSid, g_env.pProcessOwnerSid)) {
        printf("[i] Notice: Default TokenOwner differs from TokenUser (elevated / administrator context active)\n");
    }
    if (sUser) LocalFree(sUser);
    if (sOwner) LocalFree(sOwner);

    /* 4. Check AppContainer Context */
    dwSize = 0;
    GetTokenInformation(g_env.hProcessToken, TokenAppContainerSid, NULL, 0, &dwSize);
    if (dwSize > 0) {
        PTOKEN_APPCONTAINER_INFORMATION pAppInfo = (PTOKEN_APPCONTAINER_INFORMATION)malloc(dwSize);
        if (pAppInfo && GetTokenInformation(g_env.hProcessToken, TokenAppContainerSid, pAppInfo, dwSize, &dwSize)) {
            if (pAppInfo->TokenAppContainer) {
                DWORD appSidLen = GetLengthSid(pAppInfo->TokenAppContainer);
                g_env.pAppContainerSid = (PSID)malloc(appSidLen);
                if (g_env.pAppContainerSid) {
                    CopySid(appSidLen, g_env.pAppContainerSid, pAppInfo->TokenAppContainer);
                }
            }
        }
        if (pAppInfo) free(pAppInfo);
    }

    /* 5. Construct Synthetic Role & Well-Known SIDs */
    g_env.pScannerRoleSid = InitSidFromString(SCANNER_ROLE_SID_STR);
    g_env.pClientRoleSid  = InitSidFromString(CLIENT_ROLE_SID_STR);
    g_env.pOwnerRightsSid = InitSidFromString("S-1-3-4");
    g_env.pLowIntegritySid = InitSidFromString("S-1-16-4096");
    g_env.pMedIntegritySid = InitSidFromString("S-1-16-8192");

    if (!g_env.pScannerRoleSid || !g_env.pClientRoleSid || !g_env.pOwnerRightsSid ||
        !g_env.pLowIntegritySid || !g_env.pMedIntegritySid) {
        printf("[!] Failed to initialize required security identifiers\n");
        return false;
    }

    /* 6. Create Scanner Restricted Token (Restricting SIDs: [User, ScannerRoleSid]) */
    SID_AND_ATTRIBUTES saScanner[2];
    saScanner[0].Sid = g_env.pProcessUserSid;
    saScanner[0].Attributes = 0;
    saScanner[1].Sid = g_env.pScannerRoleSid;
    saScanner[1].Attributes = 0;

    if (!CreateRestrictedToken(g_env.hProcessToken, 0, 0, NULL, 0, NULL, 2, saScanner, &g_env.hScannerRestrictedToken)) {
        printf("[!] CreateRestrictedToken(Scanner) failed: Error %lu\n", GetLastError());
        return false;
    }
    if (!DuplicateTokenEx(g_env.hScannerRestrictedToken, MAXIMUM_ALLOWED, NULL,
                          SecurityImpersonation, TokenImpersonation, &g_env.hScannerImpersonationToken)) {
        printf("[!] DuplicateTokenEx(Scanner) failed: Error %lu\n", GetLastError());
        return false;
    }

    /* 7. Create Client Restricted Token (Restricting SIDs: [User, ClientRoleSid]) */
    SID_AND_ATTRIBUTES saClient[2];
    saClient[0].Sid = g_env.pProcessUserSid;
    saClient[0].Attributes = 0;
    saClient[1].Sid = g_env.pClientRoleSid;
    saClient[1].Attributes = 0;

    if (!CreateRestrictedToken(g_env.hProcessToken, 0, 0, NULL, 0, NULL, 2, saClient, &g_env.hClientRestrictedToken)) {
        printf("[!] CreateRestrictedToken(Client) failed: Error %lu\n", GetLastError());
        return false;
    }
    if (!DuplicateTokenEx(g_env.hClientRestrictedToken, MAXIMUM_ALLOWED, NULL,
                          SecurityImpersonation, TokenImpersonation, &g_env.hClientImpersonationToken)) {
        printf("[!] DuplicateTokenEx(Client) failed: Error %lu\n", GetLastError());
        return false;
    }

    /* 8. Create Low-Integrity Client Token */
    if (!DuplicateTokenEx(g_env.hProcessToken, MAXIMUM_ALLOWED, NULL,
                          SecurityImpersonation, TokenImpersonation, &g_env.hLowIntegrityImpersonationToken)) {
        printf("[!] DuplicateTokenEx for Low-Integrity Token failed: Error %lu\n", GetLastError());
        return false;
    }
    TOKEN_MANDATORY_LABEL tml = { 0 };
    tml.Label.Sid = g_env.pLowIntegritySid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    if (!SetTokenInformation(g_env.hLowIntegrityImpersonationToken, TokenIntegrityLevel,
                             &tml, sizeof(TOKEN_MANDATORY_LABEL) + GetLengthSid(g_env.pLowIntegritySid))) {
        printf("[!] SetTokenInformation(TokenIntegrityLevel -> Low) failed: Error %lu\n", GetLastError());
        return false;
    }

    /* 9. Rigorous Verification of LowClient Token Properties */
    dwSize = 0;
    GetTokenInformation(g_env.hLowIntegrityImpersonationToken, TokenUser, NULL, 0, &dwSize);
    PTOKEN_USER pLowUser = (PTOKEN_USER)malloc(dwSize);
    if (!pLowUser || !GetTokenInformation(g_env.hLowIntegrityImpersonationToken, TokenUser, pLowUser, dwSize, &dwSize) ||
        !EqualSid(pLowUser->User.Sid, g_env.pProcessUserSid)) {
        printf("[!] LowClient TokenUser does not match process user SID!\n");
        if (pLowUser) free(pLowUser);
        return false;
    }
    free(pLowUser);

    dwSize = 0;
    GetTokenInformation(g_env.hLowIntegrityImpersonationToken, TokenRestrictedSids, NULL, 0, &dwSize);
    if (dwSize > 0) {
        PTOKEN_GROUPS pRestricted = (PTOKEN_GROUPS)malloc(dwSize);
        if (pRestricted && GetTokenInformation(g_env.hLowIntegrityImpersonationToken, TokenRestrictedSids, pRestricted, dwSize, &dwSize)) {
            if (pRestricted->GroupCount != 0) {
                printf("[!] LowClient TokenRestrictedSids has %lu unexpected entries! Expected 0.\n", pRestricted->GroupCount);
                free(pRestricted);
                return false;
            }
        }
        if (pRestricted) free(pRestricted);
    }

    dwSize = 0;
    GetTokenInformation(g_env.hLowIntegrityImpersonationToken, TokenIntegrityLevel, NULL, 0, &dwSize);
    PTOKEN_MANDATORY_LABEL pLabel = (PTOKEN_MANDATORY_LABEL)malloc(dwSize);
    if (!pLabel || !GetTokenInformation(g_env.hLowIntegrityImpersonationToken, TokenIntegrityLevel, pLabel, dwSize, &dwSize)) {
        printf("[!] Failed to verify LowClient TokenIntegrityLevel!\n");
        if (pLabel) free(pLabel);
        return false;
    }
    PUCHAR pSubAuthCount = GetSidSubAuthorityCount(pLabel->Label.Sid);
    if (!pSubAuthCount || *pSubAuthCount == 0 || *GetSidSubAuthority(pLabel->Label.Sid, *pSubAuthCount - 1) != SECURITY_MANDATORY_LOW_RID) {
        printf("[!] LowClient integrity RID is not SECURITY_MANDATORY_LOW_RID!\n");
        free(pLabel);
        return false;
    }
    free(pLabel);

    printf("[+] Verified: Scanner Role Impersonation Token Initialized\n");
    printf("[+] Verified: Client Role Impersonation Token Initialized\n");
    printf("[+] Verified: LowClient Token Initialized (User matched, 0 Restricted SIDs, Low Mandatory Label confirmed)\n");

    g_env.env_initialized = true;
    return true;
}

void CleanupEnvironment(void) {
    if (g_env.hScannerImpersonationToken) CloseHandle(g_env.hScannerImpersonationToken);
    if (g_env.hScannerRestrictedToken) CloseHandle(g_env.hScannerRestrictedToken);
    if (g_env.hClientImpersonationToken) CloseHandle(g_env.hClientImpersonationToken);
    if (g_env.hClientRestrictedToken) CloseHandle(g_env.hClientRestrictedToken);
    if (g_env.hLowIntegrityImpersonationToken) CloseHandle(g_env.hLowIntegrityImpersonationToken);
    if (g_env.hProcessToken) CloseHandle(g_env.hProcessToken);

    if (g_env.pProcessUserSid) free(g_env.pProcessUserSid);
    if (g_env.pProcessOwnerSid) free(g_env.pProcessOwnerSid);
    if (g_env.pAppContainerSid) free(g_env.pAppContainerSid);
    if (g_env.pScannerRoleSid) LocalFree(g_env.pScannerRoleSid);
    if (g_env.pClientRoleSid) LocalFree(g_env.pClientRoleSid);
    if (g_env.pOwnerRightsSid) LocalFree(g_env.pOwnerRightsSid);
    if (g_env.pLowIntegritySid) LocalFree(g_env.pLowIntegritySid);
    if (g_env.pMedIntegritySid) LocalFree(g_env.pMedIntegritySid);

    memset(&g_env, 0, sizeof(g_env));
}

/*
 * ----------------------------------------------------------------------------
 * Unified DACL Builder: Controlled Inclusion of OWNER RIGHTS (S-1-3-4)
 * ----------------------------------------------------------------------------
 */
PACL CreateDacl(bool includeOwnerRights) {
    DWORD aclSize = sizeof(ACL) +
        (includeOwnerRights ? (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(g_env.pOwnerRightsSid)) : 0) +
        (g_env.pAppContainerSid ? (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(g_env.pAppContainerSid)) : 0) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(g_env.pProcessUserSid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(g_env.pScannerRoleSid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(g_env.pClientRoleSid);

    PACL pDacl = (PACL)malloc(aclSize);
    if (!pDacl) return NULL;
    if (!InitializeAcl(pDacl, aclSize, ACL_REVISION)) {
        free(pDacl);
        return NULL;
    }

    /* 1. OWNER RIGHTS: READ_CONTROL only (if requested) */
    if (includeOwnerRights) {
        AddAccessAllowedAce(pDacl, ACL_REVISION, READ_CONTROL, g_env.pOwnerRightsSid);
    }

    /* 2. AppContainer (Hardened to CLIENT_ACCESS_MASK) */
    if (g_env.pAppContainerSid) {
        AddAccessAllowedAce(pDacl, ACL_REVISION, CLIENT_ACCESS_MASK, g_env.pAppContainerSid);
    }

    /* 3. Base Process User: Full Server Pipe Access */
    AddAccessAllowedAce(pDacl, ACL_REVISION, SERVER_ACCESS_MASK, g_env.pProcessUserSid);

    /* 4. Scanner Role SID: Full Server Pipe Access */
    AddAccessAllowedAce(pDacl, ACL_REVISION, SERVER_ACCESS_MASK, g_env.pScannerRoleSid);

    /* 5. Client Role SID: Standard Client Pipe Access */
    AddAccessAllowedAce(pDacl, ACL_REVISION, CLIENT_ACCESS_MASK, g_env.pClientRoleSid);

    return pDacl;
}

/*
 * ============================================================================
 * TEST IMPLEMENTATIONS (T01 through T11b + T-EXTRA-01/02)
 * ============================================================================
 */

/*
 * ----------------------------------------------------------------------------
 * T01: Server Named Pipe Initialization
 * ----------------------------------------------------------------------------
 */
void Run_T01(void) {
    const char *testId = "T01";
    const char *testName = "Server Named Pipe Initialization";

    PACL pDacl = CreateDacl(true);
    if (!pDacl) {
        RecordResult(1, testId, testName, "CreateDacl", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
        return;
    }

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    PSID pExpectedOwner = GetEffectiveTokenOwner();
    HANDLE hServer = CreateNamedPipeW(
        PIPE_T01,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa
    );
    DWORD err = (hServer == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    bool ownerMatches = false;
    if (hServer != INVALID_HANDLE_VALUE) {
        ownerMatches = VerifyPipeOwner(hServer, pExpectedOwner);
        CloseHandle(hServer);
    }
    if (pExpectedOwner) free(pExpectedOwner);
    free(pDacl);

    if (hServer != INVALID_HANDLE_VALUE && ownerMatches) {
        RecordResult(1, testId, testName, "CreateNamedPipeW", "Process",
                     PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, 0,
                     STATUS_PASS, "Initial server pipe instance created and owner verified");
    } else {
        RecordResult(1, testId, testName, "CreateNamedPipeW", "Process",
                     PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, err,
                     STATUS_FAIL, ownerMatches ? "Creation failed" : "Owner verification mismatch");
    }
}

/*
 * ----------------------------------------------------------------------------
 * T02: Client Connect with Authorized Mask
 * ----------------------------------------------------------------------------
 */
void Run_T02(void) {
    const char *testId = "T02";
    const char *testName = "Client Connect Authorized Mask";

    PACL pDacl = CreateDacl(true);
    if (!pDacl) {
        RecordResult(2, testId, testName, "CreateDacl", "Setup", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
        return;
    }

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    HANDLE hServer = CreateNamedPipeW(
        PIPE_T02,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa
    );

    if (hServer == INVALID_HANDLE_VALUE) {
        RecordResult(2, testId, testName, "CreateNamedPipeW", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Server pipe setup failed");
        free(pDacl);
        return;
    }

    if (!AssertImpersonate(g_env.hClientImpersonationToken, "ClientRole") ||
        !VerifyThreadIdentity(g_env.pProcessUserSid, g_env.pClientRoleSid)) {
        RecordResult(2, testId, testName, "AssertImpersonate", "ClientRole", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Client impersonation verification failed");
        AssertRevertToSelf();
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    HANDLE hClient = CreateFileW(
        PIPE_T02,
        CLIENT_ACCESS_MASK,
        0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
    );
    DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    AssertRevertToSelf();
    if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
    CloseHandle(hServer);
    free(pDacl);

    if (hClient != INVALID_HANDLE_VALUE) {
        RecordResult(2, testId, testName, "CreateFileW", "ClientRole", CLIENT_ACCESS_MASK, 0,
                     STATUS_PASS, "Client connected successfully with authorized mask");
    } else {
        RecordResult(2, testId, testName, "CreateFileW", "ClientRole", CLIENT_ACCESS_MASK, err,
                     STATUS_FAIL, "Client failed to connect with authorized mask");
    }
}

/*
 * ----------------------------------------------------------------------------
 * T03: Duplex Length-Prefixed Framing (Safe Overlapped I/O, Single-Threaded)
 * ----------------------------------------------------------------------------
 */
void Run_T03(void) {
    const char *testId = "T03";
    const char *testName = "Duplex Length-Prefixed Framing I/O";

    PACL pDacl = CreateDacl(true);
    if (!pDacl) {
        RecordResult(3, testId, testName, "CreateDacl", "Setup", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
        return;
    }

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    PSID pExpectedOwner = GetEffectiveTokenOwner();
    HANDLE hServer = CreateNamedPipeW(
        PIPE_T03,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa
    );

    if (hServer == INVALID_HANDLE_VALUE) {
        RecordResult(3, testId, testName, "CreateNamedPipeW", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Server pipe setup failed");
        if (pExpectedOwner) free(pExpectedOwner);
        free(pDacl);
        return;
    }

    if (!VerifyPipeOwner(hServer, pExpectedOwner)) {
        RecordResult(3, testId, testName, "VerifyPipeOwner", "Process", 0, 0,
                     STATUS_TEST_SETUP_FAILURE, "Pipe owner mismatch");
        if (pExpectedOwner) free(pExpectedOwner);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }
    if (pExpectedOwner) free(pExpectedOwner);

    /* 1. Issue Overlapped ConnectNamedPipe */
    OVERLAPPED ovConnect = { 0 };
    ovConnect.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL bConnected = ConnectNamedPipe(hServer, &ovConnect);
    DWORD connectErr = GetLastError();

    bool serverConnected = false;
    if (bConnected) {
        serverConnected = true;
    } else if (connectErr == ERROR_PIPE_CONNECTED) {
        serverConnected = true;
    } else if (connectErr == ERROR_IO_PENDING) {
        /* Pending connection */
    } else {
        RecordResult(3, testId, testName, "ConnectNamedPipe", "Server", 0, connectErr,
                     STATUS_TEST_SETUP_FAILURE, "ConnectNamedPipe failed");
        CloseHandle(ovConnect.hEvent);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    /* 2. Client Opens Pipe with FILE_FLAG_OVERLAPPED (Default byte-read mode) */
    if (!AssertImpersonate(g_env.hClientImpersonationToken, "ClientRole") ||
        !VerifyThreadIdentity(g_env.pProcessUserSid, g_env.pClientRoleSid)) {
        RecordResult(3, testId, testName, "AssertImpersonate", "ClientRole", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Client impersonation failed");
        AssertRevertToSelf();
        CancelIoEx(hServer, &ovConnect);
        WaitForSingleObject(ovConnect.hEvent, 200);
        CloseHandle(ovConnect.hEvent);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    HANDLE hClient = CreateFileW(
        PIPE_T03,
        CLIENT_ACCESS_MASK,
        0, NULL, OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        NULL
    );
    DWORD clientOpenErr = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    AssertRevertToSelf();

    if (hClient == INVALID_HANDLE_VALUE) {
        RecordResult(3, testId, testName, "CreateFileW", "ClientRole", CLIENT_ACCESS_MASK, clientOpenErr,
                     STATUS_FAIL, "Client failed to open pipe for overlapped I/O");
        CancelIoEx(hServer, &ovConnect);
        WaitForSingleObject(ovConnect.hEvent, 200);
        CloseHandle(ovConnect.hEvent);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    /* Complete Server Connection wait if pending */
    if (!serverConnected) {
        DWORD waitRes = WaitForSingleObject(ovConnect.hEvent, 2000);
        if (waitRes == WAIT_OBJECT_0) {
            DWORD dwDummy = 0;
            if (GetOverlappedResult(hServer, &ovConnect, &dwDummy, FALSE)) {
                serverConnected = true;
            }
        } else {
            CancelIoEx(hServer, &ovConnect);
            WaitForSingleObject(ovConnect.hEvent, 300);
        }
    }
    CloseHandle(ovConnect.hEvent);

    if (!serverConnected) {
        RecordResult(3, testId, testName, "ConnectNamedPipe", "Server", 0, 0,
                     STATUS_FAIL, "Server failed to complete connection handshake");
        CloseHandle(hClient);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    /* 3. Build Request Wire Frame (4 bytes length + 32 bytes payload = 36 bytes) */
    uint8_t reqWireFrame[T03_FRAME_TOTAL_LEN];
    uint32_t reqPayloadLen = T03_PAYLOAD_LEN;
    memcpy(reqWireFrame, &reqPayloadLen, 4);
    memcpy(reqWireFrame + 4, T03_REQ_PAYLOAD, T03_PAYLOAD_LEN);

    /* Client Writes Request Frame */
    OVERLAPPED ovClientWrite = { 0 };
    ovClientWrite.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD bytesWritten = 0;
    BOOL writeOk = WriteFile(hClient, reqWireFrame, T03_FRAME_TOTAL_LEN, &bytesWritten, &ovClientWrite);
    if (!writeOk && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ovClientWrite.hEvent, 2000) == WAIT_OBJECT_0) {
            GetOverlappedResult(hClient, &ovClientWrite, &bytesWritten, FALSE);
        } else {
            CancelIoEx(hClient, &ovClientWrite);
            WaitForSingleObject(ovClientWrite.hEvent, 300);
        }
    }
    CloseHandle(ovClientWrite.hEvent);

    if (bytesWritten != T03_FRAME_TOTAL_LEN) {
        RecordResult(3, testId, testName, "WriteFile", "ClientRole", 0, GetLastError(),
                     STATUS_FAIL, "Client failed to write full 36-byte request frame");
        CloseHandle(hClient);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    /* 4. Server Reads Request Frame in Message Mode */
    OVERLAPPED ovServerRead = { 0 };
    ovServerRead.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    uint8_t serverRxBuf[T03_MAX_FRAME_LEN];
    DWORD bytesReadServer = 0;
    BOOL readOk = ReadFile(hServer, serverRxBuf, sizeof(serverRxBuf), &bytesReadServer, &ovServerRead);
    if (!readOk && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ovServerRead.hEvent, 2000) == WAIT_OBJECT_0) {
            GetOverlappedResult(hServer, &ovServerRead, &bytesReadServer, FALSE);
        } else {
            CancelIoEx(hServer, &ovServerRead);
            WaitForSingleObject(ovServerRead.hEvent, 300);
        }
    }
    CloseHandle(ovServerRead.hEvent);

    if (bytesReadServer != T03_FRAME_TOTAL_LEN) {
        RecordResult(3, testId, testName, "ReadFile", "Server", 0, GetLastError(),
                     STATUS_FAIL, "Server did not receive exact 36-byte message frame");
        CloseHandle(hClient);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    /* Validate Request Content */
    uint32_t rxReqLen = *(uint32_t*)serverRxBuf;
    if (rxReqLen != T03_PAYLOAD_LEN || memcmp(serverRxBuf + 4, T03_REQ_PAYLOAD, T03_PAYLOAD_LEN) != 0) {
        RecordResult(3, testId, testName, "ValidatePayload", "Server", 0, 0,
                     STATUS_FAIL, "Server received corrupted request payload content");
        CloseHandle(hClient);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    /* 5. Server Writes Response Wire Frame */
    uint8_t respWireFrame[T03_FRAME_TOTAL_LEN];
    uint32_t respPayloadLen = T03_PAYLOAD_LEN;
    memcpy(respWireFrame, &respPayloadLen, 4);
    memcpy(respWireFrame + 4, T03_RESP_PAYLOAD, T03_PAYLOAD_LEN);

    OVERLAPPED ovServerWrite = { 0 };
    ovServerWrite.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD bytesWrittenServer = 0;
    writeOk = WriteFile(hServer, respWireFrame, T03_FRAME_TOTAL_LEN, &bytesWrittenServer, &ovServerWrite);
    if (!writeOk && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ovServerWrite.hEvent, 2000) == WAIT_OBJECT_0) {
            GetOverlappedResult(hServer, &ovServerWrite, &bytesWrittenServer, FALSE);
        } else {
            CancelIoEx(hServer, &ovServerWrite);
            WaitForSingleObject(ovServerWrite.hEvent, 300);
        }
    }
    CloseHandle(ovServerWrite.hEvent);

    if (bytesWrittenServer != T03_FRAME_TOTAL_LEN) {
        RecordResult(3, testId, testName, "WriteFile", "Server", 0, GetLastError(),
                     STATUS_FAIL, "Server failed to write full 36-byte response frame");
        CloseHandle(hClient);
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    /* 6. Client Reads Exact 36 Bytes Using Byte-Mode Stream Loop */
    uint8_t clientRxBuf[T03_FRAME_TOTAL_LEN];
    DWORD totalClientRead = 0;
    bool clientReadOk = true;

    while (totalClientRead < T03_FRAME_TOTAL_LEN) {
        OVERLAPPED ovClientRead = { 0 };
        ovClientRead.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD chunkRead = 0;
        DWORD toRead = T03_FRAME_TOTAL_LEN - totalClientRead;

        readOk = ReadFile(hClient, clientRxBuf + totalClientRead, toRead, &chunkRead, &ovClientRead);
        if (!readOk) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                if (WaitForSingleObject(ovClientRead.hEvent, 2000) == WAIT_OBJECT_0) {
                    GetOverlappedResult(hClient, &ovClientRead, &chunkRead, FALSE);
                } else {
                    CancelIoEx(hClient, &ovClientRead);
                    WaitForSingleObject(ovClientRead.hEvent, 300);
                    clientReadOk = false;
                }
            } else {
                clientReadOk = false;
            }
        }
        CloseHandle(ovClientRead.hEvent);
        if (!clientReadOk || chunkRead == 0) {
            clientReadOk = false;
            break;
        }
        totalClientRead += chunkRead;
    }

    /* 7. Teardown: Disconnect server, close handles */
    DisconnectNamedPipe(hServer);
    CloseHandle(hClient);
    CloseHandle(hServer);
    free(pDacl);

    if (!clientReadOk || totalClientRead != T03_FRAME_TOTAL_LEN) {
        RecordResult(3, testId, testName, "ReadExact", "ClientRole", 0, GetLastError(),
                     STATUS_FAIL, "Client failed to stream exact 36-byte response frame");
        return;
    }

    /* Validate Response Content */
    uint32_t rxRespLen = *(uint32_t*)clientRxBuf;
    if (rxRespLen == T03_PAYLOAD_LEN && memcmp(clientRxBuf + 4, T03_RESP_PAYLOAD, T03_PAYLOAD_LEN) == 0) {
        RecordResult(3, testId, testName, "DuplexFramingVerification", "DuplexRoles", 0, 0,
                     STATUS_PASS, "Length-prefixed request & response verified byte-exact");
    } else {
        RecordResult(3, testId, testName, "ValidatePayload", "ClientRole", 0, 0,
                     STATUS_FAIL, "Client received corrupted response payload content");
    }
}

/*
 * ----------------------------------------------------------------------------
 * T04: Client Instance Creation Denial (FILE_CREATE_PIPE_INSTANCE)
 * ----------------------------------------------------------------------------
 */
void Run_T04(void) {
    const char *testId = "T04";
    const char *testName = "Client CreateNamedPipeW Denial";

    PACL pDacl = CreateDacl(true);
    if (!pDacl) {
        RecordResult(4, testId, testName, "CreateDacl", "Setup", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
        return;
    }

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    /* Initial server instance created with nMaxInstances = 3 (slots available) */
    HANDLE hServer = CreateNamedPipeW(
        PIPE_T04,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &sa
    );

    if (hServer == INVALID_HANDLE_VALUE) {
        RecordResult(4, testId, testName, "CreateNamedPipeW[1]", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Server initial instance failed");
        free(pDacl);
        return;
    }

    /* Impersonate Client Role (Lacks FILE_CREATE_PIPE_INSTANCE / 0x0004) */
    if (!AssertImpersonate(g_env.hClientImpersonationToken, "ClientRole") ||
        !VerifyThreadIdentity(g_env.pProcessUserSid, g_env.pClientRoleSid)) {
        RecordResult(4, testId, testName, "AssertImpersonate", "ClientRole", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Client impersonation verification failed");
        AssertRevertToSelf();
        CloseHandle(hServer);
        free(pDacl);
        return;
    }

    /* Attempt to create secondary pipe instance under Client identity */
    HANDLE hPipeClient = CreateNamedPipeW(
        PIPE_T04,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &sa
    );
    DWORD err = (hPipeClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    AssertRevertToSelf();
    if (hPipeClient != INVALID_HANDLE_VALUE) CloseHandle(hPipeClient);
    CloseHandle(hServer);
    free(pDacl);

    if (hPipeClient == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED) {
        RecordResult(4, testId, testName, "CreateNamedPipeW", "ClientRole", PIPE_ACCESS_DUPLEX, err,
                     STATUS_PASS, "Client denied server instance creation (ERROR_ACCESS_DENIED)");
    } else if (err == ERROR_PIPE_BUSY) {
        RecordResult(4, testId, testName, "CreateNamedPipeW", "ClientRole", PIPE_ACCESS_DUPLEX, err,
                     STATUS_FAIL, "Unexpected capacity error (ERROR_PIPE_BUSY) instead of DACL denial");
    } else {
        RecordResult(4, testId, testName, "CreateNamedPipeW", "ClientRole", PIPE_ACCESS_DUPLEX, err,
                     STATUS_FAIL, "Failed: Call succeeded or returned unexpected error");
    }
}

/*
 * ----------------------------------------------------------------------------
 * T05 Suite: Client Mutation Denials (T05a: WRITE_DAC, T05b: WRITE_OWNER, T05c: Both)
 * ----------------------------------------------------------------------------
 */
void Run_T05_Suite(void) {
    const char *testIds[3]   = { "T05a", "T05b", "T05c" };
    const char *testNames[3] = { "Client Open WRITE_DAC", "Client Open WRITE_OWNER", "Client Open WRITE_DAC | WRITE_OWNER" };
    DWORD masks[3]           = { CLIENT_WRITE_DAC, CLIENT_WRITE_OWNER, CLIENT_WRITE_BOTH };

    for (int i = 0; i < 3; i++) {
        PACL pDacl = CreateDacl(true);
        if (!pDacl) {
            RecordResult(5 + i, testIds[i], testNames[i], "CreateDacl", "Setup", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
            continue;
        }

        SECURITY_DESCRIPTOR sd;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

        HANDLE hServer = CreateNamedPipeW(
            PIPE_T05,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_WAIT,
            1, 4096, 4096, 0, &sa
        );

        if (hServer == INVALID_HANDLE_VALUE) {
            RecordResult(5 + i, testIds[i], testNames[i], "CreateNamedPipeW", "Process", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Server pipe setup failed");
            free(pDacl);
            continue;
        }

        if (!AssertImpersonate(g_env.hClientImpersonationToken, "ClientRole") ||
            !VerifyThreadIdentity(g_env.pProcessUserSid, g_env.pClientRoleSid)) {
            RecordResult(5 + i, testIds[i], testNames[i], "AssertImpersonate", "ClientRole", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Client impersonation verification failed");
            AssertRevertToSelf();
            CloseHandle(hServer);
            free(pDacl);
            continue;
        }

        HANDLE hClient = CreateFileW(
            PIPE_T05,
            masks[i],
            0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
        );
        DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

        AssertRevertToSelf();
        if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
        CloseHandle(hServer);
        free(pDacl);

        if (hClient == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED) {
            RecordResult(5 + i, testIds[i], testNames[i], "CreateFileW", "ClientRole", masks[i], err,
                         STATUS_PASS, "Client denied unauthorized mutation right (ERROR_ACCESS_DENIED)");
        } else {
            RecordResult(5 + i, testIds[i], testNames[i], "CreateFileW", "ClientRole", masks[i], err,
                         STATUS_FAIL, "Expected ERROR_ACCESS_DENIED");
        }
    }
}

/*
 * ----------------------------------------------------------------------------
 * T06 Suite: Server Mutation Denials (T06a: WRITE_DAC, T06b: WRITE_OWNER, T06c: Both)
 * ----------------------------------------------------------------------------
 */
void Run_T06_Suite(void) {
    const char *testIds[3]   = { "T06a", "T06b", "T06c" };
    const char *testNames[3] = { "Server Create WRITE_DAC", "Server Create WRITE_OWNER", "Server Create WRITE_DAC | WRITE_OWNER" };
    DWORD openModes[3]       = {
        PIPE_ACCESS_DUPLEX | WRITE_DAC,
        PIPE_ACCESS_DUPLEX | WRITE_OWNER,
        PIPE_ACCESS_DUPLEX | WRITE_DAC | WRITE_OWNER
    };
    DWORD accessMasks[3]     = { SERVER_WRITE_DAC, SERVER_WRITE_OWNER, SERVER_WRITE_BOTH };

    for (int i = 0; i < 3; i++) {
        PACL pDacl = CreateDacl(true);
        if (!pDacl) {
            RecordResult(8 + i, testIds[i], testNames[i], "CreateDacl", "Setup", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
            continue;
        }

        SECURITY_DESCRIPTOR sd;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

        /* Primary instance created with nMaxInstances = 3 */
        PSID pExpectedOwner = GetEffectiveTokenOwner();
        HANDLE hServerPrimary = CreateNamedPipeW(
            PIPE_T06_MAIN,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_WAIT,
            3, 4096, 4096, 0, &sa
        );

        if (hServerPrimary == INVALID_HANDLE_VALUE) {
            RecordResult(8 + i, testIds[i], testNames[i], "CreateNamedPipeW[1]", "Process", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Primary server pipe failed");
            if (pExpectedOwner) free(pExpectedOwner);
            free(pDacl);
            continue;
        }

        if (!VerifyPipeOwner(hServerPrimary, pExpectedOwner)) {
            RecordResult(8 + i, testIds[i], testNames[i], "VerifyPipeOwner", "Process", 0, 0,
                         STATUS_TEST_SETUP_FAILURE, "Pipe owner mismatch");
            if (pExpectedOwner) free(pExpectedOwner);
            CloseHandle(hServerPrimary);
            free(pDacl);
            continue;
        }
        if (pExpectedOwner) free(pExpectedOwner);

        /* Impersonate Scanner Role */
        if (!AssertImpersonate(g_env.hScannerImpersonationToken, "ScannerRole") ||
            !VerifyThreadIdentity(g_env.pProcessUserSid, g_env.pScannerRoleSid)) {
            RecordResult(8 + i, testIds[i], testNames[i], "AssertImpersonate", "ScannerRole", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Scanner impersonation verification failed");
            AssertRevertToSelf();
            CloseHandle(hServerPrimary);
            free(pDacl);
            continue;
        }

        /* Attempt secondary server instance on slot 2 */
        HANDLE hPipeAttempt = CreateNamedPipeW(
            PIPE_T06_MAIN,
            openModes[i],
            PIPE_TYPE_MESSAGE | PIPE_WAIT,
            3, 4096, 4096, 0, &sa
        );
        DWORD err = (hPipeAttempt == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

        AssertRevertToSelf();
        if (hPipeAttempt != INVALID_HANDLE_VALUE) CloseHandle(hPipeAttempt);
        CloseHandle(hServerPrimary);
        free(pDacl);

        if (hPipeAttempt == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED) {
            RecordResult(8 + i, testIds[i], testNames[i], "CreateNamedPipeW", "ScannerRole", accessMasks[i], err,
                         STATUS_PASS, "Server endpoint denied ungranted rights under OWNER RIGHTS (ERROR_ACCESS_DENIED)");
        } else {
            RecordResult(8 + i, testIds[i], testNames[i], "CreateNamedPipeW", "ScannerRole", accessMasks[i], err,
                         STATUS_FAIL, "Expected ERROR_ACCESS_DENIED on server endpoint");
        }
    }
}

/*
 * ----------------------------------------------------------------------------
 * T06-CTRL: Positive Control Server Instance (Without S-1-3-4)
 * ----------------------------------------------------------------------------
 */
void Run_T06_CTRL(void) {
    const char *testId = "T06-CTRL";
    const char *testName = "Server Positive Control (No S-1-3-4)";

    /* DACL created WITHOUT OWNER RIGHTS */
    PACL pDacl = CreateDacl(false);
    if (!pDacl) {
        RecordResult(11, testId, testName, "CreateDacl", "Setup", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create control DACL");
        return;
    }

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    PSID pExpectedOwner = GetEffectiveTokenOwner();
    HANDLE hServerPrimary = CreateNamedPipeW(
        PIPE_T06_CTRL,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &sa
    );

    if (hServerPrimary == INVALID_HANDLE_VALUE) {
        RecordResult(11, testId, testName, "CreateNamedPipeW[1]", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Primary control server pipe failed");
        if (pExpectedOwner) free(pExpectedOwner);
        free(pDacl);
        return;
    }

    if (!VerifyPipeOwner(hServerPrimary, pExpectedOwner)) {
        RecordResult(11, testId, testName, "VerifyPipeOwner", "Process", 0, 0,
                     STATUS_TEST_SETUP_FAILURE, "Pipe owner mismatch");
        if (pExpectedOwner) free(pExpectedOwner);
        CloseHandle(hServerPrimary);
        free(pDacl);
        return;
    }
    if (pExpectedOwner) free(pExpectedOwner);

    if (!AssertImpersonate(g_env.hScannerImpersonationToken, "ScannerRole") ||
        !VerifyThreadIdentity(g_env.pProcessUserSid, g_env.pScannerRoleSid)) {
        RecordResult(11, testId, testName, "AssertImpersonate", "ScannerRole", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Scanner impersonation verification failed");
        AssertRevertToSelf();
        CloseHandle(hServerPrimary);
        free(pDacl);
        return;
    }

    /* Attempt secondary instance with WRITE_DAC on S-1-3-4 free pipe */
    HANDLE hPipeSecondary = CreateNamedPipeW(
        PIPE_T06_CTRL,
        PIPE_ACCESS_DUPLEX | WRITE_DAC,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &sa
    );
    DWORD err = (hPipeSecondary == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    AssertRevertToSelf();
    if (hPipeSecondary != INVALID_HANDLE_VALUE) CloseHandle(hPipeSecondary);
    CloseHandle(hServerPrimary);
    free(pDacl);

    if (hPipeSecondary != INVALID_HANDLE_VALUE) {
        RecordResult(11, testId, testName, "CreateNamedPipeW[2]", "ScannerRole", SERVER_WRITE_DAC, err,
                     STATUS_PASS, "Control: Secondary server instance succeeded when S-1-3-4 absent");
    } else {
        RecordResult(11, testId, testName, "CreateNamedPipeW[2]", "ScannerRole", SERVER_WRITE_DAC, err,
                     STATUS_FAIL, "Control failed: Secondary instance unexpectedly failed");
    }
}

/*
 * ----------------------------------------------------------------------------
 * T07 Suite: OWNER RIGHTS Matrix (T07a Control, T07b WRITE_DAC, T07c READ_CONTROL, T07d WRITE_OWNER)
 * ----------------------------------------------------------------------------
 */
void Run_T07_Suite(void) {
    /* ------------------------------------------------------------------------
     * T07a: Owner Positive Control WRITE_DAC (Without S-1-3-4)
     * ------------------------------------------------------------------------ */
    {
        const char *testId = "T07a";
        const char *testName = "Owner Positive Control WRITE_DAC (No S-1-3-4)";

        PACL pDacl = CreateDacl(false); /* No S-1-3-4 */
        SECURITY_DESCRIPTOR sd;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

        PSID pExpectedOwner = GetEffectiveTokenOwner();
        HANDLE hServer = CreateNamedPipeW(
            PIPE_T07_CTRL,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_WAIT,
            1, 4096, 4096, 0, &sa
        );

        if (hServer == INVALID_HANDLE_VALUE || !VerifyPipeOwner(hServer, pExpectedOwner)) {
            RecordResult(12, testId, testName, "CreateNamedPipeW", "ProcessOwner", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Pipe creation or owner check failed");
            if (hServer != INVALID_HANDLE_VALUE) CloseHandle(hServer);
            if (pExpectedOwner) free(pExpectedOwner);
            free(pDacl);
        } else {
            if (pExpectedOwner) free(pExpectedOwner);
            /* Owner connects with WRITE_DAC (Unimpersonated process owner) */
            HANDLE hClient = CreateFileW(
                PIPE_T07_CTRL,
                WRITE_DAC,
                0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
            );
            DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
            if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
            CloseHandle(hServer);
            free(pDacl);

            if (hClient != INVALID_HANDLE_VALUE) {
                RecordResult(12, testId, testName, "CreateFileW", "ProcessOwner", WRITE_DAC, 0,
                             STATUS_PASS, "Control: Owner successfully opened WRITE_DAC when S-1-3-4 absent");
            } else {
                RecordResult(12, testId, testName, "CreateFileW", "ProcessOwner", WRITE_DAC, err,
                             STATUS_FAIL, "Control: Owner failed to open WRITE_DAC without S-1-3-4");
            }
        }
    }

    /* ------------------------------------------------------------------------
     * T07b: Owner WRITE_DAC Denial (With S-1-3-4)
     * ------------------------------------------------------------------------ */
    {
        const char *testId = "T07b";
        const char *testName = "Owner WRITE_DAC Denial (With S-1-3-4)";

        PACL pDacl = CreateDacl(true); /* S-1-3-4 present */
        SECURITY_DESCRIPTOR sd;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

        PSID pExpectedOwner = GetEffectiveTokenOwner();
        HANDLE hServer = CreateNamedPipeW(
            PIPE_T07_MAIN,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_WAIT,
            1, 4096, 4096, 0, &sa
        );

        if (hServer == INVALID_HANDLE_VALUE || !VerifyPipeOwner(hServer, pExpectedOwner)) {
            RecordResult(13, testId, testName, "CreateNamedPipeW", "ProcessOwner", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Pipe creation or owner check failed");
            if (hServer != INVALID_HANDLE_VALUE) CloseHandle(hServer);
            if (pExpectedOwner) free(pExpectedOwner);
            free(pDacl);
        } else {
            if (pExpectedOwner) free(pExpectedOwner);
            HANDLE hClient = CreateFileW(
                PIPE_T07_MAIN,
                WRITE_DAC,
                0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
            );
            DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
            if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
            CloseHandle(hServer);
            free(pDacl);

            if (hClient == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED) {
                RecordResult(13, testId, testName, "CreateFileW", "ProcessOwner", WRITE_DAC, err,
                             STATUS_PASS, "S-1-3-4 enforced: Owner denied implicit WRITE_DAC (ERROR_ACCESS_DENIED)");
            } else {
                RecordResult(13, testId, testName, "CreateFileW", "ProcessOwner", WRITE_DAC, err,
                             STATUS_FAIL, "Expected ERROR_ACCESS_DENIED for owner WRITE_DAC");
            }
        }
    }

    /* ------------------------------------------------------------------------
     * T07c: Owner READ_CONTROL Preservation (With S-1-3-4)
     * ------------------------------------------------------------------------ */
    {
        const char *testId = "T07c";
        const char *testName = "Owner READ_CONTROL Preservation (With S-1-3-4)";

        PACL pDacl = CreateDacl(true);
        SECURITY_DESCRIPTOR sd;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

        PSID pExpectedOwner = GetEffectiveTokenOwner();
        HANDLE hServer = CreateNamedPipeW(
            PIPE_T07_MAIN,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_WAIT,
            1, 4096, 4096, 0, &sa
        );

        if (hServer == INVALID_HANDLE_VALUE || !VerifyPipeOwner(hServer, pExpectedOwner)) {
            RecordResult(14, testId, testName, "CreateNamedPipeW", "ProcessOwner", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Pipe creation or owner check failed");
            if (hServer != INVALID_HANDLE_VALUE) CloseHandle(hServer);
            if (pExpectedOwner) free(pExpectedOwner);
            free(pDacl);
        } else {
            if (pExpectedOwner) free(pExpectedOwner);
            HANDLE hClient = CreateFileW(
                PIPE_T07_MAIN,
                READ_CONTROL,
                0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
            );
            DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
            if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
            CloseHandle(hServer);
            free(pDacl);

            if (hClient != INVALID_HANDLE_VALUE) {
                RecordResult(14, testId, testName, "CreateFileW", "ProcessOwner", READ_CONTROL, 0,
                             STATUS_PASS, "S-1-3-4 preserved: Owner retains explicit READ_CONTROL");
            } else {
                RecordResult(14, testId, testName, "CreateFileW", "ProcessOwner", READ_CONTROL, err,
                             STATUS_FAIL, "Owner failed to open pipe for READ_CONTROL");
            }
        }
    }

    /* ------------------------------------------------------------------------
     * T07d: Owner WRITE_OWNER Denial (DACL Check with Privilege Preflight)
     * ------------------------------------------------------------------------ */
    {
        const char *testId = "T07d";
        const char *testName = "Owner WRITE_OWNER Denial (Ordinary DACL Check)";

        /* Privilege Preflight: Verify SeTakeOwnershipPrivilege / SeRestorePrivilege */
        bool privEnabled = false;
        DWORD dwPrivSize = 0;
        GetTokenInformation(g_env.hProcessToken, TokenPrivileges, NULL, 0, &dwPrivSize);
        if (dwPrivSize > 0) {
            PTOKEN_PRIVILEGES pPrivs = (PTOKEN_PRIVILEGES)malloc(dwPrivSize);
            if (pPrivs && GetTokenInformation(g_env.hProcessToken, TokenPrivileges, pPrivs, dwPrivSize, &dwPrivSize)) {
                LUID takeOwnLuid, restoreLuid;
                LookupPrivilegeValueW(NULL, SE_TAKE_OWNERSHIP_NAME, &takeOwnLuid);
                LookupPrivilegeValueW(NULL, SE_RESTORE_NAME, &restoreLuid);

                for (DWORD i = 0; i < pPrivs->PrivilegeCount; i++) {
                    if ((pPrivs->Privileges[i].Luid.LowPart == takeOwnLuid.LowPart &&
                         pPrivs->Privileges[i].Luid.HighPart == takeOwnLuid.HighPart) ||
                        (pPrivs->Privileges[i].Luid.LowPart == restoreLuid.LowPart &&
                         pPrivs->Privileges[i].Luid.HighPart == restoreLuid.HighPart)) {
                        if (pPrivs->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) {
                            privEnabled = true;
                            break;
                        }
                    }
                }
            }
            if (pPrivs) free(pPrivs);
        }

        if (privEnabled) {
            RecordResult(15, testId, testName, "CheckPrivileges", "ProcessOwner", WRITE_OWNER, 0,
                         STATUS_TEST_SETUP_FAILURE, "SeTakeOwnership/Restore privilege is enabled; DACL check overridden");
        } else {
            PACL pDacl = CreateDacl(true);
            SECURITY_DESCRIPTOR sd;
            InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
            SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

            PSID pExpectedOwner = GetEffectiveTokenOwner();
            HANDLE hServer = CreateNamedPipeW(
                PIPE_T07_MAIN,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_WAIT,
                1, 4096, 4096, 0, &sa
            );

            if (hServer == INVALID_HANDLE_VALUE || !VerifyPipeOwner(hServer, pExpectedOwner)) {
                RecordResult(15, testId, testName, "CreateNamedPipeW", "ProcessOwner", 0, GetLastError(),
                             STATUS_TEST_SETUP_FAILURE, "Pipe creation or owner check failed");
                if (hServer != INVALID_HANDLE_VALUE) CloseHandle(hServer);
                if (pExpectedOwner) free(pExpectedOwner);
                free(pDacl);
            } else {
                if (pExpectedOwner) free(pExpectedOwner);
                HANDLE hClient = CreateFileW(
                    PIPE_T07_MAIN,
                    WRITE_OWNER,
                    0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
                );
                DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
                if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
                CloseHandle(hServer);
                free(pDacl);

                if (hClient == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED) {
                    RecordResult(15, testId, testName, "CreateFileW", "ProcessOwner", WRITE_OWNER, err,
                                 STATUS_PASS, "DACL denial: Owner denied WRITE_OWNER (unprivileged context verified)");
                } else {
                    RecordResult(15, testId, testName, "CreateFileW", "ProcessOwner", WRITE_OWNER, err,
                                 STATUS_FAIL, "Expected ERROR_ACCESS_DENIED for WRITE_OWNER");
                }
            }
        }
    }
}

/*
 * ----------------------------------------------------------------------------
 * T08: Pipe Instance Capacity Exhaustion Defense
 * ----------------------------------------------------------------------------
 */
void Run_T08(void) {
    const char *testId = "T08";
    const char *testName = "Pipe Capacity Exhaustion Defense";

    PACL pDacl = CreateDacl(true);
    if (!pDacl) {
        RecordResult(16, testId, testName, "CreateDacl", "Setup", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
        return;
    }

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    /* Configure pipe with strict capacity = 1 */
    HANDLE hServer1 = CreateNamedPipeW(
        PIPE_T08,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa
    );

    if (hServer1 == INVALID_HANDLE_VALUE) {
        RecordResult(16, testId, testName, "CreateNamedPipeW[1]", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Instance 1 creation failed");
        free(pDacl);
        return;
    }

    /* Attempt instance 2 to trigger capacity limit */
    HANDLE hServer2 = CreateNamedPipeW(
        PIPE_T08,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa
    );
    DWORD err = (hServer2 == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    if (hServer2 != INVALID_HANDLE_VALUE) CloseHandle(hServer2);
    CloseHandle(hServer1);
    free(pDacl);

    if (hServer2 == INVALID_HANDLE_VALUE && err == ERROR_PIPE_BUSY) {
        RecordResult(16, testId, testName, "CreateNamedPipeW[2]", "Process", PIPE_ACCESS_DUPLEX, err,
                     STATUS_PASS, "Capacity limit enforced: ERROR_PIPE_BUSY (231)");
    } else {
        RecordResult(16, testId, testName, "CreateNamedPipeW[2]", "Process", PIPE_ACCESS_DUPLEX, err,
                     STATUS_FAIL, "Expected ERROR_PIPE_BUSY upon capacity exhaustion");
    }
}

/*
 * ----------------------------------------------------------------------------
 * T09 Suite: Granular Client Denials (T09a: GENERIC_WRITE, T09b: 0xC0000000, T09c: WRITE_ATTR)
 * ----------------------------------------------------------------------------
 */
void Run_T09_Suite(void) {
    const char *testIds[3]   = { "T09a", "T09b", "T09c" };
    const char *testNames[3] = { "Client GENERIC_WRITE Denial", "Client 0xC0000000 Denial", "Client WRITE_ATTR Denial" };
    DWORD masks[3]           = { CLIENT_GENERIC_WRITE, CLIENT_READ_WRITE, CLIENT_WRITE_ATTR };

    for (int i = 0; i < 3; i++) {
        PACL pDacl = CreateDacl(true);
        if (!pDacl) {
            RecordResult(17 + i, testIds[i], testNames[i], "CreateDacl", "Setup", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
            continue;
        }

        SECURITY_DESCRIPTOR sd;
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
        SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

        HANDLE hServer = CreateNamedPipeW(
            PIPE_T09,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_WAIT,
            1, 4096, 4096, 0, &sa
        );

        if (hServer == INVALID_HANDLE_VALUE) {
            RecordResult(17 + i, testIds[i], testNames[i], "CreateNamedPipeW", "Process", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Server pipe setup failed");
            free(pDacl);
            continue;
        }

        if (!AssertImpersonate(g_env.hClientImpersonationToken, "ClientRole") ||
            !VerifyThreadIdentity(g_env.pProcessUserSid, g_env.pClientRoleSid)) {
            RecordResult(17 + i, testIds[i], testNames[i], "AssertImpersonate", "ClientRole", 0, GetLastError(),
                         STATUS_TEST_SETUP_FAILURE, "Client impersonation verification failed");
            AssertRevertToSelf();
            CloseHandle(hServer);
            free(pDacl);
            continue;
        }

        HANDLE hClient = CreateFileW(
            PIPE_T09,
            masks[i],
            0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
        );
        DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

        AssertRevertToSelf();
        if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
        CloseHandle(hServer);
        free(pDacl);

        if (hClient == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED) {
            RecordResult(17 + i, testIds[i], testNames[i], "CreateFileW", "ClientRole", masks[i], err,
                         STATUS_PASS, "Client correctly denied excessive access mask (ERROR_ACCESS_DENIED)");
        } else {
            RecordResult(17 + i, testIds[i], testNames[i], "CreateFileW", "ClientRole", masks[i], err,
                         STATUS_FAIL, "Expected ERROR_ACCESS_DENIED");
        }
    }
}

/*
 * ----------------------------------------------------------------------------
 * T10: Pipe Squatting Defense (FILE_FLAG_FIRST_PIPE_INSTANCE)
 * ----------------------------------------------------------------------------
 */
void Run_T10(void) {
    const char *testId = "T10";
    const char *testName = "Pipe Squatting Defense (FIRST_PIPE_INSTANCE)";

    PACL pDacl = CreateDacl(true);
    if (!pDacl) {
        RecordResult(20, testId, testName, "CreateDacl", "Setup", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create DACL");
        return;
    }

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    /* Initial Instance */
    HANDLE hServer1 = CreateNamedPipeW(
        PIPE_T10,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        2, 4096, 4096, 0, &sa
    );

    if (hServer1 == INVALID_HANDLE_VALUE) {
        RecordResult(20, testId, testName, "CreateNamedPipeW[1]", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Initial server instance creation failed");
        free(pDacl);
        return;
    }

    /* Duplicate First Instance attempt */
    HANDLE hServer2 = CreateNamedPipeW(
        PIPE_T10,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        2, 4096, 4096, 0, &sa
    );
    DWORD err = (hServer2 == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    if (hServer2 != INVALID_HANDLE_VALUE) CloseHandle(hServer2);
    CloseHandle(hServer1);
    free(pDacl);

    if (hServer2 == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED) {
        RecordResult(20, testId, testName, "CreateNamedPipeW[2]", "Process", 0, err,
                     STATUS_PASS, "Squatting defense verified: duplicate first instance denied (ERROR_ACCESS_DENIED)");
    } else {
        RecordResult(20, testId, testName, "CreateNamedPipeW[2]", "Process", 0, err,
                     STATUS_FAIL, "Expected ERROR_ACCESS_DENIED on duplicate first pipe instance");
    }
}

/*
 * ----------------------------------------------------------------------------
 * T11a: Mandatory Integrity Control — Low Client vs Medium Pipe (Denial)
 * ----------------------------------------------------------------------------
 */
void Run_T11a(void) {
    const char *testId = "T11a";
    const char *testName = "MIC Low Client vs Medium Pipe Block";

    /*
     * DACL grants CLIENT_ACCESS_MASK (0x00120083) to ProcessUser.
     * Creation-time SDDL Mandatory Label: S:(ML;;NW;;;ME) (Medium, No-Write-Up).
     */
    LPSTR sUser = NULL;
    ConvertSidToStringSidA(g_env.pProcessUserSid, &sUser);

    char sddlBuf[1024];
    snprintf(sddlBuf, sizeof(sddlBuf),
             "D:(A;;0x00120083;;;%s)S:(ML;;NW;;;ME)",
             sUser ? sUser : "");
    if (sUser) LocalFree(sUser);

    PSECURITY_DESCRIPTOR pSD = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddlBuf, SDDL_REVISION_1, &pSD, NULL)) {
        RecordResult(21, testId, testName, "ConvertSDDL", "N/A", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "SDDL conversion for Medium MIC failed");
        return;
    }

    SECURITY_ATTRIBUTES sa = { sizeof(sa), pSD, FALSE };
    HANDLE hServer = CreateNamedPipeW(
        PIPE_T11A,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa
    );

    if (hServer == INVALID_HANDLE_VALUE) {
        RecordResult(21, testId, testName, "CreateNamedPipeW", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create Medium-integrity pipe");
        LocalFree(pSD);
        return;
    }

    if (!VerifyPipeMandatoryLabel(hServer, SECURITY_MANDATORY_MEDIUM_RID)) {
        RecordResult(21, testId, testName, "VerifyPipeMandatoryLabel", "Kernel", 0, 0,
                     STATUS_TEST_SETUP_FAILURE, "Kernel did not apply expected Medium mandatory label");
        CloseHandle(hServer);
        LocalFree(pSD);
        return;
    }

    /* Impersonate Low-Integrity Token */
    if (!AssertImpersonate(g_env.hLowIntegrityImpersonationToken, "LowClient") ||
        !VerifyThreadIdentity(g_env.pProcessUserSid, NULL)) {
        RecordResult(21, testId, testName, "AssertImpersonate", "LowClient", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Low integrity impersonation failed");
        AssertRevertToSelf();
        CloseHandle(hServer);
        LocalFree(pSD);
        return;
    }

    /* Request exact CLIENT_ACCESS_MASK (0x00120083) across integrity boundary */
    HANDLE hClient = CreateFileW(
        PIPE_T11A,
        CLIENT_ACCESS_MASK,
        0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
    );
    DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    AssertRevertToSelf();
    if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
    CloseHandle(hServer);
    LocalFree(pSD);

    if (hClient == INVALID_HANDLE_VALUE && err == ERROR_ACCESS_DENIED) {
        RecordResult(21, testId, testName, "CreateFileW", "LowClient", CLIENT_ACCESS_MASK, err,
                     STATUS_PASS, "MIC no-write-up boundary enforced (ERROR_ACCESS_DENIED / 5)");
    } else {
        RecordResult(21, testId, testName, "CreateFileW", "LowClient", CLIENT_ACCESS_MASK, err,
                     STATUS_FAIL, "Expected ERROR_ACCESS_DENIED on MIC boundary write");
    }
}

/*
 * ----------------------------------------------------------------------------
 * T11b: Mandatory Integrity Control — Low Client vs Low Pipe (Permitted)
 * ----------------------------------------------------------------------------
 */
void Run_T11b(void) {
    const char *testId = "T11b";
    const char *testName = "MIC Low Client vs Low Pipe Allowed";

    /*
     * DACL grants CLIENT_ACCESS_MASK (0x00120083) to ProcessUser.
     * Creation-time SDDL Mandatory Label: S:(ML;;NW;;;LW) (Low, No-Write-Up).
     */
    LPSTR sUser = NULL;
    ConvertSidToStringSidA(g_env.pProcessUserSid, &sUser);

    char sddlBuf[1024];
    snprintf(sddlBuf, sizeof(sddlBuf),
             "D:(A;;0x00120083;;;%s)S:(ML;;NW;;;LW)",
             sUser ? sUser : "");
    if (sUser) LocalFree(sUser);

    PSECURITY_DESCRIPTOR pSD = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddlBuf, SDDL_REVISION_1, &pSD, NULL)) {
        RecordResult(22, testId, testName, "ConvertSDDL", "N/A", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "SDDL conversion for Low MIC failed");
        return;
    }

    SECURITY_ATTRIBUTES sa = { sizeof(sa), pSD, FALSE };
    HANDLE hServer = CreateNamedPipeW(
        PIPE_T11B,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa
    );

    if (hServer == INVALID_HANDLE_VALUE) {
        RecordResult(22, testId, testName, "CreateNamedPipeW", "Process", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Failed to create Low-integrity pipe");
        LocalFree(pSD);
        return;
    }

    if (!VerifyPipeMandatoryLabel(hServer, SECURITY_MANDATORY_LOW_RID)) {
        RecordResult(22, testId, testName, "VerifyPipeMandatoryLabel", "Kernel", 0, 0,
                     STATUS_TEST_SETUP_FAILURE, "Kernel did not apply expected Low mandatory label");
        CloseHandle(hServer);
        LocalFree(pSD);
        return;
    }

    /* Impersonate Low-Integrity Token */
    if (!AssertImpersonate(g_env.hLowIntegrityImpersonationToken, "LowClient") ||
        !VerifyThreadIdentity(g_env.pProcessUserSid, NULL)) {
        RecordResult(22, testId, testName, "AssertImpersonate", "LowClient", 0, GetLastError(),
                     STATUS_TEST_SETUP_FAILURE, "Low integrity impersonation failed");
        AssertRevertToSelf();
        CloseHandle(hServer);
        LocalFree(pSD);
        return;
    }

    /* Request exact CLIENT_ACCESS_MASK (0x00120083) on matching Low integrity pipe */
    HANDLE hClient = CreateFileW(
        PIPE_T11B,
        CLIENT_ACCESS_MASK,
        0, NULL, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL
    );
    DWORD err = (hClient == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    AssertRevertToSelf();
    if (hClient != INVALID_HANDLE_VALUE) CloseHandle(hClient);
    CloseHandle(hServer);
    LocalFree(pSD);

    if (hClient != INVALID_HANDLE_VALUE) {
        RecordResult(22, testId, testName, "CreateFileW", "LowClient", CLIENT_ACCESS_MASK, err,
                     STATUS_PASS, "Permitted: Low client successfully opened Low pipe (Handle valid)");
    } else {
        RecordResult(22, testId, testName, "CreateFileW", "LowClient", CLIENT_ACCESS_MASK, err,
                     STATUS_FAIL, "Equal integrity connection unexpectedly failed");
    }
}

/*
 * ----------------------------------------------------------------------------
 * Supplementary Test: T-EXTRA-01 (Process Unrestricted Secondary Instance)
 * ----------------------------------------------------------------------------
 */
void Run_T_Extra01(void) {
    const char *testId = "T-EXTRA-01";
    const char *testName = "Process Server Instance Open";

    PACL pDacl = CreateDacl(true);
    if (!pDacl) return;

    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };

    HANDLE hServer1 = CreateNamedPipeW(
        PIPE_EXTRA01,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        2, 4096, 4096, 0, &sa
    );

    if (hServer1 == INVALID_HANDLE_VALUE) {
        free(pDacl);
        return;
    }

    HANDLE hServer2 = CreateNamedPipeW(
        PIPE_EXTRA01,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        2, 4096, 4096, 0, &sa
    );
    DWORD err = (hServer2 == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    if (hServer2 != INVALID_HANDLE_VALUE) CloseHandle(hServer2);
    CloseHandle(hServer1);
    free(pDacl);

    if (hServer2 != INVALID_HANDLE_VALUE) {
        RecordResult(23, testId, testName, "CreateNamedPipeW[2]", "ProcessUser", PIPE_ACCESS_DUPLEX, err,
                     STATUS_PASS, "Process token successfully created second instance (Handle valid)");
    } else {
        RecordResult(23, testId, testName, "CreateNamedPipeW[2]", "ProcessUser", PIPE_ACCESS_DUPLEX, err,
                     STATUS_FAIL, "Failed to create second instance with process token");
    }
}

/*
 * ----------------------------------------------------------------------------
 * Supplementary Test: T-EXTRA-02 (SDDL Descriptor Creation Round-Trip)
 * ----------------------------------------------------------------------------
 */
void Run_T_Extra02(void) {
    const char *testId = "T-EXTRA-02";
    const char *testName = "SDDL Security Descriptor Creation";

    LPSTR sUser = NULL, sClient = NULL;
    ConvertSidToStringSidA(g_env.pProcessUserSid, &sUser);
    ConvertSidToStringSidA(g_env.pClientRoleSid, &sClient);

    char sddlBuf[1024];
    snprintf(sddlBuf, sizeof(sddlBuf),
             "D:(A;;0x00020000;;;OW)(A;;0x0012019F;;;%s)(A;;0x00120083;;;%s)",
             sUser ? sUser : "", sClient ? sClient : "");

    if (sUser) LocalFree(sUser);
    if (sClient) LocalFree(sClient);

    PSECURITY_DESCRIPTOR pSD = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddlBuf, SDDL_REVISION_1, &pSD, NULL)) {
        return;
    }

    SECURITY_ATTRIBUTES sa = { sizeof(sa), pSD, FALSE };
    HANDLE hServer = CreateNamedPipeW(
        PIPE_EXTRA02,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa
    );
    DWORD err = (hServer == INVALID_HANDLE_VALUE) ? GetLastError() : 0;

    if (hServer != INVALID_HANDLE_VALUE) CloseHandle(hServer);
    LocalFree(pSD);

    if (hServer != INVALID_HANDLE_VALUE) {
        RecordResult(24, testId, testName, "CreateNamedPipeW", "ProcessUser", 0, 0,
                     STATUS_PASS, "Pipe successfully created from SDDL descriptor");
    } else {
        RecordResult(24, testId, testName, "CreateNamedPipeW", "ProcessUser", 0, err,
                     STATUS_FAIL, "Failed to create named pipe from SDDL descriptor");
    }
}

/*
 * ============================================================================
 * SUMMARY AND REPORT GENERATOR
 * ============================================================================
 */
void PrintConsolidatedReport(void) {
    printf("\n===============================================================================\n");
    printf("         SentinelAudit T9 Consolidated Verification Execution Report\n");
    printf("===============================================================================\n\n");

    int passCount = 0;
    int failCount = 0;
    int setupFailCount = 0;
    int partialCount = 0;
    int notTestedCount = 0;

    printf("%-11s %-42s %-16s %-6s %s\n",
           "Test ID", "Test Description", "Status", "Error", "Notes");
    printf("---------------------------------------------------------------------------------------------------\n");

    for (int i = 0; i < g_result_count; i++) {
        switch (g_results[i].status) {
            case STATUS_PASS: passCount++; break;
            case STATUS_FAIL: failCount++; break;
            case STATUS_TEST_SETUP_FAILURE: setupFailCount++; break;
            case STATUS_PARTIAL: partialCount++; break;
            case STATUS_NOT_TESTED: notTestedCount++; break;
        }

        printf("%-11s %-42s %-16s %-6lu %s\n",
               g_results[i].id_str,
               g_results[i].name,
               StatusToString(g_results[i].status),
               g_results[i].win32_err,
               g_results[i].notes);
    }

    printf("---------------------------------------------------------------------------------------------------\n");
    printf("TOTAL: %d | PASS: %d | FAIL: %d | SETUP FAILURE: %d | PARTIAL: %d | NOT TESTED: %d\n",
           g_result_count, passCount, failCount, setupFailCount, partialCount, notTestedCount);
    printf("===============================================================================\n\n");

    printf("CRITICAL ARCHITECTURAL QUALIFICATIONS:\n");
    printf("1. SYNTHETIC TOKENS: Restricted tokens (S-1-5-9999-1 / S-1-5-9999-2) demonstrate\n");
    printf("   Windows kernel DACL and Restricting-SID enforcement within a single process.\n");
    printf("   They simulate, but DO NOT cryptographically prove, cross-process isolation\n");
    printf("   between production service accounts (e.g., NT SERVICE\\SentinelAuditApi).\n");
    printf("2. OWNER RIGHTS (S-1-3-4): In standard unprivileged environments, OWNER RIGHTS\n");
    printf("   restricts discretionary DAC modification if the caller is the object owner.\n");
    printf("   However, administrative tokens possessing SeTakeOwnershipPrivilege or\n");
    printf("   SeRestorePrivilege can override these boundaries.\n");
    printf("3. T07d DACL DENIAL: S-1-3-4 suppresses implicit READ_CONTROL and WRITE_DAC.\n");
    printf("   An owner does not possess implicit WRITE_OWNER. T07d demonstrates standard\n");
    printf("   DACL denial when WRITE_OWNER is not granted.\n");
    printf("4. MIC INTEGRITY: Creation-time SACL mandatory labeling (S:(ML;;NW;;;...))\n");
    printf("   governs no-write-up boundary enforcement without requiring SeSecurityPrivilege.\n");
    printf("===============================================================================\n");
}

/*
 * ============================================================================
 * MAIN ENTRY POINT
 * ============================================================================
 */
int main(void) {
    if (!InitializeTestEnvironment()) {
        printf("[FATAL] Environment initialization failed. Aborting test execution.\n");
        CleanupEnvironment();
        return 1;
    }

    printf("\n--- Commencing T9 Consolidated Security Test Suite (22-Row Matrix) ---\n\n");

    /* Execute All 22 Planned Test Cases in Strict Matrix Order */
    Run_T01();          /* T01: Server Named Pipe Initialization */
    Run_T02();          /* T02: Client Connect Authorized Mask */
    Run_T03();          /* T03: Duplex Length-Prefixed Framing I/O */
    Run_T04();          /* T04: Client CreateNamedPipeW Denial */
    Run_T05_Suite();    /* T05a, T05b, T05c: Client Mutation Denials */
    Run_T06_Suite();    /* T06a, T06b, T06c: Server Mutation Denials */
    Run_T06_CTRL();     /* T06-CTRL: Server Positive Control (No S-1-3-4) */
    Run_T07_Suite();    /* T07a (Control), T07b (WRITE_DAC), T07c (READ_CONTROL), T07d (WRITE_OWNER) */
    Run_T08();          /* T08: Pipe Capacity Exhaustion Defense */
    Run_T09_Suite();    /* T09a (GENERIC_WRITE), T09b (0xC0000000), T09c (WRITE_ATTR) */
    Run_T10();          /* T10: Pipe Squatting Defense (FIRST_PIPE_INSTANCE) */
    Run_T11a();         /* T11a: MIC Low Client vs Medium Pipe Block */
    Run_T11b();         /* T11b: MIC Low Client vs Low Pipe Allowed */

    /* Supplementary Diagnostic Tests */
    Run_T_Extra01();    /* T-EXTRA-01: Process Server Instance Open */
    Run_T_Extra02();    /* T-EXTRA-02: SDDL Security Descriptor Creation */

    PrintConsolidatedReport();
    CleanupEnvironment();

    return 0;
}
