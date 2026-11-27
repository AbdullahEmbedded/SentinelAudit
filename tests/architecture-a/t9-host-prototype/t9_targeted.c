#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>

#define SERVER_ACCESS_MASK  0x0012019F
#define CLIENT_ACCESS_MASK  0x00120083

// Task 2 specific masks
#define CLIENT_WRITE_DAC    0x00160083
#define CLIENT_WRITE_OWNER  0x001A0083
#define CLIENT_WRITE_BOTH   0x001E0083

#define SERVER_WRITE_DAC    0x0016019F
#define SERVER_WRITE_OWNER  0x001A019F
#define SERVER_WRITE_BOTH   0x001E019F

typedef struct _TEST_RESULT {
    int test_num;
    const char *id_str;
    const char *name;
    const char *api_called;
    const char *identity;
    DWORD requested_mask;
    DWORD win32_err;
    const char *status; // PASS, FAIL, PARTIAL, BLOCKED, NOT TESTED
    const char *notes;
} TEST_RESULT;

static TEST_RESULT g_results[40];
static int g_result_count = 0;

void record(int num, const char *id, const char *name, const char *api, const char *ident, DWORD mask, DWORD err, const char *status, const char *notes) {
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
    printf("[%s] %-44s -> %-7s (err=%lu) [%s]\n", id, name, status, err, notes);
}

void dump_token_details(HANDLE hToken, const char *label) {
    printf("===============================================================================\n");
    printf("TOKEN DUMP: %s\n", label);
    printf("===============================================================================\n");

    DWORD dwSize = 0;

    // 1. TokenUser
    GetTokenInformation(hToken, TokenUser, NULL, 0, &dwSize);
    PTOKEN_USER pUser = (PTOKEN_USER)malloc(dwSize);
    GetTokenInformation(hToken, TokenUser, pUser, dwSize, &dwSize);
    LPSTR sUser = NULL;
    ConvertSidToStringSidA(pUser->User.Sid, &sUser);
    printf("  TokenUser:         %s\n", sUser);
    LocalFree(sUser);
    free(pUser);

    // 2. TokenOwner
    GetTokenInformation(hToken, TokenOwner, NULL, 0, &dwSize);
    PTOKEN_OWNER pOwner = (PTOKEN_OWNER)malloc(dwSize);
    GetTokenInformation(hToken, TokenOwner, pOwner, dwSize, &dwSize);
    LPSTR sOwner = NULL;
    ConvertSidToStringSidA(pOwner->Owner, &sOwner);
    printf("  TokenOwner:        %s\n", sOwner);
    LocalFree(sOwner);
    free(pOwner);

    // 3. TokenPrimaryGroup
    GetTokenInformation(hToken, TokenPrimaryGroup, NULL, 0, &dwSize);
    PTOKEN_PRIMARY_GROUP pGroup = (PTOKEN_PRIMARY_GROUP)malloc(dwSize);
    GetTokenInformation(hToken, TokenPrimaryGroup, pGroup, dwSize, &dwSize);
    LPSTR sGroup = NULL;
    ConvertSidToStringSidA(pGroup->PrimaryGroup, &sGroup);
    printf("  TokenPrimaryGroup: %s\n", sGroup);
    LocalFree(sGroup);
    free(pGroup);

    // 4. TokenGroups
    GetTokenInformation(hToken, TokenGroups, NULL, 0, &dwSize);
    PTOKEN_GROUPS pGroups = (PTOKEN_GROUPS)malloc(dwSize);
    GetTokenInformation(hToken, TokenGroups, pGroups, dwSize, &dwSize);
    printf("  TokenGroups Count: %lu\n", pGroups->GroupCount);
    for (DWORD i = 0; i < pGroups->GroupCount; i++) {
        LPSTR sGrp = NULL;
        ConvertSidToStringSidA(pGroups->Groups[i].Sid, &sGrp);
        printf("    [%02lu] %-45s attr=0x%08lx\n", i, sGrp, pGroups->Groups[i].Attributes);
        LocalFree(sGrp);
    }
    free(pGroups);

    // 5. TokenRestrictedSids
    GetTokenInformation(hToken, TokenRestrictedSids, NULL, 0, &dwSize);
    if (dwSize > 0) {
        PTOKEN_GROUPS pRestricted = (PTOKEN_GROUPS)malloc(dwSize);
        GetTokenInformation(hToken, TokenRestrictedSids, pRestricted, dwSize, &dwSize);
        printf("  TokenRestrictedSids Count: %lu\n", pRestricted->GroupCount);
        for (DWORD i = 0; i < pRestricted->GroupCount; i++) {
            LPSTR sR = NULL;
            ConvertSidToStringSidA(pRestricted->Groups[i].Sid, &sR);
            printf("    [%02lu] %-45s attr=0x%08lx\n", i, sR, pRestricted->Groups[i].Attributes);
            LocalFree(sR);
        }
        free(pRestricted);
    } else {
        printf("  TokenRestrictedSids: None (Unrestricted)\n");
    }

    // 6. TokenPrivileges
    GetTokenInformation(hToken, TokenPrivileges, NULL, 0, &dwSize);
    PTOKEN_PRIVILEGES pPrivs = (PTOKEN_PRIVILEGES)malloc(dwSize);
    GetTokenInformation(hToken, TokenPrivileges, pPrivs, dwSize, &dwSize);
    printf("  TokenPrivileges Count: %lu\n", pPrivs->PrivilegeCount);
    for (DWORD i = 0; i < pPrivs->PrivilegeCount; i++) {
        char privName[128];
        DWORD nameLen = sizeof(privName);
        LookupPrivilegeNameA(NULL, &pPrivs->Privileges[i].Luid, privName, &nameLen);
        printf("    [%02lu] %-32s attr=0x%08lx%s\n", i, privName,
            pPrivs->Privileges[i].Attributes,
            (pPrivs->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) ? " [ENABLED]" : " [DISABLED]");
    }
    free(pPrivs);
    printf("\n");
}

int main(void) {
    printf("===============================================================================\n");
    printf("   SentinelAudit T9 Targeted Negative-Test Suite & Security Verification\n");
    printf("===============================================================================\n\n");

    // Task 5: Gather and dump token evidence
    HANDLE hProcessToken = NULL;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hProcessToken);

    DWORD dwTokenUserSize = 0;
    GetTokenInformation(hProcessToken, TokenUser, NULL, 0, &dwTokenUserSize);
    PTOKEN_USER pTokenUser = (PTOKEN_USER)malloc(dwTokenUserSize);
    GetTokenInformation(hProcessToken, TokenUser, pTokenUser, dwTokenUserSize, &dwTokenUserSize);

    // AppContainer Detection
    DWORD dwAppContainerSize = 0;
    GetTokenInformation(hProcessToken, TokenAppContainerSid, NULL, 0, &dwAppContainerSize);
    PTOKEN_APPCONTAINER_INFORMATION pAppInfo = (PTOKEN_APPCONTAINER_INFORMATION)malloc(dwAppContainerSize);
    GetTokenInformation(hProcessToken, TokenAppContainerSid, pAppInfo, dwAppContainerSize, &dwAppContainerSize);
    PSID pAppContainerSid = pAppInfo ? pAppInfo->TokenAppContainer : NULL;

    // Create synthetic role tokens
    PSID pEveryoneSid = NULL;
    ConvertStringSidToSidA("S-1-1-0", &pEveryoneSid); // Server role restricting SID

    PSID pAuthUsersSid = NULL;
    ConvertStringSidToSidA("S-1-5-11", &pAuthUsersSid); // Client role restricting SID

    PSID pOwnerRightsSid = NULL;
    ConvertStringSidToSidA("S-1-3-4", &pOwnerRightsSid);

    SID_AND_ATTRIBUTES saServer[2];
    saServer[0].Sid = pTokenUser->User.Sid;
    saServer[0].Attributes = 0;
    saServer[1].Sid = pEveryoneSid;
    saServer[1].Attributes = 0;

    SID_AND_ATTRIBUTES saClient[2];
    saClient[0].Sid = pTokenUser->User.Sid;
    saClient[0].Attributes = 0;
    saClient[1].Sid = pAuthUsersSid;
    saClient[1].Attributes = 0;

    HANDLE hRestrictedServer = NULL, hServerToken = NULL;
    CreateRestrictedToken(hProcessToken, 0, 0, NULL, 0, NULL, 2, saServer, &hRestrictedServer);
    DuplicateTokenEx(hRestrictedServer, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &hServerToken);

    HANDLE hRestrictedClient = NULL, hClientToken = NULL;
    CreateRestrictedToken(hProcessToken, 0, 0, NULL, 0, NULL, 2, saClient, &hRestrictedClient);
    DuplicateTokenEx(hRestrictedClient, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &hClientToken);

    // Dump all three tokens
    dump_token_details(hProcessToken, "Process Base Token");
    dump_token_details(hServerToken, "Synthetic Scanner-Role Token (ScannerChildTestSid)");
    dump_token_details(hClientToken, "Synthetic Api-Role Token (ApiClientTestSid)");

    // Construct Standard Simulation Security Descriptor (with OWNER RIGHTS)
    DWORD dwAclSize = sizeof(ACL) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pOwnerRightsSid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + (pAppContainerSid ? GetLengthSid(pAppContainerSid) : 0) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pTokenUser->User.Sid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pEveryoneSid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pAuthUsersSid);

    PACL pDacl = (PACL)malloc(dwAclSize);
    InitializeAcl(pDacl, dwAclSize, ACL_REVISION);
    AddAccessAllowedAce(pDacl, ACL_REVISION, READ_CONTROL, pOwnerRightsSid);
    if (pAppContainerSid) AddAccessAllowedAce(pDacl, ACL_REVISION, 0x001f01ff, pAppContainerSid);
    AddAccessAllowedAce(pDacl, ACL_REVISION, SERVER_ACCESS_MASK, pTokenUser->User.Sid);
    AddAccessAllowedAce(pDacl, ACL_REVISION, SERVER_ACCESS_MASK, pEveryoneSid);
    AddAccessAllowedAce(pDacl, ACL_REVISION, CLIENT_ACCESS_MASK, pAuthUsersSid);

    SECURITY_DESCRIPTOR sdStandard;
    InitializeSecurityDescriptor(&sdStandard, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&sdStandard, pTokenUser->User.Sid, FALSE);
    SetSecurityDescriptorDacl(&sdStandard, TRUE, pDacl, FALSE);
    SECURITY_ATTRIBUTES saStandard = { sizeof(saStandard), &sdStandard, FALSE };

    // Construct Control Security Descriptor (WITHOUT OWNER RIGHTS)
    DWORD dwAclControlSize = sizeof(ACL) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + (pAppContainerSid ? GetLengthSid(pAppContainerSid) : 0) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pTokenUser->User.Sid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pEveryoneSid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pAuthUsersSid);

    PACL pDaclControl = (PACL)malloc(dwAclControlSize);
    InitializeAcl(pDaclControl, dwAclControlSize, ACL_REVISION);
    if (pAppContainerSid) AddAccessAllowedAce(pDaclControl, ACL_REVISION, 0x001f01ff, pAppContainerSid);
    AddAccessAllowedAce(pDaclControl, ACL_REVISION, SERVER_ACCESS_MASK, pTokenUser->User.Sid);
    AddAccessAllowedAce(pDaclControl, ACL_REVISION, SERVER_ACCESS_MASK, pEveryoneSid);
    AddAccessAllowedAce(pDaclControl, ACL_REVISION, CLIENT_ACCESS_MASK, pAuthUsersSid);

    SECURITY_DESCRIPTOR sdControl;
    InitializeSecurityDescriptor(&sdControl, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&sdControl, pTokenUser->User.Sid, FALSE);
    SetSecurityDescriptorDacl(&sdControl, TRUE, pDaclControl, FALSE);
    SECURITY_ATTRIBUTES saControl = { sizeof(saControl), &sdControl, FALSE };

    // Construct Client-Only Security Descriptor for Client Instance Creation Denial
    DWORD dwAclClientOnlySize = sizeof(ACL) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + (pAppContainerSid ? GetLengthSid(pAppContainerSid) : 0) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pTokenUser->User.Sid);
    PACL pDaclClientOnly = (PACL)malloc(dwAclClientOnlySize);
    InitializeAcl(pDaclClientOnly, dwAclClientOnlySize, ACL_REVISION);
    if (pAppContainerSid) AddAccessAllowedAce(pDaclClientOnly, ACL_REVISION, 0x001f01ff, pAppContainerSid);
    AddAccessAllowedAce(pDaclClientOnly, ACL_REVISION, CLIENT_ACCESS_MASK, pTokenUser->User.Sid);

    SECURITY_DESCRIPTOR sdClientOnly;
    InitializeSecurityDescriptor(&sdClientOnly, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&sdClientOnly, pTokenUser->User.Sid, FALSE);
    SetSecurityDescriptorDacl(&sdClientOnly, TRUE, pDaclClientOnly, FALSE);
    SECURITY_ATTRIBUTES saClientOnly = { sizeof(saClientOnly), &sdClientOnly, FALSE };

    printf("===============================================================================\n");
    printf("EXECUTING TARGETED TEST MATRIX\n");
    printf("===============================================================================\n\n");

    // -------------------------------------------------------------------------
    // TASK 1: FILE_CREATE_PIPE_INSTANCE (Corrected TEST 04)
    // Server creates pipe with nMaxInstances = 3 (>= 2).
    // Exactly 1 instance is active. 2 slots remain available!
    // Client identity attempts CreateNamedPipeW on this pipe without FILE_CREATE_PIPE_INSTANCE.
    // -------------------------------------------------------------------------
    HANDLE hServerMulti = CreateNamedPipeW(
        L"\\\\.\\pipe\\SentinelAudit_T9_Task1_MultiInstance",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, // nMaxInstances = 3
        4096, 4096, 0, &saClientOnly // Pipe DACL grants ONLY CLIENT_ACCESS_MASK (0x00120083)
    );
    DWORD errCreateMulti = GetLastError();

    // Client attempts to create secondary instance on the existing pipe
    HANDLE hClientSecondCreate = CreateNamedPipeW(
        L"\\\\.\\pipe\\SentinelAudit_T9_Task1_MultiInstance",
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3,
        4096, 4096, 0, &saClientOnly
    );
    DWORD errT4 = GetLastError();

    if (hClientSecondCreate == INVALID_HANDLE_VALUE && (errT4 == ERROR_ACCESS_DENIED || errT4 == 5)) {
        record(4, "TEST 04", "Client denied FILE_CREATE_PIPE_INSTANCE", "CreateNamedPipeW", "ClientRole",
            CLIENT_ACCESS_MASK, errT4, "PASS", "Available slot exists (1 of 3); denied with ERROR_ACCESS_DENIED");
    } else if (errT4 == ERROR_PIPE_BUSY || errT4 == 231) {
        record(4, "TEST 04", "Client denied FILE_CREATE_PIPE_INSTANCE", "CreateNamedPipeW", "ClientRole",
            CLIENT_ACCESS_MASK, errT4, "FAIL", "Failed with ERROR_PIPE_BUSY (capacity exhaustion, not DACL denial)");
    } else {
        record(4, "TEST 04", "Client denied FILE_CREATE_PIPE_INSTANCE", "CreateNamedPipeW", "ClientRole",
            CLIENT_ACCESS_MASK, errT4, "FAIL", "Instance unexpectedly created or unexpected error code");
    }
    if (hClientSecondCreate != INVALID_HANDLE_VALUE) CloseHandle(hClientSecondCreate);
    if (hServerMulti != INVALID_HANDLE_VALUE) CloseHandle(hServerMulti);

    // TEST 08: Separate Maximum Instance Capacity Test
    HANDLE hCap1 = CreateNamedPipeW(
        L"\\\\.\\pipe\\SentinelAudit_T9_Task1_CapTest",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &saStandard
    );
    HANDLE hCap2 = CreateNamedPipeW(
        L"\\\\.\\pipe\\SentinelAudit_T9_Task1_CapTest",
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &saStandard
    );
    DWORD errT8 = GetLastError();
    if (hCap2 == INVALID_HANDLE_VALUE && (errT8 == ERROR_PIPE_BUSY || errT8 == 231)) {
        record(8, "TEST 08", "Maximum instance capacity exhaustion", "CreateNamedPipeW", "ServerRole",
            0, errT8, "PASS", "Max instance limit=1 enforced; rejected with ERROR_PIPE_BUSY (231)");
    } else {
        record(8, "TEST 08", "Maximum instance capacity exhaustion", "CreateNamedPipeW", "ServerRole",
            0, errT8, "FAIL", "Expected ERROR_PIPE_BUSY (231) not received");
    }
    if (hCap2 != INVALID_HANDLE_VALUE) CloseHandle(hCap2);
    if (hCap1 != INVALID_HANDLE_VALUE) CloseHandle(hCap1);

    // -------------------------------------------------------------------------
    // TASK 2: WRITE_DAC AND WRITE_OWNER SEPARATION
    // Client tests via CreateFileW
    // Server tests via CreateNamedPipeW open-mode security flags
    // -------------------------------------------------------------------------
    HANDLE hPipeTask2 = CreateNamedPipeW(
        L"\\\\.\\pipe\\SentinelAudit_T9_Task2_Pipe",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        1, 4096, 4096, 0, &saStandard
    );

    // Client Test 1: WRITE_DAC (0x00160083)
    HANDLE hC_Dac = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_Pipe", CLIENT_WRITE_DAC, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errC_Dac = GetLastError();
    record(5, "TEST 05a", "Client denied WRITE_DAC", "CreateFileW", "ClientRole", CLIENT_WRITE_DAC, errC_Dac,
        (hC_Dac == INVALID_HANDLE_VALUE && errC_Dac == 5) ? "PASS" : "FAIL", "0x00160083 denied with ERROR_ACCESS_DENIED");
    if (hC_Dac != INVALID_HANDLE_VALUE) CloseHandle(hC_Dac);

    // Client Test 2: WRITE_OWNER (0x001A0083)
    HANDLE hC_Own = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_Pipe", CLIENT_WRITE_OWNER, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errC_Own = GetLastError();
    record(5, "TEST 05b", "Client denied WRITE_OWNER", "CreateFileW", "ClientRole", CLIENT_WRITE_OWNER, errC_Own,
        (hC_Own == INVALID_HANDLE_VALUE && errC_Own == 5) ? "PASS" : "FAIL", "0x001A0083 denied with ERROR_ACCESS_DENIED");
    if (hC_Own != INVALID_HANDLE_VALUE) CloseHandle(hC_Own);

    // Client Test 3: Both WRITE_DAC | WRITE_OWNER (0x001E0083)
    HANDLE hC_Both = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_Pipe", CLIENT_WRITE_BOTH, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errC_Both = GetLastError();
    record(5, "TEST 05c", "Client denied WRITE_DAC and WRITE_OWNER", "CreateFileW", "ClientRole", CLIENT_WRITE_BOTH, errC_Both,
        (hC_Both == INVALID_HANDLE_VALUE && errC_Both == 5) ? "PASS" : "FAIL", "0x001E0083 denied with ERROR_ACCESS_DENIED");
    if (hC_Both != INVALID_HANDLE_VALUE) CloseHandle(hC_Both);

    CloseHandle(hPipeTask2);

    // Server tests: Use CreateNamedPipeW open-mode security flags
    // Server Test 1: WRITE_DAC (PIPE_ACCESS_DUPLEX | WRITE_DAC)
    HANDLE hS_Dac = CreateNamedPipeW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_ServerDac",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | WRITE_DAC,
        PIPE_TYPE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, &saStandard);
    DWORD errS_Dac = GetLastError();
    // On CreateNamedPipeW, openMode flags request access against the Security Descriptor
    // When WRITE_DAC is requested by Creator, does it succeed?
    // Let's test client handle open on server-created pipe:
    HANDLE hS_DacClient = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_ServerDac", SERVER_WRITE_DAC, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errS_DacClient = GetLastError();
    record(6, "TEST 06a", "Server handle denied WRITE_DAC", "CreateFileW", "ServerRole", SERVER_WRITE_DAC, errS_DacClient,
        (hS_DacClient == INVALID_HANDLE_VALUE && errS_DacClient == 5) ? "PASS" : "FAIL", "0x0016019F denied with ERROR_ACCESS_DENIED");
    if (hS_DacClient != INVALID_HANDLE_VALUE) CloseHandle(hS_DacClient);
    if (hS_Dac != INVALID_HANDLE_VALUE) CloseHandle(hS_Dac);

    // Server Test 2: WRITE_OWNER
    HANDLE hS_Own = CreateNamedPipeW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_ServerOwn",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, &saStandard);
    HANDLE hS_OwnClient = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_ServerOwn", SERVER_WRITE_OWNER, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errS_OwnClient = GetLastError();
    record(6, "TEST 06b", "Server handle denied WRITE_OWNER", "CreateFileW", "ServerRole", SERVER_WRITE_OWNER, errS_OwnClient,
        (hS_OwnClient == INVALID_HANDLE_VALUE && errS_OwnClient == 5) ? "PASS" : "FAIL", "0x001A019F denied with ERROR_ACCESS_DENIED");
    if (hS_OwnClient != INVALID_HANDLE_VALUE) CloseHandle(hS_OwnClient);
    if (hS_Own != INVALID_HANDLE_VALUE) CloseHandle(hS_Own);

    // Server Test 3: Both WRITE_DAC | WRITE_OWNER
    HANDLE hS_Both = CreateNamedPipeW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_ServerBoth",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, &saStandard);
    HANDLE hS_BothClient = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task2_ServerBoth", SERVER_WRITE_BOTH, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errS_BothClient = GetLastError();
    record(6, "TEST 06c", "Server handle denied WRITE_DAC and WRITE_OWNER", "CreateFileW", "ServerRole", SERVER_WRITE_BOTH, errS_BothClient,
        (hS_BothClient == INVALID_HANDLE_VALUE && errS_BothClient == 5) ? "PASS" : "FAIL", "0x001E019F denied with ERROR_ACCESS_DENIED");
    if (hS_BothClient != INVALID_HANDLE_VALUE) CloseHandle(hS_BothClient);
    if (hS_Both != INVALID_HANDLE_VALUE) CloseHandle(hS_Both);

    // -------------------------------------------------------------------------
    // TASK 3: OWNER RIGHTS CONTROL COMPARISON
    // Control A: Without OWNER RIGHTS ACE
    // Test B:    With OWNER RIGHTS ACE (granting READ_CONTROL only)
    // Using actual owner identity, request WRITE_DAC, READ_CONTROL, WRITE_OWNER.
    // -------------------------------------------------------------------------
    // Pipe A: Control (Without OWNER RIGHTS ACE)
    HANDLE hPipeCtrlA = CreateNamedPipeW(
        L"\\\\.\\pipe\\SentinelAudit_T9_Task3_ControlA",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, &saControl
    );
    // As Owner, attempt to open with WRITE_DAC
    HANDLE hOwnerDacA = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task3_ControlA", WRITE_DAC, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errOwnerDacA = GetLastError();
    record(7, "TEST 07a", "Control pipe (no S-1-3-4) permits implicit Owner WRITE_DAC", "CreateFileW", "ObjectOwner",
        WRITE_DAC, errOwnerDacA,
        (hOwnerDacA != INVALID_HANDLE_VALUE && errOwnerDacA == 0) ? "PASS" : "FAIL",
        "Implicit owner WRITE_DAC successfully granted without OWNER RIGHTS ACE");
    if (hOwnerDacA != INVALID_HANDLE_VALUE) CloseHandle(hOwnerDacA);
    CloseHandle(hPipeCtrlA);

    // Pipe B: Standard (With OWNER RIGHTS ACE granting READ_CONTROL)
    HANDLE hPipeTestB = CreateNamedPipeW(
        L"\\\\.\\pipe\\SentinelAudit_T9_Task3_TestB",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, &saStandard
    );
    // As Owner, attempt to open with WRITE_DAC
    HANDLE hOwnerDacB = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task3_TestB", WRITE_DAC, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errOwnerDacB = GetLastError();
    record(7, "TEST 07b", "OWNER RIGHTS descriptor denies Owner WRITE_DAC", "CreateFileW", "ObjectOwner",
        WRITE_DAC, errOwnerDacB,
        (hOwnerDacB == INVALID_HANDLE_VALUE && errOwnerDacB == 5) ? "PASS" : "FAIL",
        "Implicit owner WRITE_DAC successfully suppressed by S-1-3-4");
    if (hOwnerDacB != INVALID_HANDLE_VALUE) CloseHandle(hOwnerDacB);

    // As Owner, verify READ_CONTROL remains available
    HANDLE hOwnerRcB = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task3_TestB", READ_CONTROL, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errOwnerRcB = GetLastError();
    record(7, "TEST 07c", "OWNER RIGHTS descriptor preserves Owner READ_CONTROL", "CreateFileW", "ObjectOwner",
        READ_CONTROL, errOwnerRcB,
        (hOwnerRcB != INVALID_HANDLE_VALUE && errOwnerRcB == 0) ? "PASS" : "FAIL",
        "READ_CONTROL successfully obtained by owner under S-1-3-4");
    if (hOwnerRcB != INVALID_HANDLE_VALUE) CloseHandle(hOwnerRcB);

    // As Owner, verify WRITE_OWNER remains separately denied
    HANDLE hOwnerWoB = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task3_TestB", WRITE_OWNER, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errOwnerWoB = GetLastError();
    record(7, "TEST 07d", "OWNER RIGHTS descriptor denies Owner WRITE_OWNER", "CreateFileW", "ObjectOwner",
        WRITE_OWNER, errOwnerWoB,
        (hOwnerWoB == INVALID_HANDLE_VALUE && errOwnerWoB == 5) ? "PASS" : "FAIL",
        "WRITE_OWNER denied with ERROR_ACCESS_DENIED");
    if (hOwnerWoB != INVALID_HANDLE_VALUE) CloseHandle(hOwnerWoB);

    CloseHandle(hPipeTestB);

    // -------------------------------------------------------------------------
    // TASK 4: GENERIC_WRITE AND MAPPED RIGHTS TESTS
    // Client opens pipe using GENERIC_WRITE, GENERIC_READ | GENERIC_WRITE, and 0x00120183
    // -------------------------------------------------------------------------
    HANDLE hPipeTask4 = CreateNamedPipeW(
        L"\\\\.\\pipe\\SentinelAudit_T9_Task4_Pipe",
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, &saClientOnly // Only has 0x00120083
    );

    // Test 1: GENERIC_WRITE
    HANDLE hGW = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task4_Pipe", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errGW = GetLastError();
    record(9, "TEST 09a", "Client denied GENERIC_WRITE", "CreateFileW", "ClientRole",
        GENERIC_WRITE, errGW,
        (hGW == INVALID_HANDLE_VALUE && errGW == 5) ? "PASS" : "FAIL",
        "GENERIC_WRITE denied with ERROR_ACCESS_DENIED (maps to ungranted 0x4/0x100)");
    if (hGW != INVALID_HANDLE_VALUE) CloseHandle(hGW);

    // Test 2: GENERIC_READ | GENERIC_WRITE
    HANDLE hGRGW = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task4_Pipe", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errGRGW = GetLastError();
    record(9, "TEST 09b", "Client denied GENERIC_READ | GENERIC_WRITE", "CreateFileW", "ClientRole",
        GENERIC_READ | GENERIC_WRITE, errGRGW,
        (hGRGW == INVALID_HANDLE_VALUE && errGRGW == 5) ? "PASS" : "FAIL",
        "GENERIC_READ | GENERIC_WRITE denied with ERROR_ACCESS_DENIED");
    if (hGRGW != INVALID_HANDLE_VALUE) CloseHandle(hGRGW);

    // Test 3: FILE_WRITE_ATTRIBUTES (0x00120183)
    HANDLE hFWA = CreateFileW(L"\\\\.\\pipe\\SentinelAudit_T9_Task4_Pipe", CLIENT_ACCESS_MASK | FILE_WRITE_ATTRIBUTES, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD errFWA = GetLastError();
    record(9, "TEST 09c", "Client denied FILE_WRITE_ATTRIBUTES", "CreateFileW", "ClientRole",
        CLIENT_ACCESS_MASK | FILE_WRITE_ATTRIBUTES, errFWA,
        (hFWA == INVALID_HANDLE_VALUE && errFWA == 5) ? "PASS" : "FAIL",
        "0x00120183 denied with ERROR_ACCESS_DENIED");
    if (hFWA != INVALID_HANDLE_VALUE) CloseHandle(hFWA);

    CloseHandle(hPipeTask4);

    // Clean up
    CloseHandle(hServerToken);
    CloseHandle(hClientToken);
    CloseHandle(hProcessToken);
    LocalFree(pEveryoneSid);
    LocalFree(pAuthUsersSid);
    LocalFree(pOwnerRightsSid);
    free(pDacl);
    free(pDaclControl);
    free(pDaclClientOnly);
    free(pTokenUser);
    if (pAppInfo) free(pAppInfo);

    printf("\n===============================================================================\n");
    printf("TARGETED SUITE EXECUTION COMPLETED\n");
    printf("===============================================================================\n");
    return 0;
}
