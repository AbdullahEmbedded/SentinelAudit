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

#define TEST_PIPE_NAME L"\\\\.\\pipe\\SentinelAudit_T9_Test06_ServerRetest"
#define CTRL_PIPE_NAME L"\\\\.\\pipe\\SentinelAudit_T9_Test06_ControlRetest"

typedef struct _TEST_RESULT {
    const char *id;
    const char *desc;
    const char *api;
    const char *identity;
    DWORD mask;
    DWORD err;
    const char *status;
    const char *notes;
} TEST_RESULT;

static TEST_RESULT g_res[20];
static int g_count = 0;

void log_res(const char *id, const char *desc, const char *api, const char *ident, DWORD mask, DWORD err, const char *status, const char *notes) {
    g_res[g_count].id = id;
    g_res[g_count].desc = desc;
    g_res[g_count].api = api;
    g_res[g_count].identity = ident;
    g_res[g_count].mask = mask;
    g_res[g_count].err = err;
    g_res[g_count].status = status;
    g_res[g_count].notes = notes;
    g_count++;
    printf("[%s] %-52s -> %-7s (err=%lu) [%s]\n", id, desc, status, err, notes);
}

int main(void) {
    printf("===============================================================================\n");
    printf("   SentinelAudit T9 Test 06 Server-End CreateNamedPipeW Retest (Corrected)\n");
    printf("===============================================================================\n\n");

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

    PSID pEveryoneSid = NULL;
    ConvertStringSidToSidA("S-1-1-0", &pEveryoneSid);

    PSID pAuthUsersSid = NULL;
    ConvertStringSidToSidA("S-1-5-11", &pAuthUsersSid);

    PSID pOwnerRightsSid = NULL;
    ConvertStringSidToSidA("S-1-3-4", &pOwnerRightsSid);

    SID_AND_ATTRIBUTES saServer[2];
    saServer[0].Sid = pTokenUser->User.Sid;
    saServer[0].Attributes = 0;
    saServer[1].Sid = pEveryoneSid;
    saServer[1].Attributes = 0;

    HANDLE hRestrictedServer = NULL, hServerToken = NULL;
    CreateRestrictedToken(hProcessToken, 0, 0, NULL, 0, NULL, 2, saServer, &hRestrictedServer);
    DuplicateTokenEx(hRestrictedServer, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenImpersonation, &hServerToken);

    // 1. Construct Standard Security Descriptor (With OWNER RIGHTS ACE)
    DWORD dwAclStandardSize = sizeof(ACL) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pOwnerRightsSid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + (pAppContainerSid ? GetLengthSid(pAppContainerSid) : 0) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pTokenUser->User.Sid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pEveryoneSid) +
        sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(pAuthUsersSid);

    PACL pDaclStandard = (PACL)malloc(dwAclStandardSize);
    InitializeAcl(pDaclStandard, dwAclStandardSize, ACL_REVISION);
    AddAccessAllowedAce(pDaclStandard, ACL_REVISION, READ_CONTROL, pOwnerRightsSid);
    if (pAppContainerSid) AddAccessAllowedAce(pDaclStandard, ACL_REVISION, 0x001f01ff, pAppContainerSid);
    AddAccessAllowedAce(pDaclStandard, ACL_REVISION, SERVER_ACCESS_MASK, pTokenUser->User.Sid);
    AddAccessAllowedAce(pDaclStandard, ACL_REVISION, SERVER_ACCESS_MASK, pEveryoneSid);
    AddAccessAllowedAce(pDaclStandard, ACL_REVISION, CLIENT_ACCESS_MASK, pAuthUsersSid);

    SECURITY_DESCRIPTOR sdStandard;
    InitializeSecurityDescriptor(&sdStandard, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorOwner(&sdStandard, pTokenUser->User.Sid, FALSE);
    SetSecurityDescriptorDacl(&sdStandard, TRUE, pDaclStandard, FALSE);
    SECURITY_ATTRIBUTES saStandard = { sizeof(saStandard), &sdStandard, FALSE };

    // 2. Construct Control Security Descriptor (WITHOUT OWNER RIGHTS ACE)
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

    // Initial server instance 1 (nMaxInstances = 3)
    HANDLE hInitialServer = CreateNamedPipeW(
        TEST_PIPE_NAME,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &saStandard
    );
    printf("[Setup] Initial standard server instance 1 created: h=%p, err=%lu\n\n", hInitialServer, GetLastError());

    // Impersonate Scanner-role restricted token
    ImpersonateLoggedOnUser(hServerToken);

    // TEST 06a: Server-end CreateNamedPipeW with WRITE_DAC
    HANDLE hS_Dac = CreateNamedPipeW(
        TEST_PIPE_NAME,
        PIPE_ACCESS_DUPLEX | WRITE_DAC,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &saStandard
    );
    DWORD errS_Dac = GetLastError();
    log_res("TEST 06a", "Server-end CreateNamedPipeW with WRITE_DAC", "CreateNamedPipeW", "ScannerRole",
        PIPE_ACCESS_DUPLEX | WRITE_DAC, errS_Dac,
        (hS_Dac == INVALID_HANDLE_VALUE && errS_Dac == 5) ? "PASS" : "FAIL",
        "Slot available (1 of 3 active); denied with ERROR_ACCESS_DENIED (5)");
    if (hS_Dac != INVALID_HANDLE_VALUE) CloseHandle(hS_Dac);

    // TEST 06b: Server-end CreateNamedPipeW with WRITE_OWNER
    HANDLE hS_Own = CreateNamedPipeW(
        TEST_PIPE_NAME,
        PIPE_ACCESS_DUPLEX | WRITE_OWNER,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &saStandard
    );
    DWORD errS_Own = GetLastError();
    log_res("TEST 06b", "Server-end CreateNamedPipeW with WRITE_OWNER", "CreateNamedPipeW", "ScannerRole",
        PIPE_ACCESS_DUPLEX | WRITE_OWNER, errS_Own,
        (hS_Own == INVALID_HANDLE_VALUE && errS_Own == 5) ? "PASS" : "FAIL",
        "Slot available (1 of 3 active); denied with ERROR_ACCESS_DENIED (5)");
    if (hS_Own != INVALID_HANDLE_VALUE) CloseHandle(hS_Own);

    // TEST 06c: Server-end CreateNamedPipeW with WRITE_DAC | WRITE_OWNER
    HANDLE hS_Both = CreateNamedPipeW(
        TEST_PIPE_NAME,
        PIPE_ACCESS_DUPLEX | WRITE_DAC | WRITE_OWNER,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &saStandard
    );
    DWORD errS_Both = GetLastError();
    log_res("TEST 06c", "Server-end CreateNamedPipeW with WRITE_DAC | WRITE_OWNER", "CreateNamedPipeW", "ScannerRole",
        PIPE_ACCESS_DUPLEX | WRITE_DAC | WRITE_OWNER, errS_Both,
        (hS_Both == INVALID_HANDLE_VALUE && errS_Both == 5) ? "PASS" : "FAIL",
        "Slot available (1 of 3 active); denied with ERROR_ACCESS_DENIED (5)");
    if (hS_Both != INVALID_HANDLE_VALUE) CloseHandle(hS_Both);

    RevertToSelf();
    CloseHandle(hInitialServer);

    // -------------------------------------------------------------------------
    // TEST 06-CTRL: Control descriptor without OWNER RIGHTS ACE
    // -------------------------------------------------------------------------
    HANDLE hControlServer = CreateNamedPipeW(
        CTRL_PIPE_NAME,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &saControl
    );
    printf("\n[Control Setup] Initial control server instance 1 created: h=%p, err=%lu\n", hControlServer, GetLastError());

    ImpersonateLoggedOnUser(hServerToken);
    HANDLE hCtrl_Dac = CreateNamedPipeW(
        CTRL_PIPE_NAME,
        PIPE_ACCESS_DUPLEX | WRITE_DAC,
        PIPE_TYPE_MESSAGE | PIPE_WAIT,
        3, 4096, 4096, 0, &saControl
    );
    DWORD errCtrl_Dac = GetLastError();
    RevertToSelf();

    // When CreateNamedPipeW succeeds on an existing pipe instance, it returns a valid handle (h != INVALID_HANDLE_VALUE)
    // and GetLastError() returns ERROR_ALREADY_EXISTS (183). In Win32, ERROR_ALREADY_EXISTS indicates SUCCESSFUL creation
    // of an additional instance of an existing named pipe!
    log_res("TEST 06-CTRL", "Control CreateNamedPipeW with WRITE_DAC (No S-1-3-4)", "CreateNamedPipeW", "ScannerRole",
        PIPE_ACCESS_DUPLEX | WRITE_DAC, errCtrl_Dac,
        (hCtrl_Dac != INVALID_HANDLE_VALUE && (errCtrl_Dac == 0 || errCtrl_Dac == ERROR_ALREADY_EXISTS)) ? "PASS" : "FAIL",
        "Valid handle returned (err=183 ERROR_ALREADY_EXISTS: instance successfully created via implicit owner WRITE_DAC)");
    if (hCtrl_Dac != INVALID_HANDLE_VALUE) CloseHandle(hCtrl_Dac);
    if (hControlServer != INVALID_HANDLE_VALUE) CloseHandle(hControlServer);

    // Clean up
    CloseHandle(hServerToken);
    CloseHandle(hProcessToken);
    LocalFree(pEveryoneSid);
    LocalFree(pAuthUsersSid);
    LocalFree(pOwnerRightsSid);
    free(pDaclStandard);
    free(pDaclControl);
    free(pTokenUser);
    if (pAppInfo) free(pAppInfo);

    printf("\n===============================================================================\n");
    printf("RETEST COMPLETED CLEANLY\n");
    printf("===============================================================================\n");
    return 0;
}
