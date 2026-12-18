// ============================================================
// SentinelAudit — Batch 4.0B Generic Windows AppContainer Qualification Tests
// ============================================================

import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type {
  NormalizedFinding,
  ProjectInspection,
  ScannerAvailability,
  ScannerExecutionContext,
} from '@sentinelaudit/contracts';
import { BaseScannerAdapter } from './modules/scanners/base-adapter.js';
import { GitleaksAdapter } from './modules/scanners/adapters/gitleaks-adapter.js';
import * as isolationRunner from './modules/scanners/isolation/isolation-runner.js';
import {
  TRUSTED_APPCONTAINER_SCANNERS,
  TRUSTED_HASHES,
  __registerTestAppContainerScanner,
  __unregisterTestAppContainerScanner,
  computeFileSha256,
  getTrustedAppContainerScanner,
  isVitestRuntime,
} from './modules/scanners/isolation/trusted-hashes.js';

const GCC_PATH = 'C:\\TDM-GCC-64\\bin\\gcc.exe';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function getAppContainerPackagesRoot(): string {
  const localAppData =
    process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  return path.join(localAppData, 'Packages');
}

function findProfilePackageDirs(profilePrefix: string): string[] {
  const pkgRoot = getAppContainerPackagesRoot();
  if (!fs.existsSync(pkgRoot)) return [];
  const lowerPrefix = profilePrefix.toLowerCase();
  return fs
    .readdirSync(pkgRoot)
    .filter((entry) => entry.toLowerCase().startsWith(lowerPrefix));
}

describe('Phase 3 Batch 4.0B — Generic Windows AppContainer Scanner Foundation', () => {
  let probeBaseDir = '';
  let probeExePath = '';
  let probeExeSha256 = '';
  let fixtureRulePath = '';
  let fixtureRuleSha256 = '';
  const registeredTestIds: string[] = [];

  const registerTestPolicy = (
    scannerId: string,
    overrides?: Partial<{
      allowedEnvKeys: string[];
      allowedReadOnlyDataMountNames: string[];
      allowUnpinnedSupportingFiles: boolean;
      expectedExeSha256: string;
      maxProcesses: number;
    }>
  ) => {
    __registerTestAppContainerScanner({
      scannerId,
      displayName: `Test Probe (${scannerId})`,
      version: '1.0.0-test',
      expectedExeSha256: overrides?.expectedExeSha256 ?? probeExeSha256,
      supportingFiles: {},
      allowedEnvKeys: overrides?.allowedEnvKeys ?? ['TEST_SAFE_ENV'],
      allowedReadOnlyDataMountNames: overrides?.allowedReadOnlyDataMountNames ?? ['db'],
      allowUnpinnedSupportingFiles: overrides?.allowUnpinnedSupportingFiles ?? true,
      maxTimeoutMs: 60_000,
      maxMemoryLimitMb: 256,
      maxCpuPercentLimit: 50,
      maxProcesses: overrides?.maxProcesses ?? 4,
      maxReportBytes: 2 * 1024 * 1024,
      defaultProfilePrefix: 'SentinelAudit.TestAC.Run',
    });
    if (!registeredTestIds.includes(scannerId)) {
      registeredTestIds.push(scannerId);
    }
  };

  beforeAll(() => {
    expect(process.platform).toBe('win32');
    expect(fs.existsSync(GCC_PATH)).toBe(true);

    probeBaseDir = createTempDir('sa-ac40b-probe-');
    const probeCPath = path.join(probeBaseDir, 'ac-probe.c');
    probeExePath = path.join(probeBaseDir, 'ac-probe.exe');
    fixtureRulePath = path.join(probeBaseDir, 'fixture-rules.txt');
    fs.writeFileSync(fixtureRulePath, 'RULE_SET_V1=STRICT\n', 'utf8');
    fixtureRuleSha256 = computeFileSha256(fixtureRulePath);

    // Pure native Win32 static C fixture binary (no CRT/CLR DLL dependencies outside System32).
    const probeC = `
#define _WIN32_WINNT 0x0602
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_small_text(const char *path, char *buf, size_t buf_sz) {
  HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return 0;
  DWORD rd = 0;
  BOOL ok = ReadFile(h, buf, (DWORD)(buf_sz - 1), &rd, NULL);
  CloseHandle(h);
  if (!ok) return 0;
  buf[rd] = '\\0';
  while (rd > 0 && (buf[rd - 1] == '\\r' || buf[rd - 1] == '\\n')) {
    buf[--rd] = '\\0';
  }
  return 1;
}

static int try_write_denied(const char *path) {
  HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h != INVALID_HANDLE_VALUE) {
    CloseHandle(h);
    return 0;
  }
  return GetLastError() == ERROR_ACCESS_DENIED ? 1 : 0;
}

static void dir_of(const char *file_path, char *out_dir, size_t sz) {
  strncpy(out_dir, file_path, sz - 1);
  out_dir[sz - 1] = '\\0';
  char *slash = strrchr(out_dir, '\\\\');
  if (!slash) slash = strrchr(out_dir, '/');
  if (slash) *slash = '\\0';
}

static void join_path(const char *dir, const char *name, char *out, size_t sz) {
  snprintf(out, sz, "%s\\\\%s", dir, name);
}

static int mode_inspect_token(void) {
  HANDLE hTok = NULL;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return 10;

  DWORD isAc = 0, rl = 0;
  GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)29, &isAc, sizeof(isAc), &rl);

  DWORD capNeed = 0;
  GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)30, NULL, 0, &capNeed);
  DWORD capCount = 9999;
  if (capNeed > 0) {
    void *capBuf = malloc(capNeed);
    if (capBuf) {
      if (GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)30, capBuf, capNeed, &capNeed)) {
        capCount = ((PTOKEN_GROUPS)capBuf)->GroupCount;
      }
      free(capBuf);
    }
  }

  char sidBuf[256] = "";
  DWORD sidNeed = 0;
  GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)31, NULL, 0, &sidNeed);
  if (sidNeed > 0) {
    void *mem = malloc(sidNeed);
    if (mem) {
      if (GetTokenInformation(hTok, (TOKEN_INFORMATION_CLASS)31, mem, sidNeed, &sidNeed)) {
        PSID pSid = ((PTOKEN_APPCONTAINER_INFORMATION)mem)->TokenAppContainer;
        LPSTR sidStr = NULL;
        if (pSid && ConvertSidToStringSidA(pSid, &sidStr) && sidStr) {
          strncpy(sidBuf, sidStr, sizeof(sidBuf) - 1);
          LocalFree(sidStr);
        }
      }
      free(mem);
    }
  }
  CloseHandle(hTok);

  char safeEnv[256] = "";
  DWORD sLen = GetEnvironmentVariableA("TEST_SAFE_ENV", safeEnv, sizeof(safeEnv));
  if (sLen == 0) safeEnv[0] = '\\0';

  char hostSecret[64] = "";
  DWORD lLen = GetEnvironmentVariableA("SA_HOST_SECRET_ENV", hostSecret, sizeof(hostSecret));

  printf("IS_AC=%lu|CAP_COUNT=%lu|AC_SID=%s|SAFE_ENV=%s|HOST_SECRET=%s\\n",
    (unsigned long)isAc,
    (unsigned long)capCount,
    sidBuf,
    safeEnv,
    lLen == 0 ? "ABSENT" : "LEAKED");
  fflush(stdout);
  return 0;
}

static int mode_fs_boundaries(char **argv) {
  const char *srcDir = argv[2];
  const char *dataDir = argv[3];
  const char *roFile = argv[4];
  const char *scrDir = argv[5];
  const char *repPath = argv[6];

  char p1[1024], p2[1024], toolsDir[1024];
  char srcText[256] = "", dataText[256] = "", ruleText[256] = "";

  join_path(srcDir, "app.ts", p1, sizeof(p1));
  if (!read_small_text(p1, srcText, sizeof(srcText))) return 21;

  join_path(dataDir, "vuln-index.txt", p1, sizeof(p1));
  if (!read_small_text(p1, dataText, sizeof(dataText))) return 22;

  if (!read_small_text(roFile, ruleText, sizeof(ruleText))) return 23;

  join_path(srcDir, "mutated.txt", p1, sizeof(p1));
  int srcWriteDenied = try_write_denied(p1);

  join_path(dataDir, "tamper.db", p1, sizeof(p1));
  int dataWriteDenied = try_write_denied(p1);

  dir_of(roFile, toolsDir, sizeof(toolsDir));
  join_path(toolsDir, "drop.exe", p1, sizeof(p1));
  int toolWriteDenied = try_write_denied(p1);

  join_path(scrDir, "work.tmp", p2, sizeof(p2));
  HANDLE hTmp = CreateFileA(p2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  int scrOk = (hTmp != INVALID_HANDLE_VALUE) ? 1 : 0;
  if (hTmp != INVALID_HANDLE_VALUE) {
    DWORD wr = 0;
    WriteFile(hTmp, "scratch_ok", 10, &wr, NULL);
    CloseHandle(hTmp);
  }

  char json[2048];
  int jsonLen = snprintf(json, sizeof(json),
    "{\\"src\\":\\"%s\\",\\"data\\":\\"%s\\",\\"rule\\":\\"%s\\",\\"srcWriteDenied\\":%s,\\"dataWriteDenied\\":%s,\\"toolWriteDenied\\":%s,\\"scratchWriteOk\\":%s}",
    srcText, dataText, ruleText,
    srcWriteDenied ? "true" : "false",
    dataWriteDenied ? "true" : "false",
    toolWriteDenied ? "true" : "false",
    scrOk ? "true" : "false");

  HANDLE hRep = CreateFileA(repPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hRep == INVALID_HANDLE_VALUE) return 24;
  DWORD wr = 0;
  WriteFile(hRep, json, (DWORD)jsonLen, &wr, NULL);
  CloseHandle(hRep);
  printf("FS_CHECK_DONE\\n");
  fflush(stdout);
  return 0;
}

static void format_wsa_blocked(char *out, size_t sz, int err) {
  snprintf(out, sz, "BLOCKED:WSA_%d", err);
}

static void test_tcp_connect_bounded(int family, const char *addr_str, int port, char *out, size_t sz) {
  SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) {
    format_wsa_blocked(out, sz, WSAGetLastError());
    return;
  }
  u_long nb = 1;
  ioctlsocket(s, FIONBIO, &nb);

  int rc = SOCKET_ERROR;
  if (family == AF_INET) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    rc = connect(s, (struct sockaddr *)&sa, sizeof(sa));
  } else {
    struct sockaddr_in6 sa6;
    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family = AF_INET6;
    sa6.sin6_port = htons((u_short)port);
    sa6.sin6_addr = in6addr_loopback;
    rc = connect(s, (struct sockaddr *)&sa6, sizeof(sa6));
  }
  (void)addr_str;

  if (rc == 0) {
    snprintf(out, sz, "CONNECTED");
    closesocket(s);
    return;
  }

  int err = WSAGetLastError();
  if (err != WSAEWOULDBLOCK) {
    format_wsa_blocked(out, sz, err);
    closesocket(s);
    return;
  }

  fd_set wf, ef;
  FD_ZERO(&wf);
  FD_ZERO(&ef);
  FD_SET(s, &wf);
  FD_SET(s, &ef);
  struct timeval tv;
  tv.tv_sec = 1;
  tv.tv_usec = 500000;
  int sr = select(0, NULL, &wf, &ef, &tv);
  if (sr == 0) {
    snprintf(out, sz, "DROPPED_TIMEOUT");
  } else if (sr == SOCKET_ERROR) {
    format_wsa_blocked(out, sz, WSAGetLastError());
  } else {
    int soErr = 0;
    int soLen = (int)sizeof(soErr);
    getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soErr, &soLen);
    if (soErr == 0 && FD_ISSET(s, &wf)) {
      snprintf(out, sz, "CONNECTED");
    } else {
      format_wsa_blocked(out, sz, soErr != 0 ? soErr : WSAEACCES);
    }
  }
  closesocket(s);
}

static int mode_network_probe(int port4, int port6, int udp4Port) {
  WSADATA wsa;
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 30;

  char r4[64] = "", r6[64] = "", rUdp4[64] = "", rBind4[64] = "", rDns[64] = "";

  test_tcp_connect_bounded(AF_INET, "127.0.0.1", port4, r4, sizeof(r4));

  if (port6 <= 0) {
    strcpy(r6, "SKIPPED_NO_HOST_IPV6");
  } else {
    test_tcp_connect_bounded(AF_INET6, "::1", port6, r6, sizeof(r6));
  }

  SOCKET su = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (su == INVALID_SOCKET) {
    format_wsa_blocked(rUdp4, sizeof(rUdp4), WSAGetLastError());
  } else {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)udp4Port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const char payload[] = "SA_AC_UDP_CANARY";
    if (sendto(su, payload, (int)sizeof(payload) - 1, 0, (struct sockaddr *)&sa, sizeof(sa)) != SOCKET_ERROR) {
      strcpy(rUdp4, "SENDTO_RETURNED_OK");
    } else {
      format_wsa_blocked(rUdp4, sizeof(rUdp4), WSAGetLastError());
    }
    closesocket(su);
  }

  SOCKET sb = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sb == INVALID_SOCKET) {
    format_wsa_blocked(rBind4, sizeof(rBind4), WSAGetLastError());
  } else {
    struct sockaddr_in sab;
    memset(&sab, 0, sizeof(sab));
    sab.sin_family = AF_INET;
    sab.sin_port = 0;
    sab.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(sb, (struct sockaddr *)&sab, sizeof(sab)) == 0) {
      strcpy(rBind4, "BIND_OK");
    } else {
      format_wsa_blocked(rBind4, sizeof(rBind4), WSAGetLastError());
    }
    closesocket(sb);
  }

  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  int gai = getaddrinfo("localhost", NULL, &hints, &res);
  if (gai == 0 && res) {
    int cnt = 0;
    for (struct addrinfo *p = res; p; p = p->ai_next) cnt++;
    freeaddrinfo(res);
    snprintf(rDns, sizeof(rDns), "RESOLVED:%d", cnt);
  } else {
    snprintf(rDns, sizeof(rDns), "BLOCKED:GAI_%d", gai);
  }

  WSACleanup();
  printf("TCP4=%s|TCP6=%s|UDP4=%s|BIND4=%s|DNS_LOCALHOST=%s\\n", r4, r6, rUdp4, rBind4, rDns);
  fflush(stdout);
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *mode = argv[1];

  if (strcmp(mode, "inspect-token") == 0) return mode_inspect_token();
  if (strcmp(mode, "fs-boundaries") == 0 && argc >= 7) return mode_fs_boundaries(argv);

  if (strcmp(mode, "write-oversized-report") == 0 && argc >= 4) {
    const char *repPath = argv[2];
    int size = atoi(argv[3]);
    HANDLE h = CreateFileA(repPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 40;
    char block[1024];
    memset(block, 'A', sizeof(block));
    int left = size;
    while (left > 0) {
      DWORD chunk = (DWORD)(left > (int)sizeof(block) ? (int)sizeof(block) : left);
      DWORD wr = 0;
      WriteFile(h, block, chunk, &wr, NULL);
      left -= (int)chunk;
    }
    CloseHandle(h);
    return 0;
  }

  if (strcmp(mode, "flood-stdout") == 0 && argc >= 3) {
    int count = atoi(argv[2]);
    char block[1024];
    memset(block, 'X', sizeof(block));
    int left = count;
    while (left > 0) {
      int chunk = left > (int)sizeof(block) ? (int)sizeof(block) : left;
      fwrite(block, 1, (size_t)chunk, stdout);
      left -= chunk;
    }
    fflush(stdout);
    return 0;
  }

  if (strcmp(mode, "hang") == 0) {
    Sleep(60000);
    return 0;
  }

  if (strcmp(mode, "spawn-child-hang") == 0) {
    char exePath[MAX_PATH], cmdLine[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    snprintf(cmdLine, sizeof(cmdLine), "\\"%s\\" hang", exePath);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessA(exePath, cmdLine, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
      printf("CHILD_PID=%lu\\n", (unsigned long)pi.dwProcessId);
      fflush(stdout);
      CloseHandle(pi.hThread);
      CloseHandle(pi.hProcess);
    } else {
      printf("CHILD_PID=0|SPAWN_ERR=%lu\\n", (unsigned long)GetLastError());
      fflush(stdout);
    }
    Sleep(60000);
    return 0;
  }

  if (strcmp(mode, "spawn-children") == 0 && argc >= 3) {
    int want = atoi(argv[2]);
    if (want > 16) want = 16;
    char exePath[MAX_PATH], cmdLine[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    snprintf(cmdLine, sizeof(cmdLine), "\\"%s\\" hang", exePath);
    HANDLE childHandles[16];
    int okCount = 0, failCount = 0;
    for (int i = 0; i < want; i++) {
      STARTUPINFOA si;
      PROCESS_INFORMATION pi;
      memset(&si, 0, sizeof(si));
      si.cb = sizeof(si);
      memset(&pi, 0, sizeof(pi));
      if (CreateProcessA(exePath, cmdLine, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hThread);
        childHandles[okCount++] = pi.hProcess;
      } else {
        failCount++;
      }
    }
    for (int i = 0; i < okCount; i++) {
      TerminateProcess(childHandles[i], 0);
      WaitForSingleObject(childHandles[i], 2000);
      CloseHandle(childHandles[i]);
    }
    printf("SPAWN_OK=%d|SPAWN_FAIL=%d\\n", okCount, failCount);
    fflush(stdout);
    return 0;
  }

  if (strcmp(mode, "network-probe") == 0 && argc >= 5) {
    return mode_network_probe(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
  }

  if (strcmp(mode, "exit-nonzero") == 0 && argc >= 3) {
    int code = atoi(argv[2]);
    fprintf(stderr, "simulated nonzero exit %d\\n", code);
    return code;
  }

  return 3;
}
`;
    fs.writeFileSync(probeCPath, probeC, 'utf8');
    execFileSync(
      GCC_PATH,
      ['-O2', '-static', probeCPath, '-o', probeExePath, '-lws2_32', '-ladvapi32'],
      { stdio: 'pipe' }
    );
    probeExeSha256 = computeFileSha256(probeExePath);
  });

  afterAll(() => {
    for (const id of registeredTestIds) {
      __unregisterTestAppContainerScanner(id);
    }
    isolationRunner.cleanupTestIsolationLauncher();
    try {
      if (probeBaseDir && fs.existsSync(probeBaseDir)) {
        fs.rmSync(probeBaseDir, { recursive: true, force: true });
      }
    } catch {
      // Ignore temp cleanup errors
    }
  });

  it('1. Contract & registry security: rejects unregistered scanner, tampered hash, unsafe paths, over-cap limits, disallowed env, and networkAllowed=true', async () => {
    const tempWs = createTempDir('sa-ac40b-t1-');
    const wsDir = path.join(tempWs, 'ws');
    const scrDir = path.join(tempWs, 'scr');
    const dataDir = path.join(tempWs, 'db');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(path.join(wsDir, 'a.ts'), 'export const x = 1;', 'utf8');

    const scannerId = 'test-contract-probe';
    registerTestPolicy(scannerId, {
      allowedEnvKeys: ['TEST_SAFE_ENV'],
      allowedReadOnlyDataMountNames: ['db'],
      allowUnpinnedSupportingFiles: true,
    });

    try {
      // Production registry only exposes approved scanners and is frozen
      expect(Object.keys(TRUSTED_APPCONTAINER_SCANNERS)).toEqual(['gitleaks']);
      expect(Object.isFrozen(TRUSTED_APPCONTAINER_SCANNERS)).toBe(true);
      expect(() => {
        (TRUSTED_APPCONTAINER_SCANNERS as Record<string, unknown>).evil = {};
      }).toThrow();

      // Lookup refuses invalid / non-registered IDs and test registration cannot override production scanners
      expect(getTrustedAppContainerScanner('trivy')).toBeUndefined();
      expect(getTrustedAppContainerScanner('../gitleaks')).toBeUndefined();
      expect(() =>
        __registerTestAppContainerScanner({
          scannerId: 'gitleaks',
          displayName: 'Spoofed Gitleaks',
          version: '9.9.9',
          expectedExeSha256: probeExeSha256,
          supportingFiles: {},
          allowedEnvKeys: [],
          allowedReadOnlyDataMountNames: [],
          allowUnpinnedSupportingFiles: true,
          maxTimeoutMs: 60_000,
          maxMemoryLimitMb: 512,
          maxCpuPercentLimit: 50,
          maxProcesses: 4,
          maxReportBytes: 1024,
          defaultProfilePrefix: 'SentinelAudit.Spoof',
        })
      ).toThrow(/Invalid test scannerId/i);

      // Unregistered scanner ID rejected
      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId: 'unregistered-scanner',
          executablePath: probeExePath,
          expectedExeSha256: probeExeSha256,
          workspacePath: wsDir,
          scratchPath: scrDir,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/not authorized in trusted AppContainer registry/i);

      // Mismatched expectedExeSha256 rejected
      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          expectedExeSha256: '0'.repeat(64),
          workspacePath: wsDir,
          scratchPath: scrDir,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/does not match trusted registry/i);

      // Tampered executable bytes on disk rejected
      const tamperedExe = path.join(tempWs, 'tampered.exe');
      fs.copyFileSync(probeExePath, tamperedExe);
      fs.appendFileSync(tamperedExe, 'TAMPER');
      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: tamperedExe,
          workspacePath: wsDir,
          scratchPath: scrDir,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/failed SHA-256 integrity verification/i);

      // Relative / traversal / UNC paths rejected
      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: 'ac-probe.exe',
          workspacePath: wsDir,
          scratchPath: scrDir,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/must be an absolute Windows drive path/i);

      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          workspacePath: `${wsDir}\\..\\ws`,
          scratchPath: scrDir,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/traversal/i);

      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: '\\\\127.0.0.1\\C$\\Windows\\System32\\cmd.exe',
          workspacePath: wsDir,
          scratchPath: scrDir,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/UNC or device/i);

      // Intermediate junction in workspace/executable path chain rejected
      const juncParent = path.join(tempWs, 'junc-parent');
      try {
        fs.symlinkSync(wsDir, juncParent, 'junction');
      } catch {
        // Fallback just in case junction cannot be created
      }
      if (fs.existsSync(juncParent)) {
        const nestedUnderJunc = path.join(juncParent, 'sub');
        fs.mkdirSync(path.join(wsDir, 'sub'), { recursive: true });
        await expect(
          isolationRunner.executeAppContainerScanner({
            scannerId,
            executablePath: probeExePath,
            workspacePath: nestedUnderJunc,
            scratchPath: scrDir,
            args: ['inspect-token'],
          })
        ).rejects.toThrow(/symbolic links or reparse points/i);
      }

      // Hard policy caps enforced fail-closed (never silently bypassed)
      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          workspacePath: wsDir,
          scratchPath: scrDir,
          memoryLimitMb: 1024,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/Invalid memoryLimitMb/i);

      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          workspacePath: wsDir,
          scratchPath: scrDir,
          cpuPercentLimit: 90,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/Invalid cpuPercentLimit/i);

      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          workspacePath: wsDir,
          scratchPath: scrDir,
          maxProcesses: 8,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/Invalid maxProcesses/i);

      // Disallowed env override & unknown placeholder rejected
      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          workspacePath: wsDir,
          scratchPath: scrDir,
          allowedEnv: { PATH: 'C:\\evil' },
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/not allowlisted/i);

      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          workspacePath: wsDir,
          scratchPath: scrDir,
          args: ['{{UNKNOWN_TOKEN}}'],
        })
      ).rejects.toThrow(/Unsupported placeholder token/i);

      // Unsafe report filename rejected
      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          workspacePath: wsDir,
          scratchPath: scrDir,
          reportFileName: '..\\escape.json',
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/unsafe or disallowed filename/i);

      // NetworkAllowed=true refused
      await expect(
        isolationRunner.executeAppContainerScanner({
          scannerId,
          executablePath: probeExePath,
          workspacePath: wsDir,
          scratchPath: scrDir,
          networkAllowed: true as unknown as false,
          args: ['inspect-token'],
        })
      ).rejects.toThrow(/Outbound network access is prohibited/i);

      // Native CLI refuses arbitrary non-test scanner ID without compiled trust
      expect(() =>
        execFileSync(
          isolationRunner.ensureIsolationLauncher(),
          [
            '--appcontainer-run',
            '--scanner-id',
            'rogue-scanner',
            '--ac-profile',
            'SentinelAudit.Test.Rogue',
            '--exe',
            probeExePath,
            '--expected-exe-sha256',
            probeExeSha256,
            '--workspace',
            wsDir,
            '--run-root',
            path.join(tempWs, 'rr-rogue'),
            '--scratch-dir',
            path.join(tempWs, 'sc-rogue'),
            '--',
            'inspect-token',
          ],
          { encoding: 'utf8', stdio: 'pipe' }
        )
      ).toThrow();
    } finally {
      try { fs.rmSync(tempWs, { recursive: true, force: true }); } catch { }
    }
  });

  it('2. Platform & BaseScannerAdapter fail-closed guards: refuses Job-Object fallback when requireAppContainer=true and refuses non-win32 platforms', async () => {
    class AppContainerRequiredBrokenAdapter extends BaseScannerAdapter {
      public readonly id = 'ac_only_without_request';
      public readonly name = 'AC Required Adapter';
      public readonly category = 'sca' as const;
      public readonly version = '1.0.0';
      protected override readonly requireAppContainer = true;

      public async checkAvailability(): Promise<ScannerAvailability> {
        return { available: true, version: '1.0.0', networkRequired: false, offlineSupported: true };
      }
      public isApplicable(_inspection: ProjectInspection): boolean {
        return true;
      }
      protected async buildCommand() {
        return { command: 'cmd.exe', args: ['/c', 'echo', 'should_never_run'] };
      }
      protected async parseOutput(): Promise<NormalizedFinding[]> {
        return [];
      }
      public async callExecuteCommandForbidden(ctx: ScannerExecutionContext) {
        return this.executeCommand({
          command: 'cmd.exe',
          args: ['/c', 'echo', 'nope'],
          cwd: ctx.workspacePath,
          scratchDir: ctx.scratchPath,
          timeoutMs: 5000,
          networkAllowed: false,
        });
      }
    }

    const tempWs = createTempDir('sa-ac40b-t2-');
    const jobSpy = vi.spyOn(isolationRunner, 'executeIsolatedProcess');
    try {
      const adapter = new AppContainerRequiredBrokenAdapter();
      const ctx: ScannerExecutionContext = {
        auditId: 't2-audit',
        scanId: 't2-scan',
        workspacePath: tempWs,
        scratchPath: path.join(tempWs, 'scr'),
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 5000,
        networkAllowed: false,
      };
      const res = await adapter.scan(ctx);
      expect(res.status).toBe('failed');
      expect(res.errorMessage).toMatch(/requires Windows AppContainer isolation/i);
      expect(jobSpy).not.toHaveBeenCalled();

      await expect(adapter.callExecuteCommandForbidden(ctx)).rejects.toThrow(
        /Job-Object-only execution is prohibited/i
      );
      expect(jobSpy).not.toHaveBeenCalled();

      // Simulate non-win32 platform check on executeAppContainerScanner
      const platformSpy = vi.spyOn(process, 'platform', 'get').mockReturnValue('linux');
      try {
        await expect(
          isolationRunner.executeAppContainerScanner({
            scannerId: 'gitleaks',
            executablePath: new GitleaksAdapter().getBinaryPath(),
            workspacePath: tempWs,
            scratchPath: path.join(tempWs, 'scr'),
            args: ['version'],
          })
        ).rejects.toThrow(/unsupported on platform 'linux'/i);
      } finally {
        platformSpy.mockRestore();
      }
    } finally {
      jobSpy.mockRestore();
      try { fs.rmSync(tempWs, { recursive: true, force: true }); } catch { }
    }
  });

  it('3. Real Windows AppContainer isolation: verifies TokenIsAppContainer=1, zero capabilities, sanitized env allowlist, read-only source/data DACLs, scratch writes, and full cleanup', async () => {
    const tempWs = createTempDir('sa-ac40b-t3-');
    const wsDir = path.join(tempWs, 'source');
    const dataDir = path.join(tempWs, 'advisory-db');
    const scrDir = path.join(tempWs, 'scratch');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });
    fs.writeFileSync(path.join(wsDir, 'app.ts'), 'export_ok=1', 'utf8');
    fs.writeFileSync(path.join(dataDir, 'vuln-index.txt'), 'ADVISORY_DB_V1', 'utf8');

    const scannerId = 'test-real-ac-probe';
    registerTestPolicy(scannerId, {
      allowedEnvKeys: ['TEST_SAFE_ENV'],
      allowedReadOnlyDataMountNames: ['db'],
      allowUnpinnedSupportingFiles: true,
    });

    const prevSecret = process.env.SA_HOST_SECRET_ENV;
    process.env.SA_HOST_SECRET_ENV = 'TOP_SECRET_HOST_CREDENTIAL';
    try {
      const tokenRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        expectedExeSha256: probeExeSha256,
        workspacePath: wsDir,
        scratchPath: scrDir,
        workdirMode: 'scratch',
        allowedEnv: { TEST_SAFE_ENV: 'alpha_42' },
        args: ['inspect-token'],
      });

      expect(tokenRes.status).toBe('completed');
      expect(tokenRes.exitCode).toBe(0);
      expect(tokenRes.isolationMode).toBe('regular_appcontainer');
      expect(tokenRes.tokenVerified).toBe(true);
      expect(tokenRes.zeroCapabilities).toBe(true);
      expect(tokenRes.stageDaclVerified).toBe(true);
      expect(tokenRes.stagedToolsVerified).toBe(true);
      expect(tokenRes.reportHandleValidated).toBe(false);
      expect(tokenRes.activeProcsAtCollect).toBe(0);
      expect(tokenRes.cleanupScratchOk).toBe(true);
      expect(tokenRes.cleanupRunRootOk).toBe(true);
      expect(tokenRes.cleanupProfileOk).toBe(true);
      expect(tokenRes.stdout).toContain('IS_AC=1|CAP_COUNT=0|');
      expect(tokenRes.stdout).toContain('|AC_SID=S-1-15-2-');
      expect(tokenRes.stdout).toContain('|SAFE_ENV=alpha_42|HOST_SECRET=ABSENT');
      expect(findProfilePackageDirs(tokenRes.profileName)).toEqual([]);
      expect(fs.readdirSync(scrDir)).toEqual([]);

      // Verify SE_DACL_PROTECTED enforcement across source, read-only data mount, supporting file, tools dir, and scratch report
      const fsRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        expectedExeSha256: probeExeSha256,
        workspacePath: wsDir,
        scratchPath: scrDir,
        reportFileName: 'probe-report.json',
        supportingFiles: [
          {
            id: 'rules',
            stagedFileName: 'rules.txt',
            hostPath: fixtureRulePath,
            expectedSha256: fixtureRuleSha256,
          },
        ],
        readOnlyDataDirs: [{ mountName: 'db', hostPath: dataDir }],
        args: [
          'fs-boundaries',
          '{{STAGED_SOURCE}}',
          '{{STAGED_DATA:db}}',
          '{{STAGED_FILE:rules}}',
          '{{STAGED_SCRATCH}}',
          '{{STAGED_REPORT}}',
        ],
      });

      expect(fsRes.status).toBe('completed');
      expect(fsRes.exitCode).toBe(0);
      expect(fsRes.reportHandleValidated).toBe(true);
      expect(fsRes.cleanupScratchOk).toBe(true);
      expect(fsRes.cleanupRunRootOk).toBe(true);
      expect(fsRes.cleanupProfileOk).toBe(true);
      expect(findProfilePackageDirs(fsRes.profileName)).toEqual([]);
      expect(fs.readdirSync(scrDir)).toEqual([]);

      const parsed = JSON.parse(fsRes.reportText) as Record<string, unknown>;
      expect(parsed.src).toBe('export_ok=1');
      expect(parsed.data).toBe('ADVISORY_DB_V1');
      expect(parsed.rule).toBe('RULE_SET_V1=STRICT');
      expect(parsed.srcWriteDenied).toBe(true);
      expect(parsed.dataWriteDenied).toBe(true);
      expect(parsed.toolWriteDenied).toBe(true);
      expect(parsed.scratchWriteOk).toBe(true);
    } finally {
      if (prevSecret === undefined) {
        delete process.env.SA_HOST_SECRET_ENV;
      } else {
        process.env.SA_HOST_SECRET_ENV = prevSecret;
      }
      try { fs.rmSync(tempWs, { recursive: true, force: true }); } catch { }
    }
  }, 30_000);

  it('4. Bounds & limits: enforces report size limit fail-closed, stdout bound fail-closed, maxProcesses Job limit, nonzero exit reporting, and process-tree timeout cleanup', async () => {
    const tempWs = createTempDir('sa-ac40b-t4-');
    const wsDir = path.join(tempWs, 'ws');
    const scrDir = path.join(tempWs, 'scr');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });
    fs.writeFileSync(path.join(wsDir, 'a.txt'), 'a', 'utf8');

    const scannerId = 'test-limits-probe';
    registerTestPolicy(scannerId, { maxProcesses: 4 });

    try {
      // 4a. Report > maxReportBytes rejected as report_invalid with cleanup completed
      const overReportRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        workspacePath: wsDir,
        scratchPath: scrDir,
        reportFileName: 'big.json',
        maxReportBytes: 256,
        args: ['write-oversized-report', '{{STAGED_REPORT}}', '1024'],
      });
      expect(overReportRes.status).toBe('report_invalid');
      expect(overReportRes.exitCode).toBe(111);
      expect(overReportRes.reportHandleValidated).toBe(false);
      expect(overReportRes.reportText).toBe('');
      expect(overReportRes.errorDetail).toMatch(/exceeds maximum permitted bound/i);
      expect(overReportRes.cleanupScratchOk && overReportRes.cleanupRunRootOk && overReportRes.cleanupProfileOk).toBe(true);

      // 4b. Stdout > maxStdoutBytes triggers outputTruncated=true and report_invalid
      const overStdoutRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        workspacePath: wsDir,
        scratchPath: scrDir,
        maxStdoutBytes: 1024,
        args: ['flood-stdout', '16384'],
      });
      expect(overStdoutRes.status).toBe('report_invalid');
      expect(overStdoutRes.outputTruncated).toBe(true);
      expect(overStdoutRes.exitCode).toBe(111);
      expect(overStdoutRes.cleanupScratchOk && overStdoutRes.cleanupRunRootOk && overStdoutRes.cleanupProfileOk).toBe(true);

      // 4c. Nonzero exit surfaces scanner_nonzero cleanly with captured stderr
      const nzRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        workspacePath: wsDir,
        scratchPath: scrDir,
        args: ['exit-nonzero', '7'],
      });
      expect(nzRes.status).toBe('scanner_nonzero');
      expect(nzRes.exitCode).toBe(7);
      expect(nzRes.stderr).toContain('simulated nonzero exit 7');
      expect(nzRes.cleanupScratchOk && nzRes.cleanupRunRootOk && nzRes.cleanupProfileOk).toBe(true);

      // 4d. Dynamic Job Object ActiveProcessLimit enforcement (maxProcesses=2 allows root+1 child, blocks 2nd child)
      const procLimitRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        workspacePath: wsDir,
        scratchPath: scrDir,
        maxProcesses: 2,
        args: ['spawn-children', '3'],
      });
      expect(procLimitRes.status).toBe('completed');
      expect(procLimitRes.stdout).toContain('SPAWN_OK=1|SPAWN_FAIL=2');
      expect(procLimitRes.activeProcsAtCollect).toBe(0);

      // 4e. Missing promised report file when exitCode=0 fails closed as report_invalid (111)
      const missingReportRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        workspacePath: wsDir,
        scratchPath: scrDir,
        reportFileName: 'missing-report.json',
        args: ['inspect-token'],
      });
      expect(missingReportRes.status).toBe('report_invalid');
      expect(missingReportRes.exitCode).toBe(111);
      expect(missingReportRes.reportHandleValidated).toBe(false);
      expect(missingReportRes.reportText).toBe('');
      expect(
        missingReportRes.cleanupScratchOk &&
          missingReportRes.cleanupRunRootOk &&
          missingReportRes.cleanupProfileOk
      ).toBe(true);

      // 4f. Process-tree timeout kills root AND child cleanly and deletes run artifacts
      const timeoutRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        workspacePath: wsDir,
        scratchPath: scrDir,
        timeoutMs: 1200,
        args: ['spawn-child-hang'],
      });
      expect(timeoutRes.status).toBe('timed_out');
      expect(timeoutRes.exitCode).toBe(107);
      expect(timeoutRes.activeProcsAtCollect).toBe(0);
      expect(timeoutRes.cleanupScratchOk && timeoutRes.cleanupRunRootOk && timeoutRes.cleanupProfileOk).toBe(true);
      expect(findProfilePackageDirs(timeoutRes.profileName)).toEqual([]);
      const m = timeoutRes.stdout.match(/CHILD_PID=(\d+)/);
      if (m) {
        const childPid = Number.parseInt(m[1], 10);
        if (childPid > 0) {
          let alive = false;
          try {
            process.kill(childPid, 0);
            alive = true;
          } catch {
            alive = false;
          }
          expect(alive).toBe(false);
        }
      }
    } finally {
      try { fs.rmSync(tempWs, { recursive: true, force: true }); } catch { }
    }
  }, 45_000);

  it('5. BaseScannerAdapter with requireAppContainer=true executes trusted AppContainer flow cleanly end-to-end', async () => {
    const scannerId = 'test-adapter-e2e';
    registerTestPolicy(scannerId, { allowUnpinnedSupportingFiles: false });

    class TestAppContainerAdapter extends BaseScannerAdapter {
      public readonly id = scannerId;
      public readonly name = 'Test AC Adapter';
      public readonly category = 'sca' as const;
      public readonly version = '1.0.0-test';
      protected override readonly requireAppContainer = true;

      public async checkAvailability(): Promise<ScannerAvailability> {
        return { available: true, version: this.version, networkRequired: false, offlineSupported: true };
      }
      public isApplicable(): boolean {
        return true;
      }
      protected async buildCommand() {
        return null;
      }
      protected override async buildAppContainerRequest(ctx: ScannerExecutionContext) {
        return {
          scannerId: this.id,
          executablePath: probeExePath,
          expectedExeSha256: probeExeSha256,
          workspacePath: ctx.workspacePath,
          scratchPath: ctx.scratchPath,
          timeoutMs: ctx.timeoutMs,
          args: ['inspect-token'],
        };
      }
      protected async parseOutput(
        _ctx: ScannerExecutionContext,
        stdout: string
      ): Promise<NormalizedFinding[]> {
        expect(stdout).toContain('IS_AC=1|CAP_COUNT=0');
        return [];
      }
    }

    const tempWs = createTempDir('sa-ac40b-t5-');
    const wsDir = path.join(tempWs, 'ws');
    const scrDir = path.join(tempWs, 'scr');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });
    fs.writeFileSync(path.join(wsDir, 'pkg.json'), '{}', 'utf8');

    const jobSpy = vi.spyOn(isolationRunner, 'executeIsolatedProcess');
    try {
      const adapter = new TestAppContainerAdapter();
      const res = await adapter.scan({
        auditId: 't5-audit',
        scanId: 't5-scan',
        workspacePath: wsDir,
        scratchPath: scrDir,
        inspection: {} as unknown as ProjectInspection,
        timeoutMs: 15_000,
        networkAllowed: false,
      });
      expect(res.status).toBe('completed');
      expect(res.networkUsed).toBe(false);
      expect(jobSpy).not.toHaveBeenCalled();
    } finally {
      jobSpy.mockRestore();
      try { fs.rmSync(tempWs, { recursive: true, force: true }); } catch { }
    }
  });

  it('6. Controlled host network qualification matrix inside zero-capability regular AppContainer (localhost sockets only)', async () => {
    const scannerId = 'test-network-matrix';
    registerTestPolicy(scannerId);

    const tempWs = createTempDir('sa-ac40b-t6-');
    const wsDir = path.join(tempWs, 'ws');
    const scrDir = path.join(tempWs, 'scr');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });
    fs.writeFileSync(path.join(wsDir, 'dummy.txt'), 'ok', 'utf8');

    const srv4 = net.createServer();
    const udp4 = dgram.createSocket('udp4');
    let srv6: net.Server | null = null;
    let tcp4Connections = 0;
    let tcp6Connections = 0;
    let udp4Messages = 0;
    srv4.on('connection', () => {
      tcp4Connections++;
    });
    udp4.on('message', () => {
      udp4Messages++;
    });

    try {
      const port4 = await new Promise<number>((resolve, reject) => {
        srv4.once('error', reject);
        srv4.listen(0, '127.0.0.1', () => {
          const addr = srv4.address() as net.AddressInfo;
          resolve(addr.port);
        });
      });

      const udpPort4 = await new Promise<number>((resolve, reject) => {
        udp4.once('error', reject);
        udp4.bind(0, '127.0.0.1', () => {
          resolve(udp4.address().port);
        });
      });

      let port6 = 0;
      try {
        srv6 = net.createServer();
        srv6.on('connection', () => {
          tcp6Connections++;
        });
        port6 = await new Promise<number>((resolve) => {
          srv6!.once('error', () => resolve(0));
          srv6!.listen(0, '::1', () => {
            const addr = srv6!.address() as net.AddressInfo;
            resolve(addr.port);
          });
        });
      } catch {
        port6 = 0;
      }

      const netRes = await isolationRunner.executeAppContainerScanner({
        scannerId,
        executablePath: probeExePath,
        expectedExeSha256: probeExeSha256,
        workspacePath: wsDir,
        scratchPath: scrDir,
        timeoutMs: 15_000,
        args: ['network-probe', String(port4), String(port6), String(udpPort4)],
      });

      await new Promise((r) => setTimeout(r, 200));

      expect(netRes.status).toBe('completed');
      expect(netRes.tokenVerified).toBe(true);
      expect(netRes.zeroCapabilities).toBe(true);
      console.log(
        `[Batch 4.0B Network Matrix] ${netRes.stdout.trim()}|HOST_TCP4_CONN=${tcp4Connections}|HOST_TCP6_CONN=${tcp6Connections}|HOST_UDP4_PKTS=${udp4Messages}`
      );

      // Zero-capability regular AppContainer must not deliver loopback TCP or UDP packets to host listeners
      expect(tcp4Connections).toBe(0);
      expect(tcp6Connections).toBe(0);
      expect(udp4Messages).toBe(0);
      expect(netRes.stdout).not.toContain('TCP4=CONNECTED');
      expect(netRes.stdout).not.toContain('TCP6=CONNECTED');
    } finally {
      srv4.close();
      srv6?.close();
      udp4.close();
      try { fs.rmSync(tempWs, { recursive: true, force: true }); } catch { }
    }
  }, 30_000);

  it('7. Generic envelope validator: enforces 32-bit signed/unsigned exit code equivalence, scannerId match, report presence consistency, and cleanup invariants', () => {
    const profileName = 'SentinelAudit.TestAC.Run.0123456789abcdef01234567';
    const makeGenericEnv = (overrides: Record<string, string>, omitKeys: string[] = []): Buffer => {
      const fields: Record<string, string> = {
        STATUS: 'completed',
        EXIT_CODE: '0',
        SCANNER_ID: 'test-env',
        PROFILE_NAME: profileName,
        ISOLATION_MODE: 'regular_appcontainer',
        TOKEN_VERIFIED: 'True',
        ZERO_CAPABILITIES: 'True',
        STAGE_DACL_VERIFIED: 'True',
        STAGED_TOOLS_VERIFIED: 'True',
        OUTPUT_TRUNCATED: 'False',
        ACTIVE_PROCS_AT_COLLECT: '0',
        REPORT_HANDLE_VALIDATED: 'False',
        CLEANUP_SCRATCH_OK: 'True',
        CLEANUP_RUNROOT_OK: 'True',
        CLEANUP_PROFILE_OK: 'True',
        STAGE_SOURCE_DIR_B64: '',
        REPORT_PATH_B64: '',
        RESOLVED_ARGS_B64: '',
        SCANNER_STDOUT_B64: '',
        SCANNER_STDERR_B64: '',
        ERROR_DETAIL_B64: '',
        REPORT_B64: '',
        ...overrides,
      };
      for (const k of omitKeys) delete fields[k];
      return Buffer.from(
        ['[SA_AC_BEGIN]', ...Object.entries(fields).map(([k, v]) => `${k}=${v}`), '[SA_AC_END]'].join('\n'),
        'utf8'
      );
    };

    // Valid stdout-only envelope
    const validNoReport = isolationRunner.parseAndValidateGenericAcEnvelope(
      makeGenericEnv({}),
      'test-env',
      profileName,
      false,
      0,
      0
    );
    expect(validNoReport.status).toBe('completed');
    expect(validNoReport.scannerId).toBe('test-env');

    // Unsigned DWORD exit code from Node (2147943514 = 0x8007045A) matches signed int32 (-2147023782) in envelope
    const signedUnsignedMatch = isolationRunner.parseAndValidateGenericAcEnvelope(
      makeGenericEnv({ STATUS: 'scanner_nonzero', EXIT_CODE: '-2147023782' }),
      'test-env',
      profileName,
      false,
      0,
      2147943514
    );
    expect(signedUnsignedMatch.status).toBe('scanner_nonzero');

    // Genuine exit code mismatch still rejected
    expect(() =>
      isolationRunner.parseAndValidateGenericAcEnvelope(
        makeGenericEnv({ STATUS: 'scanner_nonzero', EXIT_CODE: '7' }),
        'test-env',
        profileName,
        false,
        0,
        8
      )
    ).toThrow(/Inconsistent launcher exit code/i);

    // Scanner ID mismatch rejected
    expect(() =>
      isolationRunner.parseAndValidateGenericAcEnvelope(
        makeGenericEnv({ SCANNER_ID: 'other-scanner' }),
        'test-env',
        profileName,
        false,
        0,
        0
      )
    ).toThrow(/SCANNER_ID mismatch/i);

    // Unexpected REPORT_B64 when no reportFileName was configured rejected
    expect(() =>
      isolationRunner.parseAndValidateGenericAcEnvelope(
        makeGenericEnv({ REPORT_B64: Buffer.from('[]', 'utf8').toString('base64') }),
        'test-env',
        profileName,
        false,
        1024,
        0
      )
    ).toThrow(/Unexpected non-empty REPORT_B64/i);

    // Completed status with cleanup failure flag rejected
    expect(() =>
      isolationRunner.parseAndValidateGenericAcEnvelope(
        makeGenericEnv({ CLEANUP_PROFILE_OK: 'False' }),
        'test-env',
        profileName,
        false,
        0,
        0
      )
    ).toThrow(/Inconsistent cleanup state/i);

    // Missing required field rejected
    expect(() =>
      isolationRunner.parseAndValidateGenericAcEnvelope(
        makeGenericEnv({}, ['SCANNER_ID']),
        'test-env',
        profileName,
        false,
        0,
        0
      )
    ).toThrow(/Missing required field/i);
  });

  // =========================================================================
  // BATCH 4.0B.1 REGRESSION TESTS
  // =========================================================================

  it('8. [40B-MEDIUM-1] Production launcher unconditionally rejects test fixtures, VITEST env spoof, and legacy --cwd; Vitest runtime gate enforces worker symbol', async () => {
    const prodLauncher = isolationRunner.ensureIsolationLauncher();
    const testLauncher = isolationRunner.ensureTestIsolationLauncher();
    expect(prodLauncher).toContain(`${path.sep}tools${path.sep}bin${path.sep}win-job-launcher.exe`);
    expect(testLauncher).not.toBe(prodLauncher);
    expect(path.basename(testLauncher)).toMatch(/^win-job-launcher-test-/);

    const tempWs = createTempDir('sa-ac-b40b1-prodgate-');
    const wsDir = path.join(tempWs, 'ws');
    const scrDir = path.join(tempWs, 'scr');
    const runRootDir = path.join(tempWs, 'run');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });

    try {
      // Production registry must expose ONLY production scanners (currently gitleaks)
      expect(Object.keys(TRUSTED_APPCONTAINER_SCANNERS)).toEqual(['gitleaks']);
      expect(() =>
        __registerTestAppContainerScanner({
          scannerId: 'gitleaks',
          displayName: 'Override Attempt',
          version: '9.9.9',
          expectedExeSha256: probeExeSha256,
          supportingFiles: {},
          allowedEnvKeys: [],
          allowedReadOnlyDataMountNames: [],
          allowUnpinnedSupportingFiles: false,
          maxTimeoutMs: 60_000,
          maxMemoryLimitMb: 256,
          maxCpuPercentLimit: 50,
          maxProcesses: 2,
          maxReportBytes: 1024,
          defaultProfilePrefix: 'SentinelAudit.Override',
        })
      ).toThrow(/Invalid test scannerId/i);

      // 1. Production binary rejects --allow-test-fixture even under VITEST=true
      const rejectFixtureFlag = spawnSync(
        prodLauncher,
        [
          '--appcontainer-run',
          '--scanner-id',
          'test-prodgate',
          '--ac-profile',
          `SentinelAudit.TestAC.ProdReject1.${Date.now()}`,
          '--run-nonce',
          '0123456789abcdef0123456789abcdef',
          '--exe',
          probeExePath,
          '--expected-exe-sha256',
          probeExeSha256,
          '--workspace',
          wsDir,
          '--run-root',
          runRootDir,
          '--scratch-dir',
          scrDir,
          '--workdir-mode',
          'source',
          '--memory-mb',
          '256',
          '--cpu-percent',
          '50',
          '--max-processes',
          '4',
          '--timeout-ms',
          '10000',
          '--max-report-bytes',
          '1048576',
          '--max-stdout-bytes',
          '65536',
          '--max-stderr-bytes',
          '65536',
          '--allow-test-fixture',
          '--',
          'inspect-token',
        ],
        {
          encoding: 'utf8',
          env: { ...process.env, VITEST: 'true', NODE_ENV: 'test' },
        }
      );
      expect(rejectFixtureFlag.status).toBe(101);
      expect(rejectFixtureFlag.stderr).toMatch(/Unknown flag --allow-test-fixture/i);

      // 2. Production binary rejects test-* scanner IDs even WITHOUT --allow-test-fixture when VITEST=true is spoofed
      const rejectTestScannerId = spawnSync(
        prodLauncher,
        [
          '--appcontainer-run',
          '--scanner-id',
          'test-prodgate',
          '--ac-profile',
          `SentinelAudit.TestAC.ProdReject2.${Date.now()}`,
          '--run-nonce',
          '0123456789abcdef0123456789abcdef',
          '--exe',
          probeExePath,
          '--expected-exe-sha256',
          probeExeSha256,
          '--workspace',
          wsDir,
          '--run-root',
          runRootDir,
          '--scratch-dir',
          scrDir,
          '--workdir-mode',
          'source',
          '--memory-mb',
          '256',
          '--cpu-percent',
          '50',
          '--max-processes',
          '4',
          '--timeout-ms',
          '10000',
          '--max-report-bytes',
          '1048576',
          '--max-stdout-bytes',
          '65536',
          '--max-stderr-bytes',
          '65536',
          '--',
          'inspect-token',
        ],
        {
          encoding: 'utf8',
          env: { ...process.env, VITEST: 'true', NODE_ENV: 'test' },
        }
      );
      expect(rejectTestScannerId.status).toBe(106);
      const rejectTestB64 = rejectTestScannerId.stdout.match(/ERROR_DETAIL_B64=([A-Za-z0-9+/=]+)/);
      const rejectTestErr = rejectTestB64 ? Buffer.from(rejectTestB64[1], 'base64').toString('utf8') : '';
      expect(`${rejectTestErr}\n${rejectTestScannerId.stderr}`).toMatch(
        /not an authorized compiled production AppContainer scanner/i
      );

      // 3. Production binary rejects legacy --cwd execution mode
      const rejectLegacyCwd = spawnSync(
        prodLauncher,
        [
          '--cwd',
          wsDir,
          '--memory-mb',
          '256',
          '--cpu-percent',
          '50',
          '--timeout-ms',
          '5000',
          '--',
          probeExePath,
          'inspect-token',
        ],
        { encoding: 'utf8' }
      );
      expect(rejectLegacyCwd.status).toBe(101);
      expect(rejectLegacyCwd.stderr).toMatch(/Unsupported launcher mode in production build/i);

      // 4. Hardened TypeScript runtime gate rejects NODE_ENV=production or spoofed VITEST without worker object
      expect(isVitestRuntime()).toBe(true);
      const scannerId = 'test-gate-spoof';
      registerTestPolicy(scannerId);

      const savedNodeEnv = process.env.NODE_ENV;
      const savedVitest = process.env.VITEST;
      const g = globalThis as Record<string, unknown>;
      const savedWorker = g.__vitest_worker__;
      try {
        process.env.NODE_ENV = 'production';
        expect(isVitestRuntime()).toBe(false);
        expect(getTrustedAppContainerScanner(scannerId)).toBeUndefined();
        expect(() =>
          __registerTestAppContainerScanner({
            scannerId: 'test-blocked-prod',
            displayName: 'Blocked',
            version: '1.0.0',
            expectedExeSha256: probeExeSha256,
            supportingFiles: {},
            allowedEnvKeys: [],
            allowedReadOnlyDataMountNames: [],
            allowUnpinnedSupportingFiles: false,
            maxTimeoutMs: 60_000,
            maxMemoryLimitMb: 256,
            maxCpuPercentLimit: 50,
            maxProcesses: 2,
            maxReportBytes: 1024,
            defaultProfilePrefix: 'SentinelAudit.Blocked',
          })
        ).toThrow(/forbidden outside Vitest runtime/i);
        await expect(
          isolationRunner.executeIsolatedProcess({
            command: 'cmd.exe',
            args: ['/c', 'echo', 'NO'],
            cwd: wsDir,
            scratchDir: scrDir,
            timeoutMs: 5000,
            networkAllowed: false,
          })
        ).rejects.toThrow(/SCANNER_ISOLATION_UNAVAILABLE/i);

        process.env.NODE_ENV = 'test';
        delete g.__vitest_worker__;
        expect(isVitestRuntime()).toBe(false);
        expect(getTrustedAppContainerScanner(scannerId)).toBeUndefined();

        g.__vitest_worker__ = savedWorker;
        process.env.VITEST = 'false';
        expect(isVitestRuntime()).toBe(false);
        expect(getTrustedAppContainerScanner(scannerId)).toBeUndefined();
      } finally {
        if (savedNodeEnv === undefined) {
          delete process.env.NODE_ENV;
        } else {
          process.env.NODE_ENV = savedNodeEnv;
        }
        if (savedVitest === undefined) {
          delete process.env.VITEST;
        } else {
          process.env.VITEST = savedVitest;
        }
        g.__vitest_worker__ = savedWorker;
      }
      expect(isVitestRuntime()).toBe(true);
    } finally {
      fs.rmSync(tempWs, { recursive: true, force: true });
    }
  });

  it('9. [40B-MEDIUM-2] Production native launcher enforces exact 17-argument Gitleaks offline dir policy and fails closed on adversarial args', () => {
    const prodLauncher = isolationRunner.ensureIsolationLauncher();
    const gitleaksAdapter = new GitleaksAdapter();
    const gitleaksExe = gitleaksAdapter.getBinaryPath();
    expect(computeFileSha256(gitleaksExe)).toBe(TRUSTED_HASHES.GITLEAKS_EXE);

    const tempWs = createTempDir('sa-ac-b40b1-glpolicy-');
    const wsDir = path.join(tempWs, 'ws');
    const scrDir = path.join(tempWs, 'scr');
    const runRootBase = path.join(tempWs, 'runs');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });
    fs.mkdirSync(runRootBase, { recursive: true });
    fs.writeFileSync(
      path.join(wsDir, 'canary.ts'),
      'export const syntheticAws = "AKIA7Q2M9X4R8K5W3P6Z";\n',
      'utf8'
    );

    const invokeGitleaksAcCli = (subName: string, rawArgs: string[]) => {
      const hex = crypto.randomBytes(4).toString('hex');
      const runRootDir = path.join(runRootBase, `${subName}-${hex}`);
      const runScrDir = path.join(scrDir, `${subName}-${hex}`);
      const profileName = `SentinelAudit.Gitleaks.B40B1.${subName}.${hex}`;
      const cliArgs = [
        '--appcontainer-run',
        '--scanner-id',
        'gitleaks',
        '--ac-profile',
        profileName,
        '--run-nonce',
        crypto.randomBytes(16).toString('hex'),
        '--exe',
        gitleaksExe,
        '--expected-exe-sha256',
        TRUSTED_HASHES.GITLEAKS_EXE,
        '--workspace',
        wsDir,
        '--run-root',
        runRootDir,
        '--scratch-dir',
        runScrDir,
        '--workdir-mode',
        'source',
        '--memory-mb',
        '256',
        '--cpu-percent',
        '50',
        '--max-processes',
        '4',
        '--timeout-ms',
        '30000',
        '--max-report-bytes',
        String(1024 * 1024),
        '--max-stdout-bytes',
        String(512 * 1024),
        '--max-stderr-bytes',
        String(512 * 1024),
        '--report-name',
        'gitleaks-report.json',
        '--ro-file',
        `config|gitleaks.toml|${TRUSTED_HASHES.GITLEAKS_CONFIG_PATH}|${TRUSTED_HASHES.GITLEAKS_CONFIG_HASH}`,
        '--ro-file',
        `ignore|.gitleaksignore|${TRUSTED_HASHES.GITLEAKS_IGNORE_PATH}|${TRUSTED_HASHES.GITLEAKS_IGNORE_HASH}`,
        '--',
        ...rawArgs,
      ];
      return {
        runRootDir,
        runScrDir,
        res: spawnSync(prodLauncher, cliArgs, { encoding: 'utf8' }),
      };
    };

    try {
      // Positive control: exact 17-argument offline dir vector succeeds on production binary
      const validArgs = [
        'dir',
        '{{STAGED_SOURCE}}',
        '--report-format',
        'json',
        '--report-path',
        '{{STAGED_REPORT}}',
        '--redact=100',
        '--no-banner',
        '--no-color',
        '--log-level',
        'error',
        '--exit-code',
        '0',
        '--config',
        '{{STAGED_FILE:config}}',
        '--gitleaks-ignore-path',
        '{{STAGED_FILE:ignore}}',
      ];
      const okRun = invokeGitleaksAcCli('valid', validArgs);
      if (okRun.res.status !== 0) {
        const errB64 = okRun.res.stdout.match(/ERROR_DETAIL_B64=([A-Za-z0-9+/=]+)/);
        const errText = errB64 ? Buffer.from(errB64[1], 'base64').toString('utf8') : okRun.res.stderr;
        throw new Error(`Expected Gitleaks AC valid CLI exit 0, got ${okRun.res.status}: ${errText}\nSTDERR: ${okRun.res.stderr}`);
      }
      expect(okRun.res.status).toBe(0);
      expect(okRun.res.stdout).toContain('STATUS=completed');
      expect(okRun.res.stdout).toContain('CLEANUP_PROFILE_OK=True');
      expect(fs.existsSync(okRun.runRootDir)).toBe(false);
      expect(fs.existsSync(okRun.runScrDir)).toBe(false);

      const adversarialVectors: Array<{ name: string; args: string[]; match: RegExp }> = [
        {
          name: 'git-subcmd',
          args: ['git', ...validArgs.slice(1)],
          match: /only 'dir' is permitted/i,
        },
        {
          name: 'non-source-target',
          args: ['dir', 'https://example.invalid', ...validArgs.slice(2)],
          match: /mismatch at index 1/i,
        },
        {
          name: 'missing-config',
          args: validArgs.slice(0, 13),
          match: /--config flag is missing/i,
        },
        {
          name: 'missing-ignore-flag',
          args: validArgs.slice(0, 15),
          match: /--gitleaks-ignore-path flag is missing/i,
        },
        {
          name: 'missing-report-path',
          args: [...validArgs.slice(0, 4), ...validArgs.slice(6)],
          match: /--report-path flag is missing/i,
        },
        {
          name: 'wrong-report-path',
          args: [
            ...validArgs.slice(0, 5),
            path.join(wsDir, 'outside-report.json'),
            ...validArgs.slice(6),
          ],
          match: /mismatch at index 5/i,
        },
        {
          name: 'wrong-redact',
          args: [...validArgs.slice(0, 6), '--redact=50', ...validArgs.slice(7)],
          match: /--redact=100 policy violated/i,
        },
        {
          name: 'duplicate-redact',
          args: [...validArgs, '--redact=100'],
          match: /missing or duplicated/i,
        },
        {
          name: 'extra-verbose-flag',
          args: [...validArgs, '--verbose'],
          match: /expected 17, got 18/i,
        },
      ];

      for (const vec of adversarialVectors) {
        const badRun = invokeGitleaksAcCli(vec.name, vec.args);
        expect(badRun.res.status).toBe(106);
        const errB64 = badRun.res.stdout.match(/ERROR_DETAIL_B64=([A-Za-z0-9+/=]+)/);
        const errText = errB64 ? Buffer.from(errB64[1], 'base64').toString('utf8') : '';
        const combined = `${errText}\n${badRun.res.stdout}\n${badRun.res.stderr}`;
        expect(combined).toMatch(vec.match);
        expect(fs.existsSync(badRun.runRootDir)).toBe(false);
        expect(fs.existsSync(badRun.runScrDir)).toBe(false);
      }
    } finally {
      fs.rmSync(tempWs, { recursive: true, force: true });
    }
  });

  it('10. [40B-LOW-1] BaseScannerAdapter enforces requireAppContainer=true by default and fails closed on incomplete AppContainer postconditions', async () => {
    const tempWs = createTempDir('sa-ac-b40b1-base-');
    const wsDir = path.join(tempWs, 'ws');
    const scrDir = path.join(tempWs, 'scr');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(scrDir, { recursive: true });

    const dummyContext: ScannerExecutionContext = {
      auditId: 'audit-b40b1',
      scanId: 'scan-b40b1',
      workspacePath: wsDir,
      scratchPath: scrDir,
      inspection: {
        totalFiles: 1,
        totalBytes: 12,
        languages: ['TypeScript'],
        packageManagers: ['npm'],
        frameworks: [],
        lockfiles: [],
        manifests: ['package.json'],
        hasGitDirectory: false,
        hasNodeModules: false,
        hasEnvFiles: false,
        hasConfigFiles: false,
        hasSourceCode: true,
        isStaticSiteOnly: false,
        isDocumentationOnly: false,
        detectedFileExtensions: ['.ts'],
        sampleFilePaths: ['index.ts'],
      } satisfies ProjectInspection,
      timeoutMs: 10_000,
      networkAllowed: false,
    };

    class DefaultStrictAdapter extends BaseScannerAdapter {
      public readonly id = 'default_strict_adapter';
      public readonly name = 'Default Strict Adapter';
      public readonly category = 'sast' as const;
      public readonly version = '1.0.0';

      public async checkAvailability(): Promise<ScannerAvailability> {
        return { scannerId: this.id, available: true, version: this.version };
      }

      public isApplicable(): boolean {
        return true;
      }

      protected async buildCommand(): Promise<{ command: string; args: string[] }> {
        return { command: 'cmd.exe', args: ['/c', 'echo', 'SHOULD_NOT_RUN'] };
      }

      protected async parseOutput(): Promise<NormalizedFinding[]> {
        return [];
      }

      public async callExecuteCommandProtected(workspacePath: string, scratchPath: string) {
        return this.executeCommand({
          command: 'cmd.exe',
          args: ['/c', 'echo', 'NO'],
          cwd: workspacePath,
          scratchDir: scratchPath,
          timeoutMs: 5000,
          networkAllowed: false,
        });
      }
    }

    const strictAdapter = new DefaultStrictAdapter();
    await expect(strictAdapter.callExecuteCommandProtected(wsDir, scrDir)).rejects.toThrow(
      /requires Windows AppContainer isolation/i
    );
    const strictScanRes = await strictAdapter.scan(dummyContext);
    expect(strictScanRes.status).toBe('failed');
    expect(strictScanRes.errorMessage).toMatch(/requires Windows AppContainer isolation/i);

    // Subclass implementing buildAppContainerRequest relies on BaseScannerAdapter.scan() postcondition validation
    const parseSpy = vi.fn(async () => []);
    class MockAcPostconditionAdapter extends BaseScannerAdapter {
      public readonly id = 'mock-ac-postcondition';
      public readonly name = 'Mock AC Postcondition';
      public readonly category = 'secrets' as const;
      public readonly version = '1.0.0';

      public async checkAvailability(): Promise<ScannerAvailability> {
        return { scannerId: this.id, available: true, version: this.version };
      }

      public isApplicable(): boolean {
        return true;
      }

      protected override async buildAppContainerRequest() {
        return {
          scannerId: this.id,
          executablePath: probeExePath,
          expectedExeSha256: probeExeSha256,
          workspacePath: wsDir,
          scratchPath: scrDir,
          args: ['inspect-token'],
          reportFileName: 'out-report.json',
        };
      }

      protected async buildCommand(): Promise<null> {
        return null;
      }

      protected async parseOutput(
        context: ScannerExecutionContext,
        stdout: string,
        stderr: string,
        exitCode: number
      ): Promise<NormalizedFinding[]> {
        return parseSpy(context, stdout, stderr, exitCode);
      }
    }

    const baseAcResult: isolationRunner.AppContainerExecutionResult = {
      status: 'completed',
      scannerId: 'mock-ac-postcondition',
      profileName: 'SentinelAudit.MockAC.1',
      isolationMode: 'regular_appcontainer',
      exitCode: 0,
      timedOut: false,
      stdout: '',
      stderr: '',
      reportText: '[]',
      reportPath: 'scr/out-report.json',
      outputTruncated: false,
      tokenVerified: true,
      zeroCapabilities: true,
      stageDaclVerified: true,
      stagedToolsVerified: true,
      reportHandleValidated: true,
      cleanupScratchOk: true,
      cleanupRunRootOk: true,
      cleanupProfileOk: true,
      activeProcsAtCollect: 0,
      durationMs: 25,
    };

    const acSpy = vi.spyOn(isolationRunner, 'executeAppContainerScanner');
    try {
      const adapter = new MockAcPostconditionAdapter();

      // Valid postconditions pass and invoke parseOutput
      acSpy.mockResolvedValueOnce({ ...baseAcResult });
      const okRes = await adapter.scan(dummyContext);
      expect(okRes.status).toBe('completed');
      expect(parseSpy).toHaveBeenCalledTimes(1);

      // Every failed invariant must fail closed without ever invoking parseOutput
      const failures: Array<Partial<isolationRunner.AppContainerExecutionResult>> = [
        { tokenVerified: false },
        { zeroCapabilities: false },
        { stageDaclVerified: false },
        { stagedToolsVerified: false },
        { activeProcsAtCollect: 1 },
        { outputTruncated: true },
        { cleanupScratchOk: false },
        { cleanupRunRootOk: false },
        { cleanupProfileOk: false },
        { reportHandleValidated: false },
        { scannerId: 'wrong-scanner' },
        { status: 'cleanup_failed' },
      ];

      for (const patch of failures) {
        parseSpy.mockClear();
        acSpy.mockResolvedValueOnce({ ...baseAcResult, ...patch });
        const failedRes = await adapter.scan(dummyContext);
        expect(failedRes.status).toBe('failed');
        expect(failedRes.findings).toEqual([]);
        expect(parseSpy).not.toHaveBeenCalled();
      }
    } finally {
      acSpy.mockRestore();
      fs.rmSync(tempWs, { recursive: true, force: true });
    }
  });

  it('11. [40B-LOW-2] validateExistingAncestorsNoSymlinks rejects existing, dangling, and nested symlinks/junctions plus non-dir/permission errors', () => {
    const tempBase = createTempDir('sa-ac-b40b1-ancestors-');
    try {
      const safeRoot = path.join(tempBase, 'safe-root');
      const safeNested = path.join(safeRoot, 'level1', 'level2');
      fs.mkdirSync(safeNested, { recursive: true });

      // 1. Existing clean directory path succeeds
      expect(
        isolationRunner.validateExistingAncestorsNoSymlinks(safeNested, 'safeNested')
      ).toBe(path.resolve(safeNested));

      // 2. Non-existent trailing segments under safe directory succeed
      const trailingMissing = path.join(safeNested, 'missing-a', 'missing-b', 'report.json');
      expect(
        isolationRunner.validateExistingAncestorsNoSymlinks(trailingMissing, 'trailingMissing')
      ).toBe(path.resolve(trailingMissing));

      // 3. Regular file appearing as ancestor fails closed
      const regFile = path.join(safeRoot, 'not-a-dir.txt');
      fs.writeFileSync(regFile, 'data', 'utf8');
      expect(() =>
        isolationRunner.validateExistingAncestorsNoSymlinks(
          path.join(regFile, 'child'),
          'fileAncestor'
        )
      ).toThrow(/ancestor is not a directory/i);

      // 4. Existing junction ancestor fails closed
      const juncLive = path.join(tempBase, 'junc-live');
      fs.symlinkSync(safeRoot, juncLive, 'junction');
      expect(() =>
        isolationRunner.validateExistingAncestorsNoSymlinks(
          path.join(juncLive, 'level1'),
          'liveJunction'
        )
      ).toThrow(/symbolic link or reparse point/i);

      // 5. Dangling junction (target deleted so fs.existsSync is false) STILL fails closed at both the link and absent descendants!
      const ephemeralTarget = path.join(tempBase, 'ephemeral-target');
      const danglingLink = path.join(tempBase, 'dangling-junction');
      fs.mkdirSync(ephemeralTarget, { recursive: true });
      fs.symlinkSync(ephemeralTarget, danglingLink, 'junction');
      fs.rmSync(ephemeralTarget, { recursive: true, force: true });
      expect(fs.existsSync(danglingLink)).toBe(false);
      expect(fs.lstatSync(danglingLink).isSymbolicLink()).toBe(true);

      expect(() =>
        isolationRunner.validateExistingAncestorsNoSymlinks(danglingLink, 'danglingDirect')
      ).toThrow(/symbolic link or reparse point/i);
      expect(() =>
        isolationRunner.validateExistingAncestorsNoSymlinks(
          path.join(danglingLink, 'missing-mid', 'leaf.json'),
          'danglingWithMissingIntermediate'
        )
      ).toThrow(/symbolic link or reparse point/i);

      // 6. Real dangling dir symlink if host allows unprivileged symlinks
      const dirSymTarget = path.join(tempBase, 'sym-target');
      const dirSymLink = path.join(tempBase, 'dangling-dir-symlink');
      fs.mkdirSync(dirSymTarget, { recursive: true });
      let dirSymCreated = false;
      try {
        fs.symlinkSync(dirSymTarget, dirSymLink, 'dir');
        dirSymCreated = true;
      } catch {
        dirSymCreated = false;
      }
      if (dirSymCreated) {
        fs.rmSync(dirSymTarget, { recursive: true, force: true });
        expect(fs.existsSync(dirSymLink)).toBe(false);
        expect(() =>
          isolationRunner.validateExistingAncestorsNoSymlinks(
            path.join(dirSymLink, 'sub'),
            'danglingDirSym'
          )
        ).toThrow(/symbolic link or reparse point/i);
      }

      // 7. Non-ENOENT filesystem error during lstatSync fails closed
      const origLstat = fs.lstatSync;
      const errTarget = path.join(safeRoot, 'eperm-dir');
      const spyLstat = vi.spyOn(fs, 'lstatSync').mockImplementation((p, opts) => {
        if (path.resolve(String(p)) === path.resolve(errTarget)) {
          const err = Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' });
          throw err;
        }
        return origLstat(p, opts);
      });
      try {
        expect(() =>
          isolationRunner.validateExistingAncestorsNoSymlinks(
            path.join(errTarget, 'child'),
            'eaccesAncestor'
          )
        ).toThrow(/ancestor inspection failed fail-closed.*EACCES/i);
      } finally {
        spyLstat.mockRestore();
      }
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });
});

// Synchronous Windows descriptor queries can otherwise starve Vitest worker RPC.
function yieldAfterLauncherCase(): Promise<void> {
  return new Promise(resolve => setImmediate(resolve));
}

describe('Phase 3 Batch 4.0B.5 — Launcher retirement and verification', () => {
  afterEach(yieldAfterLauncherCase);
  const ensure = isolationRunner.ensureTestIsolationLauncher;
  const cache = isolationRunner.getTestIsolationLauncherState;
  const leases = isolationRunner.getTestLauncherLeases;
  const sweep = isolationRunner.cleanupAllTestIsolationLaunchers;
  const compile = (_: string, args: string[]) =>
    fs.writeFileSync(args.find(a => a.startsWith('/out:'))!.slice(5), 'TEST-ONLY');
  const refresh = { compilerRunner: compile, allowCache: false };
  const reuse = { ...refresh, allowCache: true };

  afterEach(() => {
    vi.restoreAllMocks();
    expect(sweep().every(result => result.cleaned)).toBe(true);
  });

  it('commits repeated refreshes before retiring only their predecessors', () => {
    const independent = ensure({ ...refresh, isolatedContext: true });
    let old = ensure(refresh);
    for (let i = 0; i < 2; i++) {
      const next = ensure(refresh);
      expect(cache().exePath).toBe(next);
      expect(next).not.toBe(old);
      expect(fs.existsSync(path.dirname(old))).toBe(false);
      expect(fs.existsSync(independent)).toBe(true);
      old = next;
    }
    expect(isolationRunner.cleanupTestIsolationLauncher().cleaned).toBe(true);
    expect(fs.existsSync(independent)).toBe(true);
  });

  it.each(['marker', 'directory'])('keeps the committed replacement during %s retirement failure', kind => {
    const old = ensure(refresh);
    const dir = path.dirname(old);
    const target = kind === 'marker' ? path.join(dir, '.owner.json') : dir;
    const op = kind === 'marker' ? 'unlinkSync' : 'rmdirSync';
    const original = fs[op];
    let observed = '';
    const lock = vi.spyOn(fs, op).mockImplementation((p: fs.PathLike) => {
      if (String(p) === target) {
        observed = cache().exePath;
        throw new Error('EBUSY retirement');
      }
      original(p);
    });
    const next = ensure(refresh);
    expect(observed).toBe(next);
    expect(fs.existsSync(old)).toBe(false);
    expect(fs.existsSync(next)).toBe(true);
    expect(leases()).toContainEqual(expect.objectContaining({
      dir, status: 'cleanup-pending', retiring: true,
      marker: kind === 'marker' ? 'present' : 'removed', lastError: expect.stringMatching(/EBUSY retirement/),
    }));
    expect(ensure(reuse)).toBe(next);
    lock.mockRestore();
    expect(ensure(reuse)).toBe(next);
    expect(fs.existsSync(dir)).toBe(false);
    expect(leases()).toHaveLength(1);
  });

  it('preserves the healthy cache on compiler and post-rename hash failure', () => {
    const old = ensure(refresh);
    expect(() => ensure({ compilerRunner: () => { throw new Error('build failed'); } })).toThrow(/build failed/);
    expect(ensure(reuse)).toBe(old);
    const rename = fs.renameSync;
    vi.spyOn(fs, 'renameSync').mockImplementationOnce((from, to) => {
      rename(from, to);
      fs.appendFileSync(to, 'mismatch');
    });
    expect(() => ensure(refresh)).toThrow(/SHA-256 changed unexpectedly/);
    expect(ensure(reuse)).toBe(old);
    expect(leases()).toHaveLength(1);
  });

  it('retains both verified files if cache publication fails', () => {
    const old = ensure(refresh);
    expect(() => ensure({ ...refresh, failCacheCommitForTest: true })).toThrow(/cache publication failure/);
    expect(ensure(reuse)).toBe(old);
    const pending = leases().find(l => l.status === 'verified')!;
    expect(pending.dir).not.toBe(path.dirname(old));
    expect(fs.readdirSync(pending.dir).some(name => name.endsWith('.exe'))).toBe(true);
    expect(fs.existsSync(old)).toBe(true);
  });

  it('records an identity failure without granting sweep authority', () => {
    const stat = fs.lstatSync;
    const make = fs.mkdtempSync;
    let child = '';
    let identity: fs.BigIntStats | undefined;
    const made = vi.spyOn(fs, 'mkdtempSync').mockImplementationOnce(prefix => {
      child = make(prefix);
      identity = stat(child, { bigint: true });
      return child;
    });
    const fault = vi.spyOn(fs, 'lstatSync').mockImplementation((p, opts) => {
      if (String(p) === child) throw new Error('initial stat denied');
      return stat(p, opts);
    });
    try {
      expect(() => ensure(refresh)).toThrow(/initial stat denied/);
      fault.mockRestore();
      expect(isolationRunner.getTestLauncherRegistrationFailures()).toContainEqual({
        path: child, stage: 'initial identity', error: 'initial stat denied',
      });
      expect(sweep()).toEqual([]);
      expect(fs.readdirSync(child)).toEqual([]);
    } finally {
      made.mockRestore();
      fault.mockRestore();
      if (identity) {
        const actual = stat(child, { bigint: true });
        expect([actual.dev, actual.ino, actual.birthtimeNs]).toEqual([identity.dev, identity.ino, identity.birthtimeNs]);
        fs.rmdirSync(child);
      }
    }
  });

  const ace = 'S-1-5-18|Allow|True|2032127|ContainerInherit|None';
  it.each([
    ['missing end', 1, [ace], /Missing ACL completion marker/],
    ['short count', 2, [ace, 'END'], /ACL entry count mismatch/],
    ['extra entry', 1, [ace, ace, 'END'], /ACL entry count mismatch/],
    ['blank record', 2, [ace, '', 'END'], /Blank ACL record/],
    ['truncated ACE', 1, [ace.slice(0, ace.lastIndexOf('|')), 'END'], /Malformed SID ACL rule entry/],
  ] as const)('isolates descriptor error: %s', (_, count, records, reason) => {
    const sid = isolationRunner.resolveCurrentWindowsUserIdentity().sid;
    const compilerRunner = vi.fn(compile);
    expect(() => ensure({
      compilerRunner, childAclEvidence: () => ['BEGIN|' + sid + '|' + count, ...records].join('\n'),
    })).toThrow(reason);
    expect(compilerRunner).not.toHaveBeenCalled();
    expect(leases()).toEqual([]);
  });

  it('distinguishes a genuine descriptor query failure from a supplemental callback exception', () => {
    const sid = isolationRunner.resolveCurrentWindowsUserIdentity().sid;
    const base = createTempDir('sa-b5-query-');
    try {
      expect(() => isolationRunner.validateWindowsTempRootSidAcl(path.join(base, 'absent'), sid, true))
        .toThrow(/Failed locale-independent SID ACL check/);
      expect(() => ensure({ ...refresh, childAclEvidence: () => { throw new Error('supplement rejected'); } }))
        .toThrow(/supplement rejected/);
    } finally { fs.rmdirSync(base); }
  });

  it('bounds real test compilation and rolls back on deadline', () => {
    const base = createTempDir('sa-b5-timeout-');
    try {
      expect(() => ensure({ tempRootDir: base, compilerTimeoutMs: 1 })).toThrow(/Test compiler timed out after 1 ms/);
      expect(leases()).toEqual([]);
      expect(fs.readdirSync(base)).toEqual([]);
    } finally { fs.rmdirSync(base); }
  });
});

describe('Phase 3 Batch 4.0B.4 — Child ACL and lease recovery', () => {
  afterEach(yieldAfterLauncherCase);
  const sid = () => isolationRunner.resolveCurrentWindowsUserIdentity().sid;
  const compile = (_: string, args: string[]) => {
    fs.writeFileSync(args.find(arg => arg.startsWith('/out:'))!.slice(5), 'TEST-ONLY');
  };
  const leases = isolationRunner.getTestLauncherLeases;
  const sweep = isolationRunner.cleanupAllTestIsolationLaunchers;
  const ensure = isolationRunner.ensureTestIsolationLauncher;
  const clear = isolationRunner.cleanupTestIsolationLauncher;
  const options = { compilerRunner: compile, allowCache: true };
  const busy = () => { throw new Error('EBUSY simulated'); };

  afterAll(() => {
    expect(sweep().every(result => result.cleaned)).toBe(true);
  });

  it('[40B3-LOW-1] checks a live private child before marker creation and compilation', () => {
    let checked = '';
    const exe = ensure({ ...options, childAclEvidence: dir => {
      checked = dir;
      expect(fs.readdirSync(dir)).toEqual([]);
      expect(leases()).toContainEqual(expect.objectContaining({ dir, status: 'initializing' }));
      return ['BEGIN|' + sid() + '|1', sid() + '|Allow|True|2032127|ContainerInherit|None', 'END'].join('\n');
    } });
    expect(path.dirname(exe)).toBe(checked);
    expect(fs.existsSync(path.join(checked, '.owner.json'))).toBe(true);
    expect(clear().cleaned).toBe(true);
  });

  it.each([
    ['wrong owner', 'BEGIN|S-1-5-18|1\nS-1-5-18|Allow|False|2|None|None\nEND', /Unsafe owner/],
    ['unknown writer', 'S-1-5-21-111-222-333-444|Allow|False|2|None|None', /non-allowlisted SID/],
    ['inherited writer', 'S-1-5-32-547|Allow|True|65536|ContainerInherit|None', /non-allowlisted SID/],
    ['malformed', 'BROKEN', /Malformed SID/],
    ['supplemental failure', '', /supplemental ACL evidence failed/],
  ] as const)('[40B3-LOW-1] refuses %s before any writes', (_, record, error) => {
    const compilerRunner = vi.fn(compile);
    const open = vi.spyOn(fs, 'openSync');
    let child = '';
    try {
      expect(() => ensure({ compilerRunner, childAclEvidence: dir => {
        child = dir;
        if (!record) throw new Error('supplemental ACL evidence failed');
        return record.startsWith('BEGIN') ? record : ['BEGIN|' + sid() + '|1', record, 'END'].join('\n');
      } })).toThrow(error);
      expect(child).toBeTruthy();
      expect(open.mock.calls.some(([p]) => String(p) === path.join(child, '.owner.json'))).toBe(false);
      expect(compilerRunner).not.toHaveBeenCalled();
      expect(fs.existsSync(child)).toBe(false);
      expect(leases().some(l => l.dir === child)).toBe(false);
    } finally { open.mockRestore(); }
  });

  it('[40B3-LOW-1] refuses a junction swapped during validation and retains the original lease', () => {
    const victim = createTempDir('sa-b4-victim-');
    let child = '';
    try {
      expect(() => ensure({ ...options, childAclEvidence: dir => {
        child = dir;
        fs.renameSync(dir, dir + '-saved');
        fs.symlinkSync(victim, dir, 'junction');
        return ['BEGIN|' + sid() + '|1', sid() + '|Allow|True|2|None|None', 'END'].join('\n');
      } })).toThrow(/cleanup errors:.*junction/);
      expect(fs.readdirSync(victim)).toEqual([]);
      expect(leases().find(l => l.dir === child)?.marker).toBe('absent');
    } finally {
      if (child && fs.lstatSync(child, { throwIfNoEntry: false })?.isSymbolicLink()) fs.unlinkSync(child);
      if (child && fs.existsSync(child + '-saved')) fs.renameSync(child + '-saved', child);
      fs.rmdirSync(victim);
      expect(sweep().every(result => result.cleaned)).toBe(true);
    }
  });

  it('[40B3-LOW-2] tracks a failed replacement until verified cleanup succeeds', () => {
    const old = ensure(options);
    fs.appendFileSync(old, 'tampered');
    const unlink = fs.unlinkSync;
    let blocked = '';
    const lock = vi.spyOn(fs, 'unlinkSync').mockImplementation(p => {
      if (String(p) === blocked) return busy();
      unlink(p);
    });
    try {
      expect(() => ensure({ allowCache: true, compilerRunner: (_, args) => {
        blocked = args.find(arg => arg.startsWith('/out:'))!.slice(5);
        throw new Error('compiler failed');
      } })).toThrow(/compiler failed.*cleanup errors:.*EBUSY/);
      expect(fs.existsSync(path.dirname(old))).toBe(false);
      expect(leases()).toContainEqual(expect.objectContaining({
        dir: path.dirname(blocked), status: 'cleanup-pending', lastError: expect.stringMatching(/EBUSY/),
      }));
      expect(() => ensure(options)).toThrow(/Unresolved launcher cleanup/);
      expect(sweep().some(result => result.error?.includes('EBUSY'))).toBe(true);
      expect(fs.existsSync(blocked)).toBe(true);
    } finally { lock.mockRestore(); }
    expect(sweep().every(result => result.cleaned)).toBe(true);
    expect(leases()).toEqual([]);
    expect(fs.existsSync(path.dirname(blocked))).toBe(false);
    expect(sweep()).toEqual([]);
  });

  it('[40B3-LOW-2] retries only the original empty directory and continues past one failed lease', () => {
    const first = ensure(options);
    const dir = path.dirname(first);
    const count = process.listenerCount('exit');
    const second = ensure({ ...options, isolatedContext: true });
    expect(process.listenerCount('exit')).toBe(count);
    const lock = vi.spyOn(fs, 'rmdirSync').mockImplementationOnce(busy);
    try { expect(clear().error).toMatch(/EBUSY/); } finally { lock.mockRestore(); }
    expect(fs.readdirSync(dir)).toEqual([]);
    expect(fs.existsSync(second)).toBe(true);
    expect(leases().find(l => l.dir === dir)?.marker).toBe('removed');
    fs.renameSync(dir, dir + '-saved');
    fs.mkdirSync(dir);
    try {
      const results = sweep();
      expect(results.some(r => r.error?.includes('Replaced launcher directory'))).toBe(true);
      expect(fs.existsSync(dir)).toBe(true);
      expect(fs.existsSync(second)).toBe(false);
    } finally {
      fs.rmdirSync(dir);
      fs.renameSync(dir + '-saved', dir);
    }
    expect(clear()).toEqual({ cleaned: true, removedDir: dir });
    expect(clear()).toEqual({ cleaned: true, removedDir: null });
  });

  it('[40B3-LOW-2] preserves a healthy cache across unrelated failed builds and prevents reentry', () => {
    const cached = ensure(options);
    expect(() => ensure({ isolatedContext: true, compilerRunner: () => {
      expect(() => ensure(options)).toThrow(/Re-entrant/);
      throw new Error('unrelated failure');
    } })).toThrow(/unrelated failure/);
    expect(() => ensure({ allowCache: false, compilerRunner: () => {
      throw new Error('refresh failed');
    } })).toThrow(/refresh failed/);
    expect(ensure(options)).toBe(cached);
    expect(leases()).toHaveLength(1);
    expect(clear().cleaned).toBe(true);
  });
});

describe('Phase 3 Batch 4.0B.2 — Test Launcher Lifecycle & Temporary Artifact Hardening', () => {
  afterEach(yieldAfterLauncherCase);
  afterAll(() => {
    isolationRunner.cleanupTestIsolationLauncher();
  });

  const makeMockCompiler = () => {
    return (_cscPath: string, args: string[]) => {
      const outArg = args.find((a) => a.startsWith('/out:'));
      if (!outArg) throw new Error('Missing /out: argument');
      const outFile = outArg.slice('/out:'.length);
      fs.writeFileSync(outFile, Buffer.from('MZ_MOCK_TEST_LAUNCHER_BINARY'));
    };
  };

  it('1-2. Creates unique per-worker temp directory under ACL-verified root, separates from production binary, and reuses cached launcher on repeated calls', () => {
    // Host temp root passes real icacls ACL inspection
    isolationRunner.validateWindowsTempRootAcl(os.tmpdir());

    // Unsafe ACE strings fail closed
    const mockFooter = 'Successfully processed 1 files; Failed processing 0 files\r\n';
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `C:\\MockTemp NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)\r\n             BUILTIN\\Users:(W)\r\n${mockFooter}`,
        'C:\\MockTemp'
      )
    ).toThrow(/non-allowlisted principal|unsafe/i);
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `C:\\MockTemp Everyone:(OI)(CI)(F)\r\n${mockFooter}`,
        'C:\\MockTemp'
      )
    ).toThrow(/non-allowlisted principal|unsafe/i);
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `C:\\MockTemp NT AUTHORITY\\Authenticated Users:(M)\r\n${mockFooter}`,
        'C:\\MockTemp'
      )
    ).toThrow(/non-allowlisted principal|unsafe/i);
    // Deny ACEs and read-only Users ACE do not trigger false failure
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `C:\\MockTemp NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)\r\n             BUILTIN\\Users:(RX)\r\n             Everyone:(DENY)(W)\r\n${mockFooter}`,
        'C:\\MockTemp'
      )
    ).not.toThrow();

    const prodExe = isolationRunner.ensureIsolationLauncher();
    const firstExe = isolationRunner.ensureTestIsolationLauncher();
    const state1 = isolationRunner.getTestIsolationLauncherState();
    const secondExe = isolationRunner.ensureTestIsolationLauncher();
    const state2 = isolationRunner.getTestIsolationLauncherState();

    expect(firstExe).toBe(secondExe);
    expect(firstExe).not.toBe(prodExe);
    expect(path.basename(state1.baseDir)).toMatch(/^sentinelaudit-test-launcher-/);
    expect(path.dirname(firstExe)).toBe(state1.baseDir);
    expect(state2.baseDir).toBe(state1.baseDir);
    expect(state2.ownerNonce).toBe(state1.ownerNonce);
    expect(fs.existsSync(path.join(state1.baseDir, '.owner.json'))).toBe(true);
    expect(Object.keys(TRUSTED_APPCONTAINER_SCANNERS)).toEqual(['gitleaks']);
  });

  it('3. Two simulated worker contexts receive distinct directories and non-colliding executable destinations', () => {
    const tempBase = createTempDir('sa-40b2-workers-');
    try {
      const exeA = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        isolatedContext: true,
        compilerRunner: makeMockCompiler(),
      });
      const exeB = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        isolatedContext: true,
        compilerRunner: makeMockCompiler(),
      });

      const dirA = path.dirname(exeA);
      const dirB = path.dirname(exeB);
      expect(dirA).not.toBe(dirB);
      expect(exeA).not.toBe(exeB);
      expect(fs.existsSync(exeA)).toBe(true);
      expect(fs.existsSync(exeB)).toBe(true);

      const ownerA = JSON.parse(fs.readFileSync(path.join(dirA, '.owner.json'), 'utf8')) as {
        ownerNonce: string;
      };
      const ownerB = JSON.parse(fs.readFileSync(path.join(dirB, '.owner.json'), 'utf8')) as {
        ownerNonce: string;
      };
      expect(ownerA.ownerNonce).not.toBe(ownerB.ownerNonce);

      expect(isolationRunner.cleanupTestIsolationLauncher({ baseDir: dirA, ownerNonce: ownerA.ownerNonce }).cleaned).toBe(true);
      expect(fs.existsSync(dirA)).toBe(false);
      expect(fs.existsSync(exeB)).toBe(true);

      expect(isolationRunner.cleanupTestIsolationLauncher({ baseDir: dirB, ownerNonce: ownerB.ownerNonce }).cleaned).toBe(true);
      expect(fs.existsSync(dirB)).toBe(false);
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });

  it('4-7. Rejects pre-existing destination file, symlink destination, junction destination, and symlink/junction/unsafe-ACL temp roots', () => {
    const tempBase = createTempDir('sa-40b2-guards-');
    try {
      // 4. Existing file at destination fails closed without overwrite
      const ownedExisting = fs.mkdtempSync(path.join(tempBase, 'sentinelaudit-test-launcher-'));
      const existingDest = path.join(ownedExisting, 'existing.exe');
      fs.writeFileSync(existingDest, 'PRE_EXISTING_SENTINEL', 'utf8');
      expect(() =>
        isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: tempBase,
          ownedDirOverride: ownedExisting,
          finalExeName: 'existing.exe',
          isolatedContext: true,
          compilerRunner: makeMockCompiler(),
        })
      ).toThrow(/already exists/i);
      expect(fs.readFileSync(existingDest, 'utf8')).toBe('PRE_EXISTING_SENTINEL');

      // 5. Symlink destination fails closed
      const symTarget = path.join(tempBase, 'sym-target.exe');
      fs.writeFileSync(symTarget, 'VICTIM', 'utf8');
      const symDest = path.join(ownedExisting, 'sym-dest.exe');
      let fileSymCreated = false;
      try {
        fs.symlinkSync(symTarget, symDest, 'file');
        fileSymCreated = true;
      } catch {
        fileSymCreated = false;
      }
      if (fileSymCreated) {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: tempBase,
            ownedDirOverride: ownedExisting,
            finalExeName: 'sym-dest.exe',
            isolatedContext: true,
            compilerRunner: makeMockCompiler(),
          })
        ).toThrow(/symbolic link or reparse point/i);
        expect(fs.readFileSync(symTarget, 'utf8')).toBe('VICTIM');
      } else {
        const origLstat = fs.lstatSync;
        const spyLstat = vi.spyOn(fs, 'lstatSync').mockImplementation((p, opts) => {
          if (path.resolve(String(p)) === path.resolve(symDest)) {
            return {
              isSymbolicLink: () => true,
              isDirectory: () => false,
              isFile: () => false,
              size: 0,
            } as unknown as fs.Stats;
          }
          return origLstat(p, opts);
        });
        try {
          expect(() =>
            isolationRunner.ensureTestIsolationLauncher({
              tempRootDir: tempBase,
              ownedDirOverride: ownedExisting,
              finalExeName: 'sym-dest.exe',
              isolatedContext: true,
              compilerRunner: makeMockCompiler(),
            })
          ).toThrow(/symbolic link or reparse point/i);
        } finally {
          spyLstat.mockRestore();
        }
      }

      // 6. Junction planted at destination path fails closed
      const juncDestTarget = path.join(tempBase, 'junc-dest-target');
      fs.mkdirSync(juncDestTarget, { recursive: true });
      const juncDest = path.join(ownedExisting, 'junc-dest.exe');
      fs.symlinkSync(juncDestTarget, juncDest, 'junction');
      expect(() =>
        isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: tempBase,
          ownedDirOverride: ownedExisting,
          finalExeName: 'junc-dest.exe',
          isolatedContext: true,
          compilerRunner: makeMockCompiler(),
        })
      ).toThrow(/symbolic link or reparse point/i);

      // 7. Reparse-point temp root and unsafe temp ACL fail closed
      const realRootTarget = path.join(tempBase, 'real-root');
      fs.mkdirSync(realRootTarget, { recursive: true });
      const juncTempRoot = path.join(tempBase, 'junc-root');
      fs.symlinkSync(realRootTarget, juncTempRoot, 'junction');
      expect(() =>
        isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: juncTempRoot,
          isolatedContext: true,
          compilerRunner: makeMockCompiler(),
        })
      ).toThrow(/symbolic link or reparse point/i);

      expect(() =>
        isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: realRootTarget,
          isolatedContext: true,
          compilerRunner: makeMockCompiler(),
          aclValidator: (dir) =>
            isolationRunner.assertSafeWindowsTempAclOutput(
              `${dir} Everyone:(OI)(CI)(F)\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`,
              dir
            ),
        })
      ).toThrow(/non-allowlisted principal|unsafe write ACL/i);
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });

  it('8 & 13. Rename failure never falls back to copyFileSync, and failed compilation/rename leaves zero executable or dir', () => {
    const tempBase = createTempDir('sa-40b2-atomic-');
    try {
      // 8. Rename failure fails closed without copyFileSync fallback
      const copySpy = vi.spyOn(fs, 'copyFileSync');
      const renameSpy = vi.spyOn(fs, 'renameSync').mockImplementationOnce(() => {
        throw Object.assign(new Error('EXDEV: cross-device link not permitted'), { code: 'EXDEV' });
      });
      try {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: tempBase,
            isolatedContext: true,
            compilerRunner: makeMockCompiler(),
          })
        ).toThrow(/EXDEV|Failed to initialize hardened TEST_BUILD launcher/i);
        expect(copySpy).not.toHaveBeenCalled();
        expect(fs.readdirSync(tempBase)).toEqual([]);
      } finally {
        renameSpy.mockRestore();
        copySpy.mockRestore();
      }

      // 13. Failed compilation cleans up any temp artifacts and owned dir
      expect(() =>
        isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: tempBase,
          isolatedContext: true,
          compilerRunner: (_csc, args) => {
            const outArg = args.find((a) => a.startsWith('/out:'))!;
            fs.writeFileSync(outArg.slice('/out:'.length), Buffer.from('PARTIAL'));
            throw new Error('Simulated csc.exe compilation error');
          },
        })
      ).toThrow(/Simulated csc\.exe compilation error/i);
      expect(fs.readdirSync(tempBase)).toEqual([]);
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });

  it('9, 10, 11, 12 & 14. Cleanup is idempotent, owner-scoped, symlink-safe, exit-handler single-registered, and reports failures accurately', () => {
    const tempBase = createTempDir('sa-40b2-cleanup-');
    try {
      // 12. Repeated init registers exit handler at most once
      isolationRunner.cleanupTestIsolationLauncher();
      const beforeExitCount = process.listenerCount('exit');
      isolationRunner.ensureTestIsolationLauncher();
      const afterFirstExitCount = process.listenerCount('exit');
      expect(afterFirstExitCount - beforeExitCount).toBeLessThanOrEqual(1);

      isolationRunner.ensureTestIsolationLauncher();
      isolationRunner.cleanupTestIsolationLauncher();
      isolationRunner.ensureTestIsolationLauncher();
      expect(process.listenerCount('exit')).toBe(afterFirstExitCount);

      // Independent worker B dir must NOT be removed when worker A cleans up
      const exeB = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        isolatedContext: true,
        compilerRunner: makeMockCompiler(),
      });
      const dirB = path.dirname(exeB);
      const ownerB = JSON.parse(fs.readFileSync(path.join(dirB, '.owner.json'), 'utf8')) as {
        ownerNonce: string;
      };

      // 9 & 10. Current worker cleanup succeeds, is idempotent, and leaves worker B intact
      const primaryDir = isolationRunner.getTestIsolationLauncherState().baseDir;
      const clean1 = isolationRunner.cleanupTestIsolationLauncher();
      expect(clean1.cleaned).toBe(true);
      expect(clean1.removedDir).toBe(primaryDir);
      expect(fs.existsSync(primaryDir)).toBe(false);
      expect(fs.existsSync(exeB)).toBe(true);

      const clean2 = isolationRunner.cleanupTestIsolationLauncher();
      expect(clean2).toEqual({ cleaned: true, removedDir: null });

      // Wrong ownerNonce cannot delete another worker's directory
      const wrongOwnerRes = isolationRunner.cleanupTestIsolationLauncher({
        baseDir: dirB,
        ownerNonce: 'f'.repeat(32),
      });
      expect(wrongOwnerRes.cleaned).toBe(false);
      expect(fs.existsSync(exeB)).toBe(true);

      // 11a. Cleanup refuses to follow a child junction inside owned dir
      const victimDir = path.join(tempBase, 'victim-dir');
      fs.mkdirSync(victimDir, { recursive: true });
      const victimKeep = path.join(victimDir, 'keep.txt');
      fs.writeFileSync(victimKeep, 'DO_NOT_DELETE', 'utf8');
      const plantedChildJunc = path.join(dirB, 'evil-child-junc');
      fs.symlinkSync(victimDir, plantedChildJunc, 'junction');
      const childSymlinkRes = isolationRunner.cleanupTestIsolationLauncher({
        baseDir: dirB,
        ownerNonce: ownerB.ownerNonce,
      });
      expect(childSymlinkRes.cleaned).toBe(false);
      expect(childSymlinkRes.error).toMatch(/symlink, junction, or non-file/i);
      expect(fs.readFileSync(victimKeep, 'utf8')).toBe('DO_NOT_DELETE');
      fs.unlinkSync(plantedChildJunc);

      // 11b. Cleanup refuses to follow top-level junction directory with launcher prefix
      const juncOwned = path.join(tempBase, 'sentinelaudit-test-launcher-junc');
      fs.symlinkSync(victimDir, juncOwned, 'junction');
      const topSymlinkRes = isolationRunner.cleanupTestIsolationLauncher({
        baseDir: juncOwned,
        ownerNonce: ownerB.ownerNonce,
      });
      expect(topSymlinkRes.cleaned).toBe(false);
      expect(topSymlinkRes.error).toMatch(/symlink\/junction/i);
      expect(fs.readFileSync(victimKeep, 'utf8')).toBe('DO_NOT_DELETE');
      fs.unlinkSync(juncOwned);

      // 14. Failed cleanup (EBUSY on rmdirSync) reports { cleaned: false, error } accurately
      const rmdirSpy = vi.spyOn(fs, 'rmdirSync').mockImplementationOnce(() => {
        throw Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' });
      });
      let failedCleanRes: isolationRunner.TestLauncherCleanupResult;
      try {
        failedCleanRes = isolationRunner.cleanupTestIsolationLauncher({
          baseDir: dirB,
          ownerNonce: ownerB.ownerNonce,
        });
      } finally {
        rmdirSpy.mockRestore();
      }
      expect(failedCleanRes.cleaned).toBe(false);
      expect(failedCleanRes.removedDir).toBeNull();
      expect(failedCleanRes.error).toMatch(/EBUSY/i);
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });
});

describe('Phase 3 Batch 4.0B.3 — Temporary Launcher ACL Allowlist, Ownership & Failure-Path Hardening', () => {
  afterEach(yieldAfterLauncherCase);
  afterAll(() => {
    isolationRunner.cleanupTestIsolationLauncher();
  });

  const makeMockCompiler = () => {
    return (_cscPath: string, args: string[]) => {
      const outArg = args.find((a) => a.startsWith('/out:'));
      if (!outArg) throw new Error('Missing /out: argument');
      const outFile = outArg.slice('/out:'.length);
      fs.writeFileSync(outFile, Buffer.from('MZ_MOCK_40B3_TEST_LAUNCHER'));
    };
  };

  it('1. [40B2-LOW-1] Enforces fail-closed ACL allowlist and locale-independent SID evaluation across all 11 host/adversarial ACL cases', () => {
    const id = isolationRunner.resolveCurrentWindowsUserIdentity();
    expect(id.accountName.length).toBeGreaterThan(0);
    expect(id.sid).toMatch(/^S-1-\d+(?:-\d+)+$/i);

    const footer = 'Successfully processed 1 files; Failed processing 0 files\r\n';
    const root = 'C:\\MockTemp';

    // 1-2. Standard current user + SYSTEM + Administrators + safe CREATOR OWNER (IO) pass
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `${root} NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)\r\n             BUILTIN\\Administrators:(I)(OI)(CI)(F)\r\n             ${id.accountName}:(I)(OI)(CI)(F)\r\n             CREATOR OWNER:(OI)(CI)(IO)(F)\r\n${footer}`,
        root,
        id
      )
    ).not.toThrow();

    expect(() =>
      isolationRunner.assertSafeWindowsTempSidAclRules(
        [
          `S-1-5-18|Allow|True|2032127|ContainerInherit, ObjectInherit|None`,
          `S-1-5-32-544|Allow|True|2032127|ContainerInherit, ObjectInherit|None`,
          `${id.sid}|Allow|True|2032127|ContainerInherit, ObjectInherit|None`,
          `S-1-3-0|Allow|True|2032127|ContainerInherit, ObjectInherit|InheritOnly`,
        ].join('\n'),
        root,
        id.sid
      )
    ).not.toThrow();

    // CREATOR OWNER without InheritOnly rejected fail-closed
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `${root} NT AUTHORITY\\SYSTEM:(F)\r\n             CREATOR OWNER:(OI)(CI)(F)\r\n${footer}`,
        root,
        id
      )
    ).toThrow(/non-allowlisted principal/i);
    expect(() =>
      isolationRunner.assertSafeWindowsTempSidAclRules(
        `S-1-3-0|Allow|False|2032127|ContainerInherit, ObjectInherit|None`,
        root,
        id.sid
      )
    ).toThrow(/non-allowlisted SID/i);

    // 3-6. Unexpected local user, domain group, BUILTIN\Power Users, and unknown SID rejected
    for (const badAce of [
      'SOMEHOST\\OtherLocalUser:(M)',
      'CORP\\Domain Users:(W)',
      'BUILTIN\\Power Users:(M)',
      '*S-1-5-21-999-888-777-1234:(F)',
    ]) {
      expect(() =>
        isolationRunner.assertSafeWindowsTempAclOutput(
          `${root} NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)\r\n             ${badAce}\r\n${footer}`,
          root,
          id
        )
      ).toThrow(/non-allowlisted principal/i);
    }

    expect(() =>
      isolationRunner.assertSafeWindowsTempSidAclRules(
        [
          `${id.sid}|Allow|True|2032127|ContainerInherit, ObjectInherit|None`,
          `S-1-5-21-999-888-777-1234|Allow|False|197055|None|None`,
        ].join('\n'),
        root,
        id.sid
      )
    ).toThrow(/non-allowlisted SID/i);

    // 7. Localized or unrecognized ACL output (including localized accounts or localized footer) rejected
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `${root} AUTORITE NT\\SYSTEME:(I)(OI)(CI)(F)\r\n             VORDEFINIERT\\Administratoren:(F)\r\n${footer}`,
        root,
        id
      )
    ).toThrow(/non-allowlisted principal/i);
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `${root} NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)\r\n1 Datei(en) erfolgreich verarbeitet; bei 0 Datei(en) ist ein Verarbeitungsfehler aufgetreten.\r\n`,
        root,
        id
      )
    ).toThrow(/Unexpected or localized icacls path output|Missing or unrecognized icacls completion summary/i);

    // 8. Malformed ACL output & nonzero Failed count rejected
    for (const malformed of [
      '',
      `${root} MALFORMED_ACE_LINE\r\n${footer}`,
      `${root} NT AUTHORITY\\SYSTEM:(F) trailing_junk\r\n${footer}`,
      `${root} NT AUTHORITY\\SYSTEM:(F)\r\nSuccessfully processed 0 files; Failed processing 1 files\r\n`,
      `${root} NT AUTHORITY\\SYSTEM:(F)\r\n`,
    ]) {
      expect(() =>
        isolationRunner.assertSafeWindowsTempAclOutput(malformed, root, id)
      ).toThrow(/SCANNER_ISOLATION_UNAVAILABLE/);
    }
    expect(() =>
      isolationRunner.assertSafeWindowsTempSidAclRules('INVALID_LINE', root, id.sid)
    ).toThrow(/Malformed SID ACL rule/i);

    for (const rule of [
      'S-1-5-32-547|Allow|True|4294967296|None|None',
      'S-1-3-0|Allow|False|2|None|InheritOnly',
      'S-1-5-32-547|Deny|False|2|None|None\nS-1-5-32-547|Allow|True|2|ContainerInherit|None',
    ]) expect(() => isolationRunner.assertSafeWindowsTempSidAclRules(rule, root, id.sid)).toThrow();

    const probe = createTempDir('sentinelaudit-test-launcher-acl-');
    try {
      isolationRunner.validateWindowsTempRootAcl(probe);
      expect(() => isolationRunner.validateWindowsTempRootSidAcl(
        path.join(probe, 'absent'), id.sid
      )).toThrow(/Failed locale-independent/);
    } finally {
      fs.rmdirSync(probe);
    }

    // 10. Deny ACE combined with Allow write ACE still rejects unsafe Allow ACE, while Deny + RX only passes
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `${root} CORP\\Engineers:(DENY)(W)\r\n             CORP\\Engineers:(M)\r\n${footer}`,
        root,
        id
      )
    ).toThrow(/non-allowlisted principal/i);
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `${root} CORP\\Engineers:(DENY)(W)\r\n             CORP\\Engineers:(RX)\r\n${footer}`,
        root,
        id
      )
    ).not.toThrow();

    // 11. Unsafe inherited write permission fails closed in both icacls and SID checks
    expect(() =>
      isolationRunner.assertSafeWindowsTempAclOutput(
        `${root} CORP\\BuildBots:(I)(OI)(CI)(M)\r\n${footer}`,
        root,
        id
      )
    ).toThrow(/non-allowlisted principal/i);
    expect(() =>
      isolationRunner.assertSafeWindowsTempSidAclRules(
        `S-1-5-32-545|Allow|True|278|ContainerInherit, ObjectInherit|None`,
        root,
        id.sid
      )
    ).toThrow(/non-allowlisted SID/i);
  });

  it('2. [40B2-LOW-2] Enforces mandatory ownerNonce, current process.pid binding, and temp-root containment on cleanup', () => {
    const tempBase = createTempDir('sa-40b3-nonce-');
    try {
      const makeWorker = () => {
        const exe = isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: tempBase,
          isolatedContext: true,
          compilerRunner: makeMockCompiler(),
        });
        const dir = path.dirname(exe);
        const meta = JSON.parse(fs.readFileSync(path.join(dir, '.owner.json'), 'utf8')) as {
          ownerNonce: string;
          pid: number;
          createdAt: string;
          sourceHash: string;
        };
        return { exe, dir, meta };
      };

      // 1-2. Missing or wrong nonce refused without deletion
      const w1 = makeWorker();
      expect(isolationRunner.cleanupTestIsolationLauncher({baseDir: w1.dir, ownerNonce: ''}).cleaned).toBe(false);
      const swapped = makeWorker();
      fs.renameSync(swapped.dir, swapped.dir + '-original');
      fs.mkdirSync(swapped.dir);
      fs.copyFileSync(path.join(swapped.dir + '-original', '.owner.json'), path.join(swapped.dir, '.owner.json'));
      expect(isolationRunner.cleanupTestIsolationLauncher({
        baseDir: swapped.dir, ownerNonce: swapped.meta.ownerNonce, expectedTempRoot: tempBase,
      }).error).toMatch(/Replaced launcher directory/);
      expect(fs.existsSync(path.join(swapped.dir, '.owner.json'))).toBe(true);
      const missingRes = isolationRunner.cleanupTestIsolationLauncher({
        baseDir: w1.dir,
        expectedTempRoot: tempBase,
      } as unknown as { baseDir: string; ownerNonce: string; expectedTempRoot?: string });
      expect(missingRes.cleaned).toBe(false);
      expect(missingRes.error).toMatch(/missing or invalid ownerNonce/i);
      expect(fs.existsSync(w1.exe)).toBe(true);

      const wrongNonceRes = isolationRunner.cleanupTestIsolationLauncher({
        baseDir: w1.dir,
        ownerNonce: '0'.repeat(32),
        expectedTempRoot: tempBase,
      });
      expect(wrongNonceRes.cleaned).toBe(false);
      expect(wrongNonceRes.error).toMatch(/ownership or PID mismatch/i);
      expect(fs.existsSync(w1.exe)).toBe(true);

      // 3. Wrong PID in .owner.json refused fail-closed
      const wWrongPid = makeWorker();
      const metaPathPid = path.join(wWrongPid.dir, '.owner.json');
      fs.writeFileSync(
        metaPathPid,
        JSON.stringify({ ...wWrongPid.meta, pid: process.pid + 77777 }),
        'utf8'
      );
      const wrongPidRes = isolationRunner.cleanupTestIsolationLauncher({
        baseDir: wWrongPid.dir,
        ownerNonce: wWrongPid.meta.ownerNonce,
        expectedTempRoot: tempBase,
      });
      expect(wrongPidRes.cleaned).toBe(false);
      expect(wrongPidRes.error).toMatch(/ownership or PID mismatch/i);
      expect(fs.existsSync(wWrongPid.exe)).toBe(true);

      // 4. Malformed .owner.json refused fail-closed
      fs.writeFileSync(metaPathPid, '{not-json', 'utf8');
      const malformedRes = isolationRunner.cleanupTestIsolationLauncher({
        baseDir: wWrongPid.dir,
        ownerNonce: wWrongPid.meta.ownerNonce,
        expectedTempRoot: tempBase,
      });
      expect(malformedRes.cleaned).toBe(false);
      expect(malformedRes.error).toMatch(/Malformed test launcher ownership/i);

      // 5. Changed sourceHash in .owner.json refused fail-closed
      fs.writeFileSync(
        metaPathPid,
        JSON.stringify({ ...wWrongPid.meta, sourceHash: 'invalid' }),
        'utf8'
      );
      const changedMetaRes = isolationRunner.cleanupTestIsolationLauncher({
        baseDir: wWrongPid.dir,
        ownerNonce: wWrongPid.meta.ownerNonce,
        expectedTempRoot: tempBase,
      });
      expect(changedMetaRes.cleaned).toBe(false);
      expect(fs.existsSync(wWrongPid.exe)).toBe(true);

      // 6. Another directory outside expectedTempRoot refused
      const outsideRoot = createTempDir('sa-40b3-otherroot-');
      try {
        const outsideWorker = isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: outsideRoot,
          isolatedContext: true,
          compilerRunner: makeMockCompiler(),
        });
        const outsideDir = path.dirname(outsideWorker);
        const outsideMeta = JSON.parse(
          fs.readFileSync(path.join(outsideDir, '.owner.json'), 'utf8')
        ) as { ownerNonce: string };
        const crossRootRes = isolationRunner.cleanupTestIsolationLauncher({
          baseDir: outsideDir,
          ownerNonce: outsideMeta.ownerNonce,
          expectedTempRoot: tempBase,
        });
        expect(crossRootRes.cleaned).toBe(false);
        expect(crossRootRes.error).toMatch(/outside expected temp root/i);
        expect(fs.existsSync(outsideWorker)).toBe(true);

        // Cleanup with matching expectedTempRoot succeeds
        expect(
          isolationRunner.cleanupTestIsolationLauncher({
            baseDir: outsideDir,
            ownerNonce: outsideMeta.ownerNonce,
            expectedTempRoot: outsideRoot,
          }).cleaned
        ).toBe(true);
      } finally {
        fs.rmSync(outsideRoot, { recursive: true, force: true });
      }

      // 7. Correct nonce and PID succeeds cleanly
      expect(
        isolationRunner.cleanupTestIsolationLauncher({
          baseDir: w1.dir,
          ownerNonce: w1.meta.ownerNonce,
          expectedTempRoot: tempBase,
        })
      ).toEqual({ cleaned: true, removedDir: path.resolve(w1.dir) });
      expect(fs.existsSync(w1.dir)).toBe(false);

      // 8. Default current-worker cleanup works while leaving independent worker intact
      isolationRunner.cleanupTestIsolationLauncher();
      const cachedExe = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        allowCache: true,
        compilerRunner: makeMockCompiler(),
      });
      const cachedDir = path.dirname(cachedExe);
      const wOther = makeWorker();
      expect(isolationRunner.cleanupTestIsolationLauncher()).toEqual({
        cleaned: true,
        removedDir: path.resolve(cachedDir),
      });
      expect(fs.existsSync(cachedDir)).toBe(false);
      expect(fs.existsSync(wOther.exe)).toBe(true);
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });

  it('3. [40B2-LOW-3] Safely removes owned published exe on post-rename failure while preserving unverified replacements or extra files', () => {
    const tempBase = createTempDir('sa-40b3-postrename-');
    try {
      // A. Post-rename verification failure removes published exe, .owner.json, and dir cleanly
      const origRealpath = fs.realpathSync;
      let forceEscapedOut = false;
      const realpathSpy = vi.spyOn(fs, 'realpathSync').mockImplementation((p, opts) => {
        const s = String(p);
        if (forceEscapedOut && s.endsWith('.exe')) {
          forceEscapedOut = false;
          return 'C:\\EscapedOutside\\fake.exe';
        }
        return origRealpath(p, opts);
      });
      const origRename = fs.renameSync;
      const renameSpyEsc = vi.spyOn(fs, 'renameSync').mockImplementationOnce((from, to) => {
        origRename(from, to);
        forceEscapedOut = true;
      });
      try {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: tempBase,
            isolatedContext: true,
            compilerRunner: makeMockCompiler(),
          })
        ).toThrow(/escaped owned directory/i);
        expect(fs.readdirSync(tempBase)).toEqual([]);
      } finally {
        renameSpyEsc.mockRestore();
        realpathSpy.mockRestore();
      }

      // B. Unexpected file inside owned dir preserves .owner.json and dir while removing published exe
      const alteredRoot = path.join(tempBase, 'altered-owner');
      fs.mkdirSync(alteredRoot);
      const alteredRename = vi.spyOn(fs, 'renameSync').mockImplementationOnce((from, to) => {
        origRename(from, to);
        fs.appendFileSync(path.join(path.dirname(String(to)), '.owner.json'), ' ');
      });
      try {
        expect(() => isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: alteredRoot, isolatedContext: true, compilerRunner: makeMockCompiler(),
        })).toThrow(/cleanup errors:.*ownership or PID mismatch/i);
        const remaining = fs.readdirSync(path.join(alteredRoot, fs.readdirSync(alteredRoot)[0]));
        expect(remaining).toContain('.owner.json');
        expect(remaining.some(name => name.endsWith('.exe'))).toBe(true);
      } finally {
        alteredRename.mockRestore();
      }

      const extraSubRoot = path.join(tempBase, 'case-unexpected');
      fs.mkdirSync(extraSubRoot, { recursive: true });
      const renameSpyExtra = vi.spyOn(fs, 'renameSync').mockImplementationOnce((from, to) => {
        origRename(from, to);
        fs.writeFileSync(path.join(path.dirname(String(to)), 'unexpected-extra.txt'), 'KEEP_ME');
        forceEscapedOut = true;
      });
      const realpathSpyExtra = vi.spyOn(fs, 'realpathSync').mockImplementation((p, opts) => {
        const s = String(p);
        if (forceEscapedOut && s.endsWith('.exe')) {
          forceEscapedOut = false;
          return 'C:\\EscapedOutside\\fake.exe';
        }
        return origRealpath(p, opts);
      });
      try {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: extraSubRoot,
            isolatedContext: true,
            compilerRunner: makeMockCompiler(),
          })
        ).toThrow(/Unexpected entry\(s\) remain.*preserving owner marker/i);
        const dirs = fs.readdirSync(extraSubRoot);
        expect(dirs).toHaveLength(1);
        const entries = fs.readdirSync(path.join(extraSubRoot, dirs[0]));
        expect(entries).toContain('.owner.json');
        expect(entries).toContain('unexpected-extra.txt');
        expect(entries.some((e) => e.endsWith('.exe'))).toBe(false);
      } finally {
        renameSpyExtra.mockRestore();
        realpathSpyExtra.mockRestore();
      }

      // C. Replacement symlink/junction planted after rename is NOT followed or unlinked; preserves victim + .owner.json
      const juncSubRoot = path.join(tempBase, 'case-junc-replace');
      const victimDir = path.join(tempBase, 'victim-postrename');
      fs.mkdirSync(juncSubRoot, { recursive: true });
      fs.mkdirSync(victimDir, { recursive: true });
      fs.writeFileSync(path.join(victimDir, 'victim.txt'), 'SAFE', 'utf8');
      const renameSpyJunc = vi.spyOn(fs, 'renameSync').mockImplementationOnce((from, to) => {
        origRename(from, to);
        fs.unlinkSync(to);
        fs.symlinkSync(victimDir, to, 'junction');
      });
      try {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: juncSubRoot,
            isolatedContext: true,
            compilerRunner: makeMockCompiler(),
          })
        ).toThrow(/Refusing to unlink symlink, junction, or non-regular file/i);
        expect(fs.readFileSync(path.join(victimDir, 'victim.txt'), 'utf8')).toBe('SAFE');
        const dirs = fs.readdirSync(juncSubRoot);
        expect(dirs).toHaveLength(1);
        const ownedPath = path.join(juncSubRoot, dirs[0]);
        expect(fs.readdirSync(ownedPath)).toContain('.owner.json');
        // Unlink planted junction carefully before tempBase teardown
        const maybeJunc = fs.readdirSync(ownedPath).find((e) => e.endsWith('.exe'));
        if (maybeJunc) fs.unlinkSync(path.join(ownedPath, maybeJunc));
      } finally {
        renameSpyJunc.mockRestore();
      }

      // D. Replacement regular file (different NTFS ino) is NOT unlinked without matching identity
      const idSubRoot = path.join(tempBase, 'case-ino-mismatch');
      fs.mkdirSync(idSubRoot, { recursive: true });
      const renameSpyIno = vi.spyOn(fs, 'renameSync').mockImplementationOnce((from, to) => {
        origRename(from, to);
        fs.unlinkSync(to);
        fs.writeFileSync(to, Buffer.from('DIFFERENT_IDENTITY_FILE'));
      });
      try {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: idSubRoot,
            isolatedContext: true,
            compilerRunner: makeMockCompiler(),
          })
        ).toThrow(/Refusing to unlink replacement file with mismatched NTFS identity/i);
        const dirs = fs.readdirSync(idSubRoot);
        expect(dirs).toHaveLength(1);
        const entries = fs.readdirSync(path.join(idSubRoot, dirs[0]));
        expect(entries).toContain('.owner.json');
        expect(entries.some((e) => e.endsWith('.exe'))).toBe(true);
      } finally {
        renameSpyIno.mockRestore();
      }

      // E. Cleanup failure on post-rename error reports error accurately
      const ebusySubRoot = path.join(tempBase, 'case-ebusy');
      fs.mkdirSync(ebusySubRoot, { recursive: true });
      const realpathSpyErr = vi.spyOn(fs, 'realpathSync').mockImplementation((p, opts) => {
        const s = String(p);
        if (forceEscapedOut && s.endsWith('.exe')) {
          forceEscapedOut = false;
          return 'C:\\EscapedOutside\\fake.exe';
        }
        return origRealpath(p, opts);
      });
      const renameSpyErr = vi.spyOn(fs, 'renameSync').mockImplementationOnce((from, to) => {
        origRename(from, to);
        forceEscapedOut = true;
      });
      const rmdirSpyErr = vi.spyOn(fs, 'rmdirSync').mockImplementationOnce(() => {
        throw Object.assign(new Error('EBUSY: dir busy'), { code: 'EBUSY' });
      });
      try {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: ebusySubRoot,
            isolatedContext: true,
            compilerRunner: makeMockCompiler(),
          })
        ).toThrow(/cleanup errors:.*EBUSY/i);
      } finally {
        rmdirSpyErr.mockRestore();
        renameSpyErr.mockRestore();
        realpathSpyErr.mockRestore();
      }
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });

  it('4. [40B2-INFO-1] Cleans or fails closed on cached hash/ownership mismatch without orphaning silently', () => {
    const tempBase = createTempDir('sa-40b3-cache-');
    try {
      isolationRunner.cleanupTestIsolationLauncher();
      let compileCount = 0;
      const countingCompiler = (csc: string, args: string[]) => {
        compileCount++;
        makeMockCompiler()(csc, args);
      };

      // 1. Cache hit reuses without recompiling
      const exe1 = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        allowCache: true,
        compilerRunner: countingCompiler,
      });
      const dir1 = path.dirname(exe1);
      const exe1Repeat = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        allowCache: true,
        compilerRunner: countingCompiler,
      });
      expect(exe1Repeat).toBe(exe1);
      expect(compileCount).toBe(1);

      // 2. Hash mismatch cleans old dir completely and builds fresh verified binary
      fs.appendFileSync(exe1, 'TAMPERED');
      const exe2 = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        allowCache: true,
        compilerRunner: countingCompiler,
      });
      const dir2 = path.dirname(exe2);
      expect(exe2).not.toBe(exe1);
      expect(dir2).not.toBe(dir1);
      expect(compileCount).toBe(2);
      expect(fs.existsSync(dir1)).toBe(false);
      expect(isolationRunner.getTestIsolationLauncherState().lastOrphanedDir).toBeNull();

      // 3. Hash mismatch with cleanup failure (EBUSY) retains orphaned reference and fails closed
      fs.appendFileSync(exe2, 'TAMPERED2');
      const rmdirSpyFail = vi.spyOn(fs, 'rmdirSync').mockImplementation(() => {
        throw Object.assign(new Error('EBUSY: locked'), { code: 'EBUSY' });
      });
      try {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: tempBase,
            allowCache: true,
            compilerRunner: countingCompiler,
          })
        ).toThrow(/cleanup of .* failed.*EBUSY/i);
        const failState = isolationRunner.getTestIsolationLauncherState();
        expect(failState.lastOrphanedDir).toBe(dir2);
        expect(failState.lastCleanupError).toMatch(/EBUSY/i);
        expect(failState.exePath).toBe(exe2);
        expect(() => isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: tempBase, allowCache: false, compilerRunner: countingCompiler,
        })).toThrow(/cleanup of .* failed/i);
        expect(compileCount).toBe(2);
      } finally {
        rmdirSpyFail.mockRestore();
      }
      expect(fs.readdirSync(dir2)).toEqual([]);
      expect(isolationRunner.cleanupTestIsolationLauncher()).toEqual({ cleaned: true, removedDir: dir2 });
      expect(fs.existsSync(dir2)).toBe(false);

      // 4. Cached dir replaced by symlink/junction refuses execution & cleanup and tracks orphaned dir
      const exe3 = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        allowCache: true,
        compilerRunner: countingCompiler,
      });
      const dir3 = path.dirname(exe3);
      const victimDir = path.join(tempBase, 'cache-victim');
      fs.mkdirSync(victimDir, { recursive: true });
      fs.writeFileSync(path.join(victimDir, 'keep.txt'), 'PRESERVE', 'utf8');
      fs.rmSync(dir3, { recursive: true, force: true });
      fs.symlinkSync(victimDir, dir3, 'junction');
      try {
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: tempBase,
            allowCache: true,
            compilerRunner: countingCompiler,
          })
        ).toThrow(/cleanup of .* failed.*symlink\/junction/i);
        expect(fs.readFileSync(path.join(victimDir, 'keep.txt'), 'utf8')).toBe('PRESERVE');
        expect(isolationRunner.getTestIsolationLauncherState().lastOrphanedDir).toBe(dir3);
      } finally {
        try { fs.unlinkSync(dir3); } catch { }
      }

      // 5. Previous owner metadata mismatch fails closed without deleting modified owner dir
      const exe4 = isolationRunner.ensureTestIsolationLauncher({
        tempRootDir: tempBase,
        allowCache: true,
        compilerRunner: countingCompiler,
      });
      const dir4 = path.dirname(exe4);
      const ownerPath4 = path.join(dir4, '.owner.json');
      const owner4 = JSON.parse(fs.readFileSync(ownerPath4, 'utf8')) as {
        ownerNonce: string;
        pid: number;
      };
      fs.writeFileSync(ownerPath4, JSON.stringify({ ...owner4, pid: process.pid + 1111 }), 'utf8');
      expect(() =>
        isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: tempBase,
          allowCache: true,
          compilerRunner: countingCompiler,
        })
      ).toThrow(/ownership or PID mismatch/i);
      expect(isolationRunner.getTestIsolationLauncherState().lastOrphanedDir).toBe(dir4);
      expect(fs.existsSync(dir4)).toBe(true);
      fs.rmSync(dir4, { recursive: true, force: true });

      // 6. Hash mismatch + old cleanup succeeds + new compilation fails -> leaves zero orphaned dirs
      const failCompileRoot = createTempDir('sa-40b3-cachefailnew-');
      try {
        const exe5 = isolationRunner.ensureTestIsolationLauncher({
          tempRootDir: failCompileRoot,
          allowCache: true,
          compilerRunner: countingCompiler,
        });
        const dir5 = path.dirname(exe5);
        fs.appendFileSync(exe5, 'TAMPER5');
        expect(() =>
          isolationRunner.ensureTestIsolationLauncher({
            tempRootDir: failCompileRoot,
            allowCache: true,
            compilerRunner: () => {
              throw new Error('New compile exploded');
            },
          })
        ).toThrow(/New compile exploded/i);
        expect(fs.existsSync(dir5)).toBe(false);
        expect(fs.readdirSync(failCompileRoot)).toEqual([]);
      } finally {
        fs.rmSync(failCompileRoot, { recursive: true, force: true });
      }
    } finally {
      isolationRunner.cleanupTestIsolationLauncher();
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });
});
