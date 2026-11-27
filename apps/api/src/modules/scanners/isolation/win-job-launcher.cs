// ============================================================
// SentinelAudit — Windows Job Object & Suspended Process Isolation Launcher
// ============================================================

using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace SentinelAudit.Isolation
{
    class Program
    {
        // Job Object Limits
        const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        const uint JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200;
        const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008;

        const uint JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x00000001;
        const uint JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x00000004;

        // Job Object UI Restrictions
        const uint JOB_OBJECT_UILIMIT_HANDLES = 0x00000001;
        const uint JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002;
        const uint JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004;
        const uint JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008;
        const uint JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010;
        const uint JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020;
        const uint JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040;
        const uint JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080;

        // Process Creation Flags
        const uint CREATE_SUSPENDED = 0x00000004;
        const uint CREATE_NO_WINDOW = 0x08000000;
        const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;

        const uint HANDLE_FLAG_INHERIT = 0x00000001;
        const uint STARTF_USESTDHANDLES = 0x00000100;
        const uint INFINITE = 0xFFFFFFFF;

        [StructLayout(LayoutKind.Sequential)]
        struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryLimit;
            public UIntPtr PeakJobMemoryLimit;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_CPU_RATE_CONTROL_INFORMATION
        {
            public uint ControlFlags;
            public uint CpuRate;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_BASIC_UI_RESTRICTIONS
        {
            public uint UIRestrictionsClass;
        }

        enum JobObjectInfoClass
        {
            JobObjectBasicLimitInformation = 2,
            JobObjectBasicUIRestrictions = 4,
            JobObjectExtendedLimitInformation = 9,
            JobObjectCpuRateControlInformation = 15
        }

        [StructLayout(LayoutKind.Sequential)]
        struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetInformationJobObject(IntPtr hJob, JobObjectInfoClass infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcess(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, uint nSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

        static int Main(string[] args)
        {
            // Expected args:
            // --cwd <dir> --memory-mb <mb> --cpu-percent <pct> --timeout-ms <ms> -- <command> [args...]
            if (args.Length < 6)
            {
                Console.Error.WriteLine("[SentinelAudit-Isolation] Usage: win-job-launcher --cwd <dir> --memory-mb <mb> --cpu-percent <pct> --timeout-ms <ms> -- <executable> [cmdArgs...]");
                return 100;
            }

            string cwd = null;
            uint memoryMb = 512;
            uint cpuPercent = 50;
            uint timeoutMs = 60000;
            int separatorIdx = -1;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--cwd" && i + 1 < args.Length) cwd = args[++i];
                else if (args[i] == "--memory-mb" && i + 1 < args.Length) uint.TryParse(args[++i], out memoryMb);
                else if (args[i] == "--cpu-percent" && i + 1 < args.Length) uint.TryParse(args[++i], out cpuPercent);
                else if (args[i] == "--timeout-ms" && i + 1 < args.Length) uint.TryParse(args[++i], out timeoutMs);
                else if (args[i] == "--")
                {
                    separatorIdx = i;
                    break;
                }
            }

            if (separatorIdx == -1 || separatorIdx + 1 >= args.Length)
            {
                Console.Error.WriteLine("[SentinelAudit-Isolation] Error: Missing command after '--'");
                return 101;
            }

            // Build target command line
            StringBuilder commandLine = new StringBuilder();
            for (int i = separatorIdx + 1; i < args.Length; i++)
            {
                string arg = args[i];
                if (arg.Contains(" ") || arg.Contains("\t"))
                {
                    commandLine.AppendFormat("\"{0}\" ", arg.Replace("\"", "\\\""));
                }
                else
                {
                    commandLine.AppendFormat("{0} ", arg);
                }
            }

            // 1. Create Windows Job Object
            IntPtr hJob = CreateJobObject(IntPtr.Zero, null);
            if (hJob == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                Console.Error.WriteLine("[SentinelAudit-Isolation] CRITICAL: Failed to create Job Object. Win32Error=" + err);
                return 102;
            }

            try
            {
                // 2. Configure Extended Limits (RAM, Kill on Close, Max Processes)
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION extLimits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                extLimits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                                             JOB_OBJECT_LIMIT_JOB_MEMORY |
                                                             JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                extLimits.BasicLimitInformation.ActiveProcessLimit = 4;
                extLimits.JobMemoryLimit = new UIntPtr(memoryMb * 1024 * 1024);

                int sizeExt = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                IntPtr pExt = Marshal.AllocHGlobal(sizeExt);
                Marshal.StructureToPtr(extLimits, pExt, false);

                bool okExt = SetInformationJobObject(hJob, JobObjectInfoClass.JobObjectExtendedLimitInformation, pExt, (uint)sizeExt);
                Marshal.FreeHGlobal(pExt);

                if (!okExt)
                {
                    int err = Marshal.GetLastWin32Error();
                    Console.Error.WriteLine("[SentinelAudit-Isolation] CRITICAL: Failed to set Job Object extended limits. Win32Error=" + err);
                    return 103;
                }

                // 3. Configure CPU Rate Limit
                if (cpuPercent > 0 && cpuPercent <= 100)
                {
                    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpuInfo = new JOBOBJECT_CPU_RATE_CONTROL_INFORMATION();
                    cpuInfo.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
                    cpuInfo.CpuRate = cpuPercent * 100; // 1-10,000 basis points

                    int sizeCpu = Marshal.SizeOf(typeof(JOBOBJECT_CPU_RATE_CONTROL_INFORMATION));
                    IntPtr pCpu = Marshal.AllocHGlobal(sizeCpu);
                    Marshal.StructureToPtr(cpuInfo, pCpu, false);

                    SetInformationJobObject(hJob, JobObjectInfoClass.JobObjectCpuRateControlInformation, pCpu, (uint)sizeCpu);
                    Marshal.FreeHGlobal(pCpu);
                }

                // 4. Configure UI and Desktop Restrictions
                JOBOBJECT_BASIC_UI_RESTRICTIONS uiRestrictions = new JOBOBJECT_BASIC_UI_RESTRICTIONS();
                uiRestrictions.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES |
                                                    JOB_OBJECT_UILIMIT_READCLIPBOARD |
                                                    JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
                                                    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
                                                    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                                                    JOB_OBJECT_UILIMIT_GLOBALATOMS |
                                                    JOB_OBJECT_UILIMIT_DESKTOP |
                                                    JOB_OBJECT_UILIMIT_EXITWINDOWS;

                int sizeUi = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_UI_RESTRICTIONS));
                IntPtr pUi = Marshal.AllocHGlobal(sizeUi);
                Marshal.StructureToPtr(uiRestrictions, pUi, false);
                SetInformationJobObject(hJob, JobObjectInfoClass.JobObjectBasicUIRestrictions, pUi, (uint)sizeUi);
                Marshal.FreeHGlobal(pUi);

                // 5. Setup Redirected I/O Pipes
                SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
                sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
                sa.bInheritHandle = 1;
                sa.lpSecurityDescriptor = IntPtr.Zero;

                IntPtr hOutRead, hOutWrite;
                IntPtr hErrRead, hErrWrite;

                if (!CreatePipe(out hOutRead, out hOutWrite, ref sa, 0) ||
                    !CreatePipe(out hErrRead, out hErrWrite, ref sa, 0))
                {
                    Console.Error.WriteLine("[SentinelAudit-Isolation] CRITICAL: Failed to create stdout/stderr pipes.");
                    return 104;
                }

                SetHandleInformation(hOutRead, HANDLE_FLAG_INHERIT, 0);
                SetHandleInformation(hErrRead, HANDLE_FLAG_INHERIT, 0);

                STARTUPINFO si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.dwFlags = (int)STARTF_USESTDHANDLES;
                si.hStdOutput = hOutWrite;
                si.hStdError = hErrWrite;
                si.hStdInput = IntPtr.Zero;

                // 5. Create Target Process in SUSPENDED State
                uint creationFlags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
                PROCESS_INFORMATION pi;

                bool procCreated = CreateProcess(
                    null,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    true,
                    creationFlags,
                    IntPtr.Zero,
                    cwd,
                    ref si,
                    out pi);

                // Parent does not need write ends of pipe
                CloseHandle(hOutWrite);
                CloseHandle(hErrWrite);

                if (!procCreated)
                {
                    int err = Marshal.GetLastWin32Error();
                    Console.Error.WriteLine("[SentinelAudit-Isolation] CRITICAL: Failed to create scanner process. Win32Error=" + err);
                    CloseHandle(hOutRead);
                    CloseHandle(hErrRead);
                    return 105;
                }

                try
                {
                    // 6. Assign Suspended Process to Job Object
                    bool assigned = AssignProcessToJobObject(hJob, pi.hProcess);
                    if (!assigned)
                    {
                        int err = Marshal.GetLastWin32Error();
                        Console.Error.WriteLine("[SentinelAudit-Isolation] CRITICAL: Failed to assign process to Job Object! Terminating suspended process. Win32Error=" + err);
                        TerminateProcess(pi.hProcess, 106);
                        return 106; // DO NOT FALL BACK TO UNRESTRICTED EXECUTION
                    }

                    // 7. Resume the Process
                    ResumeThread(pi.hThread);

                    // 8. Stream output asynchronously
                    var stdoutTask = System.Threading.Tasks.Task.Run(() =>
                    {
                        var safeHandle = new Microsoft.Win32.SafeHandles.SafeFileHandle(hOutRead, true);
                        using (var reader = new StreamReader(new FileStream(safeHandle, FileAccess.Read), Encoding.UTF8))
                        {
                            string line;
                            while ((line = reader.ReadLine()) != null)
                            {
                                Console.Out.WriteLine(line);
                            }
                        }
                    });

                    var stderrTask = System.Threading.Tasks.Task.Run(() =>
                    {
                        var safeHandle = new Microsoft.Win32.SafeHandles.SafeFileHandle(hErrRead, true);
                        using (var reader = new StreamReader(new FileStream(safeHandle, FileAccess.Read), Encoding.UTF8))
                        {
                            string line;
                            while ((line = reader.ReadLine()) != null)
                            {
                                Console.Error.WriteLine(line);
                            }
                        }
                    });

                    // 9. Wait for Exit or Timeout
                    uint waitResult = WaitForSingleObject(pi.hProcess, timeoutMs);
                    if (waitResult == 0x00000102) // WAIT_TIMEOUT
                    {
                        Console.Error.WriteLine("[SentinelAudit-Isolation] ERROR: Scanner process exceeded timeout (" + timeoutMs + "ms). Terminating process tree.");
                        TerminateProcess(pi.hProcess, 107);
                        return 107;
                    }

                    System.Threading.Tasks.Task.WaitAll(new[] { stdoutTask, stderrTask }, 2000);

                    uint exitCode = 0;
                    GetExitCodeProcess(pi.hProcess, out exitCode);
                    return (int)exitCode;
                }
                finally
                {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
            finally
            {
                CloseHandle(hJob);
            }
        }
    }
}
