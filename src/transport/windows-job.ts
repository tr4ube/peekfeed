import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type Server, type Socket } from "node:net";
import { StringDecoder } from "node:string_decoder";

function createAbortError(reason?: unknown): Error {
  const message =
    reason instanceof Error
      ? reason.message
      : typeof reason === "string" && reason.length > 0
        ? reason
        : "Tunnel startup aborted";
  const err = new Error(message);
  err.name = "AbortError";
  return err;
}

/**
 * Handle to a Windows Job Object (configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
 * that owns a spawned tunnel shell and every descendant process it creates.
 */
export interface WindowsJobHandle {
  /**
   * Returns `true` once the job / process tree has been confirmed empty or terminated
   * (zero surviving descendants in the job).
   */
  isTreeGone(): boolean;
  /**
   * Atomically terminates every remaining process in the Windows Job Object and confirms
   * zero active processes remain. Rejects if termination cannot be confirmed so callers
   * can retain the handle and retry safely.
   */
  terminateTree(): Promise<void>;
}

export interface WindowsJobProcess {
  /** Child process whose stdout/stderr carry tunnel output. */
  readonly child: ChildProcess;
  /** Job Object process-tree controller tracking the spawned tree from birth. */
  readonly job: WindowsJobHandle;
  /**
   * Optional hook invoked when the inner tunnel shell command exits (reporting its exit code
   * while the supervisor stays alive holding surviving descendants inside the Job Object).
   */
  onCommandExit?: (listener: (code: number | null) => void) => () => void;
  /** Optional cleanup hook for control channel resources once teardown is confirmed. */
  dispose?: () => void;
}

export type WindowsJobSpawner = (params: {
  command: string;
  spawnImpl: typeof spawn;
  signal?: AbortSignal;
  terminateTimeoutMs?: number;
}) => Promise<WindowsJobProcess> | WindowsJobProcess;

const SUPERVISOR_EXIT_DRAIN_MS = 50;
const WINDOWS_JOB_TERMINATE_TIMEOUT_MS = 7000;
const WINDOWS_JOB_AUTH_TIMEOUT_MS = 5000;
const WINDOWS_JOB_PIPE_ENV = "PEEKFEED_JOB_PIPE";
const WINDOWS_JOB_TOKEN_ENV = "PEEKFEED_JOB_TOKEN";
const WINDOWS_JOB_CMD_ENV = "PEEKFEED_TUNNEL_CMD";
const WINDOWS_JOB_CMD_PATH_ENV = "PEEKFEED_CMD_PATH";

function parseTrustedWindowsSystemRoot(raw: string | undefined): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes("\0") || /[\r\n]/.test(trimmed)) return undefined;
  if (!/^[A-Za-z]:[\\/]/.test(trimmed)) return undefined;
  const drive = trimmed.slice(0, 2);
  const rest = trimmed.slice(2);
  const segments = rest.split(/[\\/]+/).filter((seg) => seg.length > 0);
  if (segments.length === 0) return undefined;
  if (segments.some((seg) => seg === "." || seg === "..")) return undefined;
  return `${drive}\\${segments.join("\\")}`;
}

function resolveWindowsSystemExe(relPath: string, env: NodeJS.ProcessEnv = process.env): string {
  const rawRoot =
    env.SystemRoot?.trim() ||
    env.SYSTEMROOT?.trim() ||
    env.WINDIR?.trim() ||
    env.windir?.trim();
  const trustedRoot = parseTrustedWindowsSystemRoot(rawRoot);
  if (!trustedRoot) {
    throw new Error(
      `Cannot resolve trusted Windows system binary "${relPath}": SystemRoot/WINDIR must be an absolute Windows drive path without traversal segments`,
    );
  }
  return `${trustedRoot}\\${relPath}`;
}

/**
 * Windows Job Object supervisor script (PowerShell + Win32 kernel32 P/Invoke):
 * 1. Reads and immediately clears control-pipe env vars before spawning the tunnel command.
 * 2. Connects to the parent's authenticated named pipe and waits for GO (or exits on ABORT).
 * 3. Creates an anonymous Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (no breakaway).
 * 4. Launches `cmd.exe /d /s /c "<command>"` with CREATE_SUSPENDED, assigns it to the Job
 *    Object before a single instruction executes, resumes it, and closes its own stdout/stderr
 *    handles so stream EOF semantics stay intact.
 * 5. Reports `CMD_EXIT <code> <activeProcesses>` when `cmd.exe` exits, `TREE_EMPTY` when
 *    active processes drop to 0, and handles retryable `TERMINATE` -> `TerminateJobObject`
 *    -> `TERMINATED` / `TERMINATE_ERR` over the isolated control pipe.
 */
const WINDOWS_JOB_SUPERVISOR_PS_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  `$pipeName = $env:${WINDOWS_JOB_PIPE_ENV}`,
  `$token = $env:${WINDOWS_JOB_TOKEN_ENV}`,
  `$tunnelCmd = $env:${WINDOWS_JOB_CMD_ENV}`,
  `$cmdPath = $env:${WINDOWS_JOB_CMD_PATH_ENV}`,
  `foreach ($k in @('${WINDOWS_JOB_PIPE_ENV}','${WINDOWS_JOB_TOKEN_ENV}','${WINDOWS_JOB_CMD_ENV}','${WINDOWS_JOB_CMD_PATH_ENV}')) { [Environment]::SetEnvironmentVariable($k, $null) }`,
  "$cs = @'",
  "using System;",
  "using System.IO;",
  "using System.IO.Pipes;",
  "using System.Runtime.InteropServices;",
  "using System.Text;",
  "using System.Threading;",
  "public static class PeekfeedWinJobSupervisor {",
  "  const uint CREATE_SUSPENDED = 0x00000004;",
  "  const uint CREATE_NO_WINDOW = 0x08000000;",
  "  const int STARTF_USESTDHANDLES = 0x00000100;",
  "  const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;",
  "  const int JobObjectBasicAccountingInformation = 1;",
  "  const int JobObjectExtendedLimitInformation = 9;",
  "  const int STD_OUTPUT_HANDLE = -11;",
  "  const int STD_ERROR_HANDLE = -12;",
  "  const uint DUPLICATE_SAME_ACCESS = 0x00000002;",
  "  const uint GENERIC_READ = 0x80000000;",
  "  const uint FILE_SHARE_READ = 0x00000001;",
  "  const uint FILE_SHARE_WRITE = 0x00000002;",
  "  const uint OPEN_EXISTING = 3;",
  "  const uint INFINITE = 0xFFFFFFFF;",
  "  [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; [MarshalAs(UnmanagedType.Bool)] public bool bInheritHandle; }",
  "  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFO { public int cb; public string lpReserved; public string lpDesktop; public string lpTitle; public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute; public int dwFlags; public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError; }",
  "  [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public uint dwProcessId; public uint dwThreadId; }",
  "  [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_LIMIT_INFORMATION { public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass; }",
  "  [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong ReadOperationCount; public ulong WriteOperationCount; public ulong OtherOperationCount; public ulong ReadTransferCount; public ulong WriteTransferCount; public ulong OtherTransferCount; }",
  "  [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION { public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit; public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed; }",
  "  [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION { public long TotalUserTime; public long TotalKernelTime; public long ThisPeriodTotalUserTime; public long ThisPeriodTotalKernelTime; public uint TotalPageFaultCount; public uint TotalProcesses; public uint ActiveProcesses; public uint TotalTerminatedProcesses; }",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, IntPtr info, uint length);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr hJob, int infoClass, IntPtr info, uint length, out uint retLen);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool TerminateJobObject(IntPtr hJob, uint exitCode);",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CreateProcessW(string app, StringBuilder cmdLine, IntPtr procAttr, IntPtr threadAttr, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern uint ResumeThread(IntPtr hThread);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool TerminateProcess(IntPtr hProcess, uint exitCode);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr hHandle, uint ms);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr hProcess, out uint exitCode);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool CloseHandle(IntPtr hObject);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern IntPtr GetStdHandle(int nStdHandle);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool SetStdHandle(int nStdHandle, IntPtr hHandle);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern IntPtr GetCurrentProcess();",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool DuplicateHandle(IntPtr srcProc, IntPtr srcHandle, IntPtr dstProc, out IntPtr dstHandle, uint access, bool inherit, uint options);",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateFileW(string name, uint access, uint share, ref SECURITY_ATTRIBUTES sa, uint disp, uint flags, IntPtr tmpl);",
  "  static uint QueryActiveProcesses(IntPtr job) {",
  "    int size = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));",
  "    IntPtr buf = Marshal.AllocHGlobal(size);",
  "    try {",
  "      uint retLen;",
  "      if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, buf, (uint)size, out retLen)) return 1;",
  "      var info = (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(buf, typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));",
  "      return info.ActiveProcesses;",
  "    } finally { Marshal.FreeHGlobal(buf); }",
  "  }",
  "  public static int Run(string rawPipe, string token, string cmdPath, string tunnelCmd) {",
  "    string pipeShort = rawPipe.StartsWith(\"\\\\\\\\.\\\\pipe\\\\\", StringComparison.OrdinalIgnoreCase) ? rawPipe.Substring(9) : rawPipe;",
  "    var pipeLock = new object();",
  "    var jobLock = new object();",
  "    IntPtr job = IntPtr.Zero;",
  "    bool jobClosed = false;",
  "    using (var pipe = new NamedPipeClientStream(\".\", pipeShort, PipeDirection.InOut, PipeOptions.Asynchronous)) {",
  "      pipe.Connect(15000);",
  "      var utf8 = new UTF8Encoding(false);",
  "      var writer = new StreamWriter(pipe, utf8) { NewLine = \"\\n\", AutoFlush = true };",
  "      var reader = new StreamReader(pipe, utf8);",
  "      Action<string> send = (msg) => { lock (pipeLock) { try { writer.WriteLine(msg); writer.Flush(); } catch {} } };",
  "      send(\"AUTH \" + token);",
  "      string goLine = reader.ReadLine();",
  "      if (goLine != \"GO\") return 0;",
  "      job = CreateJobObjectW(IntPtr.Zero, null);",
  "      if (job == IntPtr.Zero) { send(\"SPAWN_ERR CreateJobObjectW(\" + Marshal.GetLastWin32Error() + \")\"); return 1; }",
  "      int extSize = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));",
  "      IntPtr extPtr = Marshal.AllocHGlobal(extSize);",
  "      try {",
  "        var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();",
  "        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;",
  "        Marshal.StructureToPtr(ext, extPtr, false);",
  "        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, extPtr, (uint)extSize)) {",
  "          int err = Marshal.GetLastWin32Error();",
  "          CloseHandle(job);",
  "          send(\"SPAWN_ERR SetInformationJobObject(\" + err + \")\");",
  "          return 1;",
  "        }",
  "      } finally { Marshal.FreeHGlobal(extPtr); }",
  "      var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };",
  "      IntPtr nulIn = CreateFileW(\"NUL\", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, ref sa, OPEN_EXISTING, 0, IntPtr.Zero);",
  "      IntPtr curProc = GetCurrentProcess();",
  "      IntPtr origOut = GetStdHandle(STD_OUTPUT_HANDLE);",
  "      IntPtr origErr = GetStdHandle(STD_ERROR_HANDLE);",
  "      IntPtr dupOut = IntPtr.Zero;",
  "      IntPtr dupErr = IntPtr.Zero;",
  "      if (origOut != IntPtr.Zero && origOut != new IntPtr(-1)) DuplicateHandle(curProc, origOut, curProc, out dupOut, 0, true, DUPLICATE_SAME_ACCESS);",
  "      if (origErr != IntPtr.Zero && origErr != new IntPtr(-1)) DuplicateHandle(curProc, origErr, curProc, out dupErr, 0, true, DUPLICATE_SAME_ACCESS);",
  "      var si = new STARTUPINFO { cb = Marshal.SizeOf(typeof(STARTUPINFO)), dwFlags = STARTF_USESTDHANDLES, hStdInput = nulIn, hStdOutput = dupOut, hStdError = dupErr };",
  "      PROCESS_INFORMATION pi;",
  "      var cmdLine = new StringBuilder(\"\\\"\" + cmdPath + \"\\\" /d /s /c \\\"\" + tunnelCmd + \"\\\"\");",
  "      bool created = CreateProcessW(cmdPath, cmdLine, IntPtr.Zero, IntPtr.Zero, true, CREATE_SUSPENDED | CREATE_NO_WINDOW, IntPtr.Zero, null, ref si, out pi);",
  "      if (nulIn != IntPtr.Zero && nulIn != new IntPtr(-1)) CloseHandle(nulIn);",
  "      if (dupOut != IntPtr.Zero) CloseHandle(dupOut);",
  "      if (dupErr != IntPtr.Zero) CloseHandle(dupErr);",
  "      if (!created) {",
  "        int err = Marshal.GetLastWin32Error();",
  "        CloseHandle(job);",
  "        send(\"SPAWN_ERR CreateProcessW(\" + err + \")\");",
  "        return 1;",
  "      }",
  "      if (!AssignProcessToJobObject(job, pi.hProcess)) {",
  "        int err = Marshal.GetLastWin32Error();",
  "        TerminateProcess(pi.hProcess, 1);",
  "        CloseHandle(pi.hThread);",
  "        CloseHandle(pi.hProcess);",
  "        CloseHandle(job);",
  "        send(\"SPAWN_ERR AssignProcessToJobObject(\" + err + \")\");",
  "        return 1;",
  "      }",
  "      ResumeThread(pi.hThread);",
  "      CloseHandle(pi.hThread);",
  "      if (origOut != IntPtr.Zero && origOut != new IntPtr(-1)) { SetStdHandle(STD_OUTPUT_HANDLE, IntPtr.Zero); CloseHandle(origOut); }",
  "      if (origErr != IntPtr.Zero && origErr != new IntPtr(-1)) { SetStdHandle(STD_ERROR_HANDLE, IntPtr.Zero); CloseHandle(origErr); }",
  "      send(\"READY \" + pi.dwProcessId);",
  "      var ctrlThread = new Thread(() => {",
  "        try {",
  "          string line;",
  "          while ((line = reader.ReadLine()) != null) {",
  "            if (line == \"TERMINATE\") {",
  "              bool ok = false;",
  "              int termErr = 0;",
  "              lock (jobLock) {",
  "                if (jobClosed) { ok = true; }",
  "                else {",
  "                  ok = TerminateJobObject(job, 1);",
  "                  if (!ok) termErr = Marshal.GetLastWin32Error();",
  "                }",
  "              }",
  "              if (!ok) {",
  "                uint activeNow = 1;",
  "                lock (jobLock) { if (!jobClosed) activeNow = QueryActiveProcesses(job); else activeNow = 0; }",
  "                if (activeNow > 0) { send(\"TERMINATE_ERR TerminateJobObject(\" + termErr + \")\"); continue; }",
  "              }",
  "              int waited = 0;",
  "              uint remaining = 1;",
  "              while (waited < 5000) {",
  "                lock (jobLock) { remaining = jobClosed ? 0u : QueryActiveProcesses(job); }",
  "                if (remaining == 0) break;",
  "                Thread.Sleep(15);",
  "                waited += 15;",
  "              }",
  "              if (remaining > 0) { send(\"TERMINATE_ERR active_processes_remaining(\" + remaining + \")\"); continue; }",
  "              lock (jobLock) { if (!jobClosed) { CloseHandle(job); jobClosed = true; } }",
  "              send(\"TERMINATED\");",
  "              Thread.Sleep(50);",
  "              Environment.Exit(0);",
  "            }",
  "          }",
  "        } catch {}",
  "        lock (jobLock) { if (!jobClosed) { TerminateJobObject(job, 1); CloseHandle(job); jobClosed = true; } }",
  "        Environment.Exit(0);",
  "      });",
  "      ctrlThread.IsBackground = true;",
  "      ctrlThread.Start();",
  "      WaitForSingleObject(pi.hProcess, INFINITE);",
  "      uint cmdExit = 1;",
  "      GetExitCodeProcess(pi.hProcess, out cmdExit);",
  "      CloseHandle(pi.hProcess);",
  "      uint active = 1;",
  "      lock (jobLock) { active = jobClosed ? 0u : QueryActiveProcesses(job); }",
  "      if (active == 0) {",
  "        lock (jobLock) { if (!jobClosed) { CloseHandle(job); jobClosed = true; } }",
  "        send(\"CMD_EXIT \" + cmdExit + \" 0\");",
  "        try { pipe.WaitForPipeDrain(); } catch {}",
  "        Thread.Sleep(50);",
  "        Environment.Exit((int)cmdExit);",
  "      }",
  "      send(\"CMD_EXIT \" + cmdExit + \" \" + active);",
  "      while (true) {",
  "        Thread.Sleep(25);",
  "        uint curActive = 1;",
  "        lock (jobLock) { curActive = jobClosed ? 0u : QueryActiveProcesses(job); }",
  "        if (curActive == 0) {",
  "          lock (jobLock) { if (!jobClosed) { CloseHandle(job); jobClosed = true; } }",
  "          send(\"TREE_EMPTY\");",
  "          try { pipe.WaitForPipeDrain(); } catch {}",
  "          Thread.Sleep(50);",
  "          Environment.Exit((int)cmdExit);",
  "        }",
  "      }",
  "    }",
  "  }",
  "}",
  "'@",
  "Add-Type -TypeDefinition $cs -Language CSharp",
  "[Environment]::Exit([PeekfeedWinJobSupervisor]::Run($pipeName, $token, $cmdPath, $tunnelCmd))",
].join("\n");

export interface WindowsJobSupervisorOptions {
  command: string;
  spawnImpl?: typeof spawn;
  signal?: AbortSignal;
  terminateTimeoutMs?: number;
  /** Test seam: override per-connection authentication handshake timeout (ms). */
  authTimeoutMs?: number;
  /** Test seam: override control socket/pipe path (e.g., a Unix socket path on Linux CI). */
  pipePath?: string;
  /** Test seam: override powershell.exe path when using an injected spawnImpl. */
  powershellPath?: string;
  /** Test seam: override cmd.exe path when using an injected spawnImpl. */
  cmdPath?: string;
}

function timingSafeTokenMatch(expected: string, candidate: string): boolean {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(candidate, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/**
 * Spawns a Windows tunnel shell command inside a kernel Windows Job Object
 * (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) managed by an isolated supervisor helper
 * over a per-spawn token-authenticated named pipe.
 */
export async function spawnWindowsJobSupervisedCommand(
  options: WindowsJobSupervisorOptions,
): Promise<WindowsJobProcess> {
  if (options.signal?.aborted) {
    throw createAbortError(options.signal.reason);
  }
  const pipeId = randomBytes(16).toString("hex");
  const pipePath = options.pipePath ?? `\\\\.\\pipe\\peekfeed-job-${pipeId}`;
  const token = randomBytes(16).toString("hex");
  const psPath =
    options.powershellPath ??
    resolveWindowsSystemExe("System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  const cmdPath = options.cmdPath ?? resolveWindowsSystemExe("System32\\cmd.exe");
  const spawnFn = options.spawnImpl ?? spawn;

  let controlSocket: Socket | undefined;
  let serverClosed = false;
  let goSent = false;
  let treeGone = false;
  let terminateRequested = false;
  let inFlightTerminate: Promise<void> | undefined;
  let pendingTerminateResolve: (() => void) | undefined;
  let pendingTerminateReject: ((err: Error) => void) | undefined;
  let pendingTerminateTimer: ReturnType<typeof setTimeout> | undefined;
  let recordedCommandExit: { code: number | null } | undefined;
  const commandExitListeners = new Set<(code: number | null) => void>();
  const pendingSockets = new Set<Socket>();
  const pendingAuthTimers = new Map<Socket, ReturnType<typeof setTimeout>>();
  const authTimeoutMs = Math.max(1, options.authTimeoutMs ?? WINDOWS_JOB_AUTH_TIMEOUT_MS);

  const server: Server = createServer();

  const clearPendingAuthTimer = (socket: Socket) => {
    const timer = pendingAuthTimers.get(socket);
    if (timer !== undefined) {
      clearTimeout(timer);
      pendingAuthTimers.delete(socket);
    }
  };

  const destroyPendingSockets = (except?: Socket) => {
    for (const sock of Array.from(pendingSockets)) {
      if (sock === except) continue;
      pendingSockets.delete(sock);
      clearPendingAuthTimer(sock);
      if (!sock.destroyed) {
        try {
          sock.destroy();
        } catch {
          // ignore
        }
      }
    }
  };

  const closeServer = () => {
    destroyPendingSockets();
    if (serverClosed) return;
    serverClosed = true;
    try {
      server.close();
    } catch {
      // ignore
    }
  };

  const closeControl = () => {
    closeServer();
    if (controlSocket && !controlSocket.destroyed) {
      try {
        controlSocket.end();
        controlSocket.destroy();
      } catch {
        // ignore
      }
    }
  };

  const clearPendingTerminateTimer = () => {
    if (pendingTerminateTimer !== undefined) {
      clearTimeout(pendingTerminateTimer);
      pendingTerminateTimer = undefined;
    }
  };

  const markTreeGone = () => {
    if (treeGone) return;
    treeGone = true;
    clearPendingTerminateTimer();
    const resolveFn = pendingTerminateResolve;
    pendingTerminateResolve = undefined;
    pendingTerminateReject = undefined;
    resolveFn?.();
    closeControl();
  };

  const rejectPendingTerminate = (err: Error) => {
    clearPendingTerminateTimer();
    const rejectFn = pendingTerminateReject;
    pendingTerminateResolve = undefined;
    pendingTerminateReject = undefined;
    inFlightTerminate = undefined;
    rejectFn?.(err);
  };

  const emitCommandExit = (code: number | null) => {
    if (recordedCommandExit !== undefined) return;
    recordedCommandExit = { code };
    for (const listener of commandExitListeners) {
      listener(code);
    }
  };

  const handleControlLine = (rawLine: string) => {
    const line = rawLine.replace(/\r$/, "").trim();
    if (!line) return;
    if (line === "READY" || line.startsWith("READY ")) {
      return;
    }
    if (line.startsWith("SPAWN_ERR")) {
      markTreeGone();
      emitCommandExit(1);
      return;
    }
    if (line.startsWith("CMD_EXIT ")) {
      const parts = line.slice("CMD_EXIT ".length).trim().split(/\s+/);
      const parsedCode = parts[0] !== undefined ? Number.parseInt(parts[0], 10) : Number.NaN;
      const parsedActive = parts[1] !== undefined ? Number.parseInt(parts[1], 10) : Number.NaN;
      const exitCode = Number.isFinite(parsedCode) ? parsedCode : null;
      if (parsedActive === 0) {
        markTreeGone();
      }
      emitCommandExit(exitCode);
      return;
    }
    if (line === "TREE_EMPTY" || line === "TERMINATED") {
      markTreeGone();
      return;
    }
    if (line.startsWith("TERMINATE_ERR")) {
      const detail = line.slice("TERMINATE_ERR".length).trim() || "unknown error";
      rejectPendingTerminate(new Error(`Failed to terminate Windows tunnel job object: ${detail}`));
    }
  };

  server.on("connection", (socket) => {
    if (serverClosed || controlSocket || terminateRequested || treeGone) {
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      return;
    }

    let authed = false;
    let buf = "";

    pendingSockets.add(socket);
    const authTimer = setTimeout(() => {
      pendingAuthTimers.delete(socket);
      pendingSockets.delete(socket);
      if (!authed && !socket.destroyed) {
        try {
          socket.destroy();
        } catch {
          // ignore
        }
      }
    }, authTimeoutMs);
    authTimer.unref?.();
    pendingAuthTimers.set(socket, authTimer);

    const dropPendingSocket = () => {
      pendingSockets.delete(socket);
      clearPendingAuthTimer(socket);
    };

    const drainLines = (flushTrailing: boolean) => {
      while (true) {
        const nl = buf.indexOf("\n");
        if (nl === -1) break;
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (!authed) {
          const clean = line.replace(/\r$/, "");
          const expected = `AUTH ${token}`;
          if (controlSocket || !timingSafeTokenMatch(expected, clean)) {
            dropPendingSocket();
            socket.destroy();
            return;
          }
          authed = true;
          dropPendingSocket();
          controlSocket = socket;
          closeServer();
          if (terminateRequested) {
            try {
              socket.write("ABORT\n");
            } catch {
              // ignore
            }
            markTreeGone();
            return;
          }
          goSent = true;
          try {
            socket.write("GO\n");
          } catch {
            // handled on socket error/close
          }
        } else {
          handleControlLine(line);
        }
      }
      if (flushTrailing && authed && buf.length > 0) {
        const trailing = buf;
        buf = "";
        handleControlLine(trailing);
      }
    };

    socket.on("data", (chunk: Buffer | string) => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      buf += text;
      if (!authed && buf.length > 512 && !buf.includes("\n")) {
        dropPendingSocket();
        socket.destroy();
        return;
      }
      drainLines(false);
    });

    const onSocketClosed = () => {
      dropPendingSocket();
      drainLines(true);
      if (!authed) return;
      if (!treeGone) {
        if (!goSent) {
          markTreeGone();
        } else if (pendingTerminateReject) {
          rejectPendingTerminate(
            new Error(
              "Failed to confirm Windows tunnel process tree termination: job supervisor control channel closed before confirmation",
            ),
          );
        }
      }
    };

    socket.on("error", () => {
      // Handled in close/end
    });
    socket.once("end", onSocketClosed);
    socket.once("close", onSocketClosed);
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    const onListenError = (err: Error) => {
      closeServer();
      rejectListen(err);
    };
    server.once("error", onListenError);
    server.listen(pipePath, () => {
      server.off("error", onListenError);
      resolveListen();
    });
  });

  if (options.signal?.aborted) {
    closeServer();
    throw createAbortError(options.signal.reason);
  }

  let child: ChildProcess;
  try {
    child = spawnFn(
      psPath,
      [
        "-NoProfile",
        "-NonInteractive",
        "-NoLogo",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        WINDOWS_JOB_SUPERVISOR_PS_SCRIPT,
      ],
      {
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
        env: {
          ...process.env,
          [WINDOWS_JOB_PIPE_ENV]: pipePath,
          [WINDOWS_JOB_TOKEN_ENV]: token,
          [WINDOWS_JOB_CMD_ENV]: options.command,
          [WINDOWS_JOB_CMD_PATH_ENV]: cmdPath,
        },
      },
    );
  } catch (err) {
    closeServer();
    throw err;
  }

  child.once("error", () => {
    if (!goSent) {
      markTreeGone();
    } else {
      closeServer();
    }
  });

  child.once("exit", () => {
    closeServer();
    if (!goSent) {
      markTreeGone();
    } else if (!treeGone && (!controlSocket || controlSocket.destroyed) && pendingTerminateReject) {
      rejectPendingTerminate(
        new Error(
          "Failed to confirm Windows tunnel process tree termination: job supervisor exited before confirming teardown",
        ),
      );
    }
  });

  const job: WindowsJobHandle = {
    isTreeGone: () => treeGone,
    terminateTree: () => {
      if (treeGone) {
        closeControl();
        return Promise.resolve();
      }
      if (inFlightTerminate) {
        return inFlightTerminate;
      }
      terminateRequested = true;
      const timeoutMs = options.terminateTimeoutMs ?? WINDOWS_JOB_TERMINATE_TIMEOUT_MS;
      let supExitCleanup: (() => void) | undefined;
      let settled = false;
      let attempt: Promise<void> | undefined;
      const clearInFlight = () => {
        if (attempt && inFlightTerminate === attempt) {
          inFlightTerminate = undefined;
        }
      };
      attempt = new Promise<void>((resolveTerm, rejectTerm) => {
        const finishResolve = () => {
          settled = true;
          clearPendingTerminateTimer();
          supExitCleanup?.();
          supExitCleanup = undefined;
          pendingTerminateResolve = undefined;
          pendingTerminateReject = undefined;
          clearInFlight();
          resolveTerm();
        };
        const finishReject = (err: Error) => {
          settled = true;
          clearPendingTerminateTimer();
          supExitCleanup?.();
          supExitCleanup = undefined;
          pendingTerminateResolve = undefined;
          pendingTerminateReject = undefined;
          clearInFlight();
          rejectTerm(err);
        };

        pendingTerminateResolve = finishResolve;
        pendingTerminateReject = finishReject;

        // Supervisor never connected / never received GO -> cmd.exe was never spawned.
        if (!controlSocket && !goSent) {
          closeServer();
          if (child.exitCode !== null || !!child.signalCode) {
            markTreeGone();
            return;
          }
          try {
            child.kill();
          } catch {
            // ignore
          }
          const onSupExit = () => {
            markTreeGone();
          };
          child.once("exit", onSupExit);
          supExitCleanup = () => child.off("exit", onSupExit);
          pendingTerminateTimer = setTimeout(() => {
            if (child.exitCode !== null || !!child.signalCode) {
              markTreeGone();
            } else {
              finishReject(
                new Error("Timed out terminating Windows job supervisor before command startup"),
              );
            }
          }, timeoutMs);
          return;
        }

        if (!controlSocket || controlSocket.destroyed || !controlSocket.writable) {
          finishReject(
            new Error(
              "Failed to confirm Windows tunnel process tree termination: job supervisor control channel is closed",
            ),
          );
          return;
        }

        pendingTerminateTimer = setTimeout(() => {
          finishReject(
            new Error(
              `Timed out after ${timeoutMs}ms waiting for Windows job object termination confirmation`,
            ),
          );
        }, timeoutMs);

        try {
          controlSocket.write("TERMINATE\n", (writeErr) => {
            if (writeErr && !treeGone) {
              finishReject(
                new Error(`Failed to send TERMINATE to Windows job supervisor: ${writeErr.message}`),
              );
            }
          });
        } catch (writeErr) {
          if (!treeGone) {
            finishReject(
              new Error(
                `Failed to send TERMINATE to Windows job supervisor: ${writeErr instanceof Error ? writeErr.message : String(writeErr)}`,
              ),
            );
          }
        }
      });
      if (!settled) {
        inFlightTerminate = attempt;
        attempt.then(clearInFlight, clearInFlight);
      }
      return attempt;
    },
  };

  return {
    child,
    job,
    onCommandExit: (listener) => {
      if (recordedCommandExit !== undefined) {
        listener(recordedCommandExit.code);
        return () => {};
      }
      commandExitListeners.add(listener);
      return () => {
        commandExitListeners.delete(listener);
      };
    },
    dispose: closeControl,
  };
}
