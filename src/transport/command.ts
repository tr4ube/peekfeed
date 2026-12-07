import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type Server, type Socket } from "node:net";
import { StringDecoder } from "node:string_decoder";
import { normalizeBaseUrl } from "../core/url.ts";
import { TunnelDiagnosticLog, type TunnelLiteralSecretMasker } from "./diagnostics.ts";
import type {
  StreamTransportAdapter,
  TransportHandle,
  TransportTeardownError,
} from "./types.ts";

const GENERIC_HTTPS_URL_RE =
  /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d{1,5})?(?:\/[^\s"`<>\{\}|?#\x00-\x1f\x7f]*)?(?:\?[^\s"`<>\{\}|#\x00-\x1f\x7f]*)?(?:#[^\s"`<>\{\}|\x00-\x1f\x7f]*)?/i;
const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]*$/;
const MAX_URL_CANDIDATE_CHARS = 4096;
const MAX_STREAM_CARRY_CHARS = MAX_URL_CANDIDATE_CHARS + 256;
const TRAILING_ALWAYS_TRIM = new Set(['"', "`", "<", ">", "|", ",", ";", ".", "!", "?", ":"]);
const QUOTE_DELIMITERS = new Set(['"', "'", "`"]);
/**
 * Characters that cleanly delimit the end of a URL match in CLI output:
 * hard token boundaries (whitespace/newline, double-quote/backtick, angle/curly brackets, pipe,
 * ANSI ESC or control chars), or trailing sentence/closing-bracket punctuation
 * (`.`, `!`, `?`, `:`, `,`, `;`, `)`, `]`) followed by one of those hard boundaries.
 *
 * Single quotes (`'`) are legal RFC 3986 sub-delimiters in URL paths/queries/fragments and
 * are treated as a closing delimiter only when matched against an opening `'`.
 */
const URL_DELIMITER_RE =
  /^(?:[\s"`<>\{\}|\x00-\x1f\x7f]|[.!?:,;)\]]+(?=[\s"`<>\{\}|\x00-\x1f\x7f]))/;
const TRAILING_SOFT_PUNCT_RE = /^[.!?:,;)\]]+$/;

function isUrlDelimited(trailing: string, leadingQuote: string | undefined): boolean {
  if (leadingQuote !== undefined && trailing.startsWith(leadingQuote)) {
    return true;
  }
  return URL_DELIMITER_RE.test(trailing);
}

/**
 * Strips trailing sentence/framing punctuation that may be consumed by URL patterns
 * (e.g. a trailing period in "Visit https://example.test/live." or unmatched closing
 * brackets/quotes from a custom urlPattern) without removing balanced brackets or
 * interior dots like "/live.html". Runs in linear O(n) time.
 */
export function trimTrailingUrlPunctuation(raw: string): string {
  let parenBalance = 0;
  let squareBalance = 0;
  let curlyBalance = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    if (ch === 40 /* ( */) parenBalance += 1;
    else if (ch === 41 /* ) */) parenBalance -= 1;
    else if (ch === 91 /* [ */) squareBalance += 1;
    else if (ch === 93 /* ] */) squareBalance -= 1;
    else if (ch === 123 /* { */) curlyBalance += 1;
    else if (ch === 125 /* } */) curlyBalance -= 1;
  }

  let end = raw.length;
  while (end > 0) {
    const ch = raw[end - 1]!;
    if (TRAILING_ALWAYS_TRIM.has(ch)) {
      end -= 1;
    } else if (ch === ")" && parenBalance < 0) {
      parenBalance += 1;
      end -= 1;
    } else if (ch === "]" && squareBalance < 0) {
      squareBalance += 1;
      end -= 1;
    } else if (ch === "}" && curlyBalance < 0) {
      curlyBalance += 1;
      end -= 1;
    } else {
      break;
    }
  }
  return end === raw.length ? raw : raw.slice(0, end);
}

function isValidCandidateUrl(candidate: string): boolean {
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return false;
    }
    if (!parsed.hostname) {
      return false;
    }
    if (parsed.port !== "") {
      const portNum = Number(parsed.port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

function assertValidLocalPort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid localPort ${String(port)}: must be an integer between 1 and 65535.`);
  }
}

function assertAllowedLocalPort(
  localPort: number,
  constructorExpectedPort: number | undefined,
  callExpectedPort: number | undefined,
): void {
  assertValidLocalPort(localPort);
  if (constructorExpectedPort !== undefined && localPort !== constructorExpectedPort) {
    throw new Error(
      `Refusing to tunnel port ${localPort}: only the guest-only listener port ${constructorExpectedPort} may be exposed.`,
    );
  }
  if (callExpectedPort !== undefined && localPort !== callExpectedPort) {
    throw new Error(
      `Refusing to tunnel port ${localPort}: only the guest-only listener port ${callExpectedPort} may be exposed.`,
    );
  }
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

export interface CommandTunnelOptions {
  /**
   * Shell command template containing `{port}`, e.g.:
   * `ngrok http {port}` or `ssh -R 80:127.0.0.1:{port} nokey@localhost.run`
   */
  commandTemplate: string;
  /** Optional custom regex to extract the public HTTPS URL from stdout/stderr. */
  urlPattern?: RegExp;
  /** Timeout in ms waiting for public URL. Defaults to 20000ms. */
  startupTimeoutMs?: number;
  spawnImpl?: typeof spawn;
  /**
   * When set, `start()` refuses any `localPort` other than this one. Pin it to the guest-only
   * (L2) listener port so the never-tunneled host-control listener (L1) can't be exposed.
   */
  expectedLocalPort?: number;
  /** Optional teardown overrides for deterministic unit tests. */
  terminateOptions?: TerminateOptions;
  /** Optional workspace root used for local path redaction in tunnel diagnostic logs. */
  workspaceRoot?: string;
  /** Optional literal-secret masker (e.g. workspace `.env` values) applied to tunnel diagnostics. */
  literalSecretMasker?: TunnelLiteralSecretMasker;
  /**
   * Optional Windows Job Object spawner override for deterministic cross-platform tests.
   * On Windows (`isWindows && !spawnImpl`), `CommandTunnelAdapter` uses the built-in
   * Job Object supervisor (`spawnWindowsJobSupervisedCommand`) automatically.
   */
  windowsJobSpawner?: WindowsJobSpawner;
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;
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

/**
 * POSIX group-leader supervisor script: runs the user's tunnel shell command in our owned
 * detached process group, closes its own stdout/stderr/fd 4 so stream EOF and descendant-pipe
 * semantics stay intact, traps SIGTERM so it keeps PGID ownership pinned through the graceful
 * SIGTERM window and through the final atomic SIGKILL, reports the command's exit status over
 * fd 3, and stays alive reading stdin until teardown terminates the group.
 */
const POSIX_GROUP_SUPERVISOR_SCRIPT = [
  "trap 'pf_term=1' TERM",
  '/bin/sh -c "$1" </dev/null 3>&- &',
  "pf_cmd=$!",
  "exec >/dev/null 2>&1 4>&-",
  "pf_rc=0",
  "while :; do",
  '  wait "$pf_cmd"',
  "  pf_rc=$?",
  '  kill -0 "$pf_cmd" 2>/dev/null || break',
  "done",
  'printf "%s\\n" "$pf_rc" >&3',
  "exec 3>&-",
  "pf_term=0",
  "while :; do",
  "  if ! IFS= read -r _pf_hold; then",
  '    [ "${pf_term:-0}" = "1" ] && { pf_term=0; continue; }',
  "    break",
  "  fi",
  "done",
  'exit "$pf_rc"',
].join("\n");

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

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function isErrnoWithCode(err: unknown, code: string): boolean {
  return typeof err === "object" && err !== null && (err as { code?: unknown }).code === code;
}

/**
 * Signal the whole POSIX process group led by `pid`.
 * Returns `false` ONLY when the kernel reports `ESRCH` (group absent);
 * rethrows `EPERM` and any other error so teardown never treats unkillable processes as gone.
 */
function signalGroup(
  pid: number,
  signal: NodeJS.Signals | 0,
  killFn: (pid: number, signal: NodeJS.Signals | 0) => void = process.kill,
): boolean {
  try {
    killFn(-pid, signal);
    return true;
  } catch (err) {
    if (isErrnoWithCode(err, "ESRCH")) {
      return false;
    }
    throw err;
  }
}

/**
 * Non-destructive existence probe (`kill(-pid, 0)`) used when leader ownership is lost.
 * Returns `true` ONLY when the kernel reports `ESRCH` (no process group with PGID `pid` exists).
 * Returns `false` when the group still exists or when `EPERM`/other errors leave ownership uncertain.
 */
function isGroupProbeGone(
  pid: number,
  killFn: (pid: number, signal: NodeJS.Signals | 0) => void = process.kill,
): boolean {
  try {
    return !signalGroup(pid, 0, killFn);
  } catch {
    return false;
  }
}

async function waitForGroupGone(
  pid: number,
  timeoutMs: number,
  killFn: (pid: number, signal: NodeJS.Signals | 0) => void = process.kill,
  shouldStop?: () => boolean,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    if (shouldStop?.()) return false;
    if (!signalGroup(pid, 0, killFn)) return true;
    if (Date.now() >= deadline) return false;
    await sleep(POLL_MS);
  }
}

function waitForExit(child: ChildProcess, timeoutMs: number): Promise<void> {
  return new Promise((resolveDone) => {
    if (child.exitCode !== null || child.signalCode) {
      resolveDone();
      return;
    }
    const timer = setTimeout(resolveDone, timeoutMs);
    child.once("exit", () => {
      clearTimeout(timer);
      resolveDone();
    });
  });
}

export interface TaskkillResult {
  code: number | null;
  error?: Error;
}

/** Run `taskkill /PID <pid> /T /F`. Never throws; reports exit code or spawn error. */
export function runTaskkill(pid: number, spawnImpl: typeof spawn = spawn): Promise<TaskkillResult> {
  return new Promise((resolveDone) => {
    try {
      const killer = spawnImpl("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.once("error", (error) => resolveDone({ code: null, error }));
      killer.once("exit", (code) => resolveDone({ code }));
    } catch (error) {
      resolveDone({ code: null, error: error instanceof Error ? error : new Error(String(error)) });
    }
  });
}

function destroyStdio(child: ChildProcess): void {
  const streams = Array.isArray(child.stdio)
    ? child.stdio
    : [child.stdin, child.stdout, child.stderr];
  for (const stream of streams) {
    if (!stream || typeof (stream as { destroy?: unknown }).destroy !== "function") continue;
    try {
      (stream as { destroy: () => void }).destroy();
    } catch {
      // ignore
    }
  }
}

export interface TerminateOptions {
  isWindows?: boolean;
  taskkill?: (pid: number) => Promise<TaskkillResult>;
  processKill?: (pid: number, signal: NodeJS.Signals | 0) => void;
  termGraceMs?: number;
  killWaitMs?: number;
  /** Internal supervisor coordination hook used when POSIX group-leader supervisor holds PGID. */
  supervisorHold?: {
    waitForGraceExit: (timeoutMs: number) => Promise<void>;
  };
  /** Windows Job Object process-tree handle tracking the spawned tunnel tree from birth. */
  windowsJob?: WindowsJobHandle;
}

/** Tears down the tunnel process tree. Rejects if teardown could not be confirmed. */
export async function terminate(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts: TerminateOptions = {},
): Promise<void> {
  const isWindows = opts.isWindows ?? IS_WINDOWS;
  const taskkill = opts.taskkill ?? ((p: number) => runTaskkill(p));
  const processKill = opts.processKill ?? process.kill;
  const termGraceMs = opts.termGraceMs ?? TERM_GRACE_MS;
  const killWaitMs = opts.killWaitMs ?? KILL_WAIT_MS;
  const pid = child.pid;
  const isLeaderGone = () => child.exitCode !== null || !!child.signalCode;
  const leaderGoneAtStart = isLeaderGone();
  let teardownConfirmed = false;

  try {
    if (isWindows) {
      if (opts.windowsJob) {
        // Tracked via a Windows Job Object from spawn: if the job is already confirmed empty
        // (e.g., command exited with zero surviving descendants), teardown is complete; otherwise
        // terminate the entire Job Object cleanly even if the shell leader already exited.
        if (opts.windowsJob.isTreeGone() || groupKnownGone()) {
          teardownConfirmed = true;
        } else {
          await opts.windowsJob.terminateTree();
          teardownConfirmed = true;
        }
      } else if (groupKnownGone()) {
        teardownConfirmed = true;
      } else if (pid === undefined) {
        if (!leaderGoneAtStart) {
          try {
            child.kill();
          } catch {
            // ignore
          }
          await waitForExit(child, termGraceMs);
          if (child.exitCode === null && !child.signalCode) {
            throw new Error("Failed to terminate tunnel process: leader did not exit");
          }
        }
        teardownConfirmed = true;
      } else if (leaderGoneAtStart) {
        // Once the shell child has exited on Windows, its numeric PID can be reassigned to an
        // unrelated process, so calling taskkill /T /F against that PID is unsafe. Fail closed
        // without invoking taskkill because descendant termination cannot be confirmed.
        throw new Error(
          "Failed to confirm tunnel process tree termination: shell leader already exited on Windows, refusing to signal potentially reassigned PID via taskkill",
        );
      } else {
        // Leader is still alive and owns `pid`: attempt the tree kill.
        // Only taskkill exit code 0 confirms the entire process tree was terminated;
        // code 128 ("not found") only proves the shell PID is gone, not any spawned descendants.
        const res = await taskkill(pid);
        if (res.code !== 0) {
          const detail = res.error ? `error: ${res.error.message}` : `exit code ${res.code}`;
          // Re-read leader state: it may have exited while taskkill was running.
          if (!isLeaderGone()) {
            // Do NOT fall back to leader-only child.kill(): killing only the shell child
            // orphans surviving tunnel descendants and releases `pid` so subsequent retries
            // would refuse to re-invoke taskkill against a potentially reassigned PID.
            // Keep the shell leader alive and fail closed so callers can safely retry taskkill.
            throw new Error(
              `Failed to confirm tunnel process tree termination (taskkill ${detail}); leaving shell leader alive so cleanup can be retried safely`,
            );
          }
          throw new Error(
            `Failed to confirm tunnel process tree termination (taskkill ${detail})`,
          );
        }
        teardownConfirmed = true;
      }
    } else if (pid !== undefined) {
      // Spawned detached: pid is the owned pgid ONLY while the group leader has not exited.
      // If the group was already verified gone at leader exit, teardown is complete with no signal.
      // Otherwise, if the leader already exited (before or during teardown) without confirming
      // group absence, perform only a non-destructive signal-0 existence probe: treat ESRCH as
      // confirmed teardown, and fail closed WITHOUT sending SIGTERM/SIGKILL to `-pid` if the
      // group still exists or ownership is uncertain (e.g. EPERM / potentially reassigned PGID).
      if (groupKnownGone()) {
        // Group already observed absent at leader exit; nothing to signal.
        teardownConfirmed = true;
      } else if (leaderGoneAtStart) {
        if (isGroupProbeGone(pid, processKill)) {
          teardownConfirmed = true;
        } else {
          throw new Error(
            "Failed to confirm tunnel process group termination: group leader already exited on POSIX, refusing to signal potentially reassigned PGID",
          );
        }
      } else if (opts.supervisorHold) {
        // Supervised POSIX process group: supervisor traps SIGTERM so it keeps PGID pinned
        // throughout the graceful SIGTERM window and through the final atomic SIGKILL.
        signalGroup(pid, "SIGTERM", processKill);
        await opts.supervisorHold.waitForGraceExit(termGraceMs);
        if (groupKnownGone()) {
          teardownConfirmed = true;
        } else if (isLeaderGone()) {
          if (isGroupProbeGone(pid, processKill)) {
            teardownConfirmed = true;
          } else {
            throw new Error(
              "Failed to confirm tunnel process group termination: group leader exited during teardown on POSIX, refusing to send SIGKILL to potentially reassigned PGID",
            );
          }
        } else {
          signalGroup(pid, "SIGKILL", processKill);
          const goneAfterKill = await waitForGroupGone(
            pid,
            killWaitMs,
            processKill,
            () => groupKnownGone(),
          );
          if (!goneAfterKill && !groupKnownGone()) {
            throw new Error("Failed to terminate tunnel process group");
          }
          teardownConfirmed = true;
        }
      } else {
        signalGroup(pid, "SIGTERM", processKill);
        const goneAfterTerm = await waitForGroupGone(
          pid,
          termGraceMs,
          processKill,
          () => groupKnownGone() || isLeaderGone(),
        );
        if (goneAfterTerm || groupKnownGone()) {
          teardownConfirmed = true;
        } else if (isLeaderGone()) {
          if (isGroupProbeGone(pid, processKill)) {
            teardownConfirmed = true;
          } else {
            throw new Error(
              "Failed to confirm tunnel process group termination: group leader exited during teardown on POSIX, refusing to send SIGKILL to potentially reassigned PGID",
            );
          }
        } else {
          signalGroup(pid, "SIGKILL", processKill);
          const goneAfterKill = await waitForGroupGone(
            pid,
            killWaitMs,
            processKill,
            () => groupKnownGone(),
          );
          if (!goneAfterKill && !groupKnownGone()) {
            throw new Error("Failed to terminate tunnel process group");
          }
          teardownConfirmed = true;
        }
      }
    } else if (!leaderGoneAtStart) {
      // No pid (e.g. injected spawn stub): fall back to signalling the child directly.
      const exited = waitForExit(child, termGraceMs);
      let termFailed: unknown;
      let termSignaled: boolean | undefined;
      try {
        termSignaled = child.kill("SIGTERM");
      } catch (err) {
        termFailed = err;
      }
      if (child.exitCode === null && !child.signalCode) {
        if (termFailed !== undefined || termSignaled === false) {
          const detail =
            termFailed instanceof Error
              ? termFailed.message
              : termFailed !== undefined
                ? String(termFailed)
                : "kill returned false";
          throw new Error(`Failed to send SIGTERM to tunnel process: ${detail}`);
        }
        await exited;
      }
      if (child.exitCode === null && !child.signalCode) {
        const killExited = waitForExit(child, killWaitMs);
        let killFailed: unknown;
        let killSignaled: boolean | undefined;
        try {
          killSignaled = child.kill("SIGKILL");
        } catch (err) {
          killFailed = err;
        }
        if (child.exitCode === null && !child.signalCode) {
          if (killFailed !== undefined || killSignaled === false) {
            const detail =
              killFailed instanceof Error
                ? killFailed.message
                : killFailed !== undefined
                  ? String(killFailed)
                  : "kill returned false";
            throw new Error(`Failed to send SIGKILL to tunnel process: ${detail}`);
          }
          await killExited;
        }
        if (child.exitCode === null && !child.signalCode) {
          throw new Error("Failed to confirm tunnel process termination after SIGKILL");
        }
      }
      teardownConfirmed = true;
    } else {
      teardownConfirmed = true;
    }
  } finally {
    // Keep supervisor / Windows shell leader stdio intact on failed teardown while the
    // leader is still alive so PGID/PID ownership stays pinned for a subsequent retry.
    if (teardownConfirmed || (!opts.supervisorHold && !isWindows) || isLeaderGone()) {
      destroyStdio(child);
    }
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();

/**
 * Idempotent teardown: concurrent callers receive the same in-flight promise,
 * and failed attempts are evicted so subsequent retries re-signal and re-attempt teardown.
 */
function stopProcess(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts?: TerminateOptions,
): Promise<void> {
  const existing = stopping.get(child);
  if (existing) {
    return existing;
  }
  const wrapped = terminate(child, groupKnownGone, opts).catch((err) => {
    if (stopping.get(child) === wrapped) {
      stopping.delete(child);
    }
    throw err;
  });
  stopping.set(child, wrapped);
  return wrapped;
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as PromiseLike<unknown>).then === "function"
  );
}

function buildCombinedTeardownError(
  primaryErr: unknown,
  teardownErr: unknown,
  retryCleanup: () => Promise<void>,
): TransportTeardownError {
  const primaryMsg = primaryErr instanceof Error ? primaryErr.message : String(primaryErr);
  const teardownMsg = teardownErr instanceof Error ? teardownErr.message : String(teardownErr);
  const combined = new Error(`${primaryMsg}\n${teardownMsg}`) as TransportTeardownError;
  combined.teardownFailed = true;
  combined.retryCleanup = retryCleanup;
  return combined;
}

async function failWithChildTeardown(
  err: unknown,
  cleanupChild: () => Promise<void>,
): Promise<never> {
  try {
    await cleanupChild();
  } catch (teardownErr) {
    throw buildCombinedTeardownError(err, teardownErr, cleanupChild);
  }
  throw err;
}

/**
 * Generic pluggable command tunnel adapter so any CLI tunnel tool (ngrok, bore,
 * localhost.run, tailscale funnel, corporate tunnel) works without modifying peekfeed.
 */
export class CommandTunnelAdapter implements StreamTransportAdapter {
  readonly mode = "local_tunnel" as const;
  private readonly options: CommandTunnelOptions;

  constructor(options: CommandTunnelOptions) {
    if (!options.commandTemplate.trim()) {
      throw new Error("commandTemplate is required");
    }
    this.options = options;
  }

  async start(params: {
    localPort: number;
    streamId: string;
    expectedLocalPort?: number;
    signal?: AbortSignal;
    onSpawnedCleanup?: (cleanup: () => Promise<void>) => void;
  }): Promise<TransportHandle> {
    assertAllowedLocalPort(
      params.localPort,
      this.options.expectedLocalPort,
      params.expectedLocalPort,
    );
    if (
      this.options.commandTemplate.includes("{streamId}") &&
      !SAFE_STREAM_ID_RE.test(params.streamId)
    ) {
      throw new Error(
        `Invalid streamId for command template substitution: must match ${SAFE_STREAM_ID_RE.source}.`,
      );
    }
    if (params.signal?.aborted) {
      throw createAbortError(params.signal.reason);
    }

    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const rawPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const baseFlags = rawPattern.flags.replace(/[gy]/g, "");
    const searchPattern = new RegExp(rawPattern.source, `${baseFlags}g`);
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;
    const isWin = this.options.terminateOptions?.isWindows ?? IS_WINDOWS;
    const usePosixSupervisor = !isWin && !this.options.spawnImpl;
    const useWindowsJobSupervisor =
      isWin && (Boolean(this.options.windowsJobSpawner) || !this.options.spawnImpl);

    let winJobProc: WindowsJobProcess | undefined;
    let child: ChildProcess;
    if (useWindowsJobSupervisor) {
      const winSpawner =
        this.options.windowsJobSpawner ??
        (({ command: cmd, spawnImpl: sp, signal, terminateTimeoutMs }) =>
          spawnWindowsJobSupervisedCommand({
            command: cmd,
            spawnImpl: sp,
            signal,
            terminateTimeoutMs,
          }));
      winJobProc = await winSpawner({
        command,
        spawnImpl: spawnFn,
        signal: params.signal,
        terminateTimeoutMs: this.options.terminateOptions?.termGraceMs,
      });
      child = winJobProc.child;
    } else if (usePosixSupervisor) {
      child = spawnFn(
        "/bin/sh",
        ["-c", POSIX_GROUP_SUPERVISOR_SCRIPT, "peekfeed-tunnel-supervisor", command],
        {
          detached: true,
          windowsHide: true,
          stdio: ["pipe", "pipe", "pipe", "pipe", "pipe"],
        },
      );
    } else {
      child = spawnFn(command, {
        shell: true,
        // POSIX: own process group so close()/failure can signal the shell AND its children.
        detached: !isWin,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
    }

    child.stdin?.on("error", () => {
      // Ignore EPIPE if supervisor exits before stdin is closed.
    });
    const statusStream = usePosixSupervisor
      ? ((child.stdio?.[3] as NodeJS.ReadableStream | null | undefined) ?? undefined)
      : undefined;
    statusStream?.on("error", () => {
      // Ignore pipe teardown errors.
    });
    const descendantsStream = usePosixSupervisor
      ? ((child.stdio?.[4] as NodeJS.ReadableStream | null | undefined) ?? undefined)
      : undefined;
    descendantsStream?.on("error", () => {
      // Ignore pipe teardown errors.
    });

    // POSIX: the group is owned from spawn time (pgid === child.pid) while the leader stays alive.
    // Record whether the group was already fully gone at leader exit so a later close() resolves
    // cleanly without signalling; if descendants survived past leader exit, terminate() fails closed
    // rather than signalling a potentially reassigned PGID.
    let groupGone = false;
    const groupKnownGone = () => groupGone;
    const probeKill = this.options.terminateOptions?.processKill ?? process.kill;
    const graceWaiters = new Set<() => void>();
    const notifyGraceWaiters = () => {
      for (const notify of graceWaiters) {
        notify();
      }
    };

    let statusClosed = !statusStream;
    let descendantsClosed = !descendantsStream;
    if (statusStream) {
      const markStatusClosed = () => {
        if (statusClosed) return;
        statusClosed = true;
        notifyGraceWaiters();
      };
      statusStream.once("end", markStatusClosed);
      statusStream.once("close", markStatusClosed);
    }
    if (descendantsStream) {
      const markDescendantsClosed = () => {
        if (descendantsClosed) return;
        descendantsClosed = true;
        notifyGraceWaiters();
      };
      descendantsStream.once("end", markDescendantsClosed);
      descendantsStream.once("close", markDescendantsClosed);
      descendantsStream.resume();
    }

    child.once("exit", () => {
      if (!isWin && child.pid !== undefined) {
        try {
          if (!signalGroup(child.pid, 0, probeKill)) groupGone = true;
        } catch {
          // EPERM or other probe error: do not mark groupGone so close() fails closed rather than assuming gone.
        }
      }
      notifyGraceWaiters();
    });

    const supervisorHold = usePosixSupervisor
      ? {
          waitForGraceExit: (graceMs: number) =>
            new Promise<void>((resolveWait) => {
              const isDone = () =>
                groupGone ||
                child.exitCode !== null ||
                !!child.signalCode ||
                (statusClosed && descendantsClosed);
              if (isDone()) {
                resolveWait();
                return;
              }
              const onUpdate = () => {
                if (!isDone()) return;
                clearTimeout(waitTimer);
                graceWaiters.delete(onUpdate);
                resolveWait();
              };
              const waitTimer = setTimeout(() => {
                graceWaiters.delete(onUpdate);
                resolveWait();
              }, graceMs);
              graceWaiters.add(onUpdate);
            }),
        }
      : undefined;

    const windowsJob = winJobProc?.job ?? this.options.terminateOptions?.windowsJob;
    const effectiveTerminateOptions: TerminateOptions | undefined =
      supervisorHold || windowsJob
        ? {
            ...this.options.terminateOptions,
            ...(supervisorHold ? { supervisorHold } : {}),
            ...(windowsJob ? { windowsJob } : {}),
          }
        : this.options.terminateOptions;

    const cleanupChild = () => {
      statusStream?.resume();
      return stopProcess(child, groupKnownGone, effectiveTerminateOptions).then(() => {
        winJobProc?.dispose?.();
      });
    };

    let registrationPromise: Promise<unknown> | undefined;
    try {
      const registrationResult: unknown = params.onSpawnedCleanup?.(cleanupChild);
      if (isPromiseLike(registrationResult)) {
        registrationPromise = Promise.resolve(registrationResult);
      }
    } catch (err) {
      child.once?.("error", () => {});
      return await failWithChildTeardown(err, cleanupChild);
    }

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let discoveredUrl: string | undefined;
      let registrationComplete = !registrationPromise;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let diagnostics: TunnelDiagnosticLog | undefined;
      let openOutputStreams = 0;
      let pendingCommandExitCode: number | null | undefined;
      let commandExitTimer: ReturnType<typeof setTimeout> | undefined;
      let commandExitBuf = "";
      let commandExitReported = false;
      let supervisorExitPending = false;
      let detachWinCommandExit: (() => void) | undefined;
      const streamCleanups: Array<() => void> = [];
      const pendingReaders: Array<() => string | undefined> = [];

      const clearCommandExitTimer = () => {
        if (commandExitTimer !== undefined) {
          clearTimeout(commandExitTimer);
          commandExitTimer = undefined;
        }
      };

      const clearStartupTimer = () => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
      };

      const detachStreamListeners = () => {
        for (const cleanup of streamCleanups.splice(0)) {
          cleanup();
        }
      };

      const detachProcessListeners = () => {
        clearCommandExitTimer();
        detachStreamListeners();
        if (statusStream) {
          statusStream.off("data", onStatusData);
          statusStream.off("end", onStatusEnd);
          statusStream.off("close", onStatusEnd);
        }
        detachWinCommandExit?.();
        detachWinCommandExit = undefined;
        child.off("error", onError);
        child.off("exit", onChildExit);
      };

      const detachSignalListener = () => {
        try {
          params.signal?.removeEventListener("abort", onAbort);
        } catch {
          // ignore
        }
      };

      const finishError = (err: unknown) => {
        if (settled) return;
        settled = true;
        clearStartupTimer();
        detachProcessListeners();
        detachSignalListener();
        // Finish teardown BEFORE rejecting so callers never observe failure while the tunnel lives.
        void cleanupChild().then(
          () => rejectUrl(err),
          (teardownErr) => rejectUrl(buildCombinedTeardownError(err, teardownErr, cleanupChild)),
        );
      };

      const completeStartupIfReady = () => {
        if (settled || discoveredUrl === undefined || !registrationComplete) return;
        if (params.signal?.aborted) {
          finishError(createAbortError(params.signal.reason));
          return;
        }
        if (
          registrationPromise &&
          (child.exitCode !== null ||
            child.signalCode !== null ||
            commandExitReported ||
            supervisorExitPending)
        ) {
          const code = pendingCommandExitCode ?? child.exitCode ?? null;
          const signal = child.signalCode ?? null;
          finishError(
            new Error(
              `Tunnel command exited during startup cleanup registration (code=${code ?? "null"}${signal ? `, signal=${signal}` : ""}).${formatDiagnosticSuffix()}`,
            ),
          );
          return;
        }
        settled = true;
        clearStartupTimer();
        detachProcessListeners();
        statusStream?.resume();
        detachSignalListener();
        resolveUrl(discoveredUrl);
      };

      const finishSuccess = (url: string) => {
        if (settled || discoveredUrl !== undefined) return;
        discoveredUrl = url;
        detachStreamListeners();
        child.stdout?.resume();
        child.stderr?.resume();
        completeStartupIfReady();
      };

      const formatDiagnosticSuffix = () => {
        const output = diagnostics?.format() ?? "";
        return output ? ` Output (redacted):\n${output}` : "";
      };

      const onError = (err: Error) => {
        finishError(err);
      };

      const onExit = (code: number | null, signal: NodeJS.Signals | null = null) => {
        if (discoveredUrl !== undefined) {
          finishError(
            new Error(
              `Tunnel command exited during startup cleanup registration (code=${code ?? "null"}${signal ? `, signal=${signal}` : ""}).${formatDiagnosticSuffix()}`,
            ),
          );
          return;
        }
        if (code === 0 && pendingReaders.some((read) => read() !== undefined)) {
          return;
        }
        finishError(
          new Error(`Tunnel command exited early (code=${code ?? "null"}).${formatDiagnosticSuffix()}`),
        );
      };

      const scheduleCommandExit = (code: number | null) => {
        if (settled || commandExitReported) return;
        commandExitReported = true;
        supervisorExitPending = false;
        clearCommandExitTimer();
        pendingCommandExitCode = code;
        if (discoveredUrl !== undefined || openOutputStreams === 0) {
          onExit(code, null);
          return;
        }
        commandExitTimer = setTimeout(() => {
          commandExitTimer = undefined;
          onExit(code, null);
        }, SUPERVISOR_EXIT_DRAIN_MS);
      };

      const onChildExit = (code: number | null, signal: NodeJS.Signals | null = null) => {
        if (discoveredUrl !== undefined) {
          onExit(code, signal);
          return;
        }
        if (winJobProc?.onCommandExit) {
          if (commandExitReported || supervisorExitPending) return;
          supervisorExitPending = true;
          pendingCommandExitCode = code;
          commandExitTimer = setTimeout(() => {
            commandExitTimer = undefined;
            onExit(pendingCommandExitCode ?? null, signal);
          }, SUPERVISOR_EXIT_DRAIN_MS);
          return;
        }
        onExit(code, signal);
      };

      const onStatusData = (chunk: Buffer | Uint8Array | string) => {
        if (settled || commandExitReported) return;
        commandExitBuf += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
        const nl = commandExitBuf.indexOf("\n");
        if (nl !== -1) {
          const parsed = Number.parseInt(commandExitBuf.slice(0, nl).trim(), 10);
          scheduleCommandExit(Number.isFinite(parsed) ? parsed : null);
        }
      };

      const onStatusEnd = () => {
        if (settled || commandExitReported) return;
        const trimmed = commandExitBuf.trim();
        if (trimmed.length > 0) {
          const parsed = Number.parseInt(trimmed, 10);
          scheduleCommandExit(Number.isFinite(parsed) ? parsed : null);
        }
      };

      const onAbort = () => {
        finishError(createAbortError(params.signal?.reason));
      };

      if (registrationPromise) {
        registrationPromise.then(
          () => {
            if (settled) return;
            registrationComplete = true;
            completeStartupIfReady();
          },
          (regErr) => {
            finishError(regErr);
          },
        );
      }

      const attachStream = (stream: NodeJS.ReadableStream | null | undefined) => {
        if (!stream) return;
        openOutputStreams += 1;
        let streamClosed = false;
        const decoder = new StringDecoder("utf8");
        const streamDiagnostics = diagnostics!.createStreamCollector();
        let streamLogs = "";
        let pendingUrl: string | undefined;

        const processText = (text: string) => {
          if (settled || discoveredUrl !== undefined || text.length === 0) return;
          streamDiagnostics.push(text);
          // Search the retained tail plus the full incoming chunk before truncating so a
          // complete URL followed by >MAX_STREAM_CARRY_CHARS of diagnostics in one chunk is not lost,
          // and retain enough carry-over context for a full MAX_URL_CANDIDATE_CHARS URL plus prefix.
          const searchText = streamLogs + text;
          streamLogs = searchText.slice(-MAX_STREAM_CARRY_CHARS);

          searchPattern.lastIndex = 0;
          let endOfStreamCandidate: string | undefined;
          for (const m of searchText.matchAll(searchPattern)) {
            if (!m[0] || m.index === undefined) continue;
            const oversized = m[0].length > MAX_URL_CANDIDATE_CHARS;
            const boundedRaw = oversized ? m[0].slice(0, MAX_URL_CANDIDATE_CHARS) : m[0];
            const leadingQuote =
              m.index > 0 && QUOTE_DELIMITERS.has(searchText[m.index - 1]!)
                ? searchText[m.index - 1]!
                : undefined;

            let trimmed: string;
            if (leadingQuote !== undefined) {
              const innerQuoteIdx = boundedRaw.indexOf(leadingQuote);
              if (innerQuoteIdx !== -1) {
                // Pattern consumed the matching closing quote (e.g. default regex on '...'
                // or a custom urlPattern); stop at the quote boundary without stripping
                // valid trailing URL punctuation from inside the quotes.
                trimmed = boundedRaw.slice(0, innerQuoteIdx);
              } else if (!oversized && searchText[m.index + boundedRaw.length] === leadingQuote) {
                // Explicitly quote-delimited URL ("...", '...', `...`): respect the quote
                // boundary and preserve trailing URL characters inside the quotes.
                trimmed = boundedRaw;
              } else {
                trimmed = trimTrailingUrlPunctuation(boundedRaw);
              }
            } else {
              trimmed = trimTrailingUrlPunctuation(boundedRaw);
            }
            if (oversized && trimmed.length === MAX_URL_CANDIDATE_CHARS) continue;
            if (!isValidCandidateUrl(trimmed)) continue;
            const candidate = normalizeBaseUrl(trimmed);
            const matchEnd = m.index + trimmed.length;
            const trailing = searchText.slice(matchEnd);
            if (isUrlDelimited(trailing, leadingQuote)) {
              finishSuccess(candidate);
              return;
            }
            if (matchEnd === searchText.length || TRAILING_SOFT_PUNCT_RE.test(trailing)) {
              endOfStreamCandidate = candidate;
            }
          }
          pendingUrl = endOfStreamCandidate;
        };

        const onData = (chunk: Buffer | Uint8Array | string) => {
          if (settled || discoveredUrl !== undefined) return;
          const text =
            typeof chunk === "string"
              ? chunk
              : decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          processText(text);
        };

        const onStreamEnd = () => {
          if (streamClosed) return;
          streamClosed = true;
          openOutputStreams = Math.max(0, openOutputStreams - 1);
          if (settled || discoveredUrl !== undefined) return;
          const flushed = decoder.end();
          if (flushed.length > 0) {
            processText(flushed);
            if (settled || discoveredUrl !== undefined) return;
          }
          streamDiagnostics.flush();
          if (pendingUrl) {
            finishSuccess(pendingUrl);
            return;
          }
          if (openOutputStreams === 0 && commandExitReported && pendingCommandExitCode !== undefined) {
            clearCommandExitTimer();
            onExit(pendingCommandExitCode);
          }
        };

        pendingReaders.push(() => pendingUrl);
        stream.on("data", onData);
        stream.once("end", onStreamEnd);
        stream.once("close", onStreamEnd);

        streamCleanups.push(() => {
          stream.off("data", onData);
          stream.off("end", onStreamEnd);
          stream.off("close", onStreamEnd);
        });
      };

      try {
        diagnostics = new TunnelDiagnosticLog({
          workspaceRoot: this.options.workspaceRoot,
          literalSecretMasker: this.options.literalSecretMasker,
        });
        timer = setTimeout(() => {
          finishError(
            new Error(
              discoveredUrl !== undefined
                ? `Timed out after ${timeoutMs}ms waiting for tunnel startup cleanup registration.`
                : `Timed out after ${timeoutMs}ms waiting for tunnel URL.${formatDiagnosticSuffix()}`,
            ),
          );
        }, timeoutMs);

        attachStream(child.stdout);
        attachStream(child.stderr);
        if (statusStream) {
          statusStream.on("data", onStatusData);
          statusStream.once("end", onStatusEnd);
          statusStream.once("close", onStatusEnd);
        }
        child.once("error", onError);
        child.once("exit", onChildExit);
        if (winJobProc?.onCommandExit) {
          detachWinCommandExit = winJobProc.onCommandExit((code) => {
            scheduleCommandExit(code);
          });
        }
        if (params.signal) {
          if (params.signal.aborted) {
            onAbort();
            return;
          }
          params.signal.addEventListener("abort", onAbort, { once: true });
        }
      } catch (setupErr) {
        child.once?.("error", () => {});
        finishError(setupErr);
      }
    });

    if (params.signal?.aborted) {
      return await failWithChildTeardown(createAbortError(params.signal.reason), cleanupChild);
    }

    let closePromise: Promise<void> | undefined;
    return {
      mode: "local_tunnel",
      publicUrl,
      // Not `async`: concurrent callers receive the exact same promise; evict on rejection so retries re-signal.
      close: () => {
        if (closePromise) {
          return closePromise;
        }
        const attempt = cleanupChild().catch((err) => {
          if (closePromise === attempt) {
            closePromise = undefined;
          }
          throw err;
        });
        closePromise = attempt;
        return attempt;
      },
    };
  }
}
