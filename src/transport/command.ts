import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { StringDecoder } from "node:string_decoder";
export { createDiagnosticLogBuffer } from "./diagnostic-yaml-state.ts";
import { TunnelDiagnosticLog, type TunnelLiteralSecretMasker } from "./diagnostics.ts";
import type {
  PendingTransportHandle,
  StreamTransportAdapter,
  TransportErrorWithPendingHandle,
  TransportHandle,
} from "./types.ts";
import {
  spawnWindowsJobSupervisedCommand,
  type WindowsJobHandle,
  type WindowsJobProcess,
  type WindowsJobSpawner,
  type WindowsJobSupervisorOptions,
} from "./windows-job.ts";

export {
  spawnWindowsJobSupervisedCommand,
  type WindowsJobHandle,
  type WindowsJobProcess,
  type WindowsJobSpawner,
  type WindowsJobSupervisorOptions,
};

const TRAILING_ALWAYS_TRIM = new Set(['"', "`", "<", ">", "|", ",", ";", ".", "!", "?", ":"]);

/**
 * Strips unbalanced trailing punctuation/brackets from a raw URL token while preserving
 * balanced interior/trailing parentheses, brackets, braces, and RFC 3986 sub-delimiters.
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

function assertValidLocalPort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      `Invalid localPort ${String(port)} for command tunnel: expected an integer in 1..65535`,
    );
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

const GENERIC_HTTPS_URL_RE = /https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:[/?][^\s"<>`\x00-\x1f\x7f#]*)?/i;
const SINGLE_QUOTE_PREFIX_BOUNDARY_RE = /[=:(\[{,]$/;
const MAX_PENDING_TOKEN_CHARS = 8_192;
const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._][A-Za-z0-9._-]*$/;
const MAX_STREAM_ID_LENGTH = 128;
const WRAPPING_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ["(", ")"],
  ["[", "]"],
  ["{", "}"],
];

function isHardDelimiterChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  if (code <= 0x20 || code === 0x7f) return true;
  if (ch === '"' || ch === "<" || ch === ">" || ch === "`") return true;
  return /\s/.test(ch);
}


function isSingleQuoteBoundaryPrefix(beforeQuote: string): boolean {
  return beforeQuote.length === 0 || SINGLE_QUOTE_PREFIX_BOUNDARY_RE.test(beforeQuote);
}

function stripMatchedWrappers(prefix: string, candidate: string): string {
  let c = candidate;
  const openers: string[] = [];
  for (let i = prefix.length - 1; i >= 0; i -= 1) {
    const ch = prefix[i]!;
    if (ch === "'") {
      if (isSingleQuoteBoundaryPrefix(prefix.slice(0, i))) {
        openers.unshift(ch);
        continue;
      }
      break;
    }
    if (WRAPPING_PAIRS.some(([o]) => o === ch)) {
      openers.unshift(ch);
      continue;
    }
    break;
  }
  for (const open of openers) {
    if (c.length === 0) break;
    const close = c[c.length - 1];
    const matched =
      (open === "'" && close === "'") ||
      WRAPPING_PAIRS.some(([o, cl]) => o === open && cl === close);
    if (!matched) break;
    c = c.slice(0, -1);
  }
  return c;
}

function stripSurroundingDelimiters(
  prefix: string,
  candidate: string,
  quotedByHardDelimiter = false,
): string {
  if (prefix.endsWith("'") && isSingleQuoteBoundaryPrefix(prefix.slice(0, -1))) {
    const structuredFieldEnd = /'(?=[,;]+(?:[A-Za-z0-9_-]+=|'[A-Za-z0-9_-]+':))/.exec(candidate);
    if (structuredFieldEnd) {
      return candidate.slice(0, structuredFieldEnd.index);
    }
    const closingQuoteMatch = /^([\s\S]*)'[,;.)\]}]*$/.exec(candidate);
    if (closingQuoteMatch) {
      return closingQuoteMatch[1]!;
    }
  }
  const unwrapped = stripMatchedWrappers(prefix, candidate);
  if (quotedByHardDelimiter) {
    return unwrapped;
  }
  return trimTrailingUrlPunctuation(unwrapped);
}

function extractValidatedTunnelUrl(
  token: string,
  urlPattern: RegExp,
  quotedByHardDelimiter = false,
): string | undefined {
  const schemeMatch = /https?:\/\//i.exec(token);
  if (!schemeMatch) {
    return undefined;
  }
  const prefix = token.slice(0, schemeMatch.index);
  const candidate = stripSurroundingDelimiters(
    prefix,
    token.slice(schemeMatch.index),
    quotedByHardDelimiter,
  );
  if (candidate.length > 4_096) {
    return undefined;
  }

  const schemeIdx = candidate.indexOf("://");
  if (schemeIdx === -1) {
    return undefined;
  }
  const afterScheme = candidate.slice(schemeIdx + 3);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (!rawAuthority || rawAuthority.includes("@") || rawAuthority.includes("\\")) {
    return undefined;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return undefined;
  }
  if (parsed.username || parsed.password) {
    return undefined;
  }
  if (parsed.hash || candidate.includes("#")) {
    return undefined;
  }
  if (!parsed.hostname) {
    return undefined;
  }

  const nonGlobalPattern = new RegExp(urlPattern.source, urlPattern.flags.replace(/[gy]/g, ""));
  const match = nonGlobalPattern.exec(candidate);
  if (!match || match.index !== 0 || match[0] !== candidate) {
    return undefined;
  }

  // Preserve the published pathname (including signed trailing slashes like `/room/` and `//`),
  // only omitting the implicit single `/` on a bare root origin with no query string.
  const isBareRoot = !parsed.search && parsed.pathname === "/";
  const pathPart = isBareRoot ? "" : parsed.pathname;
  return `${parsed.origin}${pathPart}${parsed.search}`;
}

export type ProcessKillFn = (pid: number, signal?: NodeJS.Signals | number) => unknown;

export interface WindowsProcessTreeHandle {
  /**
   * Returns `true` ONLY when the Windows process tree (leader + all descendants) is confirmed empty.
   * Returns `false` if any descendant may still be alive or emptiness cannot be confirmed.
   */
  isTreeEmpty: () => boolean | Promise<boolean>;
  /**
   * Terminates the entire Windows process tree (including surviving descendants after shell exit)
   * and confirms emptiness before resolving. Must preserve the handle for retry on rejection.
   */
  terminateTree: () => Promise<void>;
}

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
  /** Optional custom signal function for POSIX process-group teardown (for deterministic unit tests). */
  killImpl?: ProcessKillFn;
  /** Override platform detection (for deterministic cross-platform Windows teardown tests). */
  isWindows?: boolean;
  /** Optional custom taskkill runner for Windows fallback teardown tests. */
  taskkillImpl?: (pid: number) => Promise<TaskkillResult>;
  /**
   * Optional Windows process-tree handle factory (for deterministic tests or custom supervision).
   * On Windows with the default spawner, CommandTunnelAdapter automatically uses a Job Object supervisor.
   */
  createWindowsTreeHandle?: (child: ChildProcess) => WindowsProcessTreeHandle;
  /** Override whether to launch the Windows Job Object PowerShell supervisor (for deterministic spawn tests). */
  useWindowsJobSupervisor?: boolean;
  /** Override SIGTERM grace window in ms for teardown (defaults to 2000ms). */
  termGraceMs?: number;
  /** Override post-SIGKILL reap/probe window in ms for teardown (defaults to 1000ms). */
  killWaitMs?: number;
  /** Optional custom teardown implementation (for deterministic unit tests). */
  terminateImpl?: (child: ChildProcess, groupKnownGone: () => boolean) => Promise<void>;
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
  /** Optional Windows Job Object spawner override for deterministic cross-platform tests. */
  windowsJobSpawner?: WindowsJobSpawner;
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;
const EARLY_EXIT_DRAIN_MS = 50;
const PINNED_IDLE_GRACE_MS = 50;

/**
 * Lightweight POSIX group-leader supervisor.
 *
 * Spawned with `detached: true` so its PID === PGID === SID. It launches the user shell command
 * inside the same process group, closes its own stdout/stderr and fd 4 (descendant sentinel pipe)
 * so EOF reflects the inner command and its descendants, ignores SIGTERM after forking so PGID
 * remains pinned across graceful shutdown, and spawns a concurrent parent-control pipe watcher
 * (with stdin duplicated via fd 5 to avoid POSIX non-interactive background `</dev/null`).
 *
 * - If the parent dies unexpectedly (`SIGKILL` / crash) while the tunnel is running, fd 0 hits
 *   EOF immediately and the watcher terminates the owned process group (`SIGTERM`, brief grace,
 *   then `SIGKILL` to `0`) so the tunnel cannot stay public and no orphan helpers remain.
 * - Once the inner command exits (or `SIGUSR1` asks the supervisor to `SIGKILL` a stubborn inner
 *   command), the supervisor immediately kills and reaps its watcher child BEFORE reporting the
 *   exit code on fd 3 and closing fd 3, then blocks directly on fd 5 with zero child processes.
 *   That guarantees orderly `close()` never leaves an un-reaped watcher zombie in the PGID under
 *   a non-reaping PID 1 while still keeping PGID pinned (and watching parent EOF) until teardown.
 */
const POSIX_SUPERVISOR_SCRIPT = [
  "stop_requested=0",
  'trap "stop_requested=1" USR1',
  'trap ":" TERM',
  '"/bin/sh" -c "$1" </dev/null 3>&- &',
  "cmd_pid=$!",
  "exec 5<&0 </dev/null >/dev/null 2>&1 4>&-",
  'trap "" TERM',
  "(",
  "  while IFS= read -r _; do :; done",
  "  kill -TERM 0 2>/dev/null || true",
  "  sleep 0.2 2>/dev/null || sleep 1 2>/dev/null || true",
  "  kill -KILL 0 2>/dev/null || true",
  ") <&5 3>&- 5<&- &",
  "watcher_pid=$!",
  'trap \'stop_requested=1; kill -KILL "$cmd_pid" 2>/dev/null || true\' USR1',
  'if [ "$stop_requested" -eq 1 ]; then kill -KILL "$cmd_pid" 2>/dev/null || true; fi',
  'wait "$cmd_pid"',
  "code=$?",
  'trap "" USR1',
  'wait "$cmd_pid" 2>/dev/null || true',
  'kill -KILL "$watcher_pid" 2>/dev/null || true',
  'wait "$watcher_pid" 2>/dev/null || true',
  'printf "%s\\n" "$code" >&3 2>/dev/null || true',
  "exec 3>&-",
  "while IFS= read -r _ <&5; do :; done",
  "kill -TERM 0 2>/dev/null || true",
  "sleep 0.2 2>/dev/null || sleep 1 2>/dev/null || true",
  "kill -KILL 0 2>/dev/null || true",
  'exit "$code"',
].join("\n");

/**
 * Lightweight Windows Job Object supervisor (zero external dependencies).
 *
 * Launches `cmd.exe /d /s /c <command>` suspended, assigns it to a kernel Job Object configured
 * with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and resumes it. Because the Job Object owns the
 * entire process tree by kernel handle (never by a recyclable PID):
 * - When `cmd.exe` exits with zero active processes remaining in the job (`ActiveProcesses == 0`),
 *   the supervisor closes the job and exits immediately with `cmd.exe`'s exit code.
 * - If any descendant survives `cmd.exe`, the supervisor stays alive holding the Job Object open
 *   until either all descendants exit or the parent writes `"TERMINATE\n"` to stdin, triggering
 *   `TerminateJobObject` and waiting for `ActiveProcesses == 0` before exiting.
 */
const WINDOWS_SUPERVISOR_UNCONFIRMED_ACTIVE_EXIT_CODE = 1;
const WINDOWS_SUPERVISOR_UNCONFIRMED_EXIT_CODE = 3;
const WINDOWS_SUPERVISOR_CTRL_PREFIX = "__PEEKFEED_WIN_SUPERVISOR__:";

type WindowsSupervisorOutcome =
  | "confirmed_empty"
  | "setup_failed"
  | "unconfirmed_orphan"
  | "unconfirmed_active";

interface WindowsSupervisorState {
  outcome: WindowsSupervisorOutcome | null;
  childExitCode: number | null;
}

export const WINDOWS_JOB_SUPERVISOR_SCRIPT = `
$ErrorActionPreference = 'Stop'
$cmdB64 = $env:PEEKFEED_TUNNEL_CMD_B64
[Environment]::SetEnvironmentVariable('PEEKFEED_TUNNEL_CMD_B64', $null)
$ctrlToken = $env:PEEKFEED_SUPERVISOR_TOKEN
[Environment]::SetEnvironmentVariable('PEEKFEED_SUPERVISOR_TOKEN', $null)
if (-not $cmdB64) { exit 2 }
$cmdText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($cmdB64))
$killWaitMs = 1000
if ($env:PEEKFEED_KILL_WAIT_MS) {
  [int]::TryParse($env:PEEKFEED_KILL_WAIT_MS, [ref]$killWaitMs) | Out-Null
  [Environment]::SetEnvironmentVariable('PEEKFEED_KILL_WAIT_MS', $null)
}
function Write-SupervisorStatus([string]$status) {
  if ($ctrlToken) {
    [Console]::Error.WriteLine('')
    [Console]::Error.WriteLine(('__PEEKFEED_WIN_SUPERVISOR__:' + $ctrlToken + ':' + $status))
  }
}

Add-Type -TypeDefinition @"
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class PeekfeedWinJob {
  public const uint CREATE_SUSPENDED = 0x00000004;
  public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
  public const int JobObjectBasicAccountingInformation = 1;
  public const int JobObjectExtendedLimitInformation = 9;
  public const uint STILL_ACTIVE = 259;
  public const uint WAIT_OBJECT_0 = 0x00000000;

  [StructLayout(LayoutKind.Sequential)]
  public struct STARTUPINFO {
    public uint cb;
    public string lpReserved;
    public string lpDesktop;
    public string lpTitle;
    public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    public ushort wShowWindow, cbReserved2;
    public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct PROCESS_INFORMATION {
    public IntPtr hProcess, hThread;
    public uint dwProcessId, dwThreadId;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
    public uint LimitFlags;
    public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
    public uint ActiveProcessLimit;
    public UIntPtr Affinity;
    public uint PriorityClass, SchedulingClass;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct IO_COUNTERS {
    public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
    public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
    public IO_COUNTERS IoInfo;
    public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
  }

  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION {
    public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime;
    public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses;
  }

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpInfo, uint cbLength);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool QueryInformationJobObject(IntPtr hJob, int infoClass, IntPtr lpInfo, uint cbLength, out uint lpReturnLength);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern bool CreateProcessW(
    string lpApplicationName, string lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
    bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
    ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern uint ResumeThread(IntPtr hThread);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool CloseHandle(IntPtr hObject);

  public static bool ConfigureKillOnClose(IntPtr hJob) {
    var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    int size = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
    IntPtr ptr = Marshal.AllocHGlobal(size);
    try {
      Marshal.StructureToPtr(ext, ptr, false);
      return SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, ptr, (uint)size);
    } finally {
      Marshal.FreeHGlobal(ptr);
    }
  }

  public static bool TerminateAndWaitProcess(IntPtr hProcess, uint exitCode, uint waitMs) {
    uint effectiveWait = waitMs < 50 ? 50 : waitMs;
    bool terminated = TerminateProcess(hProcess, exitCode);
    if (!terminated) {
      // TerminateProcess returns false if the process already exited or access failed;
      // confirm exit via WaitForSingleObject before treating teardown as complete.
      return WaitForSingleObject(hProcess, effectiveWait) == WAIT_OBJECT_0;
    }
    return WaitForSingleObject(hProcess, effectiveWait) == WAIT_OBJECT_0;
  }

  public static uint GetActiveProcesses(IntPtr hJob) {
    int size = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
    IntPtr buf = Marshal.AllocHGlobal(size);
    try {
      uint retLen;
      if (!QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, buf, (uint)size, out retLen)) {
        return 1;
      }
      var info = (JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)Marshal.PtrToStructure(buf, typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
      return info.ActiveProcesses;
    } finally {
      Marshal.FreeHGlobal(buf);
    }
  }

  private static readonly ConcurrentQueue<string> _controlLines = new ConcurrentQueue<string>();
  private static volatile bool _stdinClosed = false;

  public static void StartStdinReader() {
    var thread = new Thread(() => {
      try {
        using (var reader = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8, false, 1024, true)) {
          string line;
          while ((line = reader.ReadLine()) != null) {
            _controlLines.Enqueue(line);
          }
        }
      } catch {
        // Treat stdin read failure as EOF so the supervisor tears down the job cleanly.
      } finally {
        _stdinClosed = true;
      }
    });
    thread.IsBackground = true;
    thread.Start();
  }

  public static bool TryDequeueControlLine(out string line) {
    return _controlLines.TryDequeue(out line);
  }

  public static bool IsStdinClosed() {
    return _stdinClosed;
  }
}
"@

$hJob = [PeekfeedWinJob]::CreateJobObjectW([IntPtr]::Zero, $null)
if ($hJob -eq [IntPtr]::Zero) { exit 2 }

if (-not [PeekfeedWinJob]::ConfigureKillOnClose($hJob)) {
  [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
  exit 2
}

$si = New-Object PeekfeedWinJob+STARTUPINFO
$si.cb = [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($si)
$pi = New-Object PeekfeedWinJob+PROCESS_INFORMATION
$comspec = if ($env:ComSpec) { $env:ComSpec } else { 'cmd.exe' }
$cmdLine = '"' + $comspec + '" /d /s /c "' + $cmdText + '"'
if (-not [PeekfeedWinJob]::CreateProcessW($comspec, $cmdLine, [IntPtr]::Zero, [IntPtr]::Zero, $true, [PeekfeedWinJob]::CREATE_SUSPENDED, [IntPtr]::Zero, $null, [ref]$si, [ref]$pi)) {
  [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
  exit 2
}

if (-not [PeekfeedWinJob]::AssignProcessToJobObject($hJob, $pi.hProcess)) {
  $terminated = [PeekfeedWinJob]::TerminateAndWaitProcess($pi.hProcess, 1, [uint32][Math]::Max(50, $killWaitMs))
  [PeekfeedWinJob]::TerminateJobObject($hJob, 1) | Out-Null
  [PeekfeedWinJob]::CloseHandle($pi.hThread) | Out-Null
  [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
  [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
  if (-not $terminated) {
    Write-SupervisorStatus 'UNCONFIRMED_ORPHAN'
    [Console]::Error.WriteLine('Failed to confirm termination of suspended child process after AssignProcessToJobObject failure')
    exit 3
  }
  Write-SupervisorStatus 'SETUP_FAILED'
  exit 2
}
if ([PeekfeedWinJob]::ResumeThread($pi.hThread) -eq [uint32]::MaxValue) {
  $terminated = [PeekfeedWinJob]::TerminateAndWaitProcess($pi.hProcess, 1, [uint32][Math]::Max(50, $killWaitMs))
  [PeekfeedWinJob]::TerminateJobObject($hJob, 1) | Out-Null
  [PeekfeedWinJob]::CloseHandle($pi.hThread) | Out-Null
  [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
  [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
  if (-not $terminated) {
    Write-SupervisorStatus 'UNCONFIRMED_ORPHAN'
    [Console]::Error.WriteLine('Failed to confirm termination of child process after ResumeThread failure')
    exit 3
  }
  Write-SupervisorStatus 'SETUP_FAILED'
  exit 2
}
[PeekfeedWinJob]::CloseHandle($pi.hThread) | Out-Null

[PeekfeedWinJob]::StartStdinReader()
$childExited = $false
$childCode = [uint32]0

while ($true) {
  $shouldTerminate = $false
  $stdinEof = $false
  $ctrlLine = $null
  while ([PeekfeedWinJob]::TryDequeueControlLine([ref]$ctrlLine)) {
    if ($null -ne $ctrlLine -and $ctrlLine.Trim() -eq 'TERMINATE') {
      $shouldTerminate = $true
    }
  }
  if ([PeekfeedWinJob]::IsStdinClosed()) {
    $shouldTerminate = $true
    $stdinEof = $true
  }
  if ($shouldTerminate) {
    [PeekfeedWinJob]::TerminateJobObject($hJob, 1) | Out-Null
    $deadline = [DateTime]::UtcNow.AddMilliseconds([Math]::Max(50, $killWaitMs))
    while ([PeekfeedWinJob]::GetActiveProcesses($hJob) -gt 0 -and [DateTime]::UtcNow -lt $deadline) {
      Start-Sleep -Milliseconds 25
    }
    if ([PeekfeedWinJob]::GetActiveProcesses($hJob) -eq 0) {
      [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
      [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
      Write-SupervisorStatus 'TERMINATED_EMPTY'
      exit 0
    }
    if ($stdinEof) {
      [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
      [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
      Write-SupervisorStatus 'UNCONFIRMED_ACTIVE'
      exit 1
    }
  }

  if (-not $childExited) {
    $wait = [PeekfeedWinJob]::WaitForSingleObject($pi.hProcess, 25)
    if ($wait -eq 0) {
      $code = [uint32]0
      [PeekfeedWinJob]::GetExitCodeProcess($pi.hProcess, [ref]$code) | Out-Null
      $childCode = [uint32]$code
      $childExited = $true
    }
  } else {
    Start-Sleep -Milliseconds 25
  }

  if ($childExited -and [PeekfeedWinJob]::GetActiveProcesses($hJob) -eq 0) {
    [PeekfeedWinJob]::CloseHandle($pi.hProcess) | Out-Null
    [PeekfeedWinJob]::CloseHandle($hJob) | Out-Null
    Write-SupervisorStatus ('CHILD_EXITED:' + $childCode)
    exit 0
  }
}
`;

function createWindowsJobSupervisorHandle(
  child: ChildProcess,
  killWaitMs: number,
  state: WindowsSupervisorState,
): WindowsProcessTreeHandle {
  const isUnconfirmedOrphanExit = () =>
    state.outcome === "unconfirmed_orphan" ||
    (state.outcome !== "confirmed_empty" &&
      state.outcome !== "setup_failed" &&
      child.exitCode === WINDOWS_SUPERVISOR_UNCONFIRMED_EXIT_CODE);
  const isUnconfirmedActiveExit = () =>
    state.outcome === "unconfirmed_active" ||
    (state.outcome === null && child.exitCode === WINDOWS_SUPERVISOR_UNCONFIRMED_ACTIVE_EXIT_CODE);
  const isGone = () => child.exitCode !== null || !!child.signalCode;
  return {
    isTreeEmpty: () => isGone() && !isUnconfirmedOrphanExit() && !isUnconfirmedActiveExit(),
    terminateTree: async () => {
      if (isUnconfirmedOrphanExit()) {
        throw new Error(
          "Windows tunnel supervisor failed to confirm termination of unassigned child process",
        );
      }
      if (isUnconfirmedActiveExit()) {
        throw new Error(
          "Windows tunnel supervisor exited with active tunnel processes still running",
        );
      }
      if (isGone()) {
        return;
      }
      try {
        if (child.stdin && !child.stdin.destroyed && child.stdin.writable) {
          child.stdin.write("TERMINATE\n");
        }
      } catch {
        // Ignore broken-pipe write errors if supervisor is already exiting.
      }
      await waitForExit(child, killWaitMs);
      if (isUnconfirmedOrphanExit()) {
        throw new Error(
          "Windows tunnel supervisor failed to confirm termination of unassigned child process",
        );
      }
      if (isUnconfirmedActiveExit()) {
        throw new Error(
          "Windows tunnel supervisor exited with active tunnel processes still running",
        );
      }
      if (!isGone()) {
        throw new Error("Failed to confirm Windows tunnel process tree termination");
      }
    },
  };
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function isEsrchError(err: unknown): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === "ESRCH"
  );
}

/**
 * Signal or probe the whole POSIX process group led by `pid`.
 * Returns `true` when the signal/probe succeeded, `false` ONLY when the OS reports `ESRCH`
 * (process group confirmed absent). Re-throws `EPERM` and any other unexpected error.
 */
export function signalGroup(
  pid: number,
  signal: NodeJS.Signals | 0,
  killFn: ProcessKillFn = process.kill,
): boolean {
  try {
    killFn(-pid, signal);
    return true;
  } catch (err) {
    if (isEsrchError(err)) {
      return false;
    }
    throw err;
  }
}

async function waitForGroupGone(
  pid: number,
  timeoutMs: number,
  killFn: ProcessKillFn = process.kill,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (signalGroup(pid, 0, killFn)) {
    if (Date.now() >= deadline) return false;
    await sleep(POLL_MS);
  }
  return true;
}

function waitForExit(child: ChildProcess, timeoutMs: number): Promise<void> {
  return new Promise((resolveDone) => {
    if (child.exitCode !== null || child.signalCode) {
      resolveDone();
      return;
    }
    const onExit = () => {
      clearTimeout(timer);
      resolveDone();
    };
    const timer = setTimeout(() => {
      child.off?.("exit", onExit);
      resolveDone();
    }, timeoutMs);
    child.once("exit", onExit);
  });
}

/** taskkill exit code when the target PID does not exist (already gone). */
const TASKKILL_NOT_FOUND = 128;

export interface TaskkillResult {
  code: number | null;
  error?: Error;
}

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

export function resolveWindowsSystemExecutable(
  relativePath: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const rawRoot =
    env.SystemRoot?.trim() ||
    env.SYSTEMROOT?.trim() ||
    env.WINDIR?.trim() ||
    env.windir?.trim();
  const systemRoot = parseTrustedWindowsSystemRoot(rawRoot) ?? "C:\\Windows";
  return `${systemRoot}\\${relativePath}`;
}

export function resolveWindowsPowerShellPath(env: NodeJS.ProcessEnv = process.env): string {
  return resolveWindowsSystemExecutable("System32\\WindowsPowerShell\\v1.0\\powershell.exe", env);
}

/** Run `taskkill /PID <pid> /T /F`. Never throws; reports exit code or spawn error. */
export function runTaskkill(pid: number, spawnImpl: typeof spawn = spawn): Promise<TaskkillResult> {
  return new Promise((resolveDone) => {
    try {
      const taskkillPath = resolveWindowsSystemExecutable("System32\\taskkill.exe");
      const killer = spawnImpl(taskkillPath, ["/PID", String(pid), "/T", "/F"], {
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
  const streams = new Set<unknown>([
    child.stdout,
    child.stderr,
    child.stdin,
    ...(Array.isArray(child.stdio) ? child.stdio : []),
  ]);
  for (const stream of streams) {
    try {
      if (stream && typeof (stream as { destroy?: () => void }).destroy === "function") {
        (stream as { destroy: () => void }).destroy();
      }
    } catch {
      // ignore
    }
  }
}

export interface TerminateOptions {
  isWindows?: boolean;
  taskkill?: (pid: number) => Promise<TaskkillResult>;
  /** Custom kill implementation for POSIX process-group signaling (defaults to `process.kill`). */
  killImpl?: ProcessKillFn;
  /** Alias for `killImpl` retained for compatibility with unit tests. */
  processKill?: ProcessKillFn;
  /** Override SIGTERM grace window in ms (defaults to 2000ms). */
  termGraceMs?: number;
  /** Override post-SIGKILL reap/probe window in ms (defaults to 1000ms). */
  killWaitMs?: number;
  /**
   * True when `child` is the POSIX PGID-pinning supervisor (ignores SIGTERM so PGID remains
   * pinned through graceful shutdown until atomic SIGKILL of `-pgid`).
   */
  pinnedPosixSupervisor?: boolean;
  /**
   * Waits for tracked descendants (sentinel pipe / inner shell) to exit after SIGTERM so a
   * pinned POSIX supervisor can escalate to SIGKILL immediately once cooperative children exit.
   */
  waitForDescendantsGone?: (timeoutMs: number) => Promise<void>;
  /** Internal supervisor coordination hook used when POSIX group-leader supervisor holds PGID. */
  supervisorHold?: {
    waitForGraceExit: (timeoutMs: number) => Promise<void>;
  };
  /**
   * True (default) when `child` is a shell wrapper (`shell: true`) that may have spawned
   * descendant processes. On Windows, if the shell leader has already exited before tree kill
   * starts (or exits before `taskkill /T /F` finds it), descendant termination cannot be
   * confirmed without risking a recycled PID — so teardown fails closed unless `shellWrapped`
   * is explicitly `false` or a `windowsTree` handle confirms emptiness / terminates the tree.
   */
  shellWrapped?: boolean;
  /**
   * Optional Windows process-tree handle (e.g. backed by a Windows Job Object) that tracks
   * process-tree emptiness after shell exit and terminates surviving descendants safely without
   * relying on a potentially recycled shell PID.
   */
  windowsTree?: WindowsProcessTreeHandle;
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
  const killFn = opts.killImpl ?? opts.processKill ?? process.kill;
  const termGraceMs = opts.termGraceMs ?? TERM_GRACE_MS;
  const killWaitMs = opts.killWaitMs ?? KILL_WAIT_MS;
  const pinnedPosixSupervisor =
    opts.pinnedPosixSupervisor ?? Boolean(opts.supervisorHold);
  const waitForDescendantsGone =
    opts.waitForDescendantsGone ?? opts.supervisorHold?.waitForGraceExit;
  const shellWrapped = opts.shellWrapped ?? true;
  const windowsTree = opts.windowsTree;
  const windowsJob = opts.windowsJob;
  const pid = child.pid;
  const leaderGoneAtStart = child.exitCode !== null || !!child.signalCode;
  let confirmedTerminated = false;

  try {
    if (isWindows && windowsJob) {
      if (windowsJob.isTreeGone() || groupKnownGone()) {
        confirmedTerminated = true;
        return;
      }
      await windowsJob.terminateTree();
      confirmedTerminated = true;
      return;
    } else if (isWindows && windowsTree) {
      if (leaderGoneAtStart && (await windowsTree.isTreeEmpty())) {
        confirmedTerminated = true;
        return;
      }
      await windowsTree.terminateTree();
      await waitForExit(child, killWaitMs);
      if (!(await windowsTree.isTreeEmpty())) {
        throw new Error("Failed to confirm Windows tunnel process tree termination");
      }
      confirmedTerminated = true;
      return;
    } else if (isWindows && pid !== undefined) {
      if (leaderGoneAtStart) {
        // Windows can reuse a PID immediately after the leader exits, so never call taskkill
        // on an already-exited PID (it could terminate an unrelated process tree).
        if (shellWrapped && !groupKnownGone()) {
          throw new Error(
            "Failed to confirm tunnel process tree termination (shell leader already exited on Windows before tree kill; refusing to run taskkill on a potentially recycled or reassigned PID)",
          );
        }
        confirmedTerminated = true;
        return;
      }
      const res = await taskkill(pid);
      if (res.code !== 0) {
        const taskkillDetail = res.error ? `error: ${res.error.message}` : `exit code ${res.code}`;
        // Re-read leader state: it may have exited while taskkill was running.
        const leaderGone = child.exitCode !== null || !!child.signalCode;
        if (!leaderGone) {
          // Tree kill failed while the shell leader is still alive: never call child.kill()
          // here, because killing the shell alone while descendants survive would drop the
          // leader PID and trap every subsequent retry in the already-exited-leader guard.
          throw new Error(
            `Failed to terminate tunnel process tree (taskkill ${taskkillDetail}); preserving live leader / leaving shell leader alive for retry`,
          );
        } else if (res.code !== TASKKILL_NOT_FOUND || (shellWrapped && !groupKnownGone())) {
          // For a shell-wrapped command on Windows, exit code 128 ("not found") only proves the
          // shell PID was absent when taskkill ran; descendant tunnel processes may still be alive.
          throw new Error(
            res.code === TASKKILL_NOT_FOUND
              ? `Failed to confirm tunnel process tree termination (taskkill ${taskkillDetail}; shell leader exited before tree kill could confirm descendants)`
              : `Failed to terminate tunnel process tree (taskkill ${taskkillDetail})`,
          );
        }
      } else {
        await waitForExit(child, killWaitMs);
      }
    } else if (isWindows && pid === undefined) {
      if (!leaderGoneAtStart && !groupKnownGone()) {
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
      confirmedTerminated = true;
      return;
    } else if (!isWindows && pid !== undefined) {
      if (leaderGoneAtStart) {
        let probeGone = false;
        let probeErr: unknown;
        if (groupKnownGone()) {
          probeGone = true;
        } else {
          try {
            probeGone = !signalGroup(pid, 0, killFn);
          } catch (err) {
            probeErr = err;
          }
        }
        if (probeGone) {
          confirmedTerminated = true;
          return;
        }
        // Once the POSIX group leader has exited and been reaped, the OS may reuse its PGID for
        // an unrelated process group. Never send destructive signals to an unpinned PGID.
        const detail = probeErr
          ? `: ${probeErr instanceof Error ? probeErr.message : String(probeErr)}`
          : "";
        throw new Error(
          `Failed to confirm tunnel process group termination (process group leader already exited on POSIX (leader already exited before teardown); refusing to signal a potentially reused PGID (or reassigned PGID)${detail})`,
        );
      }

      if (pinnedPosixSupervisor) {
        // The supervisor leader is alive (pinning PGID === pid) and ignores SIGTERM so PGID
        // ownership stays guaranteed across the graceful SIGTERM window through atomic SIGKILL.
        const termSignaled = signalGroup(pid, "SIGTERM", killFn);
        if (!termSignaled) {
          // ESRCH: entire group (including leader) is already confirmed absent.
          await waitForExit(child, killWaitMs);
          confirmedTerminated = true;
          return;
        }

        if (waitForDescendantsGone) {
          await waitForDescendantsGone(termGraceMs);
        } else {
          await sleep(termGraceMs);
        }

        // Re-verify the pinning leader is still alive before sending SIGKILL to `-pid`.
        if (child.exitCode !== null || !!child.signalCode) {
          if (groupKnownGone() || !signalGroup(pid, 0, killFn)) {
            confirmedTerminated = true;
            return;
          }
          throw new Error(
            "Failed to confirm tunnel process group termination (process group leader exited during teardown on POSIX; refusing to send SIGKILL to a potentially reused PGID (or reassigned PGID))",
          );
        }

        const killSignaled = signalGroup(pid, "SIGKILL", killFn);
        const gone = killSignaled ? await waitForGroupGone(pid, killWaitMs, killFn) : true;
        if (!gone) {
          throw new Error("Failed to terminate tunnel process group");
        }
        await waitForExit(child, killWaitMs);
      } else {
        // Unpinned POSIX group leader: safe to send SIGTERM while leader is alive, then wait
        // for confirmed ESRCH. Never escalate to SIGKILL if the leader exited in the meantime.
        const termSignaled = signalGroup(pid, "SIGTERM", killFn);
        if (!termSignaled) {
          await waitForExit(child, killWaitMs);
          confirmedTerminated = true;
          return;
        }
        if (!(await waitForGroupGone(pid, termGraceMs, killFn))) {
          if (child.exitCode !== null || !!child.signalCode) {
            if (groupKnownGone() || !signalGroup(pid, 0, killFn)) {
              confirmedTerminated = true;
              return;
            }
            throw new Error(
              "Failed to confirm tunnel process group termination (process group leader exited during teardown on POSIX; refusing to send SIGKILL to a potentially reused PGID (or reassigned PGID))",
            );
          }
          const killSignaled = signalGroup(pid, "SIGKILL", killFn);
          const gone = killSignaled ? await waitForGroupGone(pid, killWaitMs, killFn) : true;
          if (!gone) {
            throw new Error("Failed to terminate tunnel process group");
          }
          await waitForExit(child, killWaitMs);
        } else {
          await waitForExit(child, killWaitMs);
        }
      }
    } else if (!leaderGoneAtStart) {
      // No pid (e.g. injected spawn stub): signal the child directly and propagate errors.
      let termSignaled: boolean;
      try {
        termSignaled = child.kill("SIGTERM");
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        throw new Error(`Failed to send SIGTERM to tunnel process: ${detail}`);
      }
      if (!termSignaled && child.exitCode === null && !child.signalCode) {
        throw new Error("Failed to send SIGTERM to tunnel process");
      }
      await waitForExit(child, termGraceMs);
      if (child.exitCode === null && !child.signalCode) {
        let killSignaled: boolean;
        try {
          killSignaled = child.kill("SIGKILL");
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          throw new Error(`Failed to send SIGKILL to tunnel process: ${detail}`);
        }
        if (!killSignaled && child.exitCode === null && !child.signalCode) {
          throw new Error("Failed to send SIGKILL to tunnel process");
        }
        await waitForExit(child, killWaitMs);
        if (child.exitCode === null && !child.signalCode) {
          throw new Error("Failed to terminate tunnel process: leader did not exit after SIGKILL");
        }
      }
    }
    confirmedTerminated = true;
  } finally {
    // Preserve control/stdio pipes across retryable failures while a pinning supervisor or live
    // Windows leader/tree handle is still alive so subsequent retries remain possible.
    const preserveLiveSupervisorStdio =
      !confirmedTerminated &&
      child.exitCode === null &&
      !child.signalCode &&
      (pinnedPosixSupervisor || isWindows);
    if (!preserveLiveSupervisorStdio) {
      destroyStdio(child);
    }
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();

/**
 * Shared teardown: concurrent callers get the exact same in-flight promise, and once teardown
 * succeeds every subsequent caller receives that resolved promise. If an attempt rejects, the
 * cache entry is cleared before rejecting so a later caller can retry cleanup.
 */
function stopProcess(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  terminateImpl: (child: ChildProcess, groupKnownGone: () => boolean) => Promise<void> = terminate,
): Promise<void> {
  let p = stopping.get(child);
  if (!p) {
    let raw: Promise<void>;
    try {
      raw = terminateImpl(child, groupKnownGone);
    } catch (err) {
      raw = Promise.reject(err);
    }
    const attempt: Promise<void> = raw.catch((err) => {
      if (stopping.get(child) === attempt) {
        stopping.delete(child);
      }
      throw err;
    });
    stopping.set(child, attempt);
    p = attempt;
  }
  return p;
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
    onSpawnedCleanup?: (cleanup: () => Promise<void>) => void | Promise<void>;
    onPendingHandle?: (handle: PendingTransportHandle) => void | Promise<void>;
  }): Promise<TransportHandle> {
    assertAllowedLocalPort(
      params.localPort,
      this.options.expectedLocalPort,
      params.expectedLocalPort,
    );
    if (
      typeof params.streamId !== "string" ||
      params.streamId.length === 0 ||
      params.streamId.length > MAX_STREAM_ID_LENGTH ||
      !SAFE_STREAM_ID_RE.test(params.streamId)
    ) {
      throw new Error(
        `Invalid streamId for command tunnel: must be 1..${MAX_STREAM_ID_LENGTH} characters matching /^[A-Za-z0-9._][A-Za-z0-9._-]*$/ (cannot start with '-')`,
      );
    }
    const makeAbortError = (reason?: unknown): Error => {
      const msg =
        reason instanceof Error
          ? reason.message
          : typeof reason === "string" && reason.length > 0
            ? reason
            : "Tunnel startup aborted";
      const err = new Error(msg);
      err.name = "AbortError";
      return err;
    };
    if (params.signal?.aborted) {
      throw makeAbortError(params.signal.reason);
    }

    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const urlPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;
    const killFn =
      this.options.killImpl ??
      this.options.terminateOptions?.killImpl ??
      this.options.terminateOptions?.processKill ??
      process.kill;
    const effectiveTermGraceMs =
      this.options.termGraceMs ?? this.options.terminateOptions?.termGraceMs;
    const effectiveKillWaitMs =
      this.options.killWaitMs ?? this.options.terminateOptions?.killWaitMs;
    const effectiveTaskkill =
      this.options.taskkillImpl ?? this.options.terminateOptions?.taskkill;
    const effectiveIsWindows =
      this.options.isWindows ?? this.options.terminateOptions?.isWindows ?? IS_WINDOWS;
    const useCustomWindowsJobSpawner =
      effectiveIsWindows && typeof this.options.windowsJobSpawner === "function";
    const usePosixSupervisor = !effectiveIsWindows && !this.options.spawnImpl;
    const useWindowsJobSupervisor =
      !useCustomWindowsJobSpawner &&
      (this.options.useWindowsJobSupervisor ??
        (effectiveIsWindows && !this.options.spawnImpl && !this.options.createWindowsTreeHandle));

    const windowsSupervisorToken = useWindowsJobSupervisor
      ? randomBytes(16).toString("hex")
      : "";
    const windowsSupervisorState: WindowsSupervisorState = {
      outcome: null,
      childExitCode: null,
    };

    let customWindowsJobProc: WindowsJobProcess | undefined;
    if (useCustomWindowsJobSpawner) {
      customWindowsJobProc = await this.options.windowsJobSpawner!({
        command,
        spawnImpl: spawnFn,
        signal: params.signal,
        terminateTimeoutMs: effectiveKillWaitMs,
      });
    }

    const child = customWindowsJobProc
      ? customWindowsJobProc.child
      : usePosixSupervisor
        ? spawnFn("/bin/sh", ["-c", POSIX_SUPERVISOR_SCRIPT, "_", command], {
            detached: true,
            windowsHide: true,
            stdio: ["pipe", "pipe", "pipe", "pipe", "pipe"],
          })
        : useWindowsJobSupervisor
          ? spawnFn(
              resolveWindowsPowerShellPath(),
              ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", WINDOWS_JOB_SUPERVISOR_SCRIPT],
              {
                detached: false,
                windowsHide: true,
                stdio: ["pipe", "pipe", "pipe"],
                env: {
                  ...process.env,
                  PEEKFEED_TUNNEL_CMD_B64: Buffer.from(command, "utf8").toString("base64"),
                  PEEKFEED_KILL_WAIT_MS: String(effectiveKillWaitMs ?? KILL_WAIT_MS),
                  PEEKFEED_SUPERVISOR_TOKEN: windowsSupervisorToken,
                },
              },
            )
          : spawnFn(command, {
              shell: true,
              // POSIX: own process group so close()/failure can signal the shell AND its children.
              detached: !effectiveIsWindows,
              windowsHide: true,
              stdio: ["ignore", "pipe", "pipe"],
            });

    const windowsTree: WindowsProcessTreeHandle | undefined = this.options.createWindowsTreeHandle
      ? this.options.createWindowsTreeHandle(child)
      : useWindowsJobSupervisor
        ? createWindowsJobSupervisorHandle(
            child,
            effectiveKillWaitMs ?? KILL_WAIT_MS,
            windowsSupervisorState,
          )
        : undefined;
    const customWindowsJob: WindowsJobHandle | undefined =
      customWindowsJobProc?.job ?? this.options.terminateOptions?.windowsJob;
    if (useWindowsJobSupervisor) {
      child.stdin?.on("error", () => {
        // Ignore broken-pipe errors if the Windows Job supervisor exits early.
      });
    }

    let groupGone = false;
    const groupKnownGone = () => groupGone;

    // POSIX supervisor tracking: fd 3 reports inner-shell exit code; fd 4 stays open until
    // the inner shell and all descendants inheriting fd 4 have exited.
    let innerExited = false;
    let innerExitCode: number | null = null;
    let descendantPipeClosed = false;
    const innerExitWaiters = new Set<() => void>();
    const descendantPipeWaiters = new Set<() => void>();
    let onInnerEarlyExit: ((code: number | null) => void) | undefined;

    if (usePosixSupervisor) {
      child.stdin?.on("error", () => {
        // Ignore broken-pipe errors if the supervisor exits unexpectedly.
      });
      const exitPipe = child.stdio[3] as NodeJS.ReadableStream | null | undefined;
      const sentinelPipe = child.stdio[4] as NodeJS.ReadableStream | null | undefined;

      if (exitPipe) {
        let exitCodeBuf = "";
        exitPipe.on("error", () => {
          // ignore
        });
        exitPipe.on("data", (chunk: Buffer | string) => {
          exitCodeBuf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        });
        const markInnerExited = () => {
          if (innerExited) return;
          innerExited = true;
          const parsed = Number.parseInt(exitCodeBuf.trim(), 10);
          innerExitCode = Number.isFinite(parsed) ? parsed : null;
          for (const notify of innerExitWaiters) notify();
          innerExitWaiters.clear();
          onInnerEarlyExit?.(innerExitCode);
        };
        exitPipe.once("end", markInnerExited);
        exitPipe.once("close", markInnerExited);
      } else {
        innerExited = true;
      }

      if (sentinelPipe) {
        sentinelPipe.on("error", () => {
          // ignore
        });
        const markDescendantsClosed = () => {
          if (descendantPipeClosed) return;
          descendantPipeClosed = true;
          for (const notify of descendantPipeWaiters) notify();
          descendantPipeWaiters.clear();
        };
        sentinelPipe.once("end", markDescendantsClosed);
        sentinelPipe.once("close", markDescendantsClosed);
        sentinelPipe.resume();
      } else {
        descendantPipeClosed = true;
      }
    } else {
      child.once("exit", () => {
        if (!effectiveIsWindows && child.pid !== undefined) {
          try {
            if (!signalGroup(child.pid, 0, killFn)) {
              groupGone = true;
            }
          } catch {
            // EPERM or other error is NOT proof that the group is gone.
          }
        }
      });
    }

    const waitForConditionsOrExit = (
      isDone: () => boolean,
      waiterSets: ReadonlyArray<Set<() => void>>,
      timeoutMs: number,
    ): Promise<void> =>
      new Promise((resolveDone) => {
        if (isDone() || child.exitCode !== null || child.signalCode) {
          resolveDone();
          return;
        }
        const cleanup = () => {
          clearTimeout(timer);
          for (const waiters of waiterSets) {
            waiters.delete(check);
          }
          child.off?.("exit", onExit);
        };
        const onExit = () => {
          cleanup();
          resolveDone();
        };
        const check = () => {
          if (isDone() || child.exitCode !== null || child.signalCode) {
            cleanup();
            resolveDone();
          }
        };
        const timer = setTimeout(onExit, timeoutMs);
        for (const waiters of waiterSets) {
          waiters.add(check);
        }
        child.once("exit", onExit);
      });

    const effectiveTerminateImpl =
      this.options.terminateImpl ??
      (async (targetChild: ChildProcess, knownGone: () => boolean) => {
        if (!usePosixSupervisor) {
          await terminate(targetChild, knownGone, {
            ...this.options.terminateOptions,
            isWindows: effectiveIsWindows,
            taskkill: effectiveTaskkill,
            windowsTree,
            windowsJob: customWindowsJob,
            killImpl: killFn,
            termGraceMs: effectiveTermGraceMs,
            killWaitMs: effectiveKillWaitMs,
          });
          customWindowsJobProc?.dispose?.();
          return;
        }
        const pipeAlreadyClosed = descendantPipeClosed;
        const innerAlreadyExited = innerExited;
        await terminate(targetChild, knownGone, {
          ...this.options.terminateOptions,
          killImpl: killFn,
          termGraceMs: effectiveTermGraceMs,
          killWaitMs: effectiveKillWaitMs,
          pinnedPosixSupervisor: true,
          waitForDescendantsGone: async (graceMs: number) => {
            if (!pipeAlreadyClosed || !innerAlreadyExited) {
              await waitForConditionsOrExit(
                () => descendantPipeClosed && innerExited,
                [descendantPipeWaiters, innerExitWaiters],
                graceMs,
              );
            } else {
              await waitForExit(targetChild, Math.min(PINNED_IDLE_GRACE_MS, graceMs));
            }
            if (
              !innerExited &&
              targetChild.pid !== undefined &&
              targetChild.exitCode === null &&
              !targetChild.signalCode
            ) {
              // Inner shell ignored SIGTERM; ask the supervisor to SIGKILL and reap its direct
              // children (inner shell + EOF watcher) before terminate() kills the supervisor so
              // no un-reaped watcher/shell zombies linger under a non-reaping PID 1.
              try {
                killFn(targetChild.pid, "SIGUSR1");
              } catch {
                // Best-effort pre-reap; authoritative SIGKILL -pgid runs next in terminate().
              }
              await waitForConditionsOrExit(
                () => innerExited,
                [innerExitWaiters],
                Math.min(effectiveKillWaitMs ?? KILL_WAIT_MS, 250),
              );
            }
          },
        });
      });

    const closeTransport = () => stopProcess(child, groupKnownGone, effectiveTerminateImpl);
    const pendingHandle: PendingTransportHandle = { close: closeTransport };

    const toError = (err: unknown): Error =>
      err instanceof Error ? err : new Error(String(err));

    const buildTeardownFailureError = (
      causeErr: Error,
      teardownErr: unknown,
    ): TransportErrorWithPendingHandle => {
      const teardownMessage =
        teardownErr instanceof Error ? teardownErr.message : String(teardownErr);
      const combined = new Error(`${causeErr.message}\n${teardownMessage}`, {
        cause: causeErr,
      }) as TransportErrorWithPendingHandle;
      combined.pendingHandle = pendingHandle;
      combined.teardownError = teardownErr;
      combined.teardownFailed = true;
      combined.retryCleanup = closeTransport;
      return combined;
    };

    const diagnostics = new TunnelDiagnosticLog({
      workspaceRoot: this.options.workspaceRoot,
      literalSecretMasker: this.options.literalSecretMasker,
      continueAfterOversizedLine: true,
    });

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let startupDetached = false;
      let registrationPending = false;
      let pendingResolvedUrl: string | undefined;
      let stdoutEnded = !child.stdout;
      let stderrEnded = !child.stderr;
      let earlyExitTimer: ReturnType<typeof setTimeout> | undefined;
      let pendingInnerExitCode: number | null | undefined;
      let pendingWinExitCode: number | null | undefined;
      let customWinCmdExited = false;
      let customWinCmdExitCode: number | null = null;
      let unsubCustomWinCmdExit: (() => void) | undefined;
      let forwardWinStderrText: ((text: string) => void) | undefined;
      let forwardWinStderrEnd: (() => void) | undefined;
      let onWindowsControlUpdate: (() => void) | undefined;

      const createStreamScanner = () => {
        const decoder = new StringDecoder("utf8");
        const streamDiag = diagnostics.createStreamCollector();
        let pending = "";
        let discardUntilDelimiter = false;
        let openingHardQuote: string | undefined;
        let skipTrailingClosingRun = false;

        const emitPendingToken = (closingDelimiter?: string): boolean => {
          if (!pending) {
            openingHardQuote = undefined;
            return false;
          }
          const token = pending;
          const quotedByHardDelimiter =
            openingHardQuote !== undefined && closingDelimiter === openingHardQuote;
          pending = "";
          openingHardQuote = undefined;
          const validUrl = extractValidatedTunnelUrl(token, urlPattern, quotedByHardDelimiter);
          if (validUrl) {
            finish(null, validUrl);
            return true;
          }
          return false;
        };

        const consumeText = (text: string, flushRemaining: boolean) => {
          if (settled || startupDetached) return;
          if (text) {
            streamDiag.push(text);
          }
          if (pendingResolvedUrl !== undefined) {
            if (flushRemaining) {
              streamDiag.flush();
            }
            return;
          }

          for (let i = 0; i < text.length; i += 1) {
            if (settled || startupDetached || pendingResolvedUrl !== undefined) return;
            const ch = text[i]!;

            if (isHardDelimiterChar(ch)) {
              skipTrailingClosingRun = false;
              if (discardUntilDelimiter) {
                discardUntilDelimiter = false;
                pending = "";
                openingHardQuote = undefined;
              } else if (emitPendingToken(ch)) {
                return;
              }
              if (ch === '"' || ch === "`") {
                openingHardQuote = ch;
              } else {
                openingHardQuote = undefined;
              }
              continue;
            }

            if (discardUntilDelimiter) {
              continue;
            }
            if (skipTrailingClosingRun) {
              if (ch === ")" || ch === "]" || ch === "}" || TRAILING_ALWAYS_TRIM.has(ch)) {
                continue;
              }
              // Non-punctuation resumed after an oversized closing-bracket run: discard token.
              skipTrailingClosingRun = false;
              discardUntilDelimiter = true;
              pending = "";
              openingHardQuote = undefined;
              continue;
            }

            pending += ch;
            if (pending.length > MAX_PENDING_TOKEN_CHARS) {
              const schemeMatch = /https?:\/\//i.exec(pending);
              if (schemeMatch) {
                const keepFrom = Math.max(0, schemeMatch.index - 8);
                const urlTail = pending.slice(keepFrom);
                if (urlTail.length > MAX_PENDING_TOKEN_CHARS) {
                  const trimmedTail = trimTrailingUrlPunctuation(urlTail);
                  if (
                    trimmedTail.length < urlTail.length &&
                    trimmedTail.length <= MAX_PENDING_TOKEN_CHARS
                  ) {
                    pending = trimmedTail;
                    skipTrailingClosingRun = true;
                  } else {
                    discardUntilDelimiter = true;
                    pending = "";
                    openingHardQuote = undefined;
                  }
                } else {
                  pending = urlTail;
                }
              } else {
                // Keep enough tail to preserve any partial scheme prefix and quote/wrapper prefix.
                pending = pending.slice(-16);
                openingHardQuote = undefined;
              }
            }
          }

          if (flushRemaining && !settled && !startupDetached && pendingResolvedUrl === undefined) {
            // Never flush unfinished (non-newline-terminated) diagnostic lines on stream EOF.
            streamDiag.flush();
            skipTrailingClosingRun = false;
            if (discardUntilDelimiter) {
              discardUntilDelimiter = false;
              pending = "";
              openingHardQuote = undefined;
            } else {
              emitPendingToken();
            }
          }
        };

        return {
          onData: (chunk: Buffer | string) => {
            const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
            if (text) consumeText(text, false);
          },
          onEnd: () => {
            const remaining = decoder.end();
            consumeText(remaining, true);
          },
          consumeText,
        };
      };

      const stdoutScanner = createStreamScanner();
      const stderrScanner = createStreamScanner();
      const getDiagnosticOutput = () => diagnostics.format();

      const reportEarlyExit = (code: number | null) => {
        const message =
          pendingResolvedUrl !== undefined
            ? `Tunnel command exited during startup cleanup registration (code=${code ?? "null"}) (exited early). Output:\n${getDiagnosticOutput()}`
            : `Tunnel command exited early (code=${code ?? "null"}). Output:\n${getDiagnosticOutput()}`;
        finish(new Error(message));
      };

      const maybeFinishPendingInnerExit = () => {
        if (settled || startupDetached || pendingInnerExitCode === undefined) return;
        if (stdoutEnded && stderrEnded) {
          const code = pendingInnerExitCode;
          pendingInnerExitCode = undefined;
          reportEarlyExit(code);
        }
      };

      const maybeFinishPendingWinExit = () => {
        if (settled || startupDetached || pendingWinExitCode === undefined) return;
        if (
          windowsSupervisorState.childExitCode !== null ||
          windowsSupervisorState.outcome === "unconfirmed_orphan" ||
          windowsSupervisorState.outcome === "unconfirmed_active" ||
          stderrEnded
        ) {
          const fallbackCode = pendingWinExitCode;
          pendingWinExitCode = undefined;
          reportEarlyExit(windowsSupervisorState.childExitCode ?? fallbackCode);
        }
      };

      const onStdoutEnd = () => {
        stdoutEnded = true;
        stdoutScanner.onEnd();
        maybeFinishPendingInnerExit();
      };

      const onStderrEnd = () => {
        stderrEnded = true;
        if (useWindowsJobSupervisor) {
          stderrScanner.consumeText("", true);
          maybeFinishPendingWinExit();
        } else {
          stderrScanner.onEnd();
        }
        maybeFinishPendingInnerExit();
      };

      const ignoreLateChildError = () => {
        // Prevent late spawn errors emitted during teardown from crashing as unhandled events.
      };

      const onAbort = () => {
        finish(makeAbortError(params.signal?.reason));
      };

      const onChildError = (err: Error) => {
        finish(err);
      };

      const onChildExit = (code: number | null) => {
        if (customWindowsJobProc?.onCommandExit && !customWinCmdExited && pendingResolvedUrl === undefined) {
          pendingInnerExitCode = code;
          if (!earlyExitTimer) {
            earlyExitTimer = setTimeout(() => {
              earlyExitTimer = undefined;
              if (!settled && !startupDetached && pendingInnerExitCode !== undefined) {
                const fallbackCode = pendingInnerExitCode;
                pendingInnerExitCode = undefined;
                reportEarlyExit(customWinCmdExited ? customWinCmdExitCode : fallbackCode);
              }
            }, EARLY_EXIT_DRAIN_MS);
          }
          return;
        }
        if (useWindowsJobSupervisor) {
          if (
            windowsSupervisorState.childExitCode !== null ||
            windowsSupervisorState.outcome === "unconfirmed_orphan" ||
            windowsSupervisorState.outcome === "unconfirmed_active" ||
            stderrEnded
          ) {
            reportEarlyExit(windowsSupervisorState.childExitCode ?? code);
            return;
          }
          pendingWinExitCode = code;
          earlyExitTimer = setTimeout(() => {
            if (!settled && !startupDetached && pendingWinExitCode !== undefined) {
              const fallbackCode = pendingWinExitCode;
              pendingWinExitCode = undefined;
              reportEarlyExit(windowsSupervisorState.childExitCode ?? fallbackCode);
            }
          }, EARLY_EXIT_DRAIN_MS);
          return;
        }
        reportEarlyExit(code);
      };

      const detachStartupListeners = () => {
        if (startupDetached) return;
        startupDetached = true;
        clearTimeout(timer);
        if (earlyExitTimer) {
          clearTimeout(earlyExitTimer);
          earlyExitTimer = undefined;
        }
        onInnerEarlyExit = undefined;
        onWindowsControlUpdate = undefined;
        unsubCustomWinCmdExit?.();
        unsubCustomWinCmdExit = undefined;
        forwardWinStderrText = undefined;
        forwardWinStderrEnd = undefined;
        params.signal?.removeEventListener("abort", onAbort);
        child.stdout?.off("data", stdoutScanner.onData);
        child.stdout?.off("end", onStdoutEnd);
        if (!useWindowsJobSupervisor) {
          child.stderr?.off("data", stderrScanner.onData);
          child.stderr?.off("end", onStderrEnd);
        }
        child.off("exit", onChildExit);
        child.on("error", ignoreLateChildError);
        child.off("error", onChildError);
      };

      const completeSuccess = (url: string) => {
        if (settled) return;
        settled = true;
        detachStartupListeners();
        child.off("error", ignoreLateChildError);
        // Keep stdio draining so long-lived tunnel processes cannot block on full pipe buffers.
        child.stdout?.resume();
        child.stderr?.resume();
        if (usePosixSupervisor) {
          (child.stdio[3] as NodeJS.ReadableStream | null | undefined)?.resume?.();
          child.unref?.();
        }
        resolveUrl(url);
      };

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        if (err) {
          settled = true;
          detachStartupListeners();
          // Finish teardown BEFORE rejecting so callers never observe failure while the tunnel lives.
          void closeTransport().then(
            () => rejectUrl(err),
            (teardownErr) => rejectUrl(buildTeardownFailureError(err, teardownErr)),
          );
        } else if (registrationPending) {
          if (pendingResolvedUrl === undefined) {
            pendingResolvedUrl = url!;
          }
        } else {
          completeSuccess(url!);
        }
      };

      const timer = setTimeout(() => {
        const waitingFor =
          pendingResolvedUrl !== undefined ? "tunnel handle registration" : "tunnel URL";
        finish(
          new Error(
            `Timed out after ${timeoutMs}ms waiting for ${waitingFor}. Output:\n${getDiagnosticOutput()}`,
          ),
        );
      }, timeoutMs);

      child.once("error", onChildError);
      child.once("exit", onChildExit);

      const registrationPromises: Array<Promise<unknown>> = [];
      const isThenable = (v: unknown): v is PromiseLike<unknown> =>
        v !== null &&
        (typeof v === "object" || typeof v === "function") &&
        typeof (v as PromiseLike<unknown>).then === "function";
      try {
        if (params.onSpawnedCleanup) {
          const spawnedRes: unknown = params.onSpawnedCleanup(closeTransport);
          if (isThenable(spawnedRes)) {
            registrationPromises.push(Promise.resolve(spawnedRes));
          }
        }
        if (params.onPendingHandle) {
          const pendingRes: unknown = params.onPendingHandle(pendingHandle);
          if (isThenable(pendingRes)) {
            registrationPromises.push(Promise.resolve(pendingRes));
          }
        }
      } catch (regErr) {
        finish(toError(regErr));
        return;
      }
      if (registrationPromises.length > 0) {
        registrationPending = true;
        Promise.all(registrationPromises).then(
          () => {
            registrationPending = false;
            if (settled) return;
            if (params.signal?.aborted) {
              onAbort();
              return;
            }
            if (child.exitCode !== null || child.signalCode !== null) {
              reportEarlyExit(
                useWindowsJobSupervisor
                  ? (windowsSupervisorState.childExitCode ?? child.exitCode)
                  : child.exitCode,
              );
              return;
            }
            if (usePosixSupervisor && (innerExited || pendingInnerExitCode !== undefined)) {
              reportEarlyExit(pendingInnerExitCode ?? innerExitCode);
              return;
            }
            if (customWinCmdExited) {
              reportEarlyExit(customWinCmdExitCode);
              return;
            }
            if (pendingResolvedUrl !== undefined) {
              completeSuccess(pendingResolvedUrl);
            }
          },
          (regErr) => {
            registrationPending = false;
            finish(toError(regErr));
          },
        );
      }

      if (customWindowsJobProc?.onCommandExit) {
        unsubCustomWinCmdExit = customWindowsJobProc.onCommandExit((code) => {
          customWinCmdExited = true;
          customWinCmdExitCode = code;
          if (settled || startupDetached) return;
          if (stdoutEnded && stderrEnded) {
            reportEarlyExit(code);
            return;
          }
          pendingInnerExitCode = code;
          earlyExitTimer = setTimeout(() => {
            if (!settled && !startupDetached && pendingInnerExitCode !== undefined) {
              const exitCode = pendingInnerExitCode;
              pendingInnerExitCode = undefined;
              reportEarlyExit(exitCode);
            }
          }, EARLY_EXIT_DRAIN_MS);
        });
      }

      if (usePosixSupervisor) {
        onInnerEarlyExit = (code: number | null) => {
          if (settled || startupDetached) return;
          pendingInnerExitCode = code;
          if (stdoutEnded && stderrEnded) {
            maybeFinishPendingInnerExit();
            return;
          }
          // Give buffered stdout/stderr from the exited inner shell a brief window to flush
          // before failing startup (a surviving background child may keep stdout/stderr open).
          earlyExitTimer = setTimeout(() => {
            if (!settled && !startupDetached && pendingInnerExitCode !== undefined) {
              const exitCode = pendingInnerExitCode;
              pendingInnerExitCode = undefined;
              reportEarlyExit(exitCode);
            }
          }, EARLY_EXIT_DRAIN_MS);
        };
        if (innerExited) {
          onInnerEarlyExit(innerExitCode);
        }
      }

      if (params.signal) {
        if (params.signal.aborted) {
          onAbort();
          return;
        }
        params.signal.addEventListener("abort", onAbort, { once: true });
      }

      child.stdout?.on("data", stdoutScanner.onData);
      child.stdout?.once("end", onStdoutEnd);
      if (useWindowsJobSupervisor && child.stderr) {
        const ctrlPrefix = `${WINDOWS_SUPERVISOR_CTRL_PREFIX}${windowsSupervisorToken}:`;
        const winStderrDecoder = new StringDecoder("utf8");
        let pendingCtrlBuf = "";

        const tryConsumeWinControlLine = (rawLine: string): boolean => {
          const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
          if (!line.startsWith(ctrlPrefix)) {
            return false;
          }
          const payload = line.slice(ctrlPrefix.length);
          if (payload.startsWith("CHILD_EXITED:")) {
            const parsed = Number.parseInt(payload.slice("CHILD_EXITED:".length).trim(), 10);
            windowsSupervisorState.outcome = "confirmed_empty";
            if (Number.isFinite(parsed)) {
              windowsSupervisorState.childExitCode = parsed;
            }
          } else if (payload === "TERMINATED_EMPTY") {
            windowsSupervisorState.outcome = "confirmed_empty";
          } else if (payload === "SETUP_FAILED") {
            windowsSupervisorState.outcome = "setup_failed";
          } else if (payload === "UNCONFIRMED_ORPHAN") {
            windowsSupervisorState.outcome = "unconfirmed_orphan";
          } else if (payload === "UNCONFIRMED_ACTIVE") {
            windowsSupervisorState.outcome = "unconfirmed_active";
          }
          onWindowsControlUpdate?.();
          return true;
        };

        const processWinStderrText = (text: string, flush: boolean) => {
          let combined = pendingCtrlBuf + text;
          pendingCtrlBuf = "";
          let start = 0;
          while (true) {
            const nl = combined.indexOf("\n", start);
            if (nl === -1) break;
            const line = combined.slice(start, nl);
            start = nl + 1;
            if (!tryConsumeWinControlLine(line)) {
              forwardWinStderrText?.(`${line}\n`);
            }
          }
          const rest = combined.slice(start);
          if (rest) {
            if (flush) {
              if (!tryConsumeWinControlLine(rest)) {
                forwardWinStderrText?.(rest);
              }
            } else if (
              ctrlPrefix.startsWith(rest) ||
              rest.startsWith(ctrlPrefix)
            ) {
              pendingCtrlBuf = rest;
            } else {
              forwardWinStderrText?.(rest);
            }
          }
        };

        forwardWinStderrText = (text) => stderrScanner.consumeText(text, false);
        forwardWinStderrEnd = onStderrEnd;
        onWindowsControlUpdate = maybeFinishPendingWinExit;

        child.stderr.on("data", (chunk: Buffer | string) => {
          const text = typeof chunk === "string" ? chunk : winStderrDecoder.write(chunk);
          if (text) {
            processWinStderrText(text, false);
          }
        });
        child.stderr.once("end", () => {
          const remaining = winStderrDecoder.end();
          processWinStderrText(remaining, true);
          forwardWinStderrEnd?.();
        });
      } else {
        child.stderr?.on("data", stderrScanner.onData);
        child.stderr?.once("end", onStderrEnd);
      }
    });

    return {
      mode: "local_tunnel",
      publicUrl,
      // Not `async`: concurrent callers share the in-flight promise, succeeded teardowns stay cached,
      // and failed attempts clear the cache in stopProcess() so subsequent close() calls can retry.
      close: closeTransport,
    };
  }
}
