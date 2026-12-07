import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { constants as osConstants } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import {
  TunnelTerminationError,
  type StreamTransportAdapter,
  type TransportHandle,
} from "./types.ts";
import {
  createTunnelDiagnosticBuffer,
  redactTunnelStreamDiagnostics,
  type TunnelDiagnosticBuffer,
  type TunnelDiagnosticStream,
} from "./redact.ts";

export { TunnelTerminationError };

const HTTPS_SCHEME_RE = /https:\/\//gi;
const EMPTY_PORT_AUTHORITY_RE = /^https:\/\/(?:\[[0-9a-f:.]+\]|[^/:?#]+):(?=[/?#]|$)/i;
const VALID_PUBLIC_HOSTNAME_RE =
  /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]{2,})$/i;

function isAsciiWordChar(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x5f /* _ */
  );
}

function isGenericHttpsHardStop(code: number, stopOnSingleQuote: boolean): boolean {
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0a ||
    code === 0x0d ||
    code === 0x0b ||
    code === 0x0c ||
    code === 0x22 /* " */ ||
    (stopOnSingleQuote && code === 0x27 /* ' */) ||
    code === 0x3c /* < */ ||
    code === 0x3e /* > */ ||
    (code > 0x7f && /\s/.test(String.fromCharCode(code)))
  );
}

interface OuterHttpsWrapperState {
  square: number;
  paren: number;
  brace: number;
  doubleQuote: boolean;
  singleQuote: boolean;
}

function updateOuterHttpsWrappers(
  text: string,
  from: number,
  to: number,
  state: OuterHttpsWrapperState,
): void {
  for (let i = from; i < to; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x0a /* \n */ || code === 0x0d /* \r */) {
      state.square = 0;
      state.paren = 0;
      state.brace = 0;
      state.doubleQuote = false;
      state.singleQuote = false;
    } else if (state.doubleQuote && code === 0x5c /* \ */ && i + 1 < to) {
      i += 1;
    } else if (code === 0x22 /* " */ && !state.singleQuote) {
      state.doubleQuote = !state.doubleQuote;
    } else if (code === 0x27 /* ' */) {
      if (state.singleQuote) {
        state.singleQuote = false;
      } else if (i === 0 || !isAsciiWordChar(text.charCodeAt(i - 1))) {
        state.singleQuote = true;
      }
    } else if (code === 0x5b /* [ */) {
      state.square += 1;
    } else if (code === 0x5d /* ] */) {
      if (state.square > 0) state.square -= 1;
    } else if (code === 0x28 /* ( */) {
      state.paren += 1;
    } else if (code === 0x29 /* ) */) {
      if (state.paren > 0) state.paren -= 1;
    } else if (code === 0x7b /* { */) {
      state.brace += 1;
    } else if (code === 0x7d /* } */) {
      if (state.brace > 0) state.brace -= 1;
    }
  }
}

/**
 * Linear-time token scanner starting right after `https://` that preserves balanced
 * `[...]` (IPv6 literals like `[::1]` and bracketed query parameters like `item[]=dummy`),
 * `(...)`, and `{...}`, stopping on hard delimiters (`[\s"<>]`), an enclosing `'`, or a
 * closing `]` / `)` / `}` ONLY when the surrounding log line actually opened a matching
 * wrapper before the URL.
 */
function scanGenericHttpsToken(
  scanWindow: string,
  restStart: number,
  outer: OuterHttpsWrapperState,
  stopOnSingleQuote: boolean,
): { end: number; hasImmediateDelimiter: boolean } {
  const len = scanWindow.length;
  let innerSquare = 0;
  let innerParen = 0;
  let innerBrace = 0;
  let i = restStart;

  while (i < len) {
    const code = scanWindow.charCodeAt(i);
    if (isGenericHttpsHardStop(code, stopOnSingleQuote)) {
      return { end: i, hasImmediateDelimiter: true };
    }
    if (code === 0x5b /* [ */) {
      innerSquare += 1;
    } else if (code === 0x5d /* ] */) {
      if (innerSquare > 0) {
        innerSquare -= 1;
      } else if (outer.square > 0) {
        return { end: i, hasImmediateDelimiter: true };
      }
    } else if (code === 0x28 /* ( */) {
      innerParen += 1;
    } else if (code === 0x29 /* ) */) {
      if (innerParen > 0) {
        innerParen -= 1;
      } else if (outer.paren > 0) {
        return { end: i, hasImmediateDelimiter: true };
      }
    } else if (code === 0x7b /* { */) {
      innerBrace += 1;
    } else if (code === 0x7d /* } */) {
      if (innerBrace > 0) {
        innerBrace -= 1;
      } else if (outer.brace > 0) {
        return { end: i, hasImmediateDelimiter: true };
      }
    }
    i += 1;
  }

  return { end: i, hasImmediateDelimiter: false };
}

function isValidGenericHttpsUrl(candidate: string): boolean {
  if (EMPTY_PORT_AUTHORITY_RE.test(candidate)) {
    return false;
  }
  const rawAuthority = candidate.slice("https://".length).split(/[/?#\\]/, 1)[0] ?? "";
  if (rawAuthority.includes("@")) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") {
    return false;
  }
  if (parsed.username || parsed.password) {
    return false;
  }
  const host = parsed.hostname;
  if (!host) {
    return false;
  }
  if (host.startsWith("[") && host.endsWith("]")) {
    return true;
  }
  return VALID_PUBLIC_HOSTNAME_RE.test(host);
}

function normalizeExtractedHttpsUrl(rawToken: string): string {
  if (!rawToken.includes("?") && !rawToken.includes("#")) {
    return rawToken.replace(/\/+$/, "");
  }
  return rawToken;
}

/**
 * Scans `scanWindow` for a complete `https://` URL token bounded immediately by a delimiter
 * (`[\s"'<>]` or a closing `)` / `]` / `}` matching an outer wrapper opened on the same line)
 * or stream EOF, validates it with `new URL(...)`, and preserves explicit `:port`, IPv6
 * literals, path, and `?query` components.
 *
 * @internal Exported for deterministic unit testing.
 */
export function extractGenericHttpsUrl(
  scanWindow: string,
  streamEnded: boolean,
): string | undefined {
  HTTPS_SCHEME_RE.lastIndex = 0;
  const outer: OuterHttpsWrapperState = {
    square: 0,
    paren: 0,
    brace: 0,
    doubleQuote: false,
    singleQuote: false,
  };
  let wrapperCursor = 0;
  let match: RegExpExecArray | null;
  while ((match = HTTPS_SCHEME_RE.exec(scanWindow)) !== null) {
    const start = match.index;
    updateOuterHttpsWrappers(scanWindow, wrapperCursor, start, outer);
    wrapperCursor = start;
    const stopOnSingleQuote =
      outer.singleQuote || (start > 0 && scanWindow.charCodeAt(start - 1) === 0x27 /* ' */);
    const restStart = start + match[0].length;
    const { end, hasImmediateDelimiter } = scanGenericHttpsToken(
      scanWindow,
      restStart,
      outer,
      stopOnSingleQuote,
    );
    HTTPS_SCHEME_RE.lastIndex = Math.max(HTTPS_SCHEME_RE.lastIndex, end);
    if (end === restStart) {
      continue;
    }
    if (!hasImmediateDelimiter && !streamEnded) {
      continue;
    }
    const rawToken = scanWindow.slice(start, end);
    if (!isValidGenericHttpsUrl(rawToken)) {
      continue;
    }
    return normalizeExtractedHttpsUrl(rawToken);
  }
  return undefined;
}

function signalToPosixExitCode(signal: NodeJS.Signals | null | undefined): number | null {
  if (!signal) {
    return null;
  }
  const sigNum = (osConstants.signals as Record<string, number | undefined>)[signal];
  return typeof sigNum === "number" ? 128 + sigNum : null;
}

function formatEarlyExitMessage(
  code: number | null,
  signal: NodeJS.Signals | null,
  diagnostics: {
    stdout: TunnelDiagnosticStream | TunnelDiagnosticBuffer;
    stderr: TunnelDiagnosticStream | TunnelDiagnosticBuffer;
  },
  explicitExitCode?: number | null,
): string {
  const redactedLogs = redactTunnelStreamDiagnostics(diagnostics);
  const outputSuffix = redactedLogs ? ` Output:\n${redactedLogs}` : "";
  if (signal) {
    const derivedCode = explicitExitCode ?? signalToPosixExitCode(signal);
    const codeSuffix = derivedCode !== null ? `, code=${derivedCode}` : "";
    return `Tunnel command exited early (signal=${signal}${codeSuffix}).${outputSuffix}`;
  }
  return `Tunnel command exited early (code=${code ?? "null"}).${outputSuffix}`;
}

export interface PosixGroupInspection {
  /** PIDs in `pgid` in a live (non-zombie, non-dead) state. */
  livePids: number[];
  /** PIDs in `pgid` in zombie (`Z`) or dead (`X`/`x`) state. */
  zombiePids: number[];
  /** True when the process table could be inspected cleanly. */
  inspected: boolean;
}

/** @internal Exported for deterministic unit testing of Linux `/proc/<pid>/stat` parsing. */
export function parseLinuxProcStat(
  statContent: string,
): { state: string; pgrp: number } | undefined {
  const rp = statContent.lastIndexOf(")");
  if (rp < 0 || statContent[rp + 1] !== " ") {
    return undefined;
  }
  const fields = statContent.slice(rp + 2).split(" ");
  if (fields.length < 3) {
    return undefined;
  }
  const state = fields[0]!;
  const pgrp = Number(fields[2]);
  if (!state || !Number.isInteger(pgrp) || pgrp <= 0) {
    return undefined;
  }
  return { state, pgrp };
}

/** @internal Exported for deterministic unit testing of BSD/macOS `ps` output parsing. */
export function parsePsOutputForGroup(
  stdout: string,
  pgid: number,
  excludePids?: ReadonlySet<number>,
): PosixGroupInspection {
  const livePids: number[] = [];
  const zombiePids: number[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 3) continue;
    const pid = Number(parts[0]);
    const pgrp = Number(parts[1]);
    const stat = parts[2]!;
    if (!Number.isInteger(pid) || pgrp !== pgid || excludePids?.has(pid)) {
      continue;
    }
    if (stat.startsWith("Z") || stat.startsWith("X") || stat.startsWith("x")) {
      zombiePids.push(pid);
    } else {
      livePids.push(pid);
    }
  }
  return { livePids, zombiePids, inspected: true };
}

/**
 * Inspects a POSIX process group to distinguish live members from zombie (`Z`) / dead (`X`)
 * entries so an unreaped zombie under a non-reaping PID 1 does not make cleanup fail permanently.
 *
 * @internal Exported for deterministic unit testing.
 */
export function inspectPosixProcessGroup(
  pgid: number,
  options: { procRoot?: string; excludePids?: ReadonlySet<number> } = {},
): PosixGroupInspection {
  const procRoot = options.procRoot;
  const useProc = procRoot !== undefined || existsSync("/proc/self/stat");
  if (useProc) {
    const root = procRoot ?? "/proc";
    try {
      const entries = readdirSync(root);
      const livePids: number[] = [];
      const zombiePids: number[] = [];
      for (const entry of entries) {
        if (!/^\d+$/.test(entry)) continue;
        const pid = Number(entry);
        if (options.excludePids?.has(pid)) continue;
        try {
          const parsed = parseLinuxProcStat(readFileSync(join(root, entry, "stat"), "utf8"));
          if (!parsed || parsed.pgrp !== pgid) continue;
          if (parsed.state === "Z" || parsed.state === "X" || parsed.state === "x") {
            zombiePids.push(pid);
          } else {
            livePids.push(pid);
          }
        } catch {
          // Process exited between readdir and stat read.
        }
      }
      return { livePids, zombiePids, inspected: true };
    } catch {
      return { livePids: [], zombiePids: [], inspected: false };
    }
  }

  try {
    const psPath = existsSync("/bin/ps") ? "/bin/ps" : "ps";
    const res = spawnSync(psPath, ["-o", "pid=,pgid=,stat=", "-ax"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    if (res.error || res.status !== 0 || typeof res.stdout !== "string") {
      return { livePids: [], zombiePids: [], inspected: false };
    }
    const excluded = new Set<number>(options.excludePids ?? []);
    if (typeof res.pid === "number") {
      excluded.add(res.pid);
    }
    return parsePsOutputForGroup(res.stdout, pgid, excluded);
  } catch {
    return { livePids: [], zombiePids: [], inspected: false };
  }
}

export interface WindowsJobTerminationResult {
  terminated: boolean;
  error?: Error;
}

export interface WindowsJobController {
  /**
   * Terminates every process bound to the retained Windows Job Object handle
   * (`TerminateJobObject` + confirming zero active processes + `CloseHandle`)
   * without ever targeting a numeric PID.
   */
  terminateJob(): Promise<WindowsJobTerminationResult>;
  /**
   * Returns true once the retained Job Object has been confirmed empty and closed
   * (either after natural exit of the full process tree or after `terminateJob()`).
   */
  isJobGone?(): boolean;
}

export interface WindowsJobSpawnResult {
  child: ChildProcess;
  job: WindowsJobController;
  stdout?: NodeJS.ReadableStream | null;
  stderr?: NodeJS.ReadableStream | null;
}

export interface SpawnWindowsJobOptions {
  spawnImpl?: typeof spawn;
  env?: NodeJS.ProcessEnv;
  termTimeoutMs?: number;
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
  /** @internal Optional custom `process.kill` implementation (for deterministic unit tests). */
  processKillImpl?: typeof process.kill;
  /** @internal Optional platform override (for deterministic cross-platform unit tests). */
  isWindows?: boolean;
  /** @internal Optional custom Windows Job Object spawner (for deterministic unit tests). */
  windowsJobSpawnImpl?: (command: string) => WindowsJobSpawnResult;
  /** Optional SIGTERM grace window (ms) before escalating to SIGKILL during teardown. */
  termGraceMs?: number;
  /** Optional post-SIGKILL wait window (ms) before failing teardown. */
  killWaitMs?: number;
  /** @internal Optional synthetic `/proc` root override for deterministic POSIX zombie/group tests. */
  posixProcRoot?: string;
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;

const WINDOWS_JOB_CMD_ENV_VAR = "PEEKFEED_TUNNEL_COMMAND";
const WINDOWS_JOB_CMD_EXE_ENV_VAR = "PEEKFEED_TUNNEL_CMD_EXE";
const WINDOWS_JOB_TOKEN_ENV_VAR = "PEEKFEED_JOB_TOKEN";
const POSIX_SUPERVISOR_CMD_ENV_VAR = "PEEKFEED_POSIX_TUNNEL_COMMAND";
const POSIX_SUPERVISOR_PROC_ROOT_ENV_VAR = "PEEKFEED_POSIX_PROC_ROOT";

export interface PosixSupervisorExitInfo {
  code: number | null;
  signal: NodeJS.Signals | null;
  exitCode: number | null;
  hasLiveMembers: boolean;
}

export interface PosixSupervisorTerminationResult {
  terminated: boolean;
  error?: Error;
}

export interface PosixSupervisorController {
  /** Sends explicit SHUTDOWN to the pinned POSIX supervisor and waits for confirmed group-empty ack. */
  shutdown(options?: {
    termGraceMs?: number;
    killWaitMs?: number;
  }): Promise<PosixSupervisorTerminationResult>;
  /** Returns true once the supervisor confirmed the process group is empty and retired. */
  isGroupGone(): boolean;
  /** Subscribe to wrapper child exit info (preserving exact signal name and POSIX exit code). */
  onChildExit(listener: (info: PosixSupervisorExitInfo) => void): () => void;
  /** Subscribe to supervisor child spawn error (e.g. `/bin/sh` failed to spawn). */
  onSpawnError(listener: (err: Error) => void): () => void;
}

export interface PosixSupervisedSpawnResult {
  child: ChildProcess;
  supervisor: PosixSupervisorController;
  controlStream?: NodeJS.ReadableStream | null;
}

const POSIX_SUPERVISOR_SCRIPT = [
  "const { spawn, spawnSync } = require('node:child_process');",
  "const fs = require('node:fs');",
  "const os = require('node:os');",
  `const cmd = process.env.${POSIX_SUPERVISOR_CMD_ENV_VAR} ?? '';`,
  `delete process.env.${POSIX_SUPERVISOR_CMD_ENV_VAR};`,
  `const customProcRoot = process.env.${POSIX_SUPERVISOR_PROC_ROOT_ENV_VAR} || '';`,
  `delete process.env.${POSIX_SUPERVISOR_PROC_ROOT_ENV_VAR};`,
  "const pgid = process.pid;",
  "const shellPath = process.platform === 'android' ? '/system/bin/sh' : '/bin/sh';",
  "const psPath = fs.existsSync('/bin/ps') ? '/bin/ps' : 'ps';",
  "let parentGone = false;",
  "let childExited = false;",
  "let shutdownInProgress = false;",
  "let activeCheck = null;",
  "function sendControl(payload) {",
  "  try { fs.writeSync(3, JSON.stringify(payload) + '\\n'); } catch {}",
  "}",
  "function inspectLiveOtherMembers() {",
  "  const useProc = Boolean(customProcRoot) || fs.existsSync('/proc/self/stat');",
  "  if (useProc) {",
  "    const root = customProcRoot || '/proc';",
  "    try {",
  "      const livePids = [];",
  "      for (const entry of fs.readdirSync(root)) {",
  "        if (!/^\\d+$/.test(entry)) continue;",
  "        const pid = Number(entry);",
  "        if (pid === pgid) continue;",
  "        try {",
  "          const stat = fs.readFileSync(root + '/' + entry + '/stat', 'utf8');",
  "          const rp = stat.lastIndexOf(')');",
  "          if (rp < 0 || stat[rp + 1] !== ' ') continue;",
  "          const fields = stat.slice(rp + 2).split(' ');",
  "          if (fields.length < 3) continue;",
  "          const state = fields[0];",
  "          const pgrp = Number(fields[2]);",
  "          if (pgrp === pgid && state !== 'Z' && state !== 'X' && state !== 'x') {",
  "            livePids.push(pid);",
  "          }",
  "        } catch {}",
  "      }",
  "      return { inspected: true, livePids };",
  "    } catch {",
  "      return { inspected: false, livePids: [] };",
  "    }",
  "  }",
  "  try {",
  "    const res = spawnSync(psPath, ['-o', 'pid=,pgid=,stat=', '-ax'], {",
  "      encoding: 'utf8',",
  "      stdio: ['ignore', 'pipe', 'ignore'],",
  "    });",
  "    if (res.error || res.status !== 0 || typeof res.stdout !== 'string') {",
  "      return { inspected: false, livePids: [] };",
  "    }",
  "    const psPid = res.pid;",
  "    const livePids = [];",
  "    for (const rawLine of res.stdout.split(/\\r?\\n/)) {",
  "      const line = rawLine.trim();",
  "      if (!line) continue;",
  "      const parts = line.split(/\\s+/);",
  "      if (parts.length < 3) continue;",
  "      const pid = Number(parts[0]);",
  "      const pgrp = Number(parts[1]);",
  "      const stat = parts[2];",
  "      if (pgrp === pgid && pid !== pgid && pid !== psPid && !stat.startsWith('Z') && !stat.startsWith('X') && !stat.startsWith('x')) {",
  "        livePids.push(pid);",
  "      }",
  "    }",
  "    return { inspected: true, livePids };",
  "  } catch {",
  "    return { inspected: false, livePids: [] };",
  "  }",
  "}",
  "function isGroupConfirmedEmpty() {",
  "  if (!childExited) return false;",
  "  const info = inspectLiveOtherMembers();",
  "  return info.inspected && info.livePids.length === 0;",
  "}",
  "function beginShutdown(termGraceMs, fromParentGone) {",
  "  if (shutdownInProgress) return;",
  "  shutdownInProgress = true;",
  "  if (isGroupConfirmedEmpty()) {",
  "    sendControl({ type: 'group_gone' });",
  "    process.exit(0);",
  "  }",
  "  if (fromParentGone || parentGone) {",
  "    try { process.kill(-pgid, 'SIGTERM'); } catch {}",
  "  } else {",
  "    // Parent delivers SIGTERM (and, if needed, SIGKILL) strictly to `-pgid` while this",
  "    // supervisor stays alive and pins `pgid` (never signaling individual worker PIDs).",
  "    sendControl({ type: 'term_armed' });",
  "  }",
  "  const termDeadline = Date.now() + Math.max(0, termGraceMs);",
  "  let termTimer = null;",
  "  const finishGone = () => {",
  "    if (termTimer) { clearInterval(termTimer); termTimer = null; }",
  "    activeCheck = null;",
  "    sendControl({ type: 'group_gone' });",
  "    process.exit(0);",
  "  };",
  "  const tickTerm = () => {",
  "    if (isGroupConfirmedEmpty()) {",
  "      finishGone();",
  "      return;",
  "    }",
  "    if (Date.now() >= termDeadline) {",
  "      if (termTimer) { clearInterval(termTimer); termTimer = null; }",
  "      activeCheck = null;",
  "      shutdownInProgress = false;",
  "      if (fromParentGone || parentGone) {",
  "        try { process.kill(-pgid, 'SIGKILL'); } catch {}",
  "        process.exit(1);",
  "      }",
  "      const info = inspectLiveOtherMembers();",
  "      const reason = !childExited",
  "        ? 'child process survived SIGTERM'",
  "        : (!info.inspected ? 'failed to inspect process group' : 'process group members survived SIGTERM');",
  "      sendControl({ type: 'term_timeout', reason });",
  "    }",
  "  };",
  "  activeCheck = tickTerm;",
  "  termTimer = setInterval(tickTerm, 20);",
  "}",
  "// Catch SIGTERM (not SIG_IGN, so exec resets SIGTERM to SIG_DFL in the tunnel shell and workers).",
  "// Keep the supervisor pinned as PGID leader until an explicit SHUTDOWN command or parent EOF.",
  "process.on('SIGTERM', () => {});",
  "let childProc = null;",
  "try {",
  "  childProc = spawn(shellPath, ['-c', cmd], { stdio: ['ignore', 'inherit', 'inherit'] });",
  "} catch (err) {",
  "  childExited = true;",
  "  sendControl({ type: 'spawn_error', message: err && err.message ? String(err.message) : String(err) });",
  "}",
  "// Immediately release the supervisor's copies of stdout (fd 1) and stderr (fd 2) so ONLY the",
  "// tunnel child owns the pipe write ends and closing stdout/stderr propagates EOF immediately.",
  "try { fs.closeSync(1); } catch {}",
  "try { fs.closeSync(2); } catch {}",
  "try { fs.openSync('/dev/null', 'w'); } catch {}",
  "try { fs.openSync('/dev/null', 'w'); } catch {}",
  "if (childProc) {",
  "  childProc.once('error', (err) => {",
  "    childExited = true;",
  "    sendControl({ type: 'spawn_error', message: err && err.message ? String(err.message) : String(err) });",
  "    if (activeCheck) activeCheck();",
  "  });",
  "  childProc.once('exit', (code, signal) => {",
  "    childExited = true;",
  "    const sigNum = signal && os.constants && os.constants.signals ? os.constants.signals[signal] : undefined;",
  "    const exitCode = code !== null ? code : (typeof sigNum === 'number' ? 128 + sigNum : null);",
  "    const info = inspectLiveOtherMembers();",
  "    const hasLiveMembers = !info.inspected || info.livePids.length > 0;",
  "    sendControl({",
  "      type: 'child_exit',",
  "      code: code !== null ? code : null,",
  "      signal: signal || null,",
  "      exitCode,",
  "      hasLiveMembers,",
  "    });",
  "    if (activeCheck) activeCheck();",
  "  });",
  "}",
  "let stdinBuf = '';",
  "process.stdin.setEncoding('utf8');",
  "process.stdin.on('data', (chunk) => {",
  "  stdinBuf += chunk;",
  "  let nl;",
  "  while ((nl = stdinBuf.indexOf('\\n')) !== -1) {",
  "    const line = stdinBuf.slice(0, nl).trim();",
  "    stdinBuf = stdinBuf.slice(nl + 1);",
  "    const m = /^SHUTDOWN(?::(\\d+)(?::(\\d+))?)?$/.exec(line);",
  "    if (m) {",
  "      const tg = m[1] !== undefined ? Number(m[1]) : 2000;",
  "      beginShutdown(tg, false);",
  "    }",
  "  }",
  "});",
  "function onParentGone() {",
  "  if (parentGone) return;",
  "  parentGone = true;",
  "  if (shutdownInProgress) {",
  "    try { process.kill(-pgid, 'SIGTERM'); } catch {}",
  "    return;",
  "  }",
  "  beginShutdown(1500, true);",
  "}",
  "process.stdin.on('end', onParentGone);",
  "process.stdin.on('close', onParentGone);",
  "process.stdin.resume();",
].join("\n");

/**
 * Spawns a POSIX tunnel shell command under a lightweight detached process-group supervisor.
 *
 * - Immediately closes the supervisor's inherited stdout/stderr descriptors after spawning
 *   `/bin/sh`, so child stdout/stderr EOF propagates to the parent without masking.
 * - Keeps the supervisor pinned as process-group leader (`pid === pgid`) for the entire handle
 *   lifetime (never auto-exiting on a `/proc` race during worker handoffs).
 * - Uses a dedicated control channel (stdin + fd 3) to report child exit diagnostics (including
 *   exact signal names and `128 + signum` codes) and to perform an explicit `SHUTDOWN` ->
 *   `group_gone` handshake that ignores dead/zombie (`Z`) entries in non-reaping containers.
 */
export function spawnPosixSupervisedCommand(
  command: string,
  options: {
    spawnImpl?: typeof spawn;
    env?: NodeJS.ProcessEnv;
    procRoot?: string;
    processKillImpl?: typeof process.kill;
  } = {},
): PosixSupervisedSpawnResult {
  if (command.includes("\0")) {
    throw new Error("Tunnel command must not contain NUL bytes");
  }
  const spawnFn = options.spawnImpl ?? spawn;
  const killProcess = options.processKillImpl ?? process.kill;
  const childEnv: NodeJS.ProcessEnv = {
    ...(options.env ?? process.env),
    [POSIX_SUPERVISOR_CMD_ENV_VAR]: command,
  };
  if (options.procRoot !== undefined) {
    childEnv[POSIX_SUPERVISOR_PROC_ROOT_ENV_VAR] = options.procRoot;
  } else {
    delete childEnv[POSIX_SUPERVISOR_PROC_ROOT_ENV_VAR];
  }

  const child = spawnFn(process.execPath, ["-e", POSIX_SUPERVISOR_SCRIPT], {
    detached: true,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe", "pipe"],
    env: childEnv,
  });

  if (child.stdin && typeof child.stdin.on === "function") {
    child.stdin.on("error", () => {
      // Ignore EPIPE when supervisor exits before stdin is destroyed.
    });
  }

  const controlStream = (child.stdio?.[3] as NodeJS.ReadableStream | null | undefined) ?? null;
  let groupGone = false;
  let supervisorExited = child.exitCode !== null || Boolean(child.signalCode);
  let lastChildExit: PosixSupervisorExitInfo | undefined;
  let lastSpawnError: Error | undefined;
  let lastControlError: Error | undefined;
  const childExitListeners = new Set<(info: PosixSupervisorExitInfo) => void>();
  const spawnErrorListeners = new Set<(err: Error) => void>();

  interface PendingShutdownWaiter {
    resolve: (res: PosixSupervisorTerminationResult) => void;
    onTermArmed: () => void;
    onTermTimeout: (reason: string) => void;
    onControlEnded: () => void;
  }
  const pendingShutdownWaiters: PendingShutdownWaiter[] = [];
  let inFlightShutdown: Promise<PosixSupervisorTerminationResult> | undefined;

  const toError = (err: unknown): Error | undefined => {
    if (err === undefined || err === null) return undefined;
    return err instanceof Error ? err : new Error(String(err));
  };

  const settleWaiters = (res: PosixSupervisorTerminationResult) => {
    while (pendingShutdownWaiters.length > 0) {
      const w = pendingShutdownWaiters.shift()!;
      w.resolve(res);
    }
  };

  const handleControlLine = (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      return;
    }
    if (msg.type === "child_exit") {
      const info: PosixSupervisorExitInfo = {
        code: typeof msg.code === "number" ? msg.code : null,
        signal: typeof msg.signal === "string" ? (msg.signal as NodeJS.Signals) : null,
        exitCode: typeof msg.exitCode === "number" ? msg.exitCode : null,
        hasLiveMembers: msg.hasLiveMembers === true,
      };
      lastChildExit = info;
      for (const listener of childExitListeners) {
        listener(info);
      }
    } else if (msg.type === "spawn_error") {
      const err = new Error(
        typeof msg.message === "string" && msg.message.length > 0
          ? msg.message
          : "POSIX tunnel supervisor failed to spawn shell",
      );
      lastSpawnError = err;
      for (const listener of spawnErrorListeners) {
        listener(err);
      }
    } else if (msg.type === "term_armed") {
      for (const waiter of [...pendingShutdownWaiters]) {
        waiter.onTermArmed();
      }
    } else if (msg.type === "term_timeout") {
      const reason =
        typeof msg.reason === "string" && msg.reason.length > 0
          ? msg.reason
          : "process group members survived SIGTERM";
      for (const waiter of [...pendingShutdownWaiters]) {
        waiter.onTermTimeout(reason);
      }
    } else if (msg.type === "group_gone") {
      groupGone = true;
      void waitForExit(child, 500).then(() => {
        settleWaiters({ terminated: true });
      });
    } else if (msg.type === "shutdown_failed") {
      const err = new Error(
        typeof msg.reason === "string" && msg.reason.length > 0
          ? msg.reason
          : "POSIX supervisor could not confirm process group termination",
      );
      lastControlError = err;
      settleWaiters({ terminated: false, error: err });
    }
  };

  if (controlStream) {
    const decoder = new StringDecoder("utf8");
    let ctrlBuf = "";
    const flushControl = (text: string, ended: boolean) => {
      if (text.length > 0) {
        ctrlBuf += text;
        let nl: number;
        while ((nl = ctrlBuf.indexOf("\n")) !== -1) {
          const line = ctrlBuf.slice(0, nl);
          ctrlBuf = ctrlBuf.slice(nl + 1);
          handleControlLine(line);
        }
      }
      if (ended) {
        if (ctrlBuf.trim().length > 0) {
          handleControlLine(ctrlBuf);
          ctrlBuf = "";
        }
        for (const waiter of [...pendingShutdownWaiters]) {
          waiter.onControlEnded();
        }
      }
    };
    controlStream.on("data", (chunk: Buffer | string) => {
      const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
      flushControl(text, false);
    });
    controlStream.once("end", () => {
      flushControl(decoder.end(), true);
    });
    controlStream.once("close", () => {
      flushControl(decoder.end(), true);
    });
    controlStream.on("error", () => {
      flushControl("", true);
    });
  }

  const markSupervisorExited = () => {
    supervisorExited = true;
    if (!groupGone) {
      for (const waiter of [...pendingShutdownWaiters]) {
        waiter.onControlEnded();
      }
    }
  };
  child.once("exit", markSupervisorExited);
  child.once("error", markSupervisorExited);

  const supervisor: PosixSupervisorController = {
    isGroupGone: () => groupGone,
    onChildExit(listener) {
      childExitListeners.add(listener);
      if (lastChildExit) {
        listener(lastChildExit);
      }
      return () => {
        childExitListeners.delete(listener);
      };
    },
    onSpawnError(listener) {
      spawnErrorListeners.add(listener);
      if (lastSpawnError) {
        listener(lastSpawnError);
      }
      return () => {
        spawnErrorListeners.delete(listener);
      };
    },
    shutdown(shutdownOpts = {}): Promise<PosixSupervisorTerminationResult> {
      if (groupGone) {
        return Promise.resolve({ terminated: true });
      }
      if (inFlightShutdown) {
        return inFlightShutdown;
      }

      const runShutdown = async (): Promise<PosixSupervisorTerminationResult> => {
        const termGraceMs = Math.max(0, Math.floor(shutdownOpts.termGraceMs ?? TERM_GRACE_MS));
        const killWaitMs = Math.max(0, Math.floor(shutdownOpts.killWaitMs ?? KILL_WAIT_MS));
        const pid = child.pid;
        const canSignalPid =
          pid !== undefined && Number.isInteger(pid) && pid > 1 && pid !== process.pid;

        const hasSupervisorExited = (): boolean =>
          supervisorExited || child.exitCode !== null || Boolean(child.signalCode);

        const escalateToSigkill = async (
          priorError?: unknown,
          fallbackReason = "process group members survived SIGKILL",
        ): Promise<PosixSupervisorTerminationResult> => {
          if (groupGone) {
            return { terminated: true };
          }
          if (hasSupervisorExited()) {
            supervisorExited = true;
            if (!canSignalPid || !isGroupAlive(pid, killProcess, options.procRoot)) {
              groupGone = true;
              return { terminated: true };
            }
            return {
              terminated: false,
              error:
                toError(priorError) ??
                lastControlError ??
                new Error(
                  `Cannot safely terminate POSIX tunnel process group (pgid=${pid}): supervisor exited before confirming cleanup`,
                ),
            };
          }
          // Supervisor is still alive, so `-pid` is guaranteed to be our owned process group.
          // Always signal the group atomically (`-pid`) rather than enumerating individual worker PIDs.
          if (canSignalPid) {
            const killRes = sendGroupSignal(pid, "SIGKILL", killProcess);
            if (killRes.esrch) {
              groupGone = true;
              await waitForExit(child, 500);
              if (priorError) {
                return { terminated: false, error: toError(priorError) };
              }
              return { terminated: true };
            }
            const signalError = killRes.error ?? priorError;
            if (signalError) {
              return { terminated: false, error: toError(signalError) };
            }
            const gone = await waitForGroupGone(
              pid,
              killWaitMs,
              killProcess,
              () => groupGone,
              options.procRoot,
            );
            if (gone) {
              groupGone = true;
              await waitForExit(child, 500);
              return { terminated: true };
            }
          }
          return {
            terminated: false,
            error: lastControlError ?? new Error(fallbackReason),
          };
        };

        if (
          hasSupervisorExited() ||
          !child.stdin ||
          child.stdin.destroyed ||
          !child.stdin.writable
        ) {
          return escalateToSigkill(undefined, "POSIX supervisor control pipe unavailable");
        }

        const termHandshakeTimeoutMs = Math.max(1000, termGraceMs + 1000);
        return new Promise<PosixSupervisorTerminationResult>((resolveDone) => {
          let done = false;
          let escalating = false;
          let endDrainTimer: ReturnType<typeof setTimeout> | undefined;

          const detachWaiter = () => {
            clearTimeout(timer);
            if (endDrainTimer !== undefined) {
              clearTimeout(endDrainTimer);
              endDrainTimer = undefined;
            }
            const idx = pendingShutdownWaiters.indexOf(waiter);
            if (idx >= 0) pendingShutdownWaiters.splice(idx, 1);
          };

          const finish = (res: PosixSupervisorTerminationResult) => {
            if (done) return;
            done = true;
            detachWaiter();
            resolveDone(res);
          };

          const beginEscalation = (priorError?: unknown, reason?: string) => {
            if (done || escalating) return;
            escalating = true;
            detachWaiter();
            void escalateToSigkill(priorError, reason).then(finish);
          };

          const waiter: PendingShutdownWaiter = {
            resolve: finish,
            onTermArmed() {
              if (done || escalating || groupGone) return;
              if (hasSupervisorExited() || !canSignalPid) {
                beginEscalation(undefined, "POSIX supervisor exited before SIGTERM");
                return;
              }
              const termRes = sendGroupSignal(pid, "SIGTERM", killProcess);
              if (termRes.esrch) {
                groupGone = true;
                escalating = true;
                detachWaiter();
                void waitForExit(child, 500).then(() => finish({ terminated: true }));
                return;
              }
              if (termRes.error) {
                beginEscalation(termRes.error);
              }
            },
            onTermTimeout() {
              beginEscalation(undefined, "process group members survived SIGKILL");
            },
            onControlEnded() {
              if (done || escalating || groupGone) return;
              if (endDrainTimer === undefined) {
                endDrainTimer = setTimeout(() => {
                  beginEscalation(undefined, "POSIX supervisor control channel closed");
                }, 50);
              }
            },
          };

          const timer = setTimeout(() => {
            beginEscalation(
              undefined,
              `Timed out after ${termHandshakeTimeoutMs}ms waiting for POSIX supervisor shutdown`,
            );
          }, termHandshakeTimeoutMs);

          pendingShutdownWaiters.push(waiter);
          try {
            child.stdin!.write(`SHUTDOWN:${termGraceMs}:${killWaitMs}\n`, (writeErr) => {
              if (writeErr && !groupGone) {
                waiter.onControlEnded();
              }
            });
          } catch {
            if (!groupGone) {
              waiter.onControlEnded();
            }
          }
        });
      };

      const promise = runShutdown().finally(() => {
        if (inFlightShutdown === promise) {
          inFlightShutdown = undefined;
        }
      });
      inFlightShutdown = promise;
      return promise;
    },
  };

  return {
    child,
    supervisor,
    controlStream,
  };
}

const WINDOWS_JOB_SUPERVISOR_PS_SCRIPT = [
  "$ErrorActionPreference = 'Stop';",
  `$cmd = $env:${WINDOWS_JOB_CMD_ENV_VAR};`,
  `$cmdExe = $env:${WINDOWS_JOB_CMD_EXE_ENV_VAR};`,
  `$tok = $env:${WINDOWS_JOB_TOKEN_ENV_VAR};`,
  `Remove-Item -Path Env:${WINDOWS_JOB_CMD_ENV_VAR} -ErrorAction SilentlyContinue;`,
  `Remove-Item -Path Env:${WINDOWS_JOB_CMD_EXE_ENV_VAR} -ErrorAction SilentlyContinue;`,
  `Remove-Item -Path Env:${WINDOWS_JOB_TOKEN_ENV_VAR} -ErrorAction SilentlyContinue;`,
  "$code = @'",
  "using System;",
  "using System.Runtime.InteropServices;",
  "using System.Text;",
  "using System.Threading;",
  "public static class PeekfeedWinJob {",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; [MarshalAs(UnmanagedType.Bool)] public bool bInheritHandle; }",
  "  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]",
  "  struct STARTUPINFOW { public int cb; public string lpReserved; public string lpDesktop; public string lpTitle; public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute; public int dwFlags; public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public uint dwProcessId; public uint dwThreadId; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  struct JOBOBJECT_BASIC_LIMIT_INFORMATION { public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  struct IO_COUNTERS { public ulong ReadOperationCount; public ulong WriteOperationCount; public ulong OtherOperationCount; public ulong ReadTransferCount; public ulong WriteTransferCount; public ulong OtherTransferCount; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION { public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit; public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed; }",
  "  [StructLayout(LayoutKind.Sequential)]",
  "  struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION { public long TotalUserTime; public long TotalKernelTime; public long ThisPeriodTotalUserTime; public long ThisPeriodTotalKernelTime; public uint TotalPageFaultCount; public uint TotalProcesses; public uint ActiveProcesses; public uint TotalTerminatedProcesses; }",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpInfo, uint cbLength);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool QueryInformationJobObject(IntPtr hJob, int infoClass, out JOBOBJECT_BASIC_ACCOUNTING_INFORMATION lpInfo, uint cbLength, out uint lpReturnLength);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool CreateProcessW(string lpApplicationName, StringBuilder lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFOW lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern uint ResumeThread(IntPtr hThread);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool CloseHandle(IntPtr hObject);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern IntPtr GetStdHandle(int nStdHandle);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);",
  "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, ref SECURITY_ATTRIBUTES lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);",
  "  [DllImport(\"kernel32.dll\", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);",
  "  static bool IsJobEmpty(IntPtr hJob) {",
  "    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct;",
  "    uint retLen;",
  "    if (!QueryInformationJobObject(hJob, 1, out acct, (uint)Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)), out retLen)) return false;",
  "    return acct.ActiveProcesses == 0;",
  "  }",
  "  static void EmitControl(string tok, string tag) {",
  "    Console.Error.Write(\"\\n[peekfeed-job:\" + tok + \":\" + tag + \"]\\n\");",
  "    Console.Error.Flush();",
  "  }",
  "  public static int Run(string cmdExe, string command, string tok) {",
  "    IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null);",
  "    if (hJob == IntPtr.Zero) { EmitControl(tok, \"ERROR:create_job_\" + Marshal.GetLastWin32Error()); return 101; }",
  "    var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();",
  "    ext.BasicLimitInformation.LimitFlags = 0x00002000u;",
  "    if (!SetInformationJobObject(hJob, 9, ref ext, (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))) {",
  "      int err = Marshal.GetLastWin32Error(); CloseHandle(hJob); EmitControl(tok, \"ERROR:set_job_limits_\" + err); return 102;",
  "    }",
  "    IntPtr hStdin = GetStdHandle(-10);",
  "    IntPtr hStdout = GetStdHandle(-11);",
  "    IntPtr hStderr = GetStdHandle(-12);",
  "    if (hStdin != IntPtr.Zero && hStdin != new IntPtr(-1)) SetHandleInformation(hStdin, 1u, 0u);",
  "    if (hStdout != IntPtr.Zero && hStdout != new IntPtr(-1)) SetHandleInformation(hStdout, 1u, 1u);",
  "    if (hStderr != IntPtr.Zero && hStderr != new IntPtr(-1)) SetHandleInformation(hStderr, 1u, 1u);",
  "    var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), lpSecurityDescriptor = IntPtr.Zero, bInheritHandle = true };",
  "    IntPtr hNul = CreateFileW(\"NUL\", 0x80000000u, 3u, ref sa, 3u, 0u, IntPtr.Zero);",
  "    var si = new STARTUPINFOW();",
  "    si.cb = Marshal.SizeOf(typeof(STARTUPINFOW));",
  "    si.dwFlags = 0x00000100;",
  "    si.hStdInput = (hNul != IntPtr.Zero && hNul != new IntPtr(-1)) ? hNul : IntPtr.Zero;",
  "    si.hStdOutput = hStdout;",
  "    si.hStdError = hStderr;",
  "    var cmdLine = new StringBuilder(\"\\\"\" + cmdExe + \"\\\" /d /s /c \\\"\" + command + \"\\\"\");",
  "    PROCESS_INFORMATION pi;",
  "    if (!CreateProcessW(cmdExe, cmdLine, IntPtr.Zero, IntPtr.Zero, true, 0x08000004u, IntPtr.Zero, null, ref si, out pi)) {",
  "      int err = Marshal.GetLastWin32Error();",
  "      if (hNul != IntPtr.Zero && hNul != new IntPtr(-1)) CloseHandle(hNul);",
  "      CloseHandle(hJob); EmitControl(tok, \"ERROR:create_process_\" + err); return 103;",
  "    }",
  "    if (hNul != IntPtr.Zero && hNul != new IntPtr(-1)) CloseHandle(hNul);",
  "    if (!AssignProcessToJobObject(hJob, pi.hProcess)) {",
  "      int err = Marshal.GetLastWin32Error();",
  "      TerminateProcess(pi.hProcess, 1u); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(hJob);",
  "      EmitControl(tok, \"ERROR:assign_job_\" + err); return 104;",
  "    }",
  "    if (ResumeThread(pi.hThread) == 0xFFFFFFFFu) {",
  "      int err = Marshal.GetLastWin32Error();",
  "      TerminateJobObject(hJob, 1u); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(hJob);",
  "      EmitControl(tok, \"ERROR:resume_thread_\" + err); return 105;",
  "    }",
  "    CloseHandle(pi.hThread);",
  "    object gate = new object();",
  "    bool done = false;",
  "    bool eofRequested = false;",
  "    int terminateRequests = 0;",
  "    var ctrlThread = new Thread(() => {",
  "      while (true) {",
  "        string line = null;",
  "        try { line = Console.In.ReadLine(); } catch { line = null; }",
  "        if (line == null) {",
  "          lock (gate) { if (done) return; eofRequested = true; }",
  "          return;",
  "        }",
  "        if (line.Trim() == \"TERMINATE\") {",
  "          lock (gate) { if (done) return; terminateRequests++; }",
  "        }",
  "      }",
  "    });",
  "    ctrlThread.IsBackground = true;",
  "    ctrlThread.Start();",
  "    bool shellExited = false;",
  "    uint exitCode = 0;",
  "    while (true) {",
  "      bool doTerminate = false;",
  "      bool doEof = false;",
  "      lock (gate) {",
  "        if (terminateRequests > 0) { terminateRequests--; doTerminate = true; }",
  "        else if (eofRequested) { doEof = true; done = true; }",
  "      }",
  "      if (doTerminate) {",
  "        if (IsJobEmpty(hJob)) {",
  "          lock (gate) { done = true; }",
  "          CloseHandle(pi.hProcess); CloseHandle(hJob);",
  "          EmitControl(tok, \"JOB_GONE\");",
  "          return 0;",
  "        }",
  "        if (!TerminateJobObject(hJob, 1u)) {",
  "          EmitControl(tok, \"TERM_FAILED:win32_\" + Marshal.GetLastWin32Error());",
  "          continue;",
  "        }",
  "        int waited = 0;",
  "        while (!IsJobEmpty(hJob) && waited < 5000) { Thread.Sleep(20); waited += 20; }",
  "        if (IsJobEmpty(hJob)) {",
  "          lock (gate) { done = true; }",
  "          CloseHandle(pi.hProcess); CloseHandle(hJob);",
  "          EmitControl(tok, \"JOB_GONE\");",
  "          return 0;",
  "        }",
  "        EmitControl(tok, \"TERM_FAILED:active_processes_remaining\");",
  "        continue;",
  "      }",
  "      if (doEof) {",
  "        TerminateJobObject(hJob, 1u);",
  "        CloseHandle(pi.hProcess); CloseHandle(hJob);",
  "        return 1;",
  "      }",
  "      if (!shellExited) {",
  "        uint waitRes = WaitForSingleObject(pi.hProcess, 50u);",
  "        if (waitRes == 0u) {",
  "          GetExitCodeProcess(pi.hProcess, out exitCode);",
  "          shellExited = true;",
  "        } else {",
  "          if (waitRes != 0x00000102u) Thread.Sleep(50);",
  "          continue;",
  "        }",
  "      }",
  "      if (IsJobEmpty(hJob)) {",
  "        lock (gate) { done = true; }",
  "        CloseHandle(pi.hProcess); CloseHandle(hJob);",
  "        EmitControl(tok, \"JOB_GONE\");",
  "        return (int)exitCode;",
  "      }",
  "      Thread.Sleep(50);",
  "    }",
  "  }",
  "}",
  "'@;",
  "Add-Type -TypeDefinition $code -Language CSharp;",
  "exit ([PeekfeedWinJob]::Run($cmdExe, $cmd, $tok))",
].join("\n");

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
      `Cannot resolve trusted Windows system tool "${relPath}": SystemRoot/WINDIR must be an absolute Windows drive path without traversal segments`,
    );
  }
  return `${trustedRoot}\\${relPath}`;
}

const WINDOWS_JOB_CONTROL_PAYLOAD_MAX_LEN = 128;

/** @internal Exported for deterministic unit testing of bounded incremental Windows stderr framing. */
export interface WindowsJobStderrFramer {
  push(chunk: Buffer | string): void;
  finish(): void;
  getBufferedCandidateLength(): number;
  readonly maxBufferedCandidateLength: number;
}

/**
 * Incrementally forwards ordinary Windows tunnel stderr without waiting for newlines,
 * retaining at most a bounded line-start candidate prefix that could still match a
 * supervisor control frame (`[peekfeed-job:<token>:<tag>]\n`).
 *
 * @internal Exported for deterministic unit testing.
 */
export function createWindowsJobStderrFramer(options: {
  controlPrefix: string;
  onControlLine: (line: string) => boolean;
  onOutput: (text: string) => void;
}): WindowsJobStderrFramer {
  const { controlPrefix, onControlLine, onOutput } = options;
  const maxCandidateLen = controlPrefix.length + WINDOWS_JOB_CONTROL_PAYLOAD_MAX_LEN;
  const decoder = new StringDecoder("utf8");
  let atLineStart = true;
  let candidate = "";
  let finished = false;

  const isCandidatePrefix = (buf: string): boolean => {
    if (buf.length === 0) return true;
    if (buf.length > maxCandidateLen) return false;
    if (buf.length <= controlPrefix.length) {
      return controlPrefix.startsWith(buf);
    }
    if (!buf.startsWith(controlPrefix)) {
      return false;
    }
    const rest = buf.slice(controlPrefix.length);
    return (
      "JOB_GONE]".startsWith(rest) ||
      "JOB_GONE]\r".startsWith(rest) ||
      "TERM_FAILED:".startsWith(rest) ||
      rest.startsWith("TERM_FAILED:") ||
      "ERROR:".startsWith(rest) ||
      rest.startsWith("ERROR:")
    );
  };

  const processText = (text: string): void => {
    let pos = 0;
    while (pos < text.length) {
      const nlIdx = text.indexOf("\n", pos);
      if (!atLineStart) {
        if (nlIdx === -1) {
          onOutput(pos === 0 ? text : text.slice(pos));
          return;
        }
        onOutput(text.slice(pos, nlIdx + 1));
        pos = nlIdx + 1;
        atLineStart = true;
        continue;
      }

      if (nlIdx !== -1) {
        const lineLen = nlIdx - pos;
        if (candidate.length + lineLen > maxCandidateLen) {
          if (candidate.length > 0) {
            onOutput(candidate);
            candidate = "";
          }
          onOutput(text.slice(pos, nlIdx + 1));
        } else {
          const fullLine = candidate + text.slice(pos, nlIdx);
          candidate = "";
          if (!onControlLine(fullLine)) {
            onOutput(`${fullLine}\n`);
          }
        }
        pos = nlIdx + 1;
        atLineStart = true;
        continue;
      }

      const piece = pos === 0 ? text : text.slice(pos);
      if (candidate.length + piece.length > maxCandidateLen) {
        if (candidate.length > 0) {
          onOutput(candidate);
          candidate = "";
        }
        onOutput(piece);
        atLineStart = false;
        return;
      }
      const nextCandidate = candidate + piece;
      if (isCandidatePrefix(nextCandidate)) {
        candidate = nextCandidate;
      } else {
        candidate = "";
        atLineStart = false;
        onOutput(nextCandidate);
      }
      return;
    }
  };

  return {
    push(chunk: Buffer | string): void {
      if (finished) return;
      const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
      if (text.length > 0) {
        processText(text);
      }
    },
    finish(): void {
      if (finished) return;
      finished = true;
      const tailDecoded = decoder.end();
      if (tailDecoded.length > 0) {
        processText(tailDecoded);
      }
      if (candidate.length > 0) {
        const tail = candidate;
        candidate = "";
        if (!onControlLine(tail)) {
          onOutput(tail);
        }
      }
    },
    getBufferedCandidateLength(): number {
      return candidate.length;
    },
    maxBufferedCandidateLength: maxCandidateLen,
  };
}

/**
 * Spawns a Windows shell command inside a lifetime-bound Win32 Job Object
 * (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) via a zero-dependency PowerShell supervisor.
 * Teardown signals the supervisor to invoke `TerminateJobObject` on the retained handle
 * and confirm `ActiveProcesses == 0`, eliminating numeric-PID reuse races completely.
 */
export function spawnWindowsJobCommand(
  command: string,
  options: SpawnWindowsJobOptions = {},
): WindowsJobSpawnResult {
  if (command.includes("\0")) {
    throw new Error("Tunnel command must not contain NUL bytes");
  }
  const env = options.env ?? process.env;
  const powershellPath = resolveWindowsSystemExe(
    "System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    env,
  );
  const cmdExePath = resolveWindowsSystemExe("System32\\cmd.exe", env);
  const token = randomBytes(16).toString("hex");
  const spawnFn = options.spawnImpl ?? spawn;
  const termTimeoutMs = options.termTimeoutMs ?? TERM_GRACE_MS + KILL_WAIT_MS;

  const child = spawnFn(
    powershellPath,
    ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_JOB_SUPERVISOR_PS_SCRIPT],
    {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: {
        ...env,
        [WINDOWS_JOB_CMD_ENV_VAR]: command,
        [WINDOWS_JOB_CMD_EXE_ENV_VAR]: cmdExePath,
        [WINDOWS_JOB_TOKEN_ENV_VAR]: token,
      },
    },
  );

  interface PendingTermWaiter {
    resolve: (res: WindowsJobTerminationResult) => void;
    onPipeError?: (err: Error) => void;
  }

  const filteredStderr = new PassThrough();
  const controlPrefix = `[peekfeed-job:${token}:`;
  let jobGone = false;
  let supervisorExited = child.exitCode !== null || Boolean(child.signalCode);
  let stderrEnded = !child.stderr;
  let stdinError: Error | undefined;
  let lastSupervisorError: Error | undefined;
  let pendingTermWaiters: PendingTermWaiter[] = [];

  const settlePendingTermWaiters = (res: WindowsJobTerminationResult) => {
    const waiters = pendingTermWaiters;
    pendingTermWaiters = [];
    for (const waiter of waiters) {
      waiter.resolve(res);
    }
  };

  const maybeSettleStopped = () => {
    if (jobGone) {
      settlePendingTermWaiters({ terminated: true });
      return;
    }
    if ((supervisorExited || stdinError) && stderrEnded) {
      settlePendingTermWaiters({
        terminated: false,
        error:
          lastSupervisorError ??
          new Error("Windows Job Object supervisor exited without confirming job termination"),
      });
    }
  };

  const normalizeControlPipeError = (err: unknown): Error =>
    err instanceof Error
      ? err
      : new Error(`Failed to signal Windows Job Object supervisor: ${String(err)}`);

  const recordControlPipeError = (err: unknown): Error => {
    const normalized = normalizeControlPipeError(err);
    stdinError ??= normalized;
    lastSupervisorError ??= normalized;
    maybeSettleStopped();
    if (!jobGone && !stderrEnded) {
      for (const waiter of [...pendingTermWaiters]) {
        waiter.onPipeError?.(normalized);
      }
    }
    return normalized;
  };

  if (child.stdin && typeof child.stdin.on === "function") {
    child.stdin.on("error", (err: unknown) => {
      recordControlPipeError(err);
    });
  }

  const handleControlLine = (line: string): boolean => {
    const trimmed = line.replace(/\r$/, "");
    if (!trimmed.startsWith(controlPrefix) || !trimmed.endsWith("]")) {
      return false;
    }
    const payload = trimmed.slice(controlPrefix.length, -1);
    if (payload === "JOB_GONE") {
      jobGone = true;
      settlePendingTermWaiters({ terminated: true });
      return true;
    }
    if (payload.startsWith("TERM_FAILED:")) {
      const reason = payload.slice("TERM_FAILED:".length) || "unknown";
      const err = new Error(`Windows Job Object termination failed (${reason})`);
      lastSupervisorError = err;
      settlePendingTermWaiters({ terminated: false, error: err });
      return true;
    }
    if (payload.startsWith("ERROR:")) {
      const reason = payload.slice("ERROR:".length) || "unknown";
      const err = new Error(`Windows Job Object supervisor error (${reason})`);
      lastSupervisorError = err;
      settlePendingTermWaiters({ terminated: false, error: err });
      return true;
    }
    return false;
  };

  const stderrFramer = createWindowsJobStderrFramer({
    controlPrefix,
    onControlLine: handleControlLine,
    onOutput: (text: string) => {
      if (!filteredStderr.destroyed && !filteredStderr.writableEnded) {
        filteredStderr.write(text);
      }
    },
  });
  const finishStderr = () => {
    if (stderrEnded) return;
    stderrEnded = true;
    stderrFramer.finish();
    if (!filteredStderr.destroyed && !filteredStderr.writableEnded) {
      filteredStderr.end();
    }
    maybeSettleStopped();
  };

  if (child.stderr) {
    child.stderr.on("data", (chunk: Buffer | string) => {
      stderrFramer.push(chunk);
    });
    child.stderr.once("end", finishStderr);
    child.stderr.once("close", finishStderr);
  } else {
    filteredStderr.end();
  }

  child.once("error", (err) => {
    supervisorExited = true;
    stderrEnded = true;
    lastSupervisorError ??= err instanceof Error ? err : new Error(String(err));
    maybeSettleStopped();
  });
  child.once("exit", () => {
    supervisorExited = true;
    maybeSettleStopped();
  });

  const job: WindowsJobController = {
    isJobGone: () => jobGone,
    terminateJob(): Promise<WindowsJobTerminationResult> {
      if (jobGone) {
        return Promise.resolve({ terminated: true });
      }
      const waitForStderrDrain = (fallbackError: Error): Promise<WindowsJobTerminationResult> => {
        if (stderrEnded) {
          return Promise.resolve({
            terminated: jobGone,
            error: jobGone ? undefined : (lastSupervisorError ?? fallbackError),
          });
        }
        return new Promise<WindowsJobTerminationResult>((resolveDone) => {
          let settled = false;
          const finish = (res: WindowsJobTerminationResult) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            pendingTermWaiters = pendingTermWaiters.filter((entry) => entry !== waiter);
            resolveDone(res);
          };
          const waiter: PendingTermWaiter = { resolve: finish };
          const drainTimeoutMs = Math.min(termTimeoutMs, 500);
          const timer = setTimeout(() => {
            finish({
              terminated: jobGone,
              error: jobGone ? undefined : (lastSupervisorError ?? fallbackError),
            });
          }, drainTimeoutMs);
          pendingTermWaiters.push(waiter);
          maybeSettleStopped();
        });
      };

      const alreadyExited =
        supervisorExited || child.exitCode !== null || Boolean(child.signalCode);
      if (alreadyExited) {
        supervisorExited = true;
        return waitForStderrDrain(
          new Error("Windows Job Object supervisor exited without confirming job termination"),
        );
      }
      if (!child.stdin || child.stdin.destroyed || child.stdin.writableEnded || stdinError) {
        return waitForStderrDrain(
          stdinError ??
            new Error(
              "Windows Job Object supervisor control pipe is closed and job termination cannot be confirmed",
            ),
        );
      }

      return new Promise<WindowsJobTerminationResult>((resolveDone) => {
        let settled = false;
        let drainTimer: ReturnType<typeof setTimeout> | undefined;
        const finish = (res: WindowsJobTerminationResult) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (drainTimer !== undefined) {
            clearTimeout(drainTimer);
          }
          pendingTermWaiters = pendingTermWaiters.filter((entry) => entry !== waiter);
          resolveDone(res);
        };

        const armDrainOnPipeError = (pipeErr: Error) => {
          if (settled || jobGone) return;
          if (stderrEnded) {
            finish({
              terminated: false,
              error: lastSupervisorError ?? pipeErr,
            });
            return;
          }
          if (drainTimer === undefined) {
            const drainTimeoutMs = Math.min(termTimeoutMs, 500);
            drainTimer = setTimeout(() => {
              finish({
                terminated: jobGone,
                error: jobGone ? undefined : (lastSupervisorError ?? pipeErr),
              });
            }, drainTimeoutMs);
          }
        };

        const waiter: PendingTermWaiter = {
          resolve: finish,
          onPipeError: armDrainOnPipeError,
        };

        const timer = setTimeout(() => {
          finish({
            terminated: false,
            error: new Error(
              `Timed out after ${termTimeoutMs}ms waiting for Windows Job Object termination`,
            ),
          });
        }, termTimeoutMs);

        pendingTermWaiters.push(waiter);
        try {
          child.stdin!.write("TERMINATE\n", (writeErr) => {
            if (writeErr && !jobGone) {
              const normalized = recordControlPipeError(writeErr);
              armDrainOnPipeError(normalized);
            }
          });
        } catch (writeErr) {
          if (!jobGone) {
            const normalized = recordControlPipeError(writeErr);
            armDrainOnPipeError(normalized);
          }
        }
      });
    },
  };

  return {
    child,
    job,
    stdout: child.stdout,
    stderr: filteredStderr,
  };
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function isErrnoCode(err: unknown, code: string): boolean {
  return (err as NodeJS.ErrnoException | null | undefined)?.code === code;
}

/** Probe whether the POSIX process group led by `pid` still has at least one LIVE (non-zombie) member. */
function isGroupAlive(
  pid: number,
  killProcess: typeof process.kill = process.kill,
  procRoot?: string,
): boolean {
  try {
    killProcess(-pid, 0);
  } catch (err) {
    return !isErrnoCode(err, "ESRCH");
  }
  // Distinguish zombie-only groups (e.g. under a non-reaping PID 1 container) from live members
  // when using the real OS kill probe or an explicit synthetic `/proc` fixture.
  if (killProcess === process.kill || procRoot !== undefined) {
    const info = inspectPosixProcessGroup(pid, { procRoot });
    if (info.inspected) {
      if (info.livePids.length > 0) {
        return true;
      }
      if (info.zombiePids.length > 0) {
        return false;
      }
      try {
        killProcess(-pid, 0);
        return true;
      } catch (err) {
        return !isErrnoCode(err, "ESRCH");
      }
    }
  }
  return true;
}

/** Signal the whole POSIX process group led by `pid`. Returns `esrch` when already gone or `error` on failure (e.g. EPERM). */
function sendGroupSignal(
  pid: number,
  signal: NodeJS.Signals,
  killProcess: typeof process.kill = process.kill,
): { esrch: boolean; error?: unknown } {
  try {
    killProcess(-pid, signal);
    return { esrch: false };
  } catch (err) {
    if (isErrnoCode(err, "ESRCH")) {
      return { esrch: true };
    }
    return { esrch: false, error: err };
  }
}

async function waitForGroupGone(
  pid: number,
  timeoutMs: number,
  killProcess: typeof process.kill = process.kill,
  isRetired?: () => boolean,
  procRoot?: string,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    if (isRetired?.()) return true;
    if (!isGroupAlive(pid, killProcess, procRoot)) return true;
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
    const onExit = () => {
      clearTimeout(timer);
      resolveDone();
    };
    const timer = setTimeout(() => {
      if (typeof child.off === "function") {
        child.off("exit", onExit);
      }
      resolveDone();
    }, timeoutMs);
    child.once("exit", onExit);
  });
}

function destroyStdio(
  child: ChildProcess,
  extraStreams: Array<NodeJS.ReadableStream | null | undefined> = [],
): void {
  const streams: Array<{ destroy?: () => unknown } | null | undefined> = [
    child.stdout,
    child.stderr,
    child.stdin,
    ...(extraStreams as Array<{ destroy?: () => unknown } | null | undefined>),
  ];
  for (const stream of streams) {
    try {
      stream?.destroy?.();
    } catch {
      // ignore
    }
  }
}

export interface TerminateOptions {
  isWindows?: boolean;
  /** Retained Windows Job Object handle used for race-free tree teardown without numeric PIDs. */
  windowsJob?: WindowsJobController;
  /** Pinned POSIX supervisor controller used for race-free, zombie-safe process-group teardown. */
  posixSupervisor?: PosixSupervisorController;
  /** @internal Optional synthetic `/proc` root override for deterministic POSIX zombie/group tests. */
  posixProcRoot?: string;
  processKillImpl?: typeof process.kill;
  termGraceMs?: number;
  killWaitMs?: number;
  hasExited?: () => boolean;
  markGroupGone?: () => void;
  extraStreams?: Array<NodeJS.ReadableStream | null | undefined>;
}

/** Tears down the tunnel process tree. Rejects with TunnelTerminationError if teardown could not be confirmed. */
export async function terminate(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts: TerminateOptions = {},
): Promise<void> {
  const isWindows = opts.isWindows ?? IS_WINDOWS;
  const killProcess = opts.processKillImpl ?? process.kill;
  const termGraceMs = opts.termGraceMs ?? TERM_GRACE_MS;
  const killWaitMs = opts.killWaitMs ?? KILL_WAIT_MS;
  const pid = child.pid;
  // Require pid > 1 so POSIX kill(-pid, ...) can never target -1 (all user processes).
  const canSignalPid = pid !== undefined && Number.isInteger(pid) && pid > 1 && pid !== process.pid;
  const leaderGoneAtStart =
    Boolean(opts.hasExited?.()) || child.exitCode !== null || Boolean(child.signalCode);
  let sawExit = leaderGoneAtStart;
  let groupConfirmedGone = groupKnownGone();

  const markGroupGone = () => {
    groupConfirmedGone = true;
    opts.markGroupGone?.();
  };

  const isGroupRetired = (): boolean => groupConfirmedGone || groupKnownGone();

  const hasChildExited = (): boolean =>
    sawExit ||
    Boolean(opts.hasExited?.()) ||
    child.exitCode !== null ||
    Boolean(child.signalCode);

  const onExit = () => {
    sawExit = true;
    if (
      !isWindows &&
      !opts.posixSupervisor &&
      canSignalPid &&
      !isGroupRetired() &&
      !isGroupAlive(pid, killProcess, opts.posixProcRoot)
    ) {
      markGroupGone();
    }
  };
  const onClose = (code: number | null, signal: NodeJS.Signals | null) => {
    if (code !== null || signal !== null) {
      onExit();
    }
  };
  const canListen = typeof child.on === "function" && typeof child.off === "function";
  if (canListen) {
    child.on("exit", onExit);
    child.on("close", onClose);
  }

  try {
    if (isWindows && (opts.windowsJob || canSignalPid)) {
      if (isGroupRetired() || windowsConfirmedTrees.has(child)) {
        return;
      }
      const windowsJob = opts.windowsJob;
      if (!windowsJob) {
        // Never fall back to numeric-PID taskkill: a leader PID can exit and be recycled before
        // taskkill opens the target. Fail closed without a retained Job Object handle.
        throw new TunnelTerminationError(
          canSignalPid
            ? `Cannot safely terminate Windows tunnel process tree (pid=${pid}): no retained Windows Job Object handle is attached`
            : "Cannot safely terminate Windows tunnel process tree: no retained Windows Job Object handle is attached",
        );
      }
      if (windowsJob.isJobGone?.()) {
        windowsConfirmedTrees.add(child);
        markGroupGone();
        return;
      }
      const res = await windowsJob.terminateJob();
      if (res.terminated) {
        windowsConfirmedTrees.add(child);
        markGroupGone();
        return;
      }
      throw new TunnelTerminationError(
        `Failed to terminate Windows tunnel Job Object${canSignalPid ? ` (pid=${pid})` : ""}: ${
          res.error ? res.error.message : "job termination could not be confirmed"
        }`,
        res.error ? { cause: res.error } : undefined,
      );
    } else if (!isWindows && opts.posixSupervisor) {
      if (isGroupRetired()) {
        return;
      }
      if (opts.posixSupervisor.isGroupGone()) {
        markGroupGone();
        return;
      }
      const res = await opts.posixSupervisor.shutdown({ termGraceMs, killWaitMs });
      if (res.terminated) {
        markGroupGone();
        return;
      }
      throw new TunnelTerminationError(
        `Failed to terminate POSIX tunnel process group${canSignalPid ? ` (pid=${pid})` : ""}: ${
          res.error ? res.error.message : "process group termination could not be confirmed"
        }`,
        res.error ? { cause: res.error } : undefined,
      );
    } else if (!isWindows && canSignalPid) {
      // Spawned detached: pid is the owned pgid only while the shell leader is still alive.
      // Once the leader exits, a surviving descendant could exit and the OS could recycle the
      // numeric PGID, so only non-destructive probes (signal 0) are allowed — never SIGTERM/SIGKILL.
      const ensureGroupOwnershipOrProbeGone = (priorError?: unknown): boolean => {
        if (isGroupRetired()) {
          if (priorError) {
            throw new TunnelTerminationError(
              `Failed to terminate tunnel process group (pid=${pid}): ${
                priorError instanceof Error ? priorError.message : String(priorError)
              }`,
              { cause: priorError },
            );
          }
          return true;
        }
        if (!hasChildExited()) {
          return false;
        }
        if (!isGroupAlive(pid, killProcess, opts.posixProcRoot)) {
          markGroupGone();
          if (priorError) {
            throw new TunnelTerminationError(
              `Failed to terminate tunnel process group (pid=${pid}): ${
                priorError instanceof Error ? priorError.message : String(priorError)
              }`,
              { cause: priorError },
            );
          }
          return true;
        }
        throw new TunnelTerminationError(
          `Cannot safely terminate tunnel process group (pgid=${pid}): leader already exited and process group ownership can no longer be verified`,
          priorError ? { cause: priorError } : undefined,
        );
      };

      if (!ensureGroupOwnershipOrProbeGone()) {
        const termRes = sendGroupSignal(pid, "SIGTERM", killProcess);
        if (termRes.esrch) {
          markGroupGone();
        } else if (
          termRes.error ||
          !(await waitForGroupGone(
            pid,
            termGraceMs,
            killProcess,
            isGroupRetired,
            opts.posixProcRoot,
          ))
        ) {
          if (!ensureGroupOwnershipOrProbeGone(termRes.error)) {
            const killRes = sendGroupSignal(pid, "SIGKILL", killProcess);
            if (killRes.esrch) {
              markGroupGone();
              if (termRes.error) {
                throw new TunnelTerminationError(
                  `Failed to terminate tunnel process group (pid=${pid}): ${
                    termRes.error instanceof Error ? termRes.error.message : String(termRes.error)
                  }`,
                  { cause: termRes.error },
                );
              }
            } else {
              const signalError = killRes.error ?? termRes.error;
              if (signalError) {
                throw new TunnelTerminationError(
                  `Failed to terminate tunnel process group (pid=${pid}): ${
                    signalError instanceof Error ? signalError.message : String(signalError)
                  }`,
                  { cause: signalError },
                );
              }
              if (
                !(await waitForGroupGone(
                  pid,
                  killWaitMs,
                  killProcess,
                  isGroupRetired,
                  opts.posixProcRoot,
                ))
              ) {
                throw new TunnelTerminationError(
                  `Failed to terminate tunnel process group (pid=${pid}): process group survived SIGKILL`,
                );
              }
              markGroupGone();
            }
          }
        } else {
          markGroupGone();
        }
      }
    } else if (!hasChildExited()) {
      // No usable pid (e.g. injected spawn stub): fall back to signalling the child directly.
      const exited = waitForExit(child, termGraceMs);
      let signalError: unknown;
      try {
        child.kill("SIGTERM");
      } catch (err) {
        if (!isErrnoCode(err, "ESRCH")) {
          signalError = err;
        }
      }
      await exited;
      if (!hasChildExited()) {
        try {
          child.kill("SIGKILL");
        } catch (err) {
          if (!isErrnoCode(err, "ESRCH")) {
            signalError ??= err;
          }
        }
        await waitForExit(child, killWaitMs);
        if (!hasChildExited()) {
          throw new TunnelTerminationError(
            signalError
              ? `Failed to terminate tunnel process: ${signalError instanceof Error ? signalError.message : String(signalError)}`
              : "Failed to terminate tunnel process: child did not exit after SIGKILL",
            signalError ? { cause: signalError } : undefined,
          );
        }
      }
    }
  } finally {
    if (canListen) {
      child.off("exit", onExit);
      child.off("close", onClose);
    }
    // Preserve the supervisor control/liveness pipe while teardown is still pending
    // so subsequent retry attempts can signal the same owned Job Object or process group.
    const keepControlPipeForRetry =
      !isGroupRetired() &&
      ((isWindows && Boolean(opts.windowsJob) && !windowsConfirmedTrees.has(child)) ||
        (!isWindows &&
          (opts.posixSupervisor
            ? !opts.posixSupervisor.isGroupGone() && !hasChildExited()
            : canSignalPid && !hasChildExited())));
    if (!keepControlPipeForRetry) {
      destroyStdio(child, opts.extraStreams);
    }
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();
const windowsConfirmedTrees = new WeakSet<ChildProcess>();

/** Idempotent teardown; concurrent callers share the exact same promise, while rejections clear so retries can run. */
function stopProcess(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts?: TerminateOptions,
): Promise<void> {
  let p = stopping.get(child);
  if (!p) {
    const promise = terminate(child, groupKnownGone, opts).catch((err) => {
      if (stopping.get(child) === promise) {
        stopping.delete(child);
      }
      throw err;
    });
    stopping.set(child, promise);
    p = promise;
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
    signal?: AbortSignal;
  }): Promise<TransportHandle> {
    if (params.signal?.aborted) {
      throw new Error("Tunnel command startup aborted");
    }
    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const customUrlPattern = this.options.urlPattern;
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;
    const killProcess = this.options.processKillImpl ?? process.kill;
    const isWindows = this.options.isWindows ?? IS_WINDOWS;

    let child: ChildProcess;
    let windowsJob: WindowsJobController | undefined;
    let posixSupervisor: PosixSupervisorController | undefined;
    let childStdout: NodeJS.ReadableStream | null | undefined;
    let childStderr: NodeJS.ReadableStream | null | undefined;
    const extraStreams: Array<NodeJS.ReadableStream | null | undefined> = [];

    if (isWindows && (this.options.windowsJobSpawnImpl || !this.options.spawnImpl)) {
      const termTimeoutMs =
        (this.options.termGraceMs ?? TERM_GRACE_MS) +
        (this.options.killWaitMs ?? KILL_WAIT_MS);
      const spawned = this.options.windowsJobSpawnImpl
        ? this.options.windowsJobSpawnImpl(command)
        : spawnWindowsJobCommand(command, { termTimeoutMs });
      child = spawned.child;
      windowsJob = spawned.job;
      childStdout = spawned.stdout !== undefined ? spawned.stdout : child.stdout;
      childStderr = spawned.stderr !== undefined ? spawned.stderr : child.stderr;
      if (childStdout && childStdout !== child.stdout) {
        extraStreams.push(childStdout);
      }
      if (childStderr && childStderr !== child.stderr) {
        extraStreams.push(childStderr);
      }
    } else if (!isWindows && !this.options.spawnImpl) {
      const spawned = spawnPosixSupervisedCommand(command, {
        procRoot: this.options.posixProcRoot,
        processKillImpl: this.options.processKillImpl,
      });
      child = spawned.child;
      posixSupervisor = spawned.supervisor;
      childStdout = child.stdout;
      childStderr = child.stderr;
      if (spawned.controlStream) {
        extraStreams.push(spawned.controlStream);
      }
    } else {
      child = spawnFn(command, {
        shell: true,
        // POSIX: own process group so close()/failure can signal the shell AND its children.
        detached: !isWindows,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      childStdout = child.stdout;
      childStderr = child.stderr;
    }

    // POSIX: the group is owned while the detached shell leader is alive (pgid === child.pid).
    // Record leader exit and whether the group was already confirmed gone at exit so a later
    // close() never probes a retired PGID or signals a potentially recycled PGID.
    const pid = child.pid;
    const canSignalPid =
      pid !== undefined && Number.isInteger(pid) && pid > 1 && pid !== process.pid;
    let childExited = child.exitCode !== null || Boolean(child.signalCode);
    let groupGone = false;
    const groupKnownGone = () => groupGone;
    const markGroupGone = () => {
      groupGone = true;
    };
    const terminateOpts: TerminateOptions = {
      isWindows,
      windowsJob,
      posixSupervisor,
      posixProcRoot: this.options.posixProcRoot,
      processKillImpl: this.options.processKillImpl,
      termGraceMs: this.options.termGraceMs,
      killWaitMs: this.options.killWaitMs,
      hasExited: () => childExited,
      markGroupGone,
      extraStreams,
    };
    if (
      !isWindows &&
      !posixSupervisor &&
      childExited &&
      canSignalPid &&
      !isGroupAlive(pid, killProcess, this.options.posixProcRoot)
    ) {
      groupGone = true;
    }
    child.once("exit", () => {
      childExited = true;
      if (
        !isWindows &&
        !posixSupervisor &&
        canSignalPid &&
        !groupGone &&
        !isGroupAlive(pid, killProcess, this.options.posixProcRoot)
      ) {
        groupGone = true;
      }
    });

    let closePromise: Promise<void> | undefined;
    // Not `async`: concurrent callers share the exact same promise; rejections clear so retries can run.
    const closeProcess = (): Promise<void> => {
      if (closePromise) {
        return closePromise;
      }
      const promise = stopProcess(child, groupKnownGone, terminateOpts).catch((err) => {
        if (closePromise === promise) {
          closePromise = undefined;
        }
        throw err;
      });
      closePromise = promise;
      return promise;
    };

    const matchPattern = customUrlPattern
      ? customUrlPattern.global || customUrlPattern.sticky
        ? new RegExp(customUrlPattern.source, customUrlPattern.flags.replace(/[gy]/g, ""))
        : customUrlPattern
      : undefined;
    const URL_SCAN_TAIL_CHARS = 4000;

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      const stdoutLogs = createTunnelDiagnosticBuffer(URL_SCAN_TAIL_CHARS);
      const stderrLogs = createTunnelDiagnosticBuffer(URL_SCAN_TAIL_CHARS);
      const getDiagnostics = () => ({
        stdout: stdoutLogs,
        stderr: stderrLogs,
      });
      let stdoutEnded = !childStdout;
      let stderrEnded = !childStderr;
      let pendingPosixEarlyExit: PosixSupervisorExitInfo | undefined;
      let earlyExitDrainTimer: ReturnType<typeof setTimeout> | undefined;
      let unsubPosixChildExit: (() => void) | undefined;
      let unsubPosixSpawnError: (() => void) | undefined;

      interface StreamScanner {
        onData: (chunk: Buffer | string) => void;
        onEnd: () => void;
        clear: () => void;
      }

      const scanners: StreamScanner[] = [];

      const maybeRejectPosixEarlyExit = () => {
        if (
          settled ||
          !pendingPosixEarlyExit ||
          pendingPosixEarlyExit.hasLiveMembers ||
          !stdoutEnded ||
          !stderrEnded
        ) {
          return;
        }
        finish(
          new Error(
            formatEarlyExitMessage(
              pendingPosixEarlyExit.code,
              pendingPosixEarlyExit.signal,
              getDiagnostics(),
              pendingPosixEarlyExit.exitCode,
            ),
          ),
        );
      };

      const createStreamScanner = (kind: "stdout" | "stderr"): StreamScanner => {
        const decoder = new StringDecoder("utf8");
        let streamTail = "";
        let ended = false;

        const inspectWindow = (scanWindow: string, streamEnded: boolean): boolean => {
          if (settled) return true;
          if (matchPattern) {
            const m = scanWindow.match(matchPattern);
            if (!m?.[0]) {
              return false;
            }
            finish(null, normalizeExtractedHttpsUrl(m[0]));
            return true;
          }
          const matchedUrl = extractGenericHttpsUrl(scanWindow, streamEnded);
          if (matchedUrl) {
            finish(null, matchedUrl);
            return true;
          }
          return false;
        };

        const appendText = (text: string, streamEnded: boolean) => {
          if (settled) return;
          if (text.length === 0 && !streamEnded) return;
          if (text.length > 0) {
            if (kind === "stdout") {
              stdoutLogs.append(text);
            } else {
              stderrLogs.append(text);
            }
          }
          // Scan the full incoming chunk concatenated with the retained boundary suffix
          // BEFORE trimming the retained tail buffer for the next chunk, so a complete URL
          // at the start of a large write is never discarded.
          const scanWindow = text.length > 0 ? streamTail + text : streamTail;
          if (inspectWindow(scanWindow, streamEnded)) {
            streamTail = "";
            return;
          }
          streamTail = scanWindow.slice(-URL_SCAN_TAIL_CHARS);
        };

        const scanner: StreamScanner = {
          onData(chunk: Buffer | string) {
            const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
            appendText(text, false);
          },
          onEnd() {
            if (ended) return;
            ended = true;
            const tail = decoder.end();
            appendText(tail, true);
            if (kind === "stdout") {
              stdoutEnded = true;
            } else {
              stderrEnded = true;
            }
            maybeRejectPosixEarlyExit();
          },
          clear() {
            streamTail = "";
          },
        };
        scanners.push(scanner);
        return scanner;
      };

      const stdoutScanner = childStdout ? createStreamScanner("stdout") : undefined;
      const stderrScanner = childStderr ? createStreamScanner("stderr") : undefined;

      const onAbort = () => {
        finish(new Error("Tunnel command startup aborted"));
      };

      const onChildError = (err: Error) => {
        finish(err);
      };

      const onChildExit = (code: number | null, signal: NodeJS.Signals | null) => {
        if (pendingPosixEarlyExit) {
          finish(
            new Error(
              formatEarlyExitMessage(
                pendingPosixEarlyExit.code,
                pendingPosixEarlyExit.signal,
                getDiagnostics(),
                pendingPosixEarlyExit.exitCode,
              ),
            ),
          );
          return;
        }
        finish(new Error(formatEarlyExitMessage(code, signal, getDiagnostics())));
      };

      const finish = (err: Error | null, url?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (earlyExitDrainTimer !== undefined) {
          clearTimeout(earlyExitDrainTimer);
          earlyExitDrainTimer = undefined;
        }
        unsubPosixChildExit?.();
        unsubPosixSpawnError?.();
        for (const scanner of scanners) {
          scanner.clear();
        }
        stdoutLogs.clear();
        stderrLogs.clear();
        params.signal?.removeEventListener("abort", onAbort);
        if (stdoutScanner) {
          childStdout?.off("data", stdoutScanner.onData);
          childStdout?.off("end", stdoutScanner.onEnd);
          childStdout?.off("close", stdoutScanner.onEnd);
        }
        if (stderrScanner) {
          childStderr?.off("data", stderrScanner.onData);
          childStderr?.off("end", stderrScanner.onEnd);
          childStderr?.off("close", stderrScanner.onEnd);
        }
        if (typeof child.off === "function") {
          child.off("error", onChildError);
          child.off("exit", onChildExit);
        }
        if (err) {
          // Finish teardown BEFORE rejecting so callers never observe failure while the tunnel lives.
          void closeProcess().then(
            () => rejectUrl(err),
            (teardownErr) =>
              rejectUrl(
                new TunnelTerminationError(
                  `${err.message}; ${teardownErr instanceof Error ? teardownErr.message : String(teardownErr)}`,
                  { cause: teardownErr, retryClose: closeProcess },
                ),
              ),
          );
        } else if (params.signal?.aborted) {
          const abortErr = new Error("Tunnel command startup aborted");
          void closeProcess().then(
            () => rejectUrl(abortErr),
            (teardownErr) =>
              rejectUrl(
                new TunnelTerminationError(
                  `${abortErr.message}; ${teardownErr instanceof Error ? teardownErr.message : String(teardownErr)}`,
                  { cause: teardownErr, retryClose: closeProcess },
                ),
              ),
          );
        } else {
          if (childStderr && childStderr !== child.stderr && typeof childStderr.resume === "function") {
            childStderr.resume();
          }
          resolveUrl(url!);
        }
      };

      const timer = setTimeout(() => {
        const redactedLogs = redactTunnelStreamDiagnostics(getDiagnostics());
        const outputSuffix = redactedLogs ? ` Output:\n${redactedLogs}` : "";
        finish(new Error(`Timed out after ${timeoutMs}ms waiting for tunnel URL.${outputSuffix}`));
      }, timeoutMs);

      if (stdoutScanner && childStdout) {
        childStdout.on("data", stdoutScanner.onData);
        childStdout.once("end", stdoutScanner.onEnd);
        childStdout.once("close", stdoutScanner.onEnd);
      }
      if (stderrScanner && childStderr) {
        childStderr.on("data", stderrScanner.onData);
        childStderr.once("end", stderrScanner.onEnd);
        childStderr.once("close", stderrScanner.onEnd);
      }
      if (posixSupervisor) {
        unsubPosixSpawnError = posixSupervisor.onSpawnError((err) => {
          finish(err);
        });
        unsubPosixChildExit = posixSupervisor.onChildExit((info) => {
          pendingPosixEarlyExit = info;
          if (!info.hasLiveMembers) {
            maybeRejectPosixEarlyExit();
            if (!settled && earlyExitDrainTimer === undefined) {
              earlyExitDrainTimer = setTimeout(() => {
                if (!settled && pendingPosixEarlyExit && !pendingPosixEarlyExit.hasLiveMembers) {
                  finish(
                    new Error(
                      formatEarlyExitMessage(
                        pendingPosixEarlyExit.code,
                        pendingPosixEarlyExit.signal,
                        getDiagnostics(),
                        pendingPosixEarlyExit.exitCode,
                      ),
                    ),
                  );
                }
              }, Math.min(200, timeoutMs));
            }
          }
        });
      }
      child.once("error", onChildError);
      child.once("exit", onChildExit);

      if (params.signal) {
        if (params.signal.aborted) {
          onAbort();
        } else {
          params.signal.addEventListener("abort", onAbort, { once: true });
        }
      }
    });

    return {
      mode: "local_tunnel",
      publicUrl,
      close: closeProcess,
    };
  }
}
