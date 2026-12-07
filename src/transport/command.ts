import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { constants as osConstants } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import { scrubSecretsAndPii } from "../security/scrubber.ts";
import {
  TunnelTerminationError,
  type PendingTransportHandle,
  type StreamTransportAdapter,
  type TransportErrorWithPendingHandle,
  type TransportHandle,
} from "./types.ts";
import {
  redactTunnelDiagnosticOutput,
  redactTunnelStreamDiagnostics,
  type TunnelDiagnosticBuffer,
  type TunnelDiagnosticStream,
} from "./redact.ts";

export { TunnelTerminationError };

const HTTPS_SCHEME_RE = /https:\/\//gi;
const EMPTY_PORT_AUTHORITY_RE = /^https?:\/\/(?:\[[0-9a-f:.]+\]|[^/:?#]+):(?=[/?#]|$)/i;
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

const CANONICAL_POSIX_SIGNALS: ReadonlyArray<NodeJS.Signals> = [
  "SIGHUP",
  "SIGINT",
  "SIGQUIT",
  "SIGILL",
  "SIGABRT",
  "SIGFPE",
  "SIGKILL",
  "SIGSEGV",
  "SIGPIPE",
  "SIGALRM",
  "SIGTERM",
  "SIGUSR1",
  "SIGUSR2",
  "SIGCHLD",
];

function signalToPosixExitCode(signal: NodeJS.Signals | null | undefined): number | null {
  if (!signal) {
    return null;
  }
  const sigNum = (osConstants.signals as Record<string, number | undefined>)[signal];
  return typeof sigNum === "number" ? 128 + sigNum : null;
}

function posixSignalFromExitCode(code: number | null | undefined): NodeJS.Signals | null {
  if (typeof code !== "number" || !Number.isInteger(code) || code <= 128 || code >= 192) {
    return null;
  }
  const sigNum = code - 128;
  const signals = osConstants.signals as Record<string, number | undefined>;
  for (const name of CANONICAL_POSIX_SIGNALS) {
    if (signals[name] === sigNum) {
      return name;
    }
  }
  for (const [name, num] of Object.entries(signals)) {
    if (num === sigNum) {
      return name as NodeJS.Signals;
    }
  }
  return null;
}

function formatEarlyExitMessage(
  code: number | null,
  signal: NodeJS.Signals | null,
  diagnostics:
    | string
    | {
        stdout: TunnelDiagnosticStream | TunnelDiagnosticBuffer;
        stderr: TunnelDiagnosticStream | TunnelDiagnosticBuffer;
      },
  explicitExitCode?: number | null,
): string {
  const redactedLogs =
    typeof diagnostics === "string"
      ? diagnostics
      : redactTunnelStreamDiagnostics(diagnostics);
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

const GENERIC_HTTPS_URL_RE =
  /https:\/\/(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:[/?][^\s"<>`\x00-\x1f\x7f#]*)?/i;
const URL_AUTHORITY_CREDENTIALS_RE = /([a-z][a-z0-9+.-]*:\/\/)[^\s"<>`\x00-\x1f\x7f/?#]*@/gi;
// Redact incomplete/unterminated URL authorities containing userinfo (e.g. "https://user:pass" paused before "@host")
// while leaving normal host:port and IPv6 literals intact.
const INCOMPLETE_URL_CREDENTIALS_RE =
  /([a-z][a-z0-9+.-]*:\/\/)(?!\[REDACTED:CREDENTIALS\])(?!\[[0-9a-f:.]+\](?::\d+)?(?:[/?#\s"<>'`)\]},;\x00-\x1f\x7f]|$))[^\s"<>`\x00-\x1f\x7f/?#@:]*:(?!\d+(?:[/?#\s"<>'`)\]},;\x00-\x1f\x7f]|$))[^\s"<>`\x00-\x1f\x7f/?#]*/gi;
const SECRET_KEY_CORE =
  "(?:[A-Za-z0-9_-]*[_-])?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)";
const SECRET_KEY_SUFFIX_RE =
  /(?:^|[_-])(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|auth[_-]?token)$/i;
const KEY_WORD_CHAR_RE = /[A-Za-z0-9_-]/;
const PEM_HEADER_CHAR_RE = /[A-Z0-9 -]/;
const MAX_KEY_TAIL_CHARS = 32;
const PEM_TAIL_CHARS = 16;
const SECRET_KEY_ONLY_LINE_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*[:=][ \\t]*(?:#.*)?$`,
  "i",
);
const QUOTED_SECRET_OPEN_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*[:=][ \\t]*(["'])`,
  "gi",
);
const JSON_KEY_AT_RE = /"[A-Za-z0-9_.$@-]+"\s*:/y;
const YAML_BLOCK_SCALAR_SECRET_RE = new RegExp(
  `^(([ \\t]*(?:-[ \\t]+)?)(?:["']?${SECRET_KEY_CORE}["']?)[ \\t]*:[ \\t]*)(?:(?:![^\\s]*|&[^\\s]+)[ \\t]+)*[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \\t]*(?:#.*)?$`,
  "i",
);
const LEADING_INDENT_RE = /^([ \t]*)/;
const LEADING_KEY_PREFIX_RE = /^([ \t]*(?:-[ \t]+)?)/;
const BLANK_LINE_RE = /^[ \t]*$/;
const COMMENT_ONLY_LINE_RE = /^[ \t]*#/;
const YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE =
  /^[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \t]*(?:#.*)?$/;
const YAML_BLOCK_SCALAR_AFTER_COLON_RE =
  /^[ \t]*(?:(?:!<[^>\s]+>[ \t]*|(?:![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)[ \t]+){0,2})[|>](?:[+-][1-9]|[1-9][+-]|[+-]|[1-9])?[ \t]*(?:#.*)?$/;
const YAML_PROPERTY_ONLY_AFTER_COLON_RE =
  /^[ \t]*(?:(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)(?:[ \t]+(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+))?)?[ \t]*(?:#.*)?$/;
const YAML_PROPERTY_ONLY_LINE_RE =
  /^[ \t]*(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+)(?:[ \t]+(?:!<[^>\s]+>|![^\s,\[\]{}<>]*|&[^\s,\[\]{}]+))?[ \t]*(?:#.*)?$/;
const YAML_EXPLICIT_Q_PREFIX_RE = /^([ \t]*(?:(?:-[ \t]+)|(?::[ \t]+))*|\{[ \t]*)\?(?=$|[ \t])/;
const PRIVATE_KEY_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PRIVATE_KEY_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;
const SINGLE_QUOTE_PREFIX_BOUNDARY_RE = /[=:(\[{,]$/;
const MAX_PENDING_TOKEN_CHARS = 8_192;
const MAX_DIAGNOSTIC_LOG_CHARS = 4_000;
const MAX_PENDING_LOG_LINE_CHARS = 16_384;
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

function sanitizeDiagnosticLine(line: string): string {
  const withoutFullCreds = line.replace(URL_AUTHORITY_CREDENTIALS_RE, "$1[REDACTED:CREDENTIALS]@");
  const withoutIncompleteCreds = withoutFullCreds.replace(
    INCOMPLETE_URL_CREDENTIALS_RE,
    "$1[REDACTED:CREDENTIALS]",
  );
  const scrubbed = scrubSecretsAndPii(withoutIncompleteCreds, {
    redactPii: true,
    redactHighEntropy: true,
    redactLocalPaths: true,
  }).text;
  const leading = scrubbed.match(/^[ \t]*/)?.[0] ?? "";
  const trailing = scrubbed.match(/[ \t]*$/)?.[0] ?? "";
  const redacted = redactTunnelDiagnosticOutput(scrubbed);
  return redacted ? `${leading}${redacted}${trailing}` : "";
}

function measureIndent(prefix: string): number {
  let cols = 0;
  for (let i = 0; i < prefix.length; i += 1) {
    cols += prefix[i] === "\t" ? 4 - (cols % 4) : 1;
  }
  return cols;
}

function isJsonKeyStartAt(line: string, index: number): boolean {
  JSON_KEY_AT_RE.lastIndex = index;
  return JSON_KEY_AT_RE.test(line);
}

function findUnescapedQuote(line: string, start: number, quote: '"' | "'"): number {
  let i = start;
  while (i < line.length) {
    const ch = line[i]!;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === quote) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function findQuotedSecretOpenEndingAt(line: string, quoteIdx: number, quote: '"' | "'"): number {
  QUOTED_SECRET_OPEN_RE.lastIndex = 0;
  let match = QUOTED_SECRET_OPEN_RE.exec(line);
  while (match) {
    const openQuotePos = match.index + match[0].length - 1;
    if (openQuotePos === quoteIdx && match[1] === quote) {
      return match.index;
    }
    if (openQuotePos > quoteIdx) {
      break;
    }
    match = QUOTED_SECRET_OPEN_RE.exec(line);
  }
  return -1;
}

const CLI_USER_QUOTED_OPEN_RE = /(?:^|[\s;|&])(?:-u|--user)(?:=|\s+)?(?:[^\s"'=]*)(["'])/gi;

function detectUnterminatedQuotedSecret(line: string): '"' | "'" | null {
  for (const re of [QUOTED_SECRET_OPEN_RE, CLI_USER_QUOTED_OPEN_RE]) {
    re.lastIndex = 0;
    let match = re.exec(line);
    while (match) {
      const quote = match[1] as '"' | "'";
      const valueStart = match.index + match[0].length;
      const closeIdx = findUnescapedQuote(line, valueStart, quote);
      if (closeIdx === -1) {
        return quote;
      }
      if (re === QUOTED_SECRET_OPEN_RE && quote === '"' && isJsonKeyStartAt(line, closeIdx)) {
        re.lastIndex = closeIdx;
      } else {
        re.lastIndex = closeIdx + 1;
      }
      match = re.exec(line);
    }
  }
  return null;
}

function isSecretKeyTail(tail: string, overflowed: boolean): boolean {
  if (!tail) return false;
  return SECRET_KEY_SUFFIX_RE.test(overflowed ? `x${tail}` : tail);
}

function isDiagnosticSecretKeyCharCode(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 95 ||
    code === 45
  );
}

interface PendingFoldedKeyState {
  decoded: string;
  mode: "explicit" | "mapping";
  indent: number;
  isFlow: boolean;
}

function isDiagnosticSecretKeyName(decoded: string): boolean {
  if (!decoded) return false;
  return isSecretKeyTail(
    decoded.length > MAX_KEY_TAIL_CHARS ? decoded.slice(-MAX_KEY_TAIL_CHARS) : decoded,
    decoded.length > MAX_KEY_TAIL_CHARS,
  );
}

function scanDiagnosticDoubleQuotedKeyFragment(
  line: string,
  start: number,
  initialDecoded: string,
):
  | { status: "closed"; decoded: string; afterQuotePos: number }
  | { status: "folded"; decoded: string }
  | null {
  let i = start;
  let decoded = initialDecoded;
  while (i < line.length) {
    const c = line.charCodeAt(i);
    if (c === 34) {
      return { status: "closed", decoded, afterQuotePos: i + 1 };
    }
    if (c === 92) {
      if (i + 1 === line.length) {
        return { status: "folded", decoded };
      }
      const nextCode = line.charCodeAt(i + 1);
      if (nextCode === 120 && i + 3 < line.length) {
        const hex = line.slice(i + 2, i + 4);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) return null;
        const cp = Number.parseInt(hex, 16);
        if (!isDiagnosticSecretKeyCharCode(cp) || decoded.length >= 256) return null;
        decoded += String.fromCodePoint(cp);
        i += 4;
        continue;
      }
      if (nextCode === 117 && i + 5 < line.length) {
        const hex = line.slice(i + 2, i + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) return null;
        const cp = Number.parseInt(hex, 16);
        if ((cp >= 0xd800 && cp <= 0xdfff) || !isDiagnosticSecretKeyCharCode(cp) || decoded.length >= 256) {
          return null;
        }
        decoded += String.fromCodePoint(cp);
        i += 6;
        continue;
      }
      if (nextCode === 85 && i + 9 < line.length) {
        const hex = line.slice(i + 2, i + 10);
        if (!/^[0-9a-fA-F]{8}$/.test(hex)) return null;
        const cp = Number.parseInt(hex, 16);
        if (
          cp > 0x10ffff ||
          (cp >= 0xd800 && cp <= 0xdfff) ||
          !isDiagnosticSecretKeyCharCode(cp) ||
          decoded.length >= 256
        ) {
          return null;
        }
        decoded += String.fromCodePoint(cp);
        i += 10;
        continue;
      }
      return null;
    }
    if (!isDiagnosticSecretKeyCharCode(c) || decoded.length >= 256) {
      return null;
    }
    decoded += line[i]!;
    i += 1;
  }
  return null;
}

function decodeDiagnosticDoubleQuotedSecretKey(
  line: string,
  openQuotePos: number,
): { decoded: string; afterQuotePos: number } | null {
  if (openQuotePos >= line.length || line.charCodeAt(openQuotePos) !== 34) {
    return null;
  }
  const res = scanDiagnosticDoubleQuotedKeyFragment(line, openQuotePos + 1, "");
  if (!res || res.status !== "closed" || !isDiagnosticSecretKeyName(res.decoded)) {
    return null;
  }
  return { decoded: res.decoded, afterQuotePos: res.afterQuotePos };
}

function skipDiagnosticYamlProperties(line: string, start: number): number {
  let pos = start;
  for (let p = 0; p < 2 && pos < line.length; p += 1) {
    if (line.startsWith("!<", pos)) {
      const closeIdx = line.indexOf(">", pos + 2);
      if (closeIdx === -1 || /[\s]/.test(line.slice(pos + 2, closeIdx))) {
        break;
      }
      pos = closeIdx + 1;
    } else if (line[pos] === "!" || line[pos] === "&") {
      let end = pos + 1;
      while (end < line.length && !/[\s,\[\]{}]/.test(line[end]!)) {
        end += 1;
      }
      if (line[pos] === "&" && end === pos + 1) {
        break;
      }
      pos = end;
    } else {
      break;
    }
    while (pos < line.length && (line[pos] === " " || line[pos] === "\t")) {
      pos += 1;
    }
  }
  return pos;
}

function parseDiagnosticYamlSecretKeyAt(line: string, start: number): number {
  const pos = skipDiagnosticYamlProperties(line, start);
  if (pos >= line.length) return -1;
  const ch = line[pos]!;
  if (ch === '"') {
    const decoded = decodeDiagnosticDoubleQuotedSecretKey(line, pos);
    return decoded ? decoded.afterQuotePos : -1;
  }
  if (ch === "'") {
    const closeIdx = line.indexOf("'", pos + 1);
    if (closeIdx === -1) return -1;
    const raw = line.slice(pos + 1, closeIdx);
    if (!/^[A-Za-z0-9_-]{1,256}$/.test(raw)) return -1;
    const isSecret = isSecretKeyTail(
      raw.length > MAX_KEY_TAIL_CHARS ? raw.slice(-MAX_KEY_TAIL_CHARS) : raw,
      raw.length > MAX_KEY_TAIL_CHARS,
    );
    return isSecret ? closeIdx + 1 : -1;
  }
  let end = pos;
  while (end < line.length && isDiagnosticSecretKeyCharCode(line.charCodeAt(end))) {
    end += 1;
  }
  if (end === pos) return -1;
  const raw = line.slice(pos, end);
  const isSecret = isSecretKeyTail(
    raw.length > MAX_KEY_TAIL_CHARS ? raw.slice(-MAX_KEY_TAIL_CHARS) : raw,
    raw.length > MAX_KEY_TAIL_CHARS,
  );
  return isSecret ? end : -1;
}

type ExplicitYamlKeyDetection =
  | { kind: "secret_key" | "question_only"; indent: number; isFlow: boolean }
  | { kind: "folded_key"; indent: number; isFlow: boolean; decoded: string };

function classifyExplicitYamlKeyTail(
  line: string,
  afterQPos: number,
  qIndent: number,
  isFlow: boolean,
): ExplicitYamlKeyDetection | null {
  let pos = afterQPos;
  while (pos < line.length && (line[pos] === " " || line[pos] === "\t")) {
    pos += 1;
  }
  if (pos >= line.length || line[pos] === "#") {
    return { kind: "question_only", indent: qIndent, isFlow };
  }
  const afterProps = skipDiagnosticYamlProperties(line, pos);
  if (afterProps >= line.length || line[afterProps] === "#") {
    return { kind: "question_only", indent: qIndent, isFlow };
  }
  if (!isFlow && YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE.test(line.slice(afterProps))) {
    return { kind: "question_only", indent: qIndent, isFlow };
  }
  if (line[afterProps] === '"') {
    const frag = scanDiagnosticDoubleQuotedKeyFragment(line, afterProps + 1, "");
    if (frag?.status === "folded") {
      return { kind: "folded_key", indent: qIndent, isFlow, decoded: frag.decoded };
    }
  }
  const afterKey = parseDiagnosticYamlSecretKeyAt(line, pos);
  if (afterKey === -1) {
    return null;
  }
  const rest = line.slice(afterKey);
  if (/^[ \t]*(?:#.*)?$/.test(rest)) {
    return { kind: "secret_key", indent: qIndent, isFlow };
  }
  return null;
}

function advanceDiagnosticYamlFlowDepth(line: string, initialDepth: number): number {
  let depth = initialDepth;
  let quote: 0 | 34 | 39 = 0;
  for (let i = 0; i < line.length; i += 1) {
    const code = line.charCodeAt(i);
    if (quote === 34) {
      if (code === 92) {
        i += 1;
        continue;
      }
      if (code === 34) {
        quote = 0;
      }
      continue;
    }
    if (quote === 39) {
      if (code === 39) {
        if (line.charCodeAt(i + 1) === 39) {
          i += 1;
          continue;
        }
        quote = 0;
      }
      continue;
    }
    if (code === 35 && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) {
      break;
    }
    if (code === 34 || code === 39) {
      quote = code;
      continue;
    }
    if (code === 123) {
      depth += 1;
    } else if (code === 125 && depth > 0) {
      depth -= 1;
    }
  }
  return depth;
}

function detectExplicitYamlKeyLine(
  line: string,
  initialFlowDepth = 0,
): ExplicitYamlKeyDetection | null {
  const prefixMatch = YAML_EXPLICIT_Q_PREFIX_RE.exec(line);
  if (prefixMatch) {
    const prefix = prefixMatch[1]!;
    const isFlow = prefix.startsWith("{") || initialFlowDepth > 0;
    const qIndent = isFlow ? 0 : measureIndent(prefix);
    const hit = classifyExplicitYamlKeyTail(line, prefixMatch[0].length, qIndent, isFlow);
    if (hit) {
      return hit;
    }
  }

  // Also detect an explicit `?` key after another entry inside a YAML flow mapping,
  // e.g. `{safe: yes, ? password` or `, ? "pass\`.
  if (initialFlowDepth === 0 && !line.includes("{")) {
    return null;
  }
  let depth = initialFlowDepth;
  let atEntryStart = initialFlowDepth > 0;
  let quote: 0 | 34 | 39 = 0;
  for (let i = 0; i < line.length; i += 1) {
    const code = line.charCodeAt(i);
    if (quote === 34) {
      if (code === 92) {
        i += 1;
        continue;
      }
      if (code === 34) {
        quote = 0;
      }
      continue;
    }
    if (quote === 39) {
      if (code === 39) {
        if (line.charCodeAt(i + 1) === 39) {
          i += 1;
          continue;
        }
        quote = 0;
      }
      continue;
    }
    if (code === 35 && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) {
      break;
    }
    if (code === 34 || code === 39) {
      quote = code;
      atEntryStart = false;
      continue;
    }
    if (code === 123) {
      depth += 1;
      atEntryStart = true;
      continue;
    }
    if (code === 125) {
      if (depth > 0) depth -= 1;
      atEntryStart = false;
      continue;
    }
    if (code === 44 && depth > 0) {
      atEntryStart = true;
      continue;
    }
    if (code === 32 || code === 9) {
      continue;
    }
    if (
      code === 63 &&
      depth > 0 &&
      atEntryStart &&
      (i + 1 >= line.length || line[i + 1] === " " || line[i + 1] === "\t")
    ) {
      const hit = classifyExplicitYamlKeyTail(line, i + 1, 0, true);
      if (hit) {
        return hit;
      }
      atEntryStart = false;
      continue;
    }
    atEntryStart = false;
  }
  return null;
}

type DiagnosticYamlSecretMappingLine =
  | { kind: "block_scalar"; indent: number; prefixEnd: number }
  | { kind: "key_only"; indent: number }
  | { kind: "folded_key"; indent: number; decoded: string }
  | { kind: "unterminated_quote"; quote: '"' | "'" };

function detectDiagnosticYamlSecretMappingLine(
  line: string,
): DiagnosticYamlSecretMappingLine | null {
  const leadingMatch = LEADING_KEY_PREFIX_RE.exec(line);
  const start = leadingMatch ? leadingMatch[0].length : 0;
  const keyIndent = measureIndent(leadingMatch?.[0] ?? "");
  const afterProps = skipDiagnosticYamlProperties(line, start);
  if (afterProps < line.length && line[afterProps] === '"') {
    const frag = scanDiagnosticDoubleQuotedKeyFragment(line, afterProps + 1, "");
    if (frag?.status === "folded") {
      return { kind: "folded_key", indent: keyIndent, decoded: frag.decoded };
    }
  }
  const afterKey = parseDiagnosticYamlSecretKeyAt(line, start);
  if (afterKey === -1) {
    return null;
  }
  const sepMatch = /^([ \t]*[:=])(.*)$/.exec(line.slice(afterKey));
  if (!sepMatch) {
    return null;
  }
  const sep = sepMatch[1]!.trim();
  const afterSep = sepMatch[2]!;
  const prefixEnd = afterKey + sepMatch[1]!.length;
  if (sep === ":" && YAML_BLOCK_SCALAR_AFTER_COLON_RE.test(afterSep)) {
    return { kind: "block_scalar", indent: keyIndent, prefixEnd };
  }
  if (YAML_PROPERTY_ONLY_AFTER_COLON_RE.test(afterSep)) {
    return { kind: "key_only", indent: keyIndent };
  }
  let valPos = 0;
  while (valPos < afterSep.length && (afterSep[valPos] === " " || afterSep[valPos] === "\t")) {
    valPos += 1;
  }
  valPos = skipDiagnosticYamlProperties(afterSep, valPos);
  if (valPos < afterSep.length && (afterSep[valPos] === '"' || afterSep[valPos] === "'")) {
    const quote = afterSep[valPos] as '"' | "'";
    if (findUnescapedQuote(afterSep, valPos + 1, quote) === -1) {
      return { kind: "unterminated_quote", quote };
    }
  }
  return null;
}

interface DiagnosticMultilineState {
  inPrivateKeyBlock: boolean;
  openQuotedSecretQuote: '"' | "'" | null;
  yamlSecretBlockIndent: number | null;
  pendingSecretKeyIndent: number | null;
  pendingSecretKeyIsFlow: boolean;
  pendingExplicitKeyIndent: number | null;
  pendingExplicitKeyIsFlow: boolean;
  pendingExplicitQuestionIndent: number | null;
  pendingExplicitQuestionIsFlow: boolean;
  pendingFoldedKey: PendingFoldedKeyState | null;
  pendingSecretSeqIndent: number | null;
  yamlFlowDepth: number;
}

/**
 * O(1)-memory streaming state tracker for oversized diagnostic lines (>16 KiB).
 * Continues tracking PEM private keys, multiline quoted secrets, YAML block scalars,
 * and secret-key-only lines across the discarded suffix so no multiline secret opened
 * past the buffer cap can leak on subsequent lines.
 */
function createOverflowLineTracker(initial: DiagnosticMultilineState) {
  let pemTail = "";
  let pemHeaderKind: "begin" | "end" | null = null;
  let openedPemOnThisLine = false;

  let overflowOpenQuote: '"' | "'" | null = null;
  let overflowEscaped = false;
  let kvStage: "idle" | "in_key" | "after_key_ws" | "after_sep" = "idle";
  let keyTail = "";
  let keyOverflowed = false;
  let tailKeyOnly: "none" | "after_sep" | "comment" = "none";

  let inLeadingWs = true;
  let leadingIndent = 0;
  let dashIndent = 0;
  let sawDashSpace = false;
  let keyIndent = 0;
  let lineStartStage:
    | "leading_ws"
    | "after_dash"
    | "after_explicit_q"
    | "in_explicit_key"
    | "after_explicit_key_ws"
    | "explicit_key_comment"
    | "in_key"
    | "after_key_ws"
    | "after_sep"
    | "yaml_tag_or_anchor"
    | "yaml_block_header"
    | "yaml_block_trailing_ws"
    | "yaml_block_comment"
    | "failed" = "leading_ws";
  let lineKeyTail = "";
  let lineKeyOverflowed = false;
  let yamlSawSign = false;
  let yamlSawDigit = false;
  let sawListDash = false;
  let isCommentLine = false;
  let explicitQIndent = 0;
  let sawExplicitSpace = false;

  const advanceIndent = (cols: number, ch: string): number =>
    ch === "\t" ? cols + (4 - (cols % 4)) : cols + 1;

  const feedPemChar = (ch: string) => {
    if (initial.inPrivateKeyBlock) {
      return;
    }
    pemTail = pemTail.length >= PEM_TAIL_CHARS ? pemTail.slice(1) + ch : pemTail + ch;
    if (pemHeaderKind !== null) {
      if (pemTail.endsWith("PRIVATE KEY-----")) {
        openedPemOnThisLine = pemHeaderKind === "begin";
        pemHeaderKind = null;
      } else if (!PEM_HEADER_CHAR_RE.test(ch)) {
        pemHeaderKind = null;
      }
    }
    if (pemTail.endsWith("-----BEGIN ")) {
      pemHeaderKind = "begin";
    } else if (pemTail.endsWith("-----END ")) {
      pemHeaderKind = "end";
    }
  };

  const feedLineStartChar = (ch: string) => {
    if (
      lineStartStage === "failed" ||
      lineStartStage === "yaml_block_comment" ||
      lineStartStage === "explicit_key_comment"
    ) {
      return;
    }
    if (lineStartStage === "leading_ws") {
      if (ch === " " || ch === "\t") {
        leadingIndent = advanceIndent(leadingIndent, ch);
        return;
      }
      inLeadingWs = false;
      keyIndent = leadingIndent;
      if (ch === "#") {
        isCommentLine = true;
        lineStartStage = "failed";
        return;
      }
      if (ch === "?") {
        explicitQIndent = leadingIndent;
        sawExplicitSpace = false;
        lineStartStage = "after_explicit_q";
        return;
      }
      if (ch === "-") {
        dashIndent = leadingIndent + 1;
        sawDashSpace = false;
        lineStartStage = "after_dash";
        return;
      }
      if (ch === '"' || ch === "'") {
        lineKeyTail = "";
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      if (KEY_WORD_CHAR_RE.test(ch)) {
        lineKeyTail = ch;
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_explicit_q") {
      if (ch === " " || ch === "\t") {
        sawExplicitSpace = true;
        return;
      }
      if (!sawExplicitSpace) {
        lineStartStage = "failed";
        return;
      }
      if (ch === '"' || ch === "'") {
        lineKeyTail = "";
        lineKeyOverflowed = false;
        lineStartStage = "in_explicit_key";
        return;
      }
      if (KEY_WORD_CHAR_RE.test(ch)) {
        lineKeyTail = ch;
        lineKeyOverflowed = false;
        lineStartStage = "in_explicit_key";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "in_explicit_key") {
      if (KEY_WORD_CHAR_RE.test(ch)) {
        if (lineKeyTail.length >= MAX_KEY_TAIL_CHARS) {
          lineKeyTail = lineKeyTail.slice(1) + ch;
          lineKeyOverflowed = true;
        } else {
          lineKeyTail += ch;
        }
        return;
      }
      if (!isSecretKeyTail(lineKeyTail, lineKeyOverflowed)) {
        lineStartStage = "failed";
        return;
      }
      if (ch === '"' || ch === "'" || ch === " " || ch === "\t") {
        lineStartStage = "after_explicit_key_ws";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_explicit_key_ws") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === "#") {
        lineStartStage = "explicit_key_comment";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_dash") {
      if (ch === " " || ch === "\t") {
        dashIndent = advanceIndent(dashIndent, ch);
        sawDashSpace = true;
        sawListDash = true;
        return;
      }
      if (!sawDashSpace) {
        lineStartStage = "failed";
        return;
      }
      sawListDash = true;
      keyIndent = dashIndent;
      if (ch === "?") {
        explicitQIndent = dashIndent;
        sawExplicitSpace = false;
        lineStartStage = "after_explicit_q";
        return;
      }
      if (ch === '"' || ch === "'") {
        lineKeyTail = "";
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      if (KEY_WORD_CHAR_RE.test(ch)) {
        lineKeyTail = ch;
        lineKeyOverflowed = false;
        lineStartStage = "in_key";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "in_key") {
      if (KEY_WORD_CHAR_RE.test(ch)) {
        if (lineKeyTail.length >= MAX_KEY_TAIL_CHARS) {
          lineKeyTail = lineKeyTail.slice(1) + ch;
          lineKeyOverflowed = true;
        } else {
          lineKeyTail += ch;
        }
        return;
      }
      if (!isSecretKeyTail(lineKeyTail, lineKeyOverflowed)) {
        lineStartStage = "failed";
        return;
      }
      if (ch === '"' || ch === "'" || ch === " " || ch === "\t") {
        lineStartStage = "after_key_ws";
        return;
      }
      if (ch === ":") {
        lineStartStage = "after_sep";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_key_ws") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === ":") {
        lineStartStage = "after_sep";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "after_sep") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === "!" || ch === "&") {
        lineStartStage = "yaml_tag_or_anchor";
        return;
      }
      if (ch === "|" || ch === ">") {
        yamlSawSign = false;
        yamlSawDigit = false;
        lineStartStage = "yaml_block_header";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "yaml_tag_or_anchor") {
      if (ch === " " || ch === "\t") {
        lineStartStage = "after_sep";
      }
      return;
    }
    if (lineStartStage === "yaml_block_header") {
      if ((ch === "+" || ch === "-") && !yamlSawSign) {
        yamlSawSign = true;
        return;
      }
      if (ch >= "1" && ch <= "9" && !yamlSawDigit) {
        yamlSawDigit = true;
        return;
      }
      if (ch === " " || ch === "\t") {
        lineStartStage = "yaml_block_trailing_ws";
        return;
      }
      if (ch === "#") {
        lineStartStage = "yaml_block_comment";
        return;
      }
      lineStartStage = "failed";
      return;
    }
    if (lineStartStage === "yaml_block_trailing_ws") {
      if (ch === " " || ch === "\t") {
        return;
      }
      if (ch === "#") {
        lineStartStage = "yaml_block_comment";
        return;
      }
      lineStartStage = "failed";
    }
  };

  const feedQuotedSecretChar = (ch: string, wasLeadingWs: boolean) => {
    if (initial.openQuotedSecretQuote !== null) {
      return;
    }
    // Indented quoted value on the line following a secret-key-only line (e.g. `password:\n  "secret...`).
    if (
      wasLeadingWs &&
      ch !== " " &&
      ch !== "\t" &&
      initial.pendingSecretKeyIndent !== null &&
      leadingIndent > initial.pendingSecretKeyIndent &&
      (ch === '"' || ch === "'")
    ) {
      overflowOpenQuote = ch;
      overflowEscaped = false;
      kvStage = "idle";
      tailKeyOnly = "none";
      return;
    }

    if (overflowOpenQuote !== null) {
      if (overflowEscaped) {
        overflowEscaped = false;
        return;
      }
      if (ch === "\\") {
        overflowEscaped = true;
        return;
      }
      if (ch === overflowOpenQuote) {
        overflowOpenQuote = null;
        kvStage = "idle";
        tailKeyOnly = "none";
      }
      return;
    }

    if (tailKeyOnly === "after_sep") {
      if (ch === "#") {
        tailKeyOnly = "comment";
      } else if (ch !== " " && ch !== "\t") {
        tailKeyOnly = "none";
      }
    }

    if (KEY_WORD_CHAR_RE.test(ch)) {
      if (kvStage === "in_key") {
        if (keyTail.length >= MAX_KEY_TAIL_CHARS) {
          keyTail = keyTail.slice(1) + ch;
          keyOverflowed = true;
        } else {
          keyTail += ch;
        }
      } else {
        kvStage = "in_key";
        keyTail = ch;
        keyOverflowed = false;
      }
      return;
    }

    if (ch === '"' || ch === "'") {
      if (kvStage === "after_sep") {
        overflowOpenQuote = ch;
        overflowEscaped = false;
        kvStage = "idle";
        tailKeyOnly = "none";
        return;
      }
      if (kvStage === "in_key" && isSecretKeyTail(keyTail, keyOverflowed)) {
        kvStage = "after_key_ws";
        return;
      }
      kvStage = "idle";
      return;
    }

    if (ch === ":" || ch === "=") {
      if (
        (kvStage === "in_key" && isSecretKeyTail(keyTail, keyOverflowed)) ||
        kvStage === "after_key_ws"
      ) {
        kvStage = "after_sep";
        tailKeyOnly = "after_sep";
        return;
      }
      kvStage = "idle";
      return;
    }

    if (ch === " " || ch === "\t") {
      if (kvStage === "in_key") {
        kvStage = isSecretKeyTail(keyTail, keyOverflowed) ? "after_key_ws" : "idle";
      }
      return;
    }

    kvStage = "idle";
  };

  const feedChar = (ch: string) => {
    const wasLeadingWs = inLeadingWs;
    feedPemChar(ch);
    feedLineStartChar(ch);
    feedQuotedSecretChar(ch, wasLeadingWs);
  };

  return {
    feed(str: string) {
      for (let i = 0; i < str.length; i += 1) {
        feedChar(str[i]!);
      }
    },
    feedChar,
    finish(): DiagnosticMultilineState {
      const next: DiagnosticMultilineState = { ...initial };

      if (!next.inPrivateKeyBlock && openedPemOnThisLine) {
        next.inPrivateKeyBlock = true;
      }
      if (next.openQuotedSecretQuote === null && overflowOpenQuote !== null) {
        next.openQuotedSecretQuote = overflowOpenQuote;
      }

      if (next.yamlSecretBlockIndent !== null && !inLeadingWs && leadingIndent <= next.yamlSecretBlockIndent) {
        next.yamlSecretBlockIndent = null;
      }

      if (
        !initial.inPrivateKeyBlock &&
        initial.openQuotedSecretQuote === null &&
        next.yamlSecretBlockIndent === null
      ) {
        if (next.pendingSecretSeqIndent !== null) {
          if (inLeadingWs || isCommentLine) {
            return next;
          }
          if (
            leadingIndent > next.pendingSecretSeqIndent ||
            (leadingIndent === next.pendingSecretSeqIndent && sawListDash)
          ) {
            return next;
          }
          next.pendingSecretSeqIndent = null;
        }

        if (
          next.pendingSecretKeyIndent !== null &&
          !next.pendingSecretKeyIsFlow &&
          !inLeadingWs &&
          !isCommentLine &&
          leadingIndent >= next.pendingSecretKeyIndent &&
          sawListDash
        ) {
          next.pendingSecretSeqIndent = leadingIndent;
          next.pendingSecretKeyIndent = null;
          next.pendingSecretKeyIsFlow = false;
          return next;
        }

        const isYamlBlock =
          lineStartStage === "yaml_block_header" ||
          lineStartStage === "yaml_block_trailing_ws" ||
          lineStartStage === "yaml_block_comment";
        const isExplicitSecretKey =
          (lineStartStage === "in_explicit_key" &&
            isSecretKeyTail(lineKeyTail, lineKeyOverflowed)) ||
          lineStartStage === "after_explicit_key_ws" ||
          lineStartStage === "explicit_key_comment";
        const isSecretKeyOnly = tailKeyOnly === "after_sep" || tailKeyOnly === "comment";

        if (next.inPrivateKeyBlock || next.openQuotedSecretQuote !== null) {
          next.pendingSecretKeyIndent = null;
          next.pendingSecretKeyIsFlow = false;
          next.pendingExplicitKeyIndent = null;
          next.pendingExplicitKeyIsFlow = false;
          next.pendingExplicitQuestionIndent = null;
          next.pendingExplicitQuestionIsFlow = false;
          next.pendingFoldedKey = null;
          next.pendingSecretSeqIndent = null;
        } else if (isYamlBlock) {
          next.yamlSecretBlockIndent = keyIndent;
          next.pendingSecretKeyIndent = null;
          next.pendingSecretKeyIsFlow = false;
          next.pendingExplicitKeyIndent = null;
          next.pendingExplicitKeyIsFlow = false;
          next.pendingExplicitQuestionIndent = null;
          next.pendingExplicitQuestionIsFlow = false;
          next.pendingFoldedKey = null;
          next.pendingSecretSeqIndent = null;
        } else if (isExplicitSecretKey) {
          next.pendingExplicitKeyIndent = explicitQIndent;
          next.pendingExplicitKeyIsFlow = false;
          next.pendingExplicitQuestionIndent = null;
          next.pendingExplicitQuestionIsFlow = false;
          next.pendingSecretKeyIndent = null;
          next.pendingSecretKeyIsFlow = false;
          next.pendingFoldedKey = null;
          next.pendingSecretSeqIndent = null;
        } else if (isSecretKeyOnly) {
          next.pendingSecretKeyIndent = sawListDash ? keyIndent : leadingIndent;
          next.pendingSecretKeyIsFlow = false;
          next.pendingExplicitKeyIndent = null;
          next.pendingExplicitKeyIsFlow = false;
          next.pendingExplicitQuestionIndent = null;
          next.pendingExplicitQuestionIsFlow = false;
          next.pendingFoldedKey = null;
          next.pendingSecretSeqIndent = null;
        } else {
          if (next.pendingSecretKeyIndent !== null) {
            if (!inLeadingWs && !isCommentLine && leadingIndent <= next.pendingSecretKeyIndent) {
              next.pendingSecretKeyIndent = null;
              next.pendingSecretKeyIsFlow = false;
            }
          }
          if (next.pendingExplicitKeyIndent !== null && !inLeadingWs && !isCommentLine) {
            next.pendingExplicitKeyIndent = null;
            next.pendingExplicitKeyIsFlow = false;
          }
          if (next.pendingExplicitQuestionIndent !== null && !inLeadingWs && !isCommentLine) {
            next.pendingExplicitQuestionIndent = null;
            next.pendingExplicitQuestionIsFlow = false;
          }
          if (next.pendingFoldedKey !== null && !inLeadingWs && !isCommentLine) {
            next.pendingFoldedKey = null;
          }
        }
      }

      return next;
    },
  };
}

export function createDiagnosticLogBuffer() {
  const sanitizedLines: string[] = [];
  let sanitizedChars = 0;
  let pendingLine = "";
  let overflowTracker: ReturnType<typeof createOverflowLineTracker> | null = null;
  let pendingCr = false;
  let inPrivateKeyBlock = false;
  let openQuotedSecretQuote: '"' | "'" | null = null;
  let yamlSecretBlockIndent: number | null = null;
  let pendingSecretKeyIndent: number | null = null;
  let pendingSecretKeyIsFlow = false;
  let pendingExplicitKeyIndent: number | null = null;
  let pendingExplicitKeyIsFlow = false;
  let pendingExplicitQuestionIndent: number | null = null;
  let pendingExplicitQuestionIsFlow = false;
  let pendingFoldedKey: PendingFoldedKeyState | null = null;
  let pendingSecretSeqIndent: number | null = null;
  let yamlFlowDepth = 0;

  const clearPendingYamlKeyStates = (preserveSecretSeq = false) => {
    pendingSecretKeyIndent = null;
    pendingSecretKeyIsFlow = false;
    pendingExplicitKeyIndent = null;
    pendingExplicitKeyIsFlow = false;
    pendingExplicitQuestionIndent = null;
    pendingExplicitQuestionIsFlow = false;
    pendingFoldedKey = null;
    if (!preserveSecretSeq) {
      pendingSecretSeqIndent = null;
    }
  };

  const pushSanitizedLine = (cleanLine: string) => {
    let entry = cleanLine;
    if (entry.length > MAX_DIAGNOSTIC_LOG_CHARS) {
      // Entry is already fully redacted; drop leading excess to stay within budget.
      entry = entry.slice(-MAX_DIAGNOSTIC_LOG_CHARS);
      sanitizedLines.length = 0;
      sanitizedChars = 0;
    }
    sanitizedLines.push(entry);
    sanitizedChars += entry.length + (sanitizedLines.length > 1 ? 1 : 0);
    while (sanitizedChars > MAX_DIAGNOSTIC_LOG_CHARS && sanitizedLines.length > 1) {
      const removed = sanitizedLines.shift()!;
      sanitizedChars -= removed.length + 1;
    }
  };

  const scrubExplicitColonValue = (
    leadingPrefix: string,
    afterColon: string,
    lineIndent: number,
    isFlow: boolean,
  ): string => {
    if (!isFlow && YAML_BLOCK_SCALAR_AFTER_COLON_RE.test(afterColon)) {
      yamlSecretBlockIndent = lineIndent;
      return `${leadingPrefix}${sanitizeDiagnosticLine(afterColon)}`;
    }
    if (YAML_PROPERTY_ONLY_AFTER_COLON_RE.test(afterColon)) {
      pendingSecretKeyIndent = lineIndent;
      pendingSecretKeyIsFlow = isFlow;
      return `${leadingPrefix}${afterColon ? sanitizeDiagnosticLine(afterColon) : ""}`;
    }
    const synthetic = isFlow ? `{password:${afterColon}` : `password:${afterColon}`;
    const unterminatedQuote = detectUnterminatedQuotedSecret(synthetic);
    if (unterminatedQuote !== null) {
      openQuotedSecretQuote = unterminatedQuote;
    } else if (!isFlow) {
      pendingSecretKeyIndent = lineIndent;
      pendingSecretKeyIsFlow = false;
    }
    const scrubbed = sanitizeDiagnosticLine(synthetic);
    const syntheticPrefix = isFlow ? "{password:" : "password:";
    if (scrubbed.startsWith(syntheticPrefix)) {
      return `${leadingPrefix}${scrubbed.slice(syntheticPrefix.length)}`;
    }
    return `${leadingPrefix} [REDACTED:SECRET]`;
  };

  const processLine = (rawLine: string): string | null => {
    let line = rawLine;
    const prevFlowDepth = yamlFlowDepth;

    if (inPrivateKeyBlock) {
      const endMatch = PRIVATE_KEY_END_RE.exec(line);
      if (!endMatch) {
        return null;
      }
      inPrivateKeyBlock = false;
      clearPendingYamlKeyStates(true);
      line = line.slice(endMatch.index + endMatch[0].length);
      if (!line) {
        return null;
      }
    }

    if (openQuotedSecretQuote !== null) {
      const closeIdx = findUnescapedQuote(line, 0, openQuotedSecretQuote);
      if (closeIdx === -1) {
        return null;
      }
      const activeQuote = openQuotedSecretQuote;
      openQuotedSecretQuote = null;
      clearPendingYamlKeyStates(true);
      if (activeQuote === '"' && isJsonKeyStartAt(line, closeIdx)) {
        line = line.slice(closeIdx);
      } else {
        const kvStart = findQuotedSecretOpenEndingAt(line, closeIdx, activeQuote);
        line = kvStart !== -1 ? line.slice(kvStart) : line.slice(closeIdx + 1);
      }
      if (!line) {
        return null;
      }
    }

    if (yamlSecretBlockIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return null;
      }
      const lineIndent = measureIndent(LEADING_INDENT_RE.exec(line)?.[1] ?? "");
      if (lineIndent > yamlSecretBlockIndent) {
        return null;
      }
      yamlSecretBlockIndent = null;
    }

    if (pendingFoldedKey !== null) {
      const saved = pendingFoldedKey;
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const frag = scanDiagnosticDoubleQuotedKeyFragment(line, leadingWs.length, saved.decoded);
      if (frag?.status === "folded") {
        pendingFoldedKey = { ...saved, decoded: frag.decoded };
        return sanitizeDiagnosticLine(line);
      }
      pendingFoldedKey = null;
      if (frag?.status === "closed") {
        yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line.slice(frag.afterQuotePos), prevFlowDepth);
        if (isDiagnosticSecretKeyName(frag.decoded)) {
          const rest = line.slice(frag.afterQuotePos);
          if (saved.mode === "explicit") {
            if (/^[ \t]*(?:#.*)?$/.test(rest)) {
              pendingExplicitKeyIndent = saved.indent;
              pendingExplicitKeyIsFlow = saved.isFlow;
              return sanitizeDiagnosticLine(line);
            }
            const inlineColon = /^([ \t]*:)(.*)$/.exec(rest);
            if (inlineColon) {
              return scrubExplicitColonValue(
                sanitizeDiagnosticLine(line.slice(0, frag.afterQuotePos)) + inlineColon[1]!,
                inlineColon[2]!,
                saved.indent,
                saved.isFlow,
              );
            }
          } else {
            const sepMatch = /^([ \t]*[:=])(.*)$/.exec(rest);
            if (sepMatch) {
              const sep = sepMatch[1]!.trim();
              const afterSep = sepMatch[2]!;
              const prefixText = sanitizeDiagnosticLine(line.slice(0, frag.afterQuotePos)) + sepMatch[1]!;
              if (sep === ":" && YAML_BLOCK_SCALAR_AFTER_COLON_RE.test(afterSep)) {
                yamlSecretBlockIndent = saved.indent;
                return `${prefixText} [REDACTED:SECRET]`;
              }
              return scrubExplicitColonValue(prefixText, afterSep, saved.indent, saved.isFlow);
            }
          }
        }
        return sanitizeDiagnosticLine(line);
      }
    }

    // Handle an enclosing secret sequence (or the first `- ` sequence item under a pending
    // block secret key) BEFORE nested block-scalar / PEM checks so a deeper nested block
    // scalar (e.g. `password:\n- token: |\n    inner\n- DUMMY`) never clears
    // `pendingSecretSeqIndent` and leaks subsequent same-indent items.
    if (pendingSecretSeqIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return "";
      }
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      if (lineIndent === 0 && /^(?:---|\.\.\.)(?:[ \t]|$)/.test(trimmed)) {
        pendingSecretSeqIndent = null;
      } else if (lineIndent > pendingSecretSeqIndent) {
        const nestedBegin = PRIVATE_KEY_BEGIN_RE.exec(line);
        if (
          nestedBegin &&
          !PRIVATE_KEY_END_RE.test(line.slice(nestedBegin.index + nestedBegin[0].length))
        ) {
          inPrivateKeyBlock = true;
        }
        return null;
      } else if (COMMENT_ONLY_LINE_RE.test(line)) {
        return sanitizeDiagnosticLine(line);
      } else if (
        lineIndent === pendingSecretSeqIndent &&
        (trimmed === "-" || /^-[ \t]/.test(trimmed))
      ) {
        const itemBegin = PRIVATE_KEY_BEGIN_RE.exec(line);
        if (
          itemBegin &&
          !PRIVATE_KEY_END_RE.test(line.slice(itemBegin.index + itemBegin[0].length))
        ) {
          inPrivateKeyBlock = true;
        }
        return `${leadingWs}- [REDACTED:SECRET]`;
      } else {
        pendingSecretSeqIndent = null;
      }
    }

    if (
      pendingSecretKeyIndent !== null &&
      !pendingSecretKeyIsFlow &&
      !BLANK_LINE_RE.test(line) &&
      !COMMENT_ONLY_LINE_RE.test(line)
    ) {
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      if (
        lineIndent >= pendingSecretKeyIndent &&
        (trimmed === "-" || /^-[ \t]/.test(trimmed))
      ) {
        const itemBegin = PRIVATE_KEY_BEGIN_RE.exec(line);
        if (
          itemBegin &&
          !PRIVATE_KEY_END_RE.test(line.slice(itemBegin.index + itemBegin[0].length))
        ) {
          inPrivateKeyBlock = true;
        }
        pendingSecretSeqIndent = lineIndent;
        pendingSecretKeyIndent = null;
        pendingSecretKeyIsFlow = false;
        return `${leadingWs}- [REDACTED:SECRET]`;
      }
    }

    const beginMatch = PRIVATE_KEY_BEGIN_RE.exec(line);
    if (beginMatch) {
      const afterBegin = line.slice(beginMatch.index + beginMatch[0].length);
      if (!PRIVATE_KEY_END_RE.test(afterBegin)) {
        const prefix = line.slice(0, beginMatch.index);
        const sanitizedPrefix = prefix ? sanitizeDiagnosticLine(prefix) : "";
        inPrivateKeyBlock = true;
        const unterminatedQuote = detectUnterminatedQuotedSecret(line);
        if (unterminatedQuote !== null) {
          openQuotedSecretQuote = unterminatedQuote;
        }
        clearPendingYamlKeyStates();
        return `${sanitizedPrefix}[REDACTED:PRIVATE_KEY]`;
      }
    }

    const yamlBlockMatch = YAML_BLOCK_SCALAR_SECRET_RE.exec(line);
    if (yamlBlockMatch) {
      clearPendingYamlKeyStates();
      yamlSecretBlockIndent = measureIndent(yamlBlockMatch[2] ?? "");
      const sanitizedPrefix = sanitizeDiagnosticLine(yamlBlockMatch[1]!);
      return `${sanitizedPrefix}[REDACTED:SECRET]`;
    }

    const mappingLine = detectDiagnosticYamlSecretMappingLine(line);
    if (mappingLine?.kind === "block_scalar") {
      clearPendingYamlKeyStates();
      yamlSecretBlockIndent = mappingLine.indent;
      const sanitizedPrefix = sanitizeDiagnosticLine(line.slice(0, mappingLine.prefixEnd));
      return `${sanitizedPrefix} [REDACTED:SECRET]`;
    }

    if (pendingExplicitQuestionIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return "";
      }
      if (COMMENT_ONLY_LINE_RE.test(line)) {
        return sanitizeDiagnosticLine(line);
      }
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      if (pendingExplicitQuestionIsFlow || lineIndent > pendingExplicitQuestionIndent) {
        if (
          YAML_PROPERTY_ONLY_LINE_RE.test(line) ||
          (!pendingExplicitQuestionIsFlow && YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE.test(trimmed))
        ) {
          yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
          return sanitizeDiagnosticLine(line);
        }
        const afterProps = skipDiagnosticYamlProperties(line, leadingWs.length);
        if (afterProps < line.length && line[afterProps] === '"') {
          const frag = scanDiagnosticDoubleQuotedKeyFragment(line, afterProps + 1, "");
          if (frag?.status === "folded") {
            pendingFoldedKey = {
              decoded: frag.decoded,
              mode: "explicit",
              indent: pendingExplicitQuestionIndent,
              isFlow: pendingExplicitQuestionIsFlow,
            };
            pendingExplicitQuestionIndent = null;
            pendingExplicitQuestionIsFlow = false;
            return sanitizeDiagnosticLine(line);
          }
        }
        const afterKey = parseDiagnosticYamlSecretKeyAt(line, leadingWs.length);
        if (afterKey !== -1 && /^[ \t]*(?:#.*)?$/.test(line.slice(afterKey))) {
          pendingExplicitKeyIndent = pendingExplicitQuestionIndent;
          pendingExplicitKeyIsFlow = pendingExplicitQuestionIsFlow;
          pendingExplicitQuestionIndent = null;
          pendingExplicitQuestionIsFlow = false;
          yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
          return sanitizeDiagnosticLine(line);
        }
      }
      pendingExplicitQuestionIndent = null;
      pendingExplicitQuestionIsFlow = false;
    }

    if (pendingExplicitKeyIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return "";
      }
      if (COMMENT_ONLY_LINE_RE.test(line)) {
        return sanitizeDiagnosticLine(line);
      }
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      const isFlowExplicit = pendingExplicitKeyIsFlow;
      const validColon = isFlowExplicit
        ? trimmed.startsWith(":")
        : lineIndent >= pendingExplicitKeyIndent && (trimmed === ":" || /^:[ \t]/.test(trimmed));
      if (validColon) {
        pendingExplicitKeyIndent = null;
        pendingExplicitKeyIsFlow = false;
        const afterColon = trimmed.slice(1);
        const result = scrubExplicitColonValue(
          `${leadingWs}:`,
          afterColon,
          lineIndent,
          isFlowExplicit,
        );
        yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
        if (isFlowExplicit && yamlFlowDepth > 0 && openQuotedSecretQuote === null) {
          const trailingExplicit = detectExplicitYamlKeyLine(afterColon, prevFlowDepth);
          if (trailingExplicit?.kind === "secret_key") {
            pendingExplicitKeyIndent = trailingExplicit.indent;
            pendingExplicitKeyIsFlow = true;
          } else if (trailingExplicit?.kind === "question_only") {
            pendingExplicitQuestionIndent = trailingExplicit.indent;
            pendingExplicitQuestionIsFlow = true;
          } else if (trailingExplicit?.kind === "folded_key") {
            pendingFoldedKey = {
              decoded: trailingExplicit.decoded,
              mode: "explicit",
              indent: trailingExplicit.indent,
              isFlow: true,
            };
          }
        }
        return result;
      }
      pendingExplicitKeyIndent = null;
      pendingExplicitKeyIsFlow = false;
    }

    if (pendingSecretKeyIndent !== null) {
      if (BLANK_LINE_RE.test(line)) {
        return "";
      }
      const leadingWs = LEADING_INDENT_RE.exec(line)?.[1] ?? "";
      const lineIndent = measureIndent(leadingWs);
      const trimmed = line.slice(leadingWs.length);
      if (
        !pendingSecretKeyIsFlow &&
        lineIndent > pendingSecretKeyIndent &&
        COMMENT_ONLY_LINE_RE.test(line)
      ) {
        return null;
      }
      if (COMMENT_ONLY_LINE_RE.test(line)) {
        return sanitizeDiagnosticLine(line);
      }
      if (pendingSecretKeyIsFlow) {
        pendingSecretKeyIndent = null;
        pendingSecretKeyIsFlow = false;
        yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
        if (!/^[},\]]/.test(trimmed)) {
          const synthetic = `{password: ${trimmed}`;
          const scrubbed = sanitizeDiagnosticLine(synthetic);
          if (scrubbed.startsWith("{password: ")) {
            return `${leadingWs}${scrubbed.slice("{password: ".length)}`;
          }
          return `${leadingWs}[REDACTED:SECRET]`;
        }
      } else if (
        lineIndent >= pendingSecretKeyIndent &&
        (trimmed === "-" || /^-[ \t]/.test(trimmed))
      ) {
        pendingSecretSeqIndent = lineIndent;
        pendingSecretKeyIndent = null;
        pendingSecretKeyIsFlow = false;
        return `${leadingWs}- [REDACTED:SECRET]`;
      } else if (lineIndent > pendingSecretKeyIndent) {
        if (YAML_BLOCK_SCALAR_INDICATOR_ONLY_RE.test(trimmed)) {
          yamlSecretBlockIndent = pendingSecretKeyIndent;
          pendingSecretKeyIndent = null;
          pendingSecretKeyIsFlow = false;
          return `${leadingWs}${sanitizeDiagnosticLine(trimmed)}`;
        }
        if (YAML_PROPERTY_ONLY_LINE_RE.test(line)) {
          return sanitizeDiagnosticLine(line);
        }
        if (
          (trimmed[0] === '"' || trimmed[0] === "'") &&
          findUnescapedQuote(trimmed, 1, trimmed[0]) === -1
        ) {
          openQuotedSecretQuote = trimmed[0];
          pendingSecretKeyIndent = null;
          pendingSecretKeyIsFlow = false;
        }
        return `${leadingWs}[REDACTED:SECRET]`;
      } else {
        pendingSecretKeyIndent = null;
        pendingSecretKeyIsFlow = false;
      }
    }

    const sanitized = sanitizeDiagnosticLine(line);
    const unterminatedQuote = detectUnterminatedQuotedSecret(line);
    if (unterminatedQuote !== null) {
      clearPendingYamlKeyStates();
      openQuotedSecretQuote = unterminatedQuote;
    } else if (mappingLine?.kind === "unterminated_quote") {
      clearPendingYamlKeyStates();
      openQuotedSecretQuote = mappingLine.quote;
    } else if (mappingLine?.kind === "folded_key") {
      clearPendingYamlKeyStates();
      pendingFoldedKey = {
        decoded: mappingLine.decoded,
        mode: "mapping",
        indent: mappingLine.indent,
        isFlow: false,
      };
    } else if (SECRET_KEY_ONLY_LINE_RE.test(line) || mappingLine?.kind === "key_only") {
      clearPendingYamlKeyStates();
      pendingSecretKeyIndent =
        mappingLine?.kind === "key_only"
          ? mappingLine.indent
          : measureIndent(LEADING_KEY_PREFIX_RE.exec(line)?.[1] ?? "");
    } else {
      const explicitKey = detectExplicitYamlKeyLine(line, prevFlowDepth);
      if (explicitKey?.kind === "secret_key") {
        clearPendingYamlKeyStates();
        pendingExplicitKeyIndent = explicitKey.indent;
        pendingExplicitKeyIsFlow = explicitKey.isFlow;
      } else if (explicitKey?.kind === "question_only") {
        clearPendingYamlKeyStates();
        pendingExplicitQuestionIndent = explicitKey.indent;
        pendingExplicitQuestionIsFlow = explicitKey.isFlow;
      } else if (explicitKey?.kind === "folded_key") {
        clearPendingYamlKeyStates();
        pendingFoldedKey = {
          decoded: explicitKey.decoded,
          mode: "explicit",
          indent: explicitKey.indent,
          isFlow: explicitKey.isFlow,
        };
      }
    }
    yamlFlowDepth = advanceDiagnosticYamlFlowDepth(line, prevFlowDepth);
    return sanitized;
  };

  const commitPendingLine = () => {
    if (overflowTracker !== null) {
      const nextState = overflowTracker.finish();
      inPrivateKeyBlock = nextState.inPrivateKeyBlock;
      openQuotedSecretQuote = nextState.openQuotedSecretQuote;
      yamlSecretBlockIndent = nextState.yamlSecretBlockIndent;
      pendingSecretKeyIndent = nextState.pendingSecretKeyIndent;
      pendingSecretKeyIsFlow = nextState.pendingSecretKeyIsFlow;
      pendingExplicitKeyIndent = nextState.pendingExplicitKeyIndent;
      pendingExplicitKeyIsFlow = nextState.pendingExplicitKeyIsFlow;
      pendingExplicitQuestionIndent = nextState.pendingExplicitQuestionIndent;
      pendingExplicitQuestionIsFlow = nextState.pendingExplicitQuestionIsFlow;
      pendingFoldedKey = nextState.pendingFoldedKey;
      pendingSecretSeqIndent = nextState.pendingSecretSeqIndent;
      yamlFlowDepth = nextState.yamlFlowDepth;
      overflowTracker = null;
      pendingLine = "";
      return;
    }
    const line = pendingLine;
    pendingLine = "";
    const sanitized = processLine(line);
    if (sanitized !== null) {
      pushSanitizedLine(sanitized);
    }
  };

  const handleOversizedPendingLine = () => {
    const line = pendingLine;
    pendingLine = "";
    overflowTracker = createOverflowLineTracker({
      inPrivateKeyBlock,
      openQuotedSecretQuote,
      yamlSecretBlockIndent,
      pendingSecretKeyIndent,
      pendingSecretKeyIsFlow,
      pendingExplicitKeyIndent,
      pendingExplicitKeyIsFlow,
      pendingExplicitQuestionIndent,
      pendingExplicitQuestionIsFlow,
      pendingFoldedKey,
      pendingSecretSeqIndent,
      yamlFlowDepth,
    });
    overflowTracker.feed(line);
  };

  return {
    append(text: string) {
      for (let i = 0; i < text.length; i += 1) {
        const ch = text[i]!;
        if (pendingCr) {
          pendingCr = false;
          if (ch === "\n") {
            continue;
          }
        }
        if (ch === "\r" || ch === "\n") {
          if (ch === "\r") {
            pendingCr = true;
          }
          commitPendingLine();
          continue;
        }
        if (overflowTracker !== null) {
          overflowTracker.feedChar(ch);
          continue;
        }
        pendingLine += ch;
        if (pendingLine.length > MAX_PENDING_LOG_LINE_CHARS) {
          // Drop the entire oversized unredacted line rather than slicing into a secret key or URL,
          // while continuing to track multiline secret state across the discarded suffix.
          handleOversizedPendingLine();
        }
      }
    },
    getSanitized(): string {
      // Only return completed (newline-terminated) lines; never flush unfinished trailing lines
      // that may have been cut off mid-credential or mid-JSON string.
      return sanitizedLines.join("\n");
    },
    clear(): void {
      sanitizedLines.length = 0;
      sanitizedChars = 0;
      pendingLine = "";
      overflowTracker = null;
      pendingCr = false;
    },
  };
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

function stripSurroundingDelimiters(prefix: string, candidate: string): string {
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
  return stripMatchedWrappers(prefix, candidate);
}

function extractValidatedTunnelUrl(token: string, urlPattern: RegExp): string | undefined {
  const schemeMatch = /https?:\/\//i.exec(token);
  if (!schemeMatch) {
    return undefined;
  }
  const prefix = token.slice(0, schemeMatch.index);
  const candidate = stripSurroundingDelimiters(prefix, token.slice(schemeMatch.index));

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
  if (EMPTY_PORT_AUTHORITY_RE.test(candidate)) {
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
  /** @internal Optional custom `process.kill` implementation (for deterministic unit tests). */
  processKillImpl?: typeof process.kill;
  /** Optional custom signal function for POSIX process-group teardown (for deterministic unit tests). */
  killImpl?: ProcessKillFn;
  /** @internal Optional platform override (for deterministic cross-platform unit tests). */
  isWindows?: boolean;
  /** @internal Optional custom Windows Job Object spawner (for deterministic unit tests). */
  windowsJobSpawnImpl?: (command: string) => WindowsJobSpawnResult;
  /** Optional custom taskkill runner for Windows fallback teardown tests. */
  taskkillImpl?: (pid: number) => Promise<TaskkillResult>;
  /**
   * Optional Windows process-tree handle factory (for deterministic tests or custom supervision).
   * On Windows with the default spawner, CommandTunnelAdapter automatically uses a Job Object supervisor.
   */
  createWindowsTreeHandle?: (child: ChildProcess) => WindowsProcessTreeHandle;
  /** Override whether to launch the Windows Job Object PowerShell supervisor (for deterministic spawn tests). */
  useWindowsJobSupervisor?: boolean;
  /** Optional SIGTERM grace window (ms) before escalating to SIGKILL during teardown. */
  termGraceMs?: number;
  /** Optional post-SIGKILL wait window (ms) before failing teardown. */
  killWaitMs?: number;
  /** @internal Optional synthetic `/proc` root override for deterministic POSIX zombie/group tests. */
  posixProcRoot?: string;
  /** Optional custom teardown implementation (for deterministic unit tests). */
  terminateImpl?: (child: ChildProcess, groupKnownGone: () => boolean) => Promise<void>;
}

const IS_WINDOWS = process.platform === "win32";
const TERM_GRACE_MS = 2000;
const KILL_WAIT_MS = 1000;
const POLL_MS = 25;
const EARLY_EXIT_DRAIN_MS = 50;
const PINNED_IDLE_GRACE_MS = 50;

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

const POSIX_NODE_SUPERVISOR_SCRIPT = [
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

  const child = spawnFn(process.execPath, ["-e", POSIX_NODE_SUPERVISOR_SCRIPT], {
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

async function waitForGroupGoneWithProc(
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

function destroyStdio(
  child: ChildProcess,
  extraStreams: Array<NodeJS.ReadableStream | null | undefined> = [],
): void {
  const streams = new Set<unknown>([
    child.stdout,
    child.stderr,
    child.stdin,
    ...(Array.isArray(child.stdio) ? child.stdio : []),
    ...extraStreams,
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
  /** Retained Windows Job Object handle used for race-free tree teardown without numeric PIDs. */
  windowsJob?: WindowsJobController;
  /** Pinned POSIX supervisor controller used for race-free, zombie-safe process-group teardown. */
  posixSupervisor?: PosixSupervisorController;
  /** @internal Optional synthetic `/proc` root override for deterministic POSIX zombie/group tests. */
  posixProcRoot?: string;
  processKillImpl?: typeof process.kill;
  taskkill?: (pid: number) => Promise<TaskkillResult>;
  /** Custom kill implementation for POSIX process-group signaling (defaults to `process.kill`). */
  killImpl?: ProcessKillFn;
  /** Override SIGTERM grace window in ms (defaults to 2000ms). */
  termGraceMs?: number;
  /** Override post-SIGKILL reap/probe window in ms (defaults to 1000ms). */
  killWaitMs?: number;
  hasExited?: () => boolean;
  markGroupGone?: () => void;
  extraStreams?: Array<NodeJS.ReadableStream | null | undefined>;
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
  /**
   * True (default) when `child` is a shell wrapper (`shell: true`) that may have spawned
   * descendant processes.
   */
  shellWrapped?: boolean;
  /**
   * Optional Windows process-tree handle (e.g. backed by a Windows Job Object) that tracks
   * process-tree emptiness after shell exit and terminates surviving descendants safely without
   * relying on a potentially recycled shell PID.
   */
  windowsTree?: WindowsProcessTreeHandle;
}

/** Tears down the tunnel process tree. Rejects with TunnelTerminationError if teardown could not be confirmed. */
export async function terminate(
  child: ChildProcess,
  groupKnownGone: () => boolean,
  opts: TerminateOptions = {},
): Promise<void> {
  const isWindows = opts.isWindows ?? IS_WINDOWS;
  const killProcess = opts.processKillImpl ?? process.kill;
  const killFn: ProcessKillFn = opts.killImpl ?? opts.processKillImpl ?? process.kill;
  const termGraceMs = opts.termGraceMs ?? TERM_GRACE_MS;
  const killWaitMs = opts.killWaitMs ?? KILL_WAIT_MS;
  const pinnedPosixSupervisor = opts.pinnedPosixSupervisor ?? false;
  const shellWrapped = opts.shellWrapped ?? true;
  const windowsTree = opts.windowsTree;
  const pid = child.pid;
  // Require pid > 1 so POSIX kill(-pid, ...) can never target -1 (all user processes).
  const canSignalPid = pid !== undefined && Number.isInteger(pid) && pid > 1 && pid !== process.pid;
  const leaderGoneAtStart =
    Boolean(opts.hasExited?.()) || child.exitCode !== null || Boolean(child.signalCode);
  let sawExit = leaderGoneAtStart;
  let groupConfirmedGone = groupKnownGone();
  let confirmedTerminated = false;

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
      !pinnedPosixSupervisor &&
      opts.killImpl === undefined &&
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
    if (isWindows && opts.windowsJob) {
      if (isGroupRetired() || windowsConfirmedTrees.has(child)) {
        confirmedTerminated = true;
        return;
      }
      if (opts.windowsJob.isJobGone?.()) {
        windowsConfirmedTrees.add(child);
        markGroupGone();
        confirmedTerminated = true;
        return;
      }
      const res = await opts.windowsJob.terminateJob();
      if (res.terminated) {
        windowsConfirmedTrees.add(child);
        markGroupGone();
        confirmedTerminated = true;
        return;
      }
      throw new TunnelTerminationError(
        `Failed to terminate Windows tunnel Job Object${canSignalPid ? ` (pid=${pid})` : ""}: ${
          res.error ? res.error.message : "job termination could not be confirmed"
        }`,
        res.error ? { cause: res.error } : undefined,
      );
    } else if (isWindows && windowsTree) {
      if (leaderGoneAtStart && (await windowsTree.isTreeEmpty())) {
        confirmedTerminated = true;
        return;
      }
      await windowsTree.terminateTree();
      await waitForExit(child, killWaitMs);
      if (!(await windowsTree.isTreeEmpty())) {
        throw new TunnelTerminationError(
          "Failed to confirm Windows tunnel process tree termination",
        );
      }
      confirmedTerminated = true;
      return;
    } else if (isWindows && opts.taskkill && pid !== undefined) {
      if (leaderGoneAtStart) {
        // Windows can reuse a PID immediately after the leader exits, so never call taskkill
        // on an already-exited PID (it could terminate an unrelated process tree).
        if (shellWrapped && !isGroupRetired()) {
          throw new TunnelTerminationError(
            "Failed to confirm tunnel process tree termination (shell leader already exited before tree kill; refusing to run taskkill on a potentially recycled PID)",
          );
        }
        confirmedTerminated = true;
        return;
      }
      const res = await opts.taskkill(pid);
      if (res.code !== 0) {
        const taskkillDetail = res.error ? `error: ${res.error.message}` : `exit code ${res.code}`;
        // Re-read leader state: it may have exited while taskkill was running.
        const leaderGone = hasChildExited();
        if (!leaderGone) {
          throw new TunnelTerminationError(
            `Failed to terminate tunnel process tree (taskkill ${taskkillDetail}); preserving live leader for retry`,
            res.error ? { cause: res.error } : undefined,
          );
        } else if (res.code !== TASKKILL_NOT_FOUND || (shellWrapped && !isGroupRetired())) {
          throw new TunnelTerminationError(
            res.code === TASKKILL_NOT_FOUND
              ? `Failed to confirm tunnel process tree termination (taskkill ${taskkillDetail}; shell leader exited before tree kill could confirm descendants)`
              : `Failed to terminate tunnel process tree (taskkill ${taskkillDetail})`,
            res.error ? { cause: res.error } : undefined,
          );
        }
      } else {
        await waitForExit(child, killWaitMs);
      }
    } else if (isWindows && canSignalPid) {
      if (isGroupRetired() || windowsConfirmedTrees.has(child)) {
        confirmedTerminated = true;
        return;
      }
      // Never fall back to numeric-PID taskkill without an explicit handle: a leader PID can exit
      // and be recycled before taskkill opens the target. Fail closed without a retained Job Object.
      throw new TunnelTerminationError(
        `Cannot safely terminate Windows tunnel process tree (pid=${pid}): no retained Windows Job Object handle is attached`,
      );
    } else if (!isWindows && opts.posixSupervisor) {
      if (isGroupRetired()) {
        confirmedTerminated = true;
        return;
      }
      if (opts.posixSupervisor.isGroupGone()) {
        markGroupGone();
        confirmedTerminated = true;
        return;
      }
      const res = await opts.posixSupervisor.shutdown({ termGraceMs, killWaitMs });
      if (res.terminated) {
        markGroupGone();
        confirmedTerminated = true;
        return;
      }
      throw new TunnelTerminationError(
        `Failed to terminate POSIX tunnel process group${canSignalPid ? ` (pid=${pid})` : ""}: ${
          res.error ? res.error.message : "process group termination could not be confirmed"
        }`,
        res.error ? { cause: res.error } : undefined,
      );
    } else if (!isWindows && pinnedPosixSupervisor && canSignalPid) {
      if (leaderGoneAtStart) {
        if (isGroupRetired() || !signalGroup(pid, 0, killFn)) {
          markGroupGone();
          confirmedTerminated = true;
          return;
        }
        throw new TunnelTerminationError(
          "Failed to confirm tunnel process group termination (process group leader already exited before teardown; refusing to signal a potentially reused PGID)",
        );
      }
      // The supervisor leader is alive (pinning PGID === pid) and ignores SIGTERM so PGID
      // ownership stays guaranteed across the graceful SIGTERM window through atomic SIGKILL.
      const termSignaled = signalGroup(pid, "SIGTERM", killFn);
      if (!termSignaled) {
        await waitForExit(child, killWaitMs);
        markGroupGone();
        confirmedTerminated = true;
        return;
      }

      if (opts.waitForDescendantsGone) {
        await opts.waitForDescendantsGone(termGraceMs);
      } else {
        await sleep(termGraceMs);
      }

      // Re-verify the pinning leader is still alive before sending SIGKILL to `-pid`.
      if (hasChildExited()) {
        if (!signalGroup(pid, 0, killFn)) {
          markGroupGone();
          confirmedTerminated = true;
          return;
        }
        throw new TunnelTerminationError(
          "Failed to confirm tunnel process group termination (process group leader exited during teardown; refusing to send SIGKILL to a potentially reused PGID)",
        );
      }

      const killSignaled = signalGroup(pid, "SIGKILL", killFn);
      const gone = killSignaled ? await waitForGroupGone(pid, killWaitMs, killFn) : true;
      if (!gone) {
        throw new TunnelTerminationError("Failed to terminate tunnel process group");
      }
      markGroupGone();
      await waitForExit(child, killWaitMs);
    } else if (
      !isWindows &&
      canSignalPid &&
      opts.killImpl !== undefined &&
      opts.processKillImpl === undefined &&
      opts.posixProcRoot === undefined
    ) {
      if (leaderGoneAtStart) {
        if (isGroupRetired() || !signalGroup(pid, 0, killFn)) {
          markGroupGone();
          confirmedTerminated = true;
          return;
        }
        throw new TunnelTerminationError(
          "Failed to confirm tunnel process group termination (process group leader already exited before teardown; refusing to signal a potentially reused PGID)",
        );
      }
      const termSignaled = signalGroup(pid, "SIGTERM", killFn);
      if (!termSignaled) {
        await waitForExit(child, killWaitMs);
        markGroupGone();
        confirmedTerminated = true;
        return;
      }
      if (!(await waitForGroupGone(pid, termGraceMs, killFn))) {
        if (hasChildExited()) {
          if (!signalGroup(pid, 0, killFn)) {
            markGroupGone();
            confirmedTerminated = true;
            return;
          }
          throw new TunnelTerminationError(
            "Failed to confirm tunnel process group termination (process group leader exited during teardown; refusing to send SIGKILL to a potentially reused PGID)",
          );
        }
        const killSignaled = signalGroup(pid, "SIGKILL", killFn);
        const gone = killSignaled ? await waitForGroupGone(pid, killWaitMs, killFn) : true;
        if (!gone) {
          throw new TunnelTerminationError("Failed to terminate tunnel process group");
        }
        markGroupGone();
        await waitForExit(child, killWaitMs);
      } else {
        markGroupGone();
        await waitForExit(child, killWaitMs);
      }
    } else if (!isWindows && canSignalPid) {
      // Spawned detached: pid is the owned pgid only while the shell leader is still alive.
      // Once the leader exits, a surviving descendant could exit and the OS could recycle the
      // numeric PGID, so only non-destructive probes (signal 0) are allowed — never SIGTERM/SIGKILL.
      const ensureGroupOwnershipOrProbeGone = (
        phase: "before" | "during",
        priorError?: unknown,
      ): boolean => {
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
          phase === "before"
            ? `Failed to confirm tunnel process group termination (pgid=${pid}; process group leader already exited before teardown; refusing to signal a potentially reused PGID)`
            : `Failed to confirm tunnel process group termination (pgid=${pid}; process group leader exited during teardown; refusing to send SIGKILL to a potentially reused PGID)`,
          priorError ? { cause: priorError } : undefined,
        );
      };

      if (!ensureGroupOwnershipOrProbeGone("before")) {
        const termRes = sendGroupSignal(pid, "SIGTERM", killProcess);
        if (termRes.esrch) {
          markGroupGone();
        } else if (
          termRes.error ||
          !(await waitForGroupGoneWithProc(
            pid,
            termGraceMs,
            killProcess,
            isGroupRetired,
            opts.posixProcRoot,
          ))
        ) {
          if (!ensureGroupOwnershipOrProbeGone("during", termRes.error)) {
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
                !(await waitForGroupGoneWithProc(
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
    confirmedTerminated = true;
  } finally {
    if (canListen) {
      child.off("exit", onExit);
      child.off("close", onClose);
    }
    // Preserve control/stdio pipes across retryable failures while a pinning supervisor or live
    // Windows leader/Job Object/tree handle is still alive so subsequent retries remain possible.
    const preserveLiveSupervisorStdio =
      !confirmedTerminated &&
      !isGroupRetired() &&
      ((isWindows &&
        ((Boolean(opts.windowsJob) && !windowsConfirmedTrees.has(child)) ||
          !hasChildExited())) ||
        (!isWindows &&
          (opts.posixSupervisor
            ? !opts.posixSupervisor.isGroupGone() && !hasChildExited()
            : canSignalPid && !hasChildExited())));
    if (!preserveLiveSupervisorStdio) {
      destroyStdio(child, opts.extraStreams);
    }
  }
}

const stopping = new WeakMap<ChildProcess, Promise<void>>();
const windowsConfirmedTrees = new WeakSet<ChildProcess>();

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

function closesOuterUrlWrapper(pending: string, ch: string): boolean {
  if (ch !== "]" && ch !== ")" && ch !== "}") return false;
  const schemeMatch = /https?:\/\//i.exec(pending);
  if (!schemeMatch || schemeMatch.index === 0) return false;
  const opener = ch === "]" ? "[" : ch === ")" ? "(" : "{";
  const prefix = pending.slice(0, schemeMatch.index);
  let hasOuterOpener = false;
  for (let i = prefix.length - 1; i >= 0; i -= 1) {
    const p = prefix[i]!;
    if (p === opener) {
      hasOuterOpener = true;
      break;
    }
    if (p !== "[" && p !== "(" && p !== "{" && p !== "'") {
      break;
    }
  }
  if (!hasOuterOpener) return false;
  let depth = 0;
  for (let i = schemeMatch.index + schemeMatch[0].length; i < pending.length - 1; i += 1) {
    const c = pending[i]!;
    if (c === opener) depth += 1;
    else if (c === ch && depth > 0) depth -= 1;
  }
  return depth === 0;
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
    onPendingHandle?: (handle: PendingTransportHandle) => void | Promise<void>;
  }): Promise<TransportHandle> {
    if (
      !Number.isInteger(params.localPort) ||
      params.localPort < 1 ||
      params.localPort > 65535
    ) {
      throw new Error("Invalid localPort for command tunnel: expected an integer in 1..65535");
    }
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
    if (params.signal?.aborted) {
      throw new Error("Tunnel command startup aborted");
    }

    const command = this.options.commandTemplate
      .replaceAll("{port}", String(params.localPort))
      .replaceAll("{streamId}", params.streamId);
    const hasCustomUrlPattern = this.options.urlPattern !== undefined;
    const urlPattern = this.options.urlPattern ?? GENERIC_HTTPS_URL_RE;
    const timeoutMs = this.options.startupTimeoutMs ?? 20_000;
    const spawnFn = this.options.spawnImpl ?? spawn;
    const killProcess = this.options.processKillImpl ?? process.kill;
    const killFn: ProcessKillFn = this.options.killImpl ?? this.options.processKillImpl ?? process.kill;
    const effectiveIsWindows = this.options.isWindows ?? IS_WINDOWS;
    const useWindowsJobSpawnImpl = effectiveIsWindows && Boolean(this.options.windowsJobSpawnImpl);
    const useWindowsJobSupervisor =
      !useWindowsJobSpawnImpl &&
      (this.options.useWindowsJobSupervisor ??
        (effectiveIsWindows && !this.options.spawnImpl && !this.options.createWindowsTreeHandle));
    const usePosixSupervisor = !effectiveIsWindows && !this.options.spawnImpl;

    const windowsSupervisorToken = useWindowsJobSupervisor
      ? randomBytes(16).toString("hex")
      : "";
    const windowsSupervisorState: WindowsSupervisorState = {
      outcome: null,
      childExitCode: null,
    };

    let child: ChildProcess;
    let windowsJob: WindowsJobController | undefined;
    let childStdout: NodeJS.ReadableStream | null | undefined;
    let childStderr: NodeJS.ReadableStream | null | undefined;
    const extraStreams: Array<NodeJS.ReadableStream | null | undefined> = [];

    if (useWindowsJobSpawnImpl) {
      const spawned = this.options.windowsJobSpawnImpl!(command);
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
    } else if (usePosixSupervisor) {
      child = spawnFn("/bin/sh", ["-c", POSIX_SUPERVISOR_SCRIPT, "_", command], {
        detached: true,
        windowsHide: true,
        stdio: ["pipe", "pipe", "pipe", "pipe", "pipe"],
      });
      childStdout = child.stdout;
      childStderr = child.stderr;
    } else if (useWindowsJobSupervisor) {
      child = spawnFn(
        resolveWindowsPowerShellPath(),
        [
          "-NoProfile",
          "-NonInteractive",
          "-ExecutionPolicy",
          "Bypass",
          "-Command",
          WINDOWS_JOB_SUPERVISOR_SCRIPT,
        ],
        {
          detached: false,
          windowsHide: true,
          stdio: ["pipe", "pipe", "pipe"],
          env: {
            ...process.env,
            PEEKFEED_TUNNEL_CMD_B64: Buffer.from(command, "utf8").toString("base64"),
            PEEKFEED_KILL_WAIT_MS: String(this.options.killWaitMs ?? KILL_WAIT_MS),
            PEEKFEED_SUPERVISOR_TOKEN: windowsSupervisorToken,
          },
        },
      );
      childStdout = child.stdout;
      childStderr = child.stderr;
    } else {
      child = spawnFn(command, {
        shell: true,
        // POSIX: own process group so close()/failure can signal the shell AND its children.
        detached: !effectiveIsWindows,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      childStdout = child.stdout;
      childStderr = child.stderr;
    }

    const windowsTree: WindowsProcessTreeHandle | undefined = this.options.createWindowsTreeHandle
      ? this.options.createWindowsTreeHandle(child)
      : useWindowsJobSupervisor
        ? createWindowsJobSupervisorHandle(
            child,
            this.options.killWaitMs ?? KILL_WAIT_MS,
            windowsSupervisorState,
          )
        : undefined;
    if (useWindowsJobSupervisor) {
      child.stdin?.on("error", () => {
        // Ignore broken-pipe errors if the Windows Job supervisor exits early.
      });
    }

    const pid = child.pid;
    const canSignalPid =
      pid !== undefined && Number.isInteger(pid) && pid > 1 && pid !== process.pid;
    let childExited = child.exitCode !== null || Boolean(child.signalCode);
    let groupGone = false;
    const groupKnownGone = () => groupGone;
    const markGroupGone = () => {
      groupGone = true;
    };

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
      if (
        !effectiveIsWindows &&
        childExited &&
        canSignalPid &&
        this.options.killImpl === undefined &&
        !isGroupAlive(pid, killProcess, this.options.posixProcRoot)
      ) {
        groupGone = true;
      }
      child.once("exit", () => {
        childExited = true;
        if (!effectiveIsWindows && canSignalPid && !groupGone) {
          if (this.options.killImpl !== undefined && this.options.processKillImpl === undefined) {
            try {
              if (!signalGroup(pid, 0, killFn)) {
                groupGone = true;
              }
            } catch {
              // EPERM or other error is NOT proof that the group is gone.
            }
          } else if (!isGroupAlive(pid, killProcess, this.options.posixProcRoot)) {
            groupGone = true;
          }
        }
      });
    }

    const waitForConditionsOrExit = (
      isDone: () => boolean,
      waiterSets: ReadonlyArray<Set<() => void>>,
      waitTimeoutMs: number,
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
        const timer = setTimeout(onExit, waitTimeoutMs);
        for (const waiters of waiterSets) {
          waiters.add(check);
        }
        child.once("exit", onExit);
      });

    const effectiveTerminateImpl =
      this.options.terminateImpl ??
      ((targetChild: ChildProcess, knownGone: () => boolean) => {
        if (!usePosixSupervisor) {
          return terminate(targetChild, knownGone, {
            isWindows: effectiveIsWindows,
            windowsJob,
            windowsTree,
            taskkill: this.options.taskkillImpl,
            processKillImpl: this.options.processKillImpl,
            killImpl: this.options.killImpl,
            posixProcRoot: this.options.posixProcRoot,
            termGraceMs: this.options.termGraceMs,
            killWaitMs: this.options.killWaitMs,
            hasExited: () => childExited,
            markGroupGone,
            extraStreams,
          });
        }
        const pipeAlreadyClosed = descendantPipeClosed;
        const innerAlreadyExited = innerExited;
        return terminate(targetChild, knownGone, {
          processKillImpl: this.options.processKillImpl,
          killImpl: killFn,
          posixProcRoot: this.options.posixProcRoot,
          termGraceMs: this.options.termGraceMs,
          killWaitMs: this.options.killWaitMs,
          markGroupGone,
          extraStreams,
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
                Math.min(this.options.killWaitMs ?? KILL_WAIT_MS, 250),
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
    ): TunnelTerminationError & TransportErrorWithPendingHandle => {
      const teardownMessage =
        teardownErr instanceof Error ? teardownErr.message : String(teardownErr);
      return new TunnelTerminationError(`${causeErr.message}\n${teardownMessage}`, {
        cause: teardownErr,
        retryClose: closeTransport,
        pendingHandle,
        teardownError: teardownErr,
      });
    };

    const publicUrl = await new Promise<string>((resolveUrl, rejectUrl) => {
      let settled = false;
      let startupDetached = false;
      let registrationPending = false;
      let pendingResolvedUrl: string | undefined;
      let stdoutEnded = !childStdout;
      let stderrEnded = !childStderr;
      let earlyExitTimer: ReturnType<typeof setTimeout> | undefined;
      let pendingInnerExitCode: number | null | undefined;
      let pendingWinExitCode: number | null | undefined;
      let forwardWinStderrText: ((text: string) => void) | undefined;
      let forwardWinStderrEnd: (() => void) | undefined;
      let onWindowsControlUpdate: (() => void) | undefined;

      const createStreamScanner = () => {
        const decoder = new StringDecoder("utf8");
        const diagnosticLogs = createDiagnosticLogBuffer();
        let pending = "";
        let discardUntilDelimiter = false;

        const emitPendingToken = (): boolean => {
          if (!pending) return false;
          const token = pending;
          pending = "";
          const validUrl = extractValidatedTunnelUrl(token, urlPattern);
          if (validUrl) {
            finish(null, validUrl);
            return true;
          }
          return false;
        };

        const consumeText = (text: string, flushRemaining: boolean) => {
          if (settled || startupDetached) return;
          if (text) {
            diagnosticLogs.append(text);
          }
          if (pendingResolvedUrl !== undefined) {
            return;
          }

          for (let i = 0; i < text.length; i += 1) {
            if (settled || startupDetached || pendingResolvedUrl !== undefined) return;
            const ch = text[i]!;

            if (isHardDelimiterChar(ch)) {
              if (discardUntilDelimiter) {
                discardUntilDelimiter = false;
                pending = "";
              } else if (emitPendingToken()) {
                return;
              }
              continue;
            }

            if (discardUntilDelimiter) {
              continue;
            }

            pending += ch;
            if (closesOuterUrlWrapper(pending, ch)) {
              if (emitPendingToken()) {
                return;
              }
              continue;
            }
            if (pending.length > MAX_PENDING_TOKEN_CHARS) {
              const schemeMatch = /https?:\/\//i.exec(pending);
              if (schemeMatch) {
                const keepFrom = Math.max(0, schemeMatch.index - 8);
                const urlTail = pending.slice(keepFrom);
                if (urlTail.length > MAX_PENDING_TOKEN_CHARS) {
                  discardUntilDelimiter = true;
                  pending = "";
                } else {
                  pending = urlTail;
                }
              } else {
                // Keep enough tail to preserve any partial scheme prefix and quote/wrapper prefix.
                pending = pending.slice(-16);
              }
            }
          }

          if (
            !settled &&
            !startupDetached &&
            pendingResolvedUrl === undefined &&
            !discardUntilDelimiter &&
            pending
          ) {
            if (flushRemaining) {
              // Never flush unfinished (non-newline-terminated) diagnostic lines on stream EOF.
              emitPendingToken();
            } else if (hasCustomUrlPattern) {
              const validUrl = extractValidatedTunnelUrl(pending, urlPattern);
              if (validUrl) {
                pending = "";
                finish(null, validUrl);
                return;
              }
            }
          } else if (flushRemaining && discardUntilDelimiter) {
            discardUntilDelimiter = false;
            pending = "";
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
          getSanitizedLogs: () => diagnosticLogs.getSanitized(),
          clear: () => {
            pending = "";
            diagnosticLogs.clear();
          },
        };
      };

      const stdoutScanner = createStreamScanner();
      const stderrScanner = createStreamScanner();
      const getDiagnosticOutput = () =>
        [stdoutScanner.getSanitizedLogs(), stderrScanner.getSanitizedLogs()]
          .filter((part) => part.length > 0)
          .join("\n");

      const reportEarlyExit = (code: number | null, signal: NodeJS.Signals | null = null) => {
        const derivedSignal =
          signal ?? (!effectiveIsWindows ? posixSignalFromExitCode(code) : null);
        finish(
          new Error(
            formatEarlyExitMessage(
              code,
              derivedSignal,
              getDiagnosticOutput(),
              derivedSignal ? code : undefined,
            ),
          ),
        );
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
        finish(new Error("Tunnel command startup aborted"));
      };

      const onChildError = (err: Error) => {
        finish(err);
      };

      const onChildExit = (code: number | null, signal: NodeJS.Signals | null) => {
        if (useWindowsJobSupervisor) {
          if (
            windowsSupervisorState.childExitCode !== null ||
            windowsSupervisorState.outcome === "unconfirmed_orphan" ||
            windowsSupervisorState.outcome === "unconfirmed_active" ||
            stderrEnded
          ) {
            reportEarlyExit(windowsSupervisorState.childExitCode ?? code, signal);
            return;
          }
          pendingWinExitCode = code;
          earlyExitTimer = setTimeout(() => {
            if (!settled && !startupDetached && pendingWinExitCode !== undefined) {
              const fallbackCode = pendingWinExitCode;
              pendingWinExitCode = undefined;
              reportEarlyExit(windowsSupervisorState.childExitCode ?? fallbackCode, signal);
            }
          }, EARLY_EXIT_DRAIN_MS);
          return;
        }
        reportEarlyExit(code, signal);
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
        forwardWinStderrText = undefined;
        forwardWinStderrEnd = undefined;
        stdoutScanner.clear();
        stderrScanner.clear();
        params.signal?.removeEventListener("abort", onAbort);
        childStdout?.off("data", stdoutScanner.onData);
        childStdout?.off("end", onStdoutEnd);
        if (!useWindowsJobSupervisor) {
          childStderr?.off("data", stderrScanner.onData);
          childStderr?.off("end", onStderrEnd);
        }
        child.off?.("exit", onChildExit);
        child.on?.("error", ignoreLateChildError);
        child.off?.("error", onChildError);
      };

      const completeSuccess = (url: string) => {
        if (settled) return;
        settled = true;
        detachStartupListeners();
        child.off?.("error", ignoreLateChildError);
        // Keep stdio draining so long-lived tunnel processes cannot block on full pipe buffers.
        childStdout?.resume?.();
        childStderr?.resume?.();
        if (childStdout !== child.stdout) {
          child.stdout?.resume?.();
        }
        if (childStderr !== child.stderr) {
          child.stderr?.resume?.();
        }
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
        } else if (params.signal?.aborted) {
          settled = true;
          detachStartupListeners();
          const abortErr = new Error("Tunnel command startup aborted");
          void closeTransport().then(
            () => rejectUrl(abortErr),
            (teardownErr) => rejectUrl(buildTeardownFailureError(abortErr, teardownErr)),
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
        const diagOutput = getDiagnosticOutput();
        const outputSuffix = diagOutput ? ` Output:\n${diagOutput}` : "";
        finish(new Error(`Timed out after ${timeoutMs}ms waiting for ${waitingFor}.${outputSuffix}`));
      }, timeoutMs);

      child.once("error", onChildError);
      child.once("exit", onChildExit);

      if (params.onPendingHandle) {
        let regResult: unknown;
        try {
          regResult = params.onPendingHandle(pendingHandle);
        } catch (regErr) {
          finish(toError(regErr));
          return;
        }
        if (
          regResult !== null &&
          (typeof regResult === "object" || typeof regResult === "function") &&
          typeof (regResult as PromiseLike<unknown>).then === "function"
        ) {
          registrationPending = true;
          Promise.resolve(regResult).then(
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
                  child.signalCode,
                );
                return;
              }
              if (usePosixSupervisor && (innerExited || pendingInnerExitCode !== undefined)) {
                reportEarlyExit(pendingInnerExitCode ?? innerExitCode);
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

      childStdout?.on("data", stdoutScanner.onData);
      childStdout?.once("end", onStdoutEnd);
      if (useWindowsJobSupervisor && childStderr) {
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
          const combined = pendingCtrlBuf + text;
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
            } else if (ctrlPrefix.startsWith(rest) || rest.startsWith(ctrlPrefix)) {
              pendingCtrlBuf = rest;
            } else {
              forwardWinStderrText?.(rest);
            }
          }
        };

        forwardWinStderrText = (text) => stderrScanner.consumeText(text, false);
        forwardWinStderrEnd = onStderrEnd;
        onWindowsControlUpdate = maybeFinishPendingWinExit;

        childStderr.on("data", (chunk: Buffer | string) => {
          const text = typeof chunk === "string" ? chunk : winStderrDecoder.write(chunk);
          if (text) {
            processWinStderrText(text, false);
          }
        });
        childStderr.once("end", () => {
          const remaining = winStderrDecoder.end();
          processWinStderrText(remaining, true);
          forwardWinStderrEnd?.();
        });
      } else {
        childStderr?.on("data", stderrScanner.onData);
        childStderr?.once("end", onStderrEnd);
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
