import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, statSync } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import type { EventContext, RawAgentEvent } from "../core/model.ts";
import { PathSourceBlocklist } from "../security/blocklist.ts";
import { stripSystemReminders } from "./claude.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  JsonlFileTailer,
  SourceLostError,
  fileIdentityEqual,
  isUnlinkedStat,
  normalizeFileIdentityId,
  statSizeToSafeNumber,
  streamCompleteJsonlLinesFromFd,
  type FileStatLike,
  type StreamJsonlOptions,
} from "./jsonl-tailer.ts";

export interface CodexAdapterOptions {
  /**
   * Directory containing Codex CLI rollout JSONL logs (e.g. `<sessionsDir>/YYYY/MM/DD/rollout-*.jsonl`).
   * Kept explicit so tests and users control exactly what path is read.
   */
  sessionsDir?: string;
  pollIntervalMs?: number;
  /** Optional active cutoff timestamp (ms); pre-cutoff records will not populate mirror deduplication state. */
  sinceTs?: number;
  historyReadChunk?: StreamJsonlOptions["readChunk"];
  historyLstatSync?: (path: string) => FileStatLike;
  historyFstatSync?: (fd: number) => FileStatLike;
}

interface CodexRolloutLine {
  timestamp?: string | number;
  type?: string;
  payload?: Record<string, unknown>;
}

/** Maximum valid ECMAScript Date time value in milliseconds (±8.64e15). */
const MAX_VALID_DATE_MS = 8_640_000_000_000_000;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const SHARED_BLOCKLIST = new PathSourceBlocklist();

function isValidCodexCwd(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "" && !CONTROL_CHAR_RE.test(value);
}

function isValidCodexTimestamp(ts: number): boolean {
  return typeof ts === "number" && Number.isFinite(ts) && Math.abs(ts) <= MAX_VALID_DATE_MS;
}

function isValidCutoffSinceTs(sinceTs: number): boolean {
  return (
    typeof sinceTs === "number" &&
    Number.isFinite(sinceTs) &&
    sinceTs >= 0 &&
    sinceTs <= MAX_VALID_DATE_MS
  );
}

type CodexMessageRole = "user" | "assistant" | "system" | "developer";

function normalizeCodexMessageRole(
  role: unknown,
  hasExplicitRole: boolean,
): CodexMessageRole | null {
  if (!hasExplicitRole || role === undefined) {
    return "assistant";
  }
  if (typeof role !== "string") {
    return null;
  }
  const normalized = role.trim().toLowerCase();
  if (
    normalized === "user" ||
    normalized === "assistant" ||
    normalized === "system" ||
    normalized === "developer"
  ) {
    return normalized;
  }
  return null;
}

function isRecordEligibleForMirror(
  ts: number,
  timestampOmitted: true | undefined,
  activeSinceTs: number | undefined,
  suppressedByCutoff: boolean,
): boolean {
  if (suppressedByCutoff) {
    return false;
  }
  if (!isValidCodexTimestamp(ts)) {
    return false;
  }
  if (activeSinceTs !== undefined) {
    if (!isValidCutoffSinceTs(activeSinceTs)) {
      return false;
    }
    if (timestampOmitted === true || ts < activeSinceTs) {
      return false;
    }
  }
  return true;
}

function parseTs(
  value: unknown,
  hasTimestamp: boolean,
  fallback: number,
  preserveOmittedTimestamp = false,
): { ts: number; timestampOmitted?: true } {
  if (!hasTimestamp || value === undefined) {
    return preserveOmittedTimestamp ? { ts: 0, timestampOmitted: true } : { ts: fallback };
  }
  if (typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= MAX_VALID_DATE_MS) {
    return { ts: value };
  }
  if (typeof value === "string") {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed) && Math.abs(parsed) <= MAX_VALID_DATE_MS) {
      return { ts: parsed };
    }
  }
  // Explicitly supplied malformed/unparseable/out-of-range timestamp: fail closed as NaN
  // instead of substituting parse/arrival time (which would bypass from_now cutoffs).
  return { ts: Number.NaN };
}

function extractCodexContentText(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  if (!Array.isArray(content)) {
    return "";
  }
  const parts: string[] = [];
  for (const item of content) {
    if (item && typeof item === "object") {
      const rec = item as Record<string, unknown>;
      if (typeof rec.text === "string") {
        parts.push(rec.text);
      } else if (typeof rec.input_text === "string") {
        parts.push(rec.input_text);
      } else if (typeof rec.output_text === "string") {
        parts.push(rec.output_text);
      }
    }
  }
  return parts.join("\n").trim();
}

function parseJsonSafe(raw: unknown): Record<string, unknown> | undefined {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return undefined;
    }
  }
  return undefined;
}


/**
 * Harness-injected context blocks Codex records as `role: "user"` (or developer) messages. They carry
 * AGENTS.md contents, sandbox/permission policy, environment details, and host-harness instructions,
 * none of which is part of the user's actual turn. Recognized tag prefixes are matched even when
 * their attributes or closing `>` are truncated so a malformed opener fails closed.
 */
const HARNESS_TAG =
  /<\s*(\/?)\s*(INSTRUCTIONS|user_instructions|environment_context|permissions\s+instructions|collaboration_mode|system-reminder|t3_code_instructions|runtime_info)(?=[\s/>]|$)(?:(?:[^<>"']|"[^"]*"|'[^']*')*(>))?/gi;
// Tags that may be injected even into assistant text by host harnesses.
const ALWAYS_STRIPPED_TAGS = new Set(["system-reminder", "t3_code_instructions", "runtime_info"]);
const AGENTS_MD_HEADER = /^[ \t]*#[ \t]*AGENTS\.md instructions for\b[^\n]*$/gim;

function cleanWhitespace(text: string): string {
  return text.replace(/\r\n/g, "\n").replace(/[ \t]+$/gm, "").replace(/\n{3,}/g, "\n\n").trim();
}

function stripTaggedBlocks(text: string, allowedNames: (name: string) => boolean): string {
  const openTags: string[] = [];
  const visible: string[] = [];
  let cursor = 0;
  for (const match of text.matchAll(HARNESS_TAG)) {
    const name = match[2]!.toLowerCase().replace(/\s+/g, " ");
    if (!allowedNames(name)) continue;
    if (openTags.length === 0) visible.push(text.slice(cursor, match.index));
    // A malformed/truncated tag: drop everything after it (fail closed).
    if (!match[3]) return visible.join("");
    if (!match[1]) {
      openTags.push(name);
    } else if (openTags.at(-1) === name) {
      openTags.pop();
    }
    cursor = match.index + match[0].length;
  }
  // An unclosed block suppresses the remainder of the text (fail closed).
  if (openTags.length === 0) visible.push(text.slice(cursor));
  return visible.join("");
}

/**
 * Remove Codex/host harness-injected context from message text. For user/developer/system roles
 * this strips AGENTS.md instruction blocks, `<user_instructions>`, `<environment_context>`,
 * `<permissions instructions>` and `<collaboration_mode>`; for every role it strips
 * `<system-reminder>`, `<t3_code_instructions>` and `<runtime_info>`. Returns "" when nothing
 * user-visible remains.
 */
export function scrubCodexMessageText(text: string, role: string): string {
  if (typeof text !== "string" || text === "") return "";
  const normalizedRole = typeof role === "string" ? role.trim().toLowerCase() : "";
  const harnessRole = normalizedRole !== "assistant";
  let out = text;
  if (harnessRole) {
    // An AGENTS.md header whose body is not wrapped in <INSTRUCTIONS> is dropped to end of text.
    AGENTS_MD_HEADER.lastIndex = 0;
    for (const header of out.matchAll(AGENTS_MD_HEADER)) {
      const rest = out.slice(header.index + header[0].length);
      if (!/^\s*<\s*INSTRUCTIONS\b/i.test(rest)) {
        out = out.slice(0, header.index);
        break;
      }
    }
  }
  out = stripTaggedBlocks(out, (name) => harnessRole || ALWAYS_STRIPPED_TAGS.has(name));
  if (harnessRole) out = out.replace(AGENTS_MD_HEADER, "");
  return cleanWhitespace(stripSystemReminders(out));
}

/** Resolve a call-specific working directory against the current session cwd (if absolute). */
function resolveCallDir(dir: string | undefined, base: string | undefined): string | undefined {
  if (dir === undefined || dir.trim() === "") return undefined;
  if (isAbsolute(dir) || !base || !isAbsolute(base)) return dir;
  // Keep dot segments and intermediate symlinks intact for the drift guard's canonicalization.
  return `${base}${base.endsWith(sep) ? "" : sep}${dir}`;
}

function pickString(...values: unknown[]): string | undefined {
  for (const value of values) {
    if (typeof value === "string" && value.trim() !== "") return value;
  }
  return undefined;
}

interface ParsedCommand {
  /** Normalized display/blocklist string (trimmed; argv joined with single spaces). */
  raw: string;
  /** Normalized inner command when the command is a recognized shell wrapper. */
  unwrapped?: string;
}

const POSIX_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ash", "ksh", "fish"]);
const POSIX_PRE_FLAGS = new Set(["--login", "--noprofile", "--norc", "--no-rcs", "--no-config"]);
const CMD_SHELLS = new Set(["cmd", "cmd.exe"]);
const CMD_PRE_FLAGS = new Set(["/d", "/q", "/a", "/u", "/s"]);
const POWERSHELL_SHELLS = new Set(["powershell", "powershell.exe", "pwsh", "pwsh.exe"]);
const POWERSHELL_PRE_FLAGS = new Set([
  "-noprofile",
  "-nop",
  "-noninteractive",
  "-noni",
  "-nologo",
  "-nol",
  "-sta",
  "-mta",
]);

function normalizeCommand(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function extractCleanExecutableBasename(token: string): string | undefined {
  if (!token || token.includes("\0")) return undefined;
  const segments = token.split(/[\\/]+/);
  const base = segments.at(-1);
  if (!base) return undefined;
  // Reject any relative or dot-prefixed segment (`.`, `..`, `.ssh`, `.env`, etc.)
  // so shell wrapper unwrapping can never hide a sensitive/traversal executable path.
  for (const segment of segments) {
    if (segment.startsWith(".")) return undefined;
  }
  return base;
}

function isPosixPreFlag(flag: string): boolean {
  return /^-[li]+$/.test(flag) || POSIX_PRE_FLAGS.has(flag);
}

function isPosixCommandFlag(flag: string): boolean {
  return /^-[li]*c[li]*$/.test(flag);
}

function readShellPrefixToken(
  str: string,
  start: number,
): { token: string; nextPos: number } | undefined {
  let pos = start;
  while (pos < str.length && (str[pos] === " " || str[pos] === "\t" || str[pos] === "\n" || str[pos] === "\r")) {
    pos += 1;
  }
  if (pos >= str.length) return undefined;
  const first = str[pos]!;
  if (first === "'" || first === '"') {
    const quote = first;
    let out = "";
    let i = pos + 1;
    while (i < str.length) {
      const ch = str[i]!;
      if (quote === '"' && ch === "\\" && i + 1 < str.length) {
        const next = str[i + 1]!;
        if (next === '"' || next === "\\") {
          out += next;
          i += 2;
          continue;
        }
      }
      if (ch === quote) {
        const nextPos = i + 1;
        if (
          nextPos < str.length &&
          str[nextPos] !== " " &&
          str[nextPos] !== "\t" &&
          str[nextPos] !== "\n" &&
          str[nextPos] !== "\r"
        ) {
          return undefined;
        }
        return { token: out, nextPos };
      }
      out += ch;
      i += 1;
    }
    return undefined;
  }
  let i = pos;
  while (
    i < str.length &&
    str[i] !== " " &&
    str[i] !== "\t" &&
    str[i] !== "\n" &&
    str[i] !== "\r"
  ) {
    const ch = str[i]!;
    if (ch === "'" || ch === '"' || ch === ";" || ch === "&" || ch === "|" || ch === "<" || ch === ">" || ch === "`" || ch === "$" || ch === "(" || ch === ")") {
      return undefined;
    }
    i += 1;
  }
  return { token: str.slice(pos, i), nextPos: i };
}

function stripSingleOuterQuotes(rest: string): string | undefined {
  const trimmed = rest.trim();
  if (!trimmed) return undefined;
  if (trimmed.length >= 2 && trimmed[0] === "'" && trimmed.at(-1) === "'") {
    const inner = trimmed.slice(1, -1);
    if (!inner.includes("'")) {
      return normalizeCommand(inner);
    }
    return trimmed;
  }
  if (trimmed.length >= 2 && trimmed[0] === '"' && trimmed.at(-1) === '"') {
    let out = "";
    let i = 1;
    while (i < trimmed.length - 1) {
      const ch = trimmed[i]!;
      if (ch === "\\" && i + 1 < trimmed.length - 1) {
        const next = trimmed[i + 1]!;
        if (next === '"' || next === "\\") {
          out += next;
          i += 2;
          continue;
        }
      }
      if (ch === '"') {
        // Closing quote appeared before end of string (e.g. `"echo ok" && "cat .env"`): keep intact.
        return trimmed;
      }
      out += ch;
      i += 1;
    }
    return normalizeCommand(out);
  }
  return trimmed;
}

function unwrapShellString(command: string): string | undefined {
  const first = readShellPrefixToken(command, 0);
  if (!first) return undefined;
  let base = extractCleanExecutableBasename(first.token);
  if (!base) return undefined;
  let baseLower = base.toLowerCase();
  let pos = first.nextPos;
  let fromEnv = false;

  if (baseLower === "env") {
    fromEnv = true;
    let next = readShellPrefixToken(command, pos);
    if (!next) return undefined;
    if (next.token === "--") {
      pos = next.nextPos;
      next = readShellPrefixToken(command, pos);
      if (!next) return undefined;
    }
    base = extractCleanExecutableBasename(next.token);
    if (!base) return undefined;
    baseLower = base.toLowerCase();
    pos = next.nextPos;
  }

  const posixBase = baseLower.endsWith(".exe") ? baseLower.slice(0, -4) : baseLower;
  if (POSIX_SHELLS.has(posixBase)) {
    let sawC = false;
    while (true) {
      const next = readShellPrefixToken(command, pos);
      if (!next) return undefined;
      if (isPosixCommandFlag(next.token)) {
        pos = next.nextPos;
        sawC = true;
        break;
      }
      if (isPosixPreFlag(next.token)) {
        pos = next.nextPos;
        continue;
      }
      return undefined;
    }
    if (!sawC) return undefined;
    const maybeSep = readShellPrefixToken(command, pos);
    if (maybeSep && maybeSep.token === "--") {
      pos = maybeSep.nextPos;
    }
    return stripSingleOuterQuotes(command.slice(pos));
  }

  if (fromEnv) return undefined;

  if (CMD_SHELLS.has(baseLower)) {
    let sawCmd = false;
    while (true) {
      const next = readShellPrefixToken(command, pos);
      if (!next) return undefined;
      const lower = next.token.toLowerCase();
      if (lower === "/c" || lower === "/k") {
        pos = next.nextPos;
        sawCmd = true;
        break;
      }
      if (CMD_PRE_FLAGS.has(lower)) {
        pos = next.nextPos;
        continue;
      }
      return undefined;
    }
    if (!sawCmd) return undefined;
    return stripSingleOuterQuotes(command.slice(pos));
  }

  if (POWERSHELL_SHELLS.has(baseLower)) {
    let sawCmd = false;
    while (true) {
      const next = readShellPrefixToken(command, pos);
      if (!next) return undefined;
      const lower = next.token.toLowerCase();
      if (lower === "-command" || lower === "-c") {
        pos = next.nextPos;
        sawCmd = true;
        break;
      }
      if (POWERSHELL_PRE_FLAGS.has(lower)) {
        pos = next.nextPos;
        continue;
      }
      return undefined;
    }
    if (!sawCmd) return undefined;
    return stripSingleOuterQuotes(command.slice(pos));
  }

  return undefined;
}

function unwrapShellArgv(argv: string[]): string | undefined {
  if (argv.length === 0) return undefined;
  if (argv.length === 1) {
    const single = normalizeCommand(argv[0]);
    return single ? unwrapShellString(single) : undefined;
  }
  let base = extractCleanExecutableBasename(argv[0]!);
  if (!base) return undefined;
  let baseLower = base.toLowerCase();
  let idx = 1;
  let fromEnv = false;

  if (baseLower === "env") {
    fromEnv = true;
    if (idx < argv.length && argv[idx] === "--") {
      idx += 1;
    }
    if (idx >= argv.length) return undefined;
    base = extractCleanExecutableBasename(argv[idx]!);
    if (!base) return undefined;
    baseLower = base.toLowerCase();
    idx += 1;
  }

  const posixBase = baseLower.endsWith(".exe") ? baseLower.slice(0, -4) : baseLower;
  if (POSIX_SHELLS.has(posixBase)) {
    let sawC = false;
    while (idx < argv.length) {
      const arg = argv[idx]!;
      if (isPosixCommandFlag(arg)) {
        sawC = true;
        idx += 1;
        break;
      }
      if (isPosixPreFlag(arg)) {
        idx += 1;
        continue;
      }
      return undefined;
    }
    if (!sawC) return undefined;
    if (idx < argv.length && argv[idx] === "--") {
      idx += 1;
    }
    // Require exactly one `<innerCmd>` argument after `-c` (no trailing `$0`/`$1` positional args).
    if (idx !== argv.length - 1) return undefined;
    return normalizeCommand(argv[idx]);
  }

  if (fromEnv) return undefined;

  if (CMD_SHELLS.has(baseLower)) {
    let sawCmd = false;
    while (idx < argv.length) {
      const lower = argv[idx]!.toLowerCase();
      if (lower === "/c" || lower === "/k") {
        sawCmd = true;
        idx += 1;
        break;
      }
      if (CMD_PRE_FLAGS.has(lower)) {
        idx += 1;
        continue;
      }
      return undefined;
    }
    if (!sawCmd || idx >= argv.length) return undefined;
    return normalizeCommand(argv.slice(idx).join(" "));
  }

  if (POWERSHELL_SHELLS.has(baseLower)) {
    let sawCmd = false;
    while (idx < argv.length) {
      const lower = argv[idx]!.toLowerCase();
      if (lower === "-command" || lower === "-c") {
        sawCmd = true;
        idx += 1;
        break;
      }
      if (POWERSHELL_PRE_FLAGS.has(lower)) {
        idx += 1;
        continue;
      }
      return undefined;
    }
    if (!sawCmd || idx >= argv.length) return undefined;
    return normalizeCommand(argv.slice(idx).join(" "));
  }

  return undefined;
}

function parseCommand(value: unknown): ParsedCommand | undefined {
  if (typeof value === "string") {
    const raw = normalizeCommand(value);
    if (raw === undefined) return undefined;
    const unwrapped = unwrapShellString(raw);
    return unwrapped !== undefined && unwrapped !== raw ? { raw, unwrapped } : { raw };
  }
  if (Array.isArray(value)) {
    const parts = value.map(String);
    const raw = normalizeCommand(parts.join(" "));
    if (raw === undefined) return undefined;
    const unwrapped = unwrapShellArgv(parts);
    return unwrapped !== undefined && unwrapped !== raw ? { raw, unwrapped } : { raw };
  }
  return undefined;
}

function areCommandsEquivalent(a: ParsedCommand, b: ParsedCommand): boolean {
  if (a.raw === b.raw) return true;
  if (a.unwrapped !== undefined && a.unwrapped === b.raw) return true;
  if (b.unwrapped !== undefined && b.unwrapped === a.raw) return true;
  if (a.unwrapped !== undefined && b.unwrapped !== undefined && a.unwrapped === b.unwrapped) return true;
  return false;
}

function isWindowsPathForCompare(dir: string, platform: NodeJS.Platform = process.platform): boolean {
  if (platform === "win32") return true;
  return /^[A-Za-z]:[\\/]/.test(dir) || dir.startsWith("\\\\");
}

export function normalizeDirForCompare(dir: string, platform: NodeJS.Platform = process.platform): string {
  if (isWindowsPathForCompare(dir, platform)) {
    const trimmed = dir.replace(/[\\/]+$/, "");
    if (/^[A-Za-z]:$/.test(trimmed)) {
      return `${trimmed}/`;
    }
    return trimmed === "" ? dir.slice(0, 1) : trimmed;
  }
  // On POSIX, only `/` is a path separator; a trailing `\` is a literal filename character.
  const trimmed = dir.replace(/\/+$/, "");
  return trimmed === "" ? dir.slice(0, 1) : trimmed;
}

function createEmptyCallTrack(): CallTrack {
  return {
    observedDirs: [],
    observedFiles: [],
    commandFromEligible: false,
    nameFromEligible: false,
    filePathFromEligible: false,
    overflowed: false,
    completed: false,
    compromised: false,
    historical: false,
    emittedEligibleStart: false,
    emittedStartTimestampOmitted: false,
  };
}

function formatToolCallSummary(
  name: string,
  command: string | undefined,
  filePath: string | undefined,
): string {
  return command
    ? `${name}: ${command.length > 80 ? `${command.slice(0, 77)}...` : command}`
    : filePath
      ? `${name} ${filePath}`
      : `${name} call`;
}

/**
 * Bounded record of every distinct directory and file path the starts of one call_id named. Lives on
 * the pending call (so call-id churn can never erase it) and is also kept in `startedCalls` to
 * dedupe late mirrored starts after completion.
 */
interface CallTrack {
  /** Effective directory of the first start (explicit workdir/cwd, else the session cwd). */
  primaryDir?: string;
  /** The first file path any start named, anchored to that start's own directory. */
  primaryFile?: string;
  /** The first EXPLICIT directory any start named; preferred for attributing the completion. */
  firstExplicitDir?: string;
  /** Distinct EFFECTIVE directories (implicit session cwd or explicit workdir) of all starts. */
  observedDirs: string[];
  /** Distinct file paths any start named, each resolved against its own start's directory. */
  observedFiles: string[];
  /** Non-empty parsed command observed for this call_id (merged across mirrored starts and exec_command_end). */
  command?: ParsedCommand;
  /** True once an eligible (non-pre-cutoff, valid-timestamp) record supplied `command`. */
  commandFromEligible: boolean;
  /** True once an eligible (non-pre-cutoff, valid-timestamp) record supplied or confirmed the call's tool name. */
  nameFromEligible: boolean;
  /** True once an eligible (non-pre-cutoff, valid-timestamp) record supplied a file path. */
  filePathFromEligible: boolean;
  /** More than MAX_OBSERVED_PATHS_PER_CALL distinct paths were named; the lists are incomplete. */
  overflowed: boolean;
  /** True once `finishToolCall` completed this call cleanly (distinguishes ordinary rollover from incomplete eviction). */
  completed: boolean;
  /**
   * Fail-closed latch set when mirrored starts (or dual command/path fields) for the same call_id
   * conflict. Once compromised, all subsequent starts and completions for this call_id are
   * suppressed so output can never leak.
   */
  compromised: boolean;
  /**
   * Set by `markCallHistorical` whenever any record touching this call_id was observed before the
   * `from_now` cutoff (including priming, crossing-cutoff, and delayed zero-event mirrors). Retained
   * for the full lifetime of `CallTrack` in `pendingCalls`/`startedCalls` so completed historical
   * calls cannot lose cutoff status if an external bounded tracker evicts their ID.
   */
  historical: boolean;
  /** True once a start event with an eligible timestamp was emitted for this call_id. */
  emittedEligibleStart: boolean;
  /** True when the last eligible start emitted for this call_id had an omitted timestamp. */
  emittedStartTimestampOmitted: boolean;
}

interface PendingCall {
  name: string;
  command?: string;
  filePath?: string;
  summary: string;
  context: EventContext;
  track: CallTrack;
}

type MessageSource = "event_msg" | "response_item";
const MAX_TRACKED_CALL_IDS = 4096;
export const DEFAULT_MAX_CODEX_PENDING_ENTRIES = 4_096;
export const DEFAULT_MAX_EVICTED_CALL_IDS = 65_536;
/** Cap on distinct observed directories + files retained per call; beyond it the call fails closed. */
const MAX_OBSERVED_PATHS_PER_CALL = 64;

export interface CodexSessionParserOptions {
  /** Maximum number of unmatched pending tool calls retained (default 4096). */
  maxPendingCalls?: number;
  /** Maximum number of unmatched pending subagent calls retained (default 4096). */
  maxPendingSubagents?: number;
  /** Maximum number of started call IDs retained for mirrored-start deduplication (default 4096). */
  maxTrackedCallIds?: number;
  /** Maximum number of evicted call IDs retained to fail closed on late mirrors (default 65536). */
  maxEvictedCallIds?: number;
  /** Optional active cutoff timestamp (ms); records failing the cutoff do not populate mirror state. */
  sinceTs?: number;
}

export interface CodexParseLineOptions {
  preserveOmittedTimestamp?: boolean;
  /** Optional per-call cutoff timestamp (ms) overriding the parser's configured `sinceTs`. */
  sinceTs?: number;
  /** True when the caller suppresses this record regardless of timestamp (e.g. from_now priming). */
  suppressedByCutoff?: boolean;
}

export interface CodexSessionParserStats {
  pendingCallsSize: number;
  pendingSubagentsSize: number;
  startedCallsSize: number;
  evictedCallIdsSize: number;
  hasEvictedCalls: boolean;
  hasEvictedCallIdOverflow: boolean;
}

function normalizeCodexCap(value: number | undefined, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(0, Math.floor(value));
}

/** Add a path to one of a track's lists, flagging overflow instead of growing past the cap. */
function recordObserved(track: CallTrack, list: string[], path: string): void {
  if (list.includes(path)) return;
  if (track.observedDirs.length + track.observedFiles.length >= MAX_OBSERVED_PATHS_PER_CALL) {
    track.overflowed = true;
    return;
  }
  list.push(path);
}

/** Copy a context so later mutation of one emitted event can never alias another (incl. `extraPaths`). */
function cloneContext(context: EventContext): EventContext {
  const copy: EventContext = { ...context };
  if (context.extraPaths) copy.extraPaths = [...context.extraPaths];
  return copy;
}

interface ParsedApplyPatch {
  filePath: string;
  changeType: "create" | "modify" | "delete" | "rename";
  extraPaths: string[];
  overflowed: boolean;
}

const APPLY_PATCH_FILE_HEADER = /^\*\*\* (Update|Add|Delete) File:[ \t]*(.+)$/;
const APPLY_PATCH_MOVE_HEADER = /^\*\*\* Move to:[ \t]*(.+)$/;

function parseApplyPatch(
  patchText: string,
  repoPath: string | undefined,
): ParsedApplyPatch {
  let primaryPath: string | undefined;
  const headerOps: Array<"Update" | "Add" | "Delete"> = [];
  let hasMove = false;
  const observedPaths: string[] = [];
  const seenPaths = new Set<string>();
  let overflowed = false;

  const recordPath = (rawPath: string) => {
    const add = (candidate: string) => {
      if (seenPaths.has(candidate)) return;
      if (observedPaths.length >= MAX_OBSERVED_PATHS_PER_CALL) {
        overflowed = true;
        return;
      }
      seenPaths.add(candidate);
      observedPaths.push(candidate);
    };

    add(rawPath);
    if (!isAbsolute(rawPath) && repoPath) {
      const resolved = resolveCallDir(rawPath, repoPath);
      const cwdResolved =
        resolved && resolved !== rawPath
          ? resolved
          : `${repoPath}${repoPath.endsWith(sep) ? "" : sep}${rawPath}`;
      add(cwdResolved);
    }
  };

  for (const rawLine of patchText.split(/\r?\n/)) {
    const fileHeader = APPLY_PATCH_FILE_HEADER.exec(rawLine);
    if (fileHeader) {
      const op = fileHeader[1] as "Update" | "Add" | "Delete";
      const target = fileHeader[2]!.trim();
      if (target) {
        headerOps.push(op);
        primaryPath ??= target;
        recordPath(target);
      }
      continue;
    }
    const moveHeader = APPLY_PATCH_MOVE_HEADER.exec(rawLine);
    if (moveHeader) {
      const target = moveHeader[1]!.trim();
      if (target) {
        hasMove = true;
        recordPath(target);
      }
    }
  }

  const filePath = primaryPath ?? "unknown-file";
  let changeType: "create" | "modify" | "delete" | "rename";
  if (headerOps.length === 1 && headerOps[0] === "Update" && hasMove) {
    changeType = "rename";
  } else if (headerOps.length > 0 && headerOps.every((op) => op === "Add")) {
    changeType = "create";
  } else if (headerOps.length > 0 && headerOps.every((op) => op === "Delete")) {
    changeType = "delete";
  } else {
    changeType = "modify";
  }

  const extraPaths = observedPaths.filter((p) => p !== filePath);
  return { filePath, changeType, extraPaths, overflowed };
}

/**
 * Records that may sit between a message and its mirror from the other source without ending the
 * turn. Every other record (turn_context, tool calls/outputs, task boundaries, unknown types) clears
 * the pending mirror so identical text in a later turn is never mistaken for a duplicate.
 */
const MIRROR_NEUTRAL_EVENT_MSGS = new Set([
  "user_message",
  "agent_message",
  "token_count",
  "agent_reasoning",
  "agent_reasoning_raw_content",
  "agent_reasoning_section_break",
]);
const MIRROR_NEUTRAL_RESPONSE_ITEMS = new Set(["message", "reasoning"]);

/**
 * Stateful parser for Codex CLI rollout JSONL records (`session_meta`, `turn_context`,
 * `response_item`, `event_msg`).
 *
 * Tool calls carry their own working directory (`workdir`/`cwd`) in `context.repoPath`, so the
 * workspace drift guard sees the directory a command actually ran in rather than the session cwd.
 */
export class CodexSessionParser {
  private readonly maxPendingCalls: number;
  private readonly maxPendingSubagents: number;
  private readonly maxTrackedCallIds: number;
  private readonly maxEvictedCallIds: number;
  private readonly sinceTs?: number;
  private context: EventContext = {};
  /**
   * Set when `session_meta` / `turn_context` provides an explicitly present but malformed `cwd`
   * (null, non-string, blank/whitespace, or control chars). Cleared once a subsequent valid `cwd`
   * arrives. While set, `context.repoPath` is tainted (`""`) so downstream drift/scope/blocklist
   * checks fail closed instead of silently inheriting a stale workspace.
   */
  private cwdTainted = false;
  private readonly pendingCalls = new Map<string, PendingCall>();
  private readonly pendingSubagents = new Map<
    string,
    { title: string; parentEventId: string; context: EventContext }
  >();
  /** call_ids that already produced a tool_call start (function_call vs. exec_command_begin). */
  private readonly startedCalls = new Map<string, CallTrack>();
  /** call_ids that already produced a subagent start (to detect cross-kind tool/subagent collisions even after completion). */
  private readonly startedSubagentIds = new Set<string>();
  /**
   * Bounded set of call_ids that were evicted from `pendingCalls`, `pendingSubagents`, or
   * `startedCalls` (whether incomplete OR completed). Stores ONLY tiny call_id strings — never
   * payloads/args/outputs — so any late mirrored start (in either mirror order:
   * `exec_command_begin` -> `function_call` or `function_call` -> `exec_command_begin`) or late
   * completion for an evicted call fails closed without reopening it, while fresh call_ids continue
   * working normally across rollover.
   */
  private readonly evictedCallIds = new Set<string>();
  /**
   * Sticky bounded indicator that at least one incomplete/pending tool call was evicted (or
   * zero-cap dropped) before completing. Ordinary eviction of a cleanly completed call from
   * `startedCalls` records its ID in `evictedCallIds` without tripping this flag.
   */
  private hasEvictedCalls = false;
  /**
   * Sticky fail-closed latch set if `evictedCallIds` itself ever overflows its bound (or has
   * cap 0). Once true, any untracked start of any form (`exec_command_begin`, `function_call`,
   * `custom_tool_call`, `local_shell_call`, or `spawn_agent`) fails closed because we can no
   * longer prove it is not a late mirror of a forgotten evicted call.
   */
  private hasEvictedCallIdOverflow = false;
  /**
   * The current run of identical emitted messages still awaiting their mirror from the other
   * record source. Scoped to the current turn: cleared by any turn/tool boundary or other message.
   */
  private pendingMirror:
    | { source: MessageSource; role: string; text: string; count: number; timestampOmitted: boolean }
    | undefined;
  private seq = 0;
  private lastTouchedCallId: string | undefined;
  private lastTouchedCallHistorical = false;

  constructor(options: CodexSessionParserOptions = {}) {
    this.maxPendingCalls = normalizeCodexCap(
      options.maxPendingCalls,
      DEFAULT_MAX_CODEX_PENDING_ENTRIES,
    );
    this.maxPendingSubagents = normalizeCodexCap(
      options.maxPendingSubagents,
      DEFAULT_MAX_CODEX_PENDING_ENTRIES,
    );
    this.maxTrackedCallIds = normalizeCodexCap(
      options.maxTrackedCallIds,
      MAX_TRACKED_CALL_IDS,
    );
    this.maxEvictedCallIds = normalizeCodexCap(
      options.maxEvictedCallIds,
      DEFAULT_MAX_EVICTED_CALL_IDS,
    );
    this.sinceTs = options.sinceTs;
  }

  getStats(): CodexSessionParserStats {
    return {
      pendingCallsSize: this.pendingCalls.size,
      pendingSubagentsSize: this.pendingSubagents.size,
      startedCallsSize: this.startedCalls.size,
      evictedCallIdsSize: this.evictedCallIds.size,
      hasEvictedCalls: this.hasEvictedCalls,
      hasEvictedCallIdOverflow: this.hasEvictedCallIdOverflow,
    };
  }

  /**
   * Returns the effective call_id whose parser state was mutated by the most recent `parseLine` call,
   * even when `parseLine` returned zero events (for example, a deduplicated mirrored start whose
   * fallback `codex-<seq>` ID matched an existing pending call).
   */
  getLastTouchedCallId(): string | undefined {
    return this.lastTouchedCallId;
  }

  /** Marks an active or retained completed call track as historical (pre-cutoff). */
  markCallHistorical(callId: string): void {
    const pending = this.pendingCalls.get(callId);
    if (pending) {
      pending.track.historical = true;
    }
    const started = this.startedCalls.get(callId);
    if (started) {
      started.historical = true;
    }
    if (this.lastTouchedCallId === callId) {
      this.lastTouchedCallHistorical = true;
    }
  }

  /** Reports whether `callId` is currently retained with historical (pre-cutoff) status. */
  isCallHistorical(callId: string): boolean {
    return Boolean(
      this.pendingCalls.get(callId)?.track.historical ||
      this.startedCalls.get(callId)?.historical ||
      (this.lastTouchedCallId === callId && this.lastTouchedCallHistorical),
    );
  }

  private recordEvictedCallId(callId: string): void {
    if (this.evictedCallIds.has(callId)) {
      return;
    }
    if (this.maxEvictedCallIds <= 0 || this.evictedCallIds.size >= this.maxEvictedCallIds) {
      this.hasEvictedCallIdOverflow = true;
      return;
    }
    this.evictedCallIds.add(callId);
  }

  private setPendingCall(callId: string, call: PendingCall): void {
    if (this.pendingCalls.has(callId)) {
      this.pendingCalls.delete(callId);
    }
    if (this.maxPendingCalls <= 0) {
      this.hasEvictedCalls = true;
      this.pendingSubagents.delete(callId);
      this.startedSubagentIds.delete(callId);
      this.startedCalls.delete(callId);
      this.recordEvictedCallId(callId);
      return;
    }
    while (this.pendingCalls.size >= this.maxPendingCalls) {
      const oldest = this.pendingCalls.keys().next().value;
      if (oldest === undefined) break;
      this.pendingCalls.delete(oldest);
      this.hasEvictedCalls = true;
      this.pendingSubagents.delete(oldest);
      this.startedSubagentIds.delete(oldest);
      this.startedCalls.delete(oldest);
      this.recordEvictedCallId(oldest);
    }
    this.pendingCalls.set(callId, call);
  }

  private setPendingSubagent(
    callId: string,
    entry: { title: string; parentEventId: string; context: EventContext },
  ): void {
    if (this.pendingSubagents.has(callId)) {
      this.pendingSubagents.delete(callId);
    }
    if (this.maxPendingSubagents <= 0) {
      if (this.pendingCalls.delete(callId)) {
        this.hasEvictedCalls = true;
      }
      this.startedCalls.delete(callId);
      this.startedSubagentIds.delete(callId);
      this.recordEvictedCallId(callId);
      return;
    }
    while (this.pendingSubagents.size >= this.maxPendingSubagents) {
      const oldest = this.pendingSubagents.keys().next().value;
      if (oldest === undefined) break;
      this.pendingSubagents.delete(oldest);
      // Evicting a subagent must also invalidate any colliding pending tool call with the same ID
      // so the evicted subagent's completion cannot fall through to `finishToolCall` and leak its
      // output under the tool's metadata. Tombstoning `oldest` in `evictedCallIds` ensures a late
      // mirrored start of any form cannot reopen the invalidated call either.
      if (this.pendingCalls.delete(oldest)) {
        this.hasEvictedCalls = true;
      }
      this.startedCalls.delete(oldest);
      this.startedSubagentIds.delete(oldest);
      this.recordEvictedCallId(oldest);
    }
    this.pendingSubagents.set(callId, entry);
  }

  private markSubagentStarted(callId: string): void {
    this.startedSubagentIds.delete(callId);
    if (this.maxTrackedCallIds <= 0) {
      if (!this.pendingSubagents.has(callId)) {
        this.recordEvictedCallId(callId);
      }
      return;
    }
    while (this.startedSubagentIds.size >= this.maxTrackedCallIds) {
      let victim: string | undefined;
      for (const key of this.startedSubagentIds) {
        victim ??= key;
        if (!this.pendingSubagents.has(key)) {
          victim = key;
          break;
        }
      }
      if (victim === undefined) break;
      this.startedSubagentIds.delete(victim);
      if (!this.pendingSubagents.has(victim)) {
        this.recordEvictedCallId(victim);
      }
    }
    this.startedSubagentIds.add(callId);
  }

  private callContext(...dirs: unknown[]): {
    context: EventContext;
    explicitDir: boolean;
    dirs: string[];
    hasMalformedDir: boolean;
  } {
    const explicitDirs: string[] = [];
    const seen = new Set<string>();
    let hasMalformedDir = false;

    for (const raw of dirs) {
      if (raw === undefined) continue;
      if (!isValidCodexCwd(raw)) {
        hasMalformedDir = true;
        continue;
      }
      if (this.cwdTainted) {
        // While the tracked session cwd is tainted, a relative call workdir cannot be resolved
        // safely against the workspace; only an explicit valid absolute workdir can supply one.
        if (isAbsolute(raw)) {
          if (!seen.has(raw)) {
            seen.add(raw);
            explicitDirs.push(raw);
          }
        } else {
          hasMalformedDir = true;
        }
        continue;
      }
      const resolved = resolveCallDir(raw, this.context.repoPath);
      if (resolved !== undefined) {
        if (!seen.has(resolved)) {
          seen.add(resolved);
          explicitDirs.push(resolved);
        }
      } else {
        hasMalformedDir = true;
      }
    }

    if (hasMalformedDir || (explicitDirs.length > 1 && explicitDirs.some((d) => !isAbsolute(d)))) {
      return {
        context: {
          ...this.context,
          repoPath: "",
          ...(explicitDirs.length > 0 ? { extraPaths: explicitDirs } : {}),
        },
        explicitDir: false,
        dirs: ["", ...explicitDirs],
        hasMalformedDir: true,
      };
    }

    if (explicitDirs.length > 0) {
      const [primaryDir, ...extraDirs] = explicitDirs;
      return {
        context: {
          ...this.context,
          repoPath: primaryDir!,
          ...(extraDirs.length > 0 ? { extraPaths: extraDirs } : {}),
        },
        explicitDir: true,
        dirs: explicitDirs,
        hasMalformedDir: false,
      };
    }

    if (this.cwdTainted) {
      return {
        context: { ...this.context, repoPath: "" },
        explicitDir: false,
        dirs: [""],
        hasMalformedDir: true,
      };
    }

    return {
      context: { ...this.context },
      explicitDir: false,
      dirs: this.context.repoPath !== undefined ? [this.context.repoPath] : [],
      hasMalformedDir: false,
    };
  }

  private markCallStarted(callId: string, track: CallTrack): void {
    this.startedCalls.delete(callId);
    if (this.maxTrackedCallIds <= 0) {
      this.hasEvictedCalls = true;
      if (!this.pendingCalls.has(callId)) {
        this.pendingSubagents.delete(callId);
        this.startedSubagentIds.delete(callId);
        this.recordEvictedCallId(callId);
      }
      return;
    }
    while (this.startedCalls.size >= this.maxTrackedCallIds) {
      // Prefer evicting a completed call (ordinary rollover) over an already-evicted non-pending
      // call, and prefer both over a still-pending call (a pending call keeps its own track regardless).
      let victim: string | undefined;
      let nonPendingFallback: string | undefined;
      for (const [key, entry] of this.startedCalls.entries()) {
        victim ??= key;
        if (!this.pendingCalls.has(key)) {
          if (entry.completed) {
            victim = key;
            break;
          }
          nonPendingFallback ??= key;
        }
      }
      if (victim === undefined) break;
      const selected =
        !this.pendingCalls.has(victim) && this.startedCalls.get(victim)?.completed
          ? victim
          : (nonPendingFallback ?? victim);
      const selectedTrack = this.startedCalls.get(selected);
      const stillPending = this.pendingCalls.has(selected);
      this.startedCalls.delete(selected);
      if (!stillPending) {
        // Tombstone every call that leaves `startedCalls` while not in `pendingCalls` — including
        // cleanly completed calls — so a late mirror arriving after rollover can never reopen the
        // call without its original blocked command/path metadata.
        this.pendingSubagents.delete(selected);
        this.startedSubagentIds.delete(selected);
        this.recordEvictedCallId(selected);
      }
      // Only flag unsafe incomplete eviction when evicting a still-pending or incomplete call;
      // ordinary rollover of a cleanly completed call must not trip `hasEvictedCalls`.
      if (stillPending || !selectedTrack?.completed) {
        this.hasEvictedCalls = true;
      }
    }
    this.startedCalls.set(callId, track);
  }

  /**
   * Codex records most turns twice: once as an `event_msg` (`user_message`/`agent_message`) and once
   * as a `response_item` `message`. Emit whichever arrives first and drop its mirror from the other
   * source, but only within the same turn: a mirror must match the pending run's role and text and
   * arrive before any turn/tool boundary or other message. Repeats from the same source (a user
   * genuinely saying "yes" twice) are kept and pair up one-to-one with their mirrors.
   */
  private isMirroredMessage(
    source: MessageSource,
    role: string,
    text: string,
    timestampOmitted: boolean,
  ): boolean {
    const pending = this.pendingMirror;
    if (pending && pending.role === role && pending.text === text) {
      // Never let an earlier omitted-timestamp record suppress a dated mirror, because
      // a downstream from_now/time_window cutoff rejects timestampOmitted records.
      if (pending.timestampOmitted && !timestampOmitted) {
        this.pendingMirror = { source, role, text, count: 1, timestampOmitted: false };
        return false;
      }
      if (pending.source !== source) {
        pending.count -= 1;
        if (pending.count === 0) this.pendingMirror = undefined;
        return true;
      }
      pending.count += 1;
      return false;
    }
    this.pendingMirror = { source, role, text, count: 1, timestampOmitted };
    return false;
  }

  private messageEvent(
    source: MessageSource,
    id: string,
    ts: number,
    role: CodexMessageRole,
    rawText: string,
    eligibleForMirror: boolean,
    timestampOmitted: true | undefined,
  ): RawAgentEvent[] {
    const text = scrubCodexMessageText(rawText, role);
    if (!text) {
      // A scrubbed-away eligible record still ends the pending mirror run, so it can't pair across it.
      if (eligibleForMirror) {
        this.pendingMirror = undefined;
      }
      return [];
    }
    if (eligibleForMirror && this.isMirroredMessage(source, role, text, timestampOmitted === true)) {
      return [];
    }
    return [{ id, ts, kind: "message", role, text, context: { ...this.context } }];
  }

  private compromiseCall(callId: string, track: CallTrack): void {
    track.compromised = true;
    this.pendingCalls.delete(callId);
    this.pendingSubagents.delete(callId);
    this.startedSubagentIds.delete(callId);
    if (this.startedCalls.has(callId)) {
      this.startedCalls.delete(callId);
      this.startedCalls.set(callId, track);
    } else {
      this.markCallStarted(callId, track);
    }
    if (!this.startedCalls.has(callId)) {
      // If `maxTrackedCallIds <= 0`, `startedCalls` cannot retain the compromised track;
      // tombstone `callId` so no future start or completion can reopen it.
      this.recordEvictedCallId(callId);
    }
  }

  private startToolCall(
    id: string,
    ts: number,
    callId: string,
    name: string,
    command: ParsedCommand | undefined,
    filePath: string | undefined,
    call: { context: EventContext; explicitDir: boolean; dirs: string[]; hasMalformedDir: boolean },
    hasInternalConflict = false,
    eligibleForMirror = true,
    timestampOmitted: true | undefined = undefined,
  ): RawAgentEvent[] {
    if (this.evictedCallIds.has(callId)) {
      // Fail closed symmetrically for all start forms (`exec_command_begin`, `function_call`,
      // `custom_tool_call`, `local_shell_call`) when this call_id was previously evicted.
      return [];
    }
    const { context, explicitDir, dirs: effectiveDirs, hasMalformedDir } = call;
    const dir = context.repoPath;
    const normalizedName = pickString(name) ?? "tool";
    // A relative file belongs to THIS start's directory (or directories when multiple dir keys
    // are supplied): resolve it against each directory (keeping dot segments and symlinks for
    // the drift guard) before it is retained next to other starts' paths. Without an absolute
    // directory it stays relative and fails closed downstream.
    const absFile = filePath !== undefined ? (resolveCallDir(filePath, dir) ?? filePath) : undefined;
    const effectiveFiles: string[] = [];
    if (absFile !== undefined) {
      effectiveFiles.push(absFile);
      if (filePath !== undefined && !isAbsolute(filePath)) {
        for (const extraDir of effectiveDirs) {
          if (extraDir === "" || extraDir === dir) continue;
          const altFile = resolveCallDir(filePath, extraDir) ?? filePath;
          if (!effectiveFiles.includes(altFile)) {
            effectiveFiles.push(altFile);
          }
        }
      }
    }
    const pending = this.pendingCalls.get(callId);
    const prior = pending?.track ?? this.startedCalls.get(callId);
    if (prior?.compromised) {
      return [];
    }
    // Fail closed if a tool call collides with a subagent sharing the same call_id
    // so completion output can never be misattributed to a subagent summary.
    if (this.pendingSubagents.has(callId) || this.startedSubagentIds.has(callId)) {
      this.compromiseCall(callId, prior ?? createEmptyCallTrack());
      return [];
    }
    if (!prior && this.hasEvictedCallIdOverflow) {
      // Once the bounded evicted-ID set itself overflows, any untracked start of any form could
      // belong to a forgotten evicted call whose blocked command/path was dropped. Fail closed.
      return [];
    }
    const track: CallTrack = prior ?? {
      primaryDir: dir,
      primaryFile: absFile,
      observedDirs: [],
      observedFiles: [],
      command,
      commandFromEligible: eligibleForMirror && command !== undefined,
      nameFromEligible: eligibleForMirror,
      filePathFromEligible: eligibleForMirror && absFile !== undefined,
      overflowed: false,
      completed: false,
      compromised: false,
      historical: false,
      emittedEligibleStart: false,
      emittedStartTimestampOmitted: false,
    };

    // Fail closed if this start supplies conflicting command/path fields or disagrees with an
    // already-observed non-empty command for the same call_id (allowing recognized shell wrappers).
    const hasCommandConflict =
      hasInternalConflict ||
      (prior !== undefined &&
        track.command !== undefined &&
        command !== undefined &&
        !areCommandsEquivalent(track.command, command));
    if (hasCommandConflict) {
      this.compromiseCall(callId, track);
      return [];
    }

    this.lastTouchedCallId = callId;
    this.lastTouchedCallHistorical = track.historical;

    // Merge missing command and security-relevant metadata into the track and pending call BEFORE
    // deduplicating a mirrored start, so a mirror supplying a blocked command (or missing
    // file/cwd/toolName) is never dropped before the completion inherits it.
    if (command !== undefined) {
      if (track.command === undefined) {
        track.command = command;
      }
      if (eligibleForMirror) {
        track.commandFromEligible = true;
      }
    }

    // A mirrored start (function_call vs. exec_command_begin) is dropped only when every effective
    // directory (implicit session cwd or explicit workdir/cwd keys) and file were already observed
    // for this call. A changed session cwd or additional directory key is therefore emitted.
    const dirSeen = effectiveDirs.every((observedDir) => track.observedDirs.includes(observedDir));
    const fileSeen = effectiveFiles.every((observedFile) => track.observedFiles.includes(observedFile));
    for (const observedDir of effectiveDirs) {
      recordObserved(track, track.observedDirs, observedDir);
      if (track.primaryDir === undefined) track.primaryDir = observedDir;
    }
    if (explicitDir && !hasMalformedDir && track.firstExplicitDir === undefined) {
      track.firstExplicitDir = dir;
    }
    for (const observedFile of effectiveFiles) {
      recordObserved(track, track.observedFiles, observedFile);
      if (track.primaryFile === undefined) track.primaryFile = observedFile;
    }
    const hadEligibleFilePath = track.filePathFromEligible;
    if (eligibleForMirror && absFile !== undefined) {
      track.filePathFromEligible = true;
    }

    if (pending) {
      let metadataUpdated = false;
      if (
        (pending.name === "tool" && normalizedName !== "tool") ||
        (eligibleForMirror && !track.nameFromEligible && !track.historical)
      ) {
        pending.name = normalizedName;
        metadataUpdated = true;
      }
      if (eligibleForMirror && pending.name === normalizedName) {
        track.nameFromEligible = true;
      }
      if (track.command !== undefined && pending.command === undefined) {
        pending.command = track.command.raw;
        metadataUpdated = true;
      }
      if (
        absFile !== undefined &&
        (pending.filePath === undefined || (eligibleForMirror && !hadEligibleFilePath && !track.historical))
      ) {
        pending.filePath = absFile;
        metadataUpdated = true;
      }
      if (dir !== undefined && pending.context.repoPath === undefined) {
        pending.context.repoPath = dir;
      }
      if (context.branch !== undefined && pending.context.branch === undefined) {
        pending.context.branch = context.branch;
      }
      if (metadataUpdated) {
        pending.summary = formatToolCallSummary(pending.name, pending.command, filePath ?? pending.filePath);
      }
    }

    const isDatedUpgrade =
      eligibleForMirror &&
      !timestampOmitted &&
      track.emittedStartTimestampOmitted &&
      !track.historical;
    const preserveMirroredStart =
      (eligibleForMirror && !track.emittedEligibleStart && !track.historical) || isDatedUpgrade;
    if (prior && dirSeen && fileSeen && !preserveMirroredStart) return [];

    // Never inherit pre-cutoff/ineligible tool names or commands onto an eligible live start/mirror
    // unless an eligible record itself supplied them (or `track.historical` delegates tool-name
    // sanitization to the launcher's pre-cutoff tracker); otherwise a commandless live mirror could
    // disclose pre-cutoff command or summary text across a `from_now` cutoff.
    const canInheritName = !eligibleForMirror || track.historical || track.nameFromEligible;
    const effectiveName = canInheritName ? (pending?.name ?? normalizedName) : normalizedName;
    // Never inherit an earlier command onto a late mirror emitted after the call already completed,
    // nor inherit a pre-cutoff-only command onto an eligible live start/mirror (conflict checking
    // against `track.command` already ran above).
    const canInheritCommand =
      !track.completed && (!eligibleForMirror || (track.commandFromEligible && !track.historical));
    const effectiveCommand =
      command?.raw ?? (canInheritCommand ? (track.command?.raw ?? pending?.command) : undefined);
    const suppressedPreCutoffCommand =
      eligibleForMirror &&
      command === undefined &&
      !canInheritCommand &&
      (track.command !== undefined || pending?.command !== undefined);
    const inheritedName = pending !== undefined && effectiveName !== normalizedName;
    const inheritedCommand = command === undefined && effectiveCommand !== undefined;
    const emitsInheritedFields =
      inheritedName ||
      inheritedCommand ||
      suppressedPreCutoffCommand ||
      (prior !== undefined && preserveMirroredStart);
    const summary = formatToolCallSummary(effectiveName, effectiveCommand, filePath);
    // A start arriving after its call already completed is still emitted but opens no new call.
    if (!prior) {
      this.setPendingCall(callId, {
        name: effectiveName,
        command: effectiveCommand,
        filePath: absFile,
        summary,
        context: cloneContext(context),
        track,
      });
      if (this.pendingCalls.has(callId)) {
        this.markCallStarted(callId, track);
      }
    } else {
      if (pending) {
        this.pendingCalls.delete(callId);
        this.pendingCalls.set(callId, pending);
      }
      this.markCallStarted(callId, track);
    }
    // Ordinary starts carry their own directories and files (O(1)); starts that emit inherited
    // metadata (tool name or command from an earlier start) or suppress a pre-cutoff command also
    // carry all accumulated security-relevant paths from `track` so downstream blocklist/drift
    // checks see any blocked or out-of-workspace path from the earlier start.
    const eventContext = cloneContext(context);
    const extraCandidates: string[] = [];
    const addExtraCandidate = (candidate: string | undefined): void => {
      if (candidate === undefined) return;
      if (candidate === eventContext.repoPath || candidate === absFile) return;
      if (!extraCandidates.includes(candidate)) {
        extraCandidates.push(candidate);
      }
    };
    for (const extraFile of effectiveFiles) {
      addExtraCandidate(extraFile);
    }
    if (emitsInheritedFields) {
      addExtraCandidate(track.primaryDir);
      for (const observedDir of track.observedDirs) {
        addExtraCandidate(observedDir);
      }
      addExtraCandidate(track.primaryFile);
      for (const observedFile of track.observedFiles) {
        addExtraCandidate(observedFile);
      }
    }
    if (extraCandidates.length > 0) {
      const mergedExtras = eventContext.extraPaths ? [...eventContext.extraPaths] : [];
      for (const candidate of extraCandidates) {
        if (!mergedExtras.includes(candidate)) {
          mergedExtras.push(candidate);
        }
      }
      eventContext.extraPaths = mergedExtras;
    }
    if (track.overflowed) eventContext.observedPathsOverflowed = true;
    const emittedEvent: RawAgentEvent = {
      id: `${id}:call`,
      ts,
      kind: "tool_call",
      toolName: effectiveName,
      summary,
      filePath: absFile,
      command: effectiveCommand,
      context: eventContext,
    };
    const hiddenCommand = suppressedPreCutoffCommand
      ? (track.command?.raw ?? pending?.command)
      : undefined;
    if (hiddenCommand !== undefined) {
      if (
        !SHARED_BLOCKLIST.checkEvent(emittedEvent).blocked &&
        SHARED_BLOCKLIST.checkEvent({ ...emittedEvent, command: hiddenCommand }).blocked
      ) {
        // The withheld pre-cutoff command references a blocked path that is not already captured
        // in `eventContext`; fail closed instead of emitting an unblocked commandless mirror.
        return [];
      }
    }
    if (eligibleForMirror) {
      track.emittedEligibleStart = true;
      track.emittedStartTimestampOmitted = timestampOmitted === true;
    }
    return [emittedEvent];
  }

  private finishToolCall(
    id: string,
    ts: number,
    callId: string,
    output: string,
    metadata?: {
      command?: ParsedCommand;
      explicitDir?: string;
      explicitDirs?: string[];
      hasInternalConflict?: boolean;
    },
    suppressedByCutoff = false,
    eligibleForMirror = isValidCodexTimestamp(ts) && !suppressedByCutoff,
  ): RawAgentEvent[] {
    if (this.evictedCallIds.has(callId)) return [];
    if (this.pendingSubagents.has(callId) || this.startedSubagentIds.has(callId)) {
      const existingTrack =
        this.pendingCalls.get(callId)?.track ?? this.startedCalls.get(callId) ?? createEmptyCallTrack();
      this.compromiseCall(callId, existingTrack);
      return [];
    }
    const call = this.pendingCalls.get(callId);
    if (!call) {
      const started = this.startedCalls.get(callId);
      if (started && !started.compromised && metadata) {
        const commandConflict =
          metadata.hasInternalConflict ||
          (metadata.command !== undefined &&
            started.command !== undefined &&
            !areCommandsEquivalent(started.command, metadata.command));
        const dirConflict =
          metadata.explicitDir !== undefined &&
          started.firstExplicitDir !== undefined &&
          !started.observedDirs.some(
            (observed) => normalizeDirForCompare(observed) === normalizeDirForCompare(metadata.explicitDir!),
          );
        if (commandConflict || dirConflict) {
          this.compromiseCall(callId, started);
        }
      }
      return [];
    }
    // Defer consuming/deduplicating the pending call when this completion copy is not eligible
    // for the active cutoff (invalid timestamp, omitted timestamp under sinceTs, or pre-cutoff ts),
    // while still retiring primed/crossing-cutoff records (`suppressedByCutoff: true`) so priming
    // never leaves historical completed calls pending.
    const deferCompletion = !eligibleForMirror && !suppressedByCutoff;
    if (!deferCompletion) {
      this.pendingCalls.delete(callId);
    }
    if (call.track.compromised || this.startedCalls.get(callId)?.compromised) {
      this.pendingCalls.delete(callId);
      return [];
    }

    if (metadata?.hasInternalConflict) {
      this.compromiseCall(callId, call.track);
      return [];
    }
    if (metadata?.command !== undefined) {
      if (call.track.command !== undefined && !areCommandsEquivalent(call.track.command, metadata.command)) {
        this.compromiseCall(callId, call.track);
        return [];
      }
      if (call.track.command === undefined) {
        call.track.command = metadata.command;
      }
      if (eligibleForMirror) {
        call.track.commandFromEligible = true;
      }
      if (call.command === undefined) {
        call.command = call.track.command.raw;
        call.summary = formatToolCallSummary(call.name, call.command, call.filePath);
      }
    }
    if (metadata?.explicitDir !== undefined) {
      const normalizedIncomingDir = normalizeDirForCompare(metadata.explicitDir);
      const matchedObserved = call.track.observedDirs.find(
        (observed) => normalizeDirForCompare(observed) === normalizedIncomingDir,
      );
      if (call.track.firstExplicitDir !== undefined && matchedObserved === undefined) {
        this.compromiseCall(callId, call.track);
        return [];
      }
      // Always retain the exact end directory spelling(s) (never substitute an earlier spelling)
      // so drift/blocklist containment inspects the exact path(s) named by the end record.
      const incomingDirs =
        metadata.explicitDirs && metadata.explicitDirs.length > 0
          ? metadata.explicitDirs
          : [metadata.explicitDir];
      for (const incomingDir of incomingDirs) {
        recordObserved(call.track, call.track.observedDirs, incomingDir);
      }
      const exactDir = metadata.explicitDir;
      if (call.track.primaryDir === undefined) {
        call.track.primaryDir = exactDir;
      }
      if (call.track.firstExplicitDir === undefined) {
        call.track.firstExplicitDir = exactDir;
      }
      if (call.context.repoPath === undefined) {
        call.context.repoPath = exactDir;
      }
    }

    if (!deferCompletion) {
      call.track.completed = true;
    }
    this.lastTouchedCallId = callId;
    this.lastTouchedCallHistorical = call.track.historical;
    if (!deferCompletion && !this.startedCalls.has(callId)) {
      // If this call was previously evicted from `startedCalls` while still pending (e.g.
      // `maxTrackedCallIds < maxPendingCalls`), tombstone it upon completion so a late mirror
      // cannot reopen it after it leaves `pendingCalls`.
      this.pendingSubagents.delete(callId);
      this.startedSubagentIds.delete(callId);
      this.recordEvictedCallId(callId);
    }
    const context = cloneContext(call.context);
    const { track } = call;
    // The completion is attributed to the first explicit directory any start named (else the first
    // start's own directory). Every other observed directory and every file beyond the primary one
    // goes into `extraPaths`, so scope, drift and blocklist checks see ALL of them, and `sourcePath`
    // keeps its transcript-path meaning. Built once per call, so it is O(K) in the capped set.
    const dirs = new Set<string>(track.observedDirs);
    if (track.primaryDir !== undefined) dirs.add(track.primaryDir);
    const repoPath = track.firstExplicitDir ?? track.primaryDir;
    if (repoPath !== undefined) context.repoPath = repoPath;
    // The primary file was anchored to its own start's directory when that start was parsed.
    const rawFilePath = call.filePath ?? track.primaryFile;
    const rawCommand = call.command ?? track.command?.raw;
    const hidePreCutoffCommand =
      eligibleForMirror &&
      !track.historical &&
      metadata?.command === undefined &&
      !track.commandFromEligible &&
      rawCommand !== undefined;
    const hidePreCutoffName = eligibleForMirror && !track.historical && !track.nameFromEligible;
    const hidePreCutoffFilePath =
      eligibleForMirror && !track.historical && !track.filePathFromEligible && rawFilePath !== undefined;
    const emittedName = hidePreCutoffName ? "tool" : call.name;
    const emittedFilePath = hidePreCutoffFilePath ? undefined : rawFilePath;
    const emittedCommand = hidePreCutoffCommand ? undefined : rawCommand;
    const emittedSummary =
      hidePreCutoffCommand || hidePreCutoffName || hidePreCutoffFilePath
        ? `${formatToolCallSummary(emittedName, emittedCommand, emittedFilePath)} (completed)`
        : `${call.summary} (completed)`;
    const extraPaths = [
      ...[...dirs].filter((observed) => observed !== repoPath),
      ...track.observedFiles.filter((observed) => observed !== emittedFilePath),
    ];
    if (hidePreCutoffFilePath && rawFilePath !== undefined && !extraPaths.includes(rawFilePath)) {
      extraPaths.push(rawFilePath);
    }
    if (extraPaths.length > 0) context.extraPaths = extraPaths;
    else delete context.extraPaths;
    if (track.overflowed) context.observedPathsOverflowed = true;
    const emittedEvent: RawAgentEvent = {
      id: `${id}:out`,
      ts,
      kind: "tool_call",
      toolName: emittedName,
      summary: emittedSummary,
      filePath: emittedFilePath,
      command: emittedCommand,
      rawStdout: output || undefined,
      context,
    };
    if (hidePreCutoffCommand && rawCommand !== undefined) {
      if (
        !SHARED_BLOCKLIST.checkEvent(emittedEvent).blocked &&
        SHARED_BLOCKLIST.checkEvent({ ...emittedEvent, command: rawCommand }).blocked
      ) {
        return [];
      }
    }
    return [emittedEvent];
  }

  parseLine(
    rawLine: string,
    fallbackTs = Date.now(),
    options: CodexParseLineOptions = {},
  ): RawAgentEvent[] {
    this.lastTouchedCallId = undefined;
    this.lastTouchedCallHistorical = false;
    let record: CodexRolloutLine;
    try {
      record = JSON.parse(rawLine) as CodexRolloutLine;
    } catch {
      return [];
    }
    if (!record || typeof record !== "object") {
      return [];
    }

    this.seq += 1;
    const id = `codex-${this.seq}`;
    const hasTimestamp = Object.prototype.hasOwnProperty.call(record, "timestamp");
    const { ts, timestampOmitted } = parseTs(
      record.timestamp,
      hasTimestamp,
      fallbackTs,
      options.preserveOmittedTimestamp ?? false,
    );
    const activeSinceTs = options.sinceTs !== undefined ? options.sinceTs : this.sinceTs;
    const suppressedByCutoff = options.suppressedByCutoff === true;
    const eligibleForMirror = isRecordEligibleForMirror(
      ts,
      timestampOmitted,
      activeSinceTs,
      suppressedByCutoff,
    );
    const finish = (list: RawAgentEvent[]): RawAgentEvent[] => {
      if (timestampOmitted) {
        for (const ev of list) {
          ev.timestampOmitted = true;
        }
      }
      return list;
    };
    const payload =
      record.payload && typeof record.payload === "object" && !Array.isArray(record.payload)
        ? record.payload
        : {};

    // Anything other than a message (or reasoning/accounting) ends the window in which a message's
    // mirror from the other record source may still arrive.
    const payloadType = typeof payload.type === "string" ? payload.type : "";
    const mirrorNeutral =
      (record.type === "event_msg" && MIRROR_NEUTRAL_EVENT_MSGS.has(payloadType)) ||
      (record.type === "response_item" && MIRROR_NEUTRAL_RESPONSE_ITEMS.has(payloadType));
    if (!mirrorNeutral) this.pendingMirror = undefined;

    if (record.type === "session_meta" || record.type === "turn_context") {
      const hasCwd = Object.prototype.hasOwnProperty.call(payload, "cwd") && payload.cwd !== undefined;
      const git =
        payload.git && typeof payload.git === "object"
          ? (payload.git as Record<string, unknown>)
          : undefined;
      const branch = typeof git?.branch === "string" ? git.branch : undefined;
      if (hasCwd) {
        if (isValidCodexCwd(payload.cwd)) {
          this.cwdTainted = false;
          this.context = {
            ...this.context,
            repoPath: payload.cwd,
            branch: branch ?? this.context.branch,
          };
        } else {
          // Explicitly supplied malformed cwd (null, non-string, blank/whitespace, or control
          // chars): taint tracked cwd with "" so subsequent events fail closed until a valid cwd
          // update arrives.
          this.cwdTainted = true;
          this.context = {
            ...this.context,
            repoPath: "",
            branch: branch ?? this.context.branch,
          };
        }
      } else {
        this.context = {
          ...this.context,
          branch: branch ?? this.context.branch,
        };
      }
      return [];
    }

    if (record.type === "event_msg") {
      const msgType = typeof payload.type === "string" ? payload.type : "";
      if (msgType === "user_message" && typeof payload.message === "string") {
        return finish(
          this.messageEvent(
            "event_msg",
            `${id}:user`,
            ts,
            "user",
            payload.message,
            eligibleForMirror,
            timestampOmitted,
          ),
        );
      }
      if (msgType === "agent_message" && typeof payload.message === "string") {
        return finish(
          this.messageEvent(
            "event_msg",
            `${id}:agent`,
            ts,
            "assistant",
            payload.message,
            eligibleForMirror,
            timestampOmitted,
          ),
        );
      }
      if (msgType === "task_started" && typeof payload.goal === "string" && payload.goal.trim()) {
        return finish([
          {
            id: `${id}:goal`,
            ts,
            kind: "goal_update",
            goal: payload.goal.trim(),
            context: { ...this.context },
          },
        ]);
      }
      if (msgType === "exec_command_begin") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const command = parseCommand(payload.command);
        return finish(
          this.startToolCall(
            id, ts, callId, "exec_command", command, undefined,
            this.callContext(
              payload.workdir,
              payload.cwd,
              payload.working_directory,
              payload.working_dir,
            ),
            false,
            eligibleForMirror,
            timestampOmitted,
          ),
        );
      }
      if (msgType === "exec_command_end" && typeof payload.call_id === "string") {
        const output = pickString(payload.aggregated_output, payload.formatted_output, payload.stdout) ?? "";
        const cmdParsed =
          typeof payload.cmd === "string" || Array.isArray(payload.cmd)
            ? parseCommand(payload.cmd)
            : undefined;
        const commandParsed = parseCommand(payload.command);
        const endDirRaws = [
          payload.workdir,
          payload.cwd,
          payload.working_directory,
          payload.working_dir,
        ];
        const endDirs: string[] = [];
        let hasMalformedEndDir = false;
        for (const raw of endDirRaws) {
          if (raw === undefined) continue;
          if (!isValidCodexCwd(raw)) {
            hasMalformedEndDir = true;
            continue;
          }
          if (this.cwdTainted) {
            if (isAbsolute(raw)) {
              endDirs.push(raw);
            } else {
              hasMalformedEndDir = true;
            }
          } else {
            const resolved = resolveCallDir(raw, this.context.repoPath);
            if (resolved !== undefined) {
              endDirs.push(resolved);
            } else {
              hasMalformedEndDir = true;
            }
          }
        }
        const hasConflictingEndDirs =
          endDirs.length > 1 &&
          endDirs.some((d) => normalizeDirForCompare(d) !== normalizeDirForCompare(endDirs[0]!));
        const hasInternalConflict =
          hasMalformedEndDir ||
          hasConflictingEndDirs ||
          (cmdParsed !== undefined &&
            commandParsed !== undefined &&
            !areCommandsEquivalent(cmdParsed, commandParsed));
        return finish(
          this.finishToolCall(
            id,
            ts,
            payload.call_id,
            output,
            {
              command: commandParsed ?? cmdParsed,
              explicitDir: endDirs[0],
              explicitDirs: endDirs,
              hasInternalConflict,
            },
            suppressedByCutoff,
            eligibleForMirror,
          ),
        );
      }
      return [];
    }

    if (record.type === "response_item") {
      const itemType = typeof payload.type === "string" ? payload.type : "";

      if (itemType === "message") {
        const hasRole =
          Object.prototype.hasOwnProperty.call(payload, "role") && payload.role !== undefined;
        const role = normalizeCodexMessageRole(payload.role, hasRole);
        if (role === null) {
          if (eligibleForMirror) {
            this.pendingMirror = undefined;
          }
          return [];
        }
        return finish(
          this.messageEvent(
            "response_item",
            `${id}:msg`,
            ts,
            role,
            extractCodexContentText(payload.content),
            eligibleForMirror,
            timestampOmitted,
          ),
        );
      }

      if (itemType === "local_shell_call") {
        const action =
          payload.action && typeof payload.action === "object" && !Array.isArray(payload.action)
            ? (payload.action as Record<string, unknown>)
            : {};
        const callId = pickString(payload.call_id, payload.id) ?? id;
        return finish(
          this.startToolCall(
            id, ts, callId, "local_shell", parseCommand(action.command), undefined,
            this.callContext(
              action.working_directory,
              action.workdir,
              action.cwd,
              action.working_dir,
              payload.working_directory,
              payload.workdir,
              payload.cwd,
              payload.working_dir,
            ),
            false,
            eligibleForMirror,
            timestampOmitted,
          ),
        );
      }

      if (itemType === "function_call" || itemType === "custom_tool_call") {
        const name = pickString(payload.name) ?? "tool";
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const args = parseJsonSafe(payload.arguments ?? payload.input);
        const call = this.callContext(
          args?.workdir,
          args?.cwd,
          args?.working_directory,
          args?.working_dir,
          payload.workdir,
          payload.cwd,
          payload.working_directory,
          payload.working_dir,
        );
        const context = call.context;

        if (name === "spawn_agent" || name === "subagent") {
          if (this.evictedCallIds.has(callId)) {
            return [];
          }
          // Fail closed if this call_id was already used by a tool call (pending, completed, or
          // already compromised) so completion output can never be misattributed to a subagent.
          const collidingToolTrack = this.pendingCalls.get(callId)?.track ?? this.startedCalls.get(callId);
          if (collidingToolTrack) {
            this.compromiseCall(callId, collidingToolTrack);
            return [];
          }
          if (
            this.hasEvictedCallIdOverflow &&
            !this.pendingSubagents.has(callId) &&
            !this.startedSubagentIds.has(callId)
          ) {
            return [];
          }
          const title =
            (typeof args?.role === "string" && args.role) ||
            (typeof args?.title === "string" && args.title) ||
            "Codex subagent";
          this.setPendingSubagent(callId, { title, parentEventId: id, context: cloneContext(context) });
          if (this.pendingSubagents.has(callId)) {
            this.markSubagentStarted(callId);
          }
          this.lastTouchedCallId = callId;
          return finish([
            {
              id: `${id}:substart`,
              ts,
              kind: "subagent_event",
              parentEventId: id,
              childId: callId,
              title,
              status: "running",
              rawToolLog: typeof args?.task === "string" ? args.task : undefined,
              context: cloneContext(context),
            },
          ]);
        }

        if (name === "apply_patch") {
          if (this.pendingSubagents.has(callId) || this.startedSubagentIds.has(callId)) {
            this.compromiseCall(callId, this.startedCalls.get(callId) ?? createEmptyCallTrack());
            return [];
          }
          const patchText =
            typeof args?.patch === "string"
              ? args.patch
              : typeof payload.input === "string"
                ? payload.input
                : "";
          const parsed = parseApplyPatch(patchText, context.repoPath);
          const eventContext = cloneContext(context);
          const mergedExtras = eventContext.extraPaths ? [...eventContext.extraPaths] : [];
          let overflowed = parsed.overflowed;
          for (const extra of parsed.extraPaths) {
            if (mergedExtras.includes(extra)) continue;
            if (mergedExtras.length >= MAX_OBSERVED_PATHS_PER_CALL) {
              overflowed = true;
              break;
            }
            mergedExtras.push(extra);
          }
          if (mergedExtras.length > 0) eventContext.extraPaths = mergedExtras;
          if (overflowed) eventContext.observedPathsOverflowed = true;
          return finish([
            {
              id: `${id}:patch`,
              ts,
              kind: "file_change",
              filePath: parsed.filePath,
              changeType: parsed.changeType,
              diffSummary: `apply_patch (${parsed.changeType}) ${parsed.filePath}`,
              diffPatch: patchText || undefined,
              context: eventContext,
            },
          ]);
        }

        const cmdArg =
          typeof args?.cmd === "string" || Array.isArray(args?.cmd)
            ? parseCommand(args.cmd)
            : undefined;
        const commandArg = parseCommand(args?.command);
        const pathArg = typeof args?.path === "string" ? args.path : undefined;
        const filePathArg = typeof args?.file_path === "string" ? args.file_path : undefined;
        const hasInternalConflict =
          (cmdArg !== undefined && commandArg !== undefined && !areCommandsEquivalent(cmdArg, commandArg)) ||
          (pathArg !== undefined && filePathArg !== undefined && pathArg !== filePathArg);
        const command = cmdArg ?? commandArg;
        const filePath = pathArg ?? filePathArg;
        return finish(
          this.startToolCall(
            id,
            ts,
            callId,
            name,
            command,
            filePath,
            call,
            hasInternalConflict,
            eligibleForMirror,
            timestampOmitted,
          ),
        );
      }

      if (itemType === "function_call_output" || itemType === "custom_tool_call_output") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : "";
        const output = typeof payload.output === "string" ? payload.output : "";

        if (this.evictedCallIds.has(callId) || this.startedCalls.get(callId)?.compromised) {
          return [];
        }

        const sub = this.pendingSubagents.get(callId);
        if (sub) {
          const collidingToolTrack = this.pendingCalls.get(callId)?.track ?? this.startedCalls.get(callId);
          if (collidingToolTrack) {
            this.compromiseCall(callId, collidingToolTrack);
            return [];
          }
          this.pendingSubagents.delete(callId);
          if (!this.startedSubagentIds.has(callId)) {
            this.recordEvictedCallId(callId);
          }
          this.lastTouchedCallId = callId;
          return finish([
            {
              id: `${id}:subdone`,
              ts,
              kind: "subagent_event",
              parentEventId: sub.parentEventId,
              childId: callId,
              title: sub.title,
              status: "done",
              summary: output.length > 240 ? `${output.slice(0, 237)}...` : output || "Completed",
              rawTranscript: output || undefined,
              context: cloneContext(sub.context),
            },
          ]);
        }

        return finish(
          this.finishToolCall(id, ts, callId, output, undefined, suppressedByCutoff, eligibleForMirror),
        );
      }
    }

    return [];
  }
}

function collectRolloutFiles(rootDir: string, maxDepth = 4): string[] {
  const results: string[] = [];
  const walk = (dir: string, depth: number) => {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(dir, entry);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory() && depth < maxDepth) {
        walk(full, depth + 1);
      } else if (st.isFile() && entry.endsWith(".jsonl")) {
        results.push(full);
      }
    }
  };
  walk(rootDir, 0);
  return results;
}

interface CodexHistoryHandoff {
  sourceLocation: string;
  offset: number;
  minObservedSize: number;
  prefixSha256: string;
  dev: bigint;
  ino: bigint;
  parser: CodexSessionParser;
}

export class CodexCliAdapter implements PublisherAdapter {
  readonly kind = "codex" as const;
  private readonly sessionsDir?: string;
  private readonly pollIntervalMs: number;
  private readonly sinceTs?: number;
  private readonly historyReadChunk?: StreamJsonlOptions["readChunk"];
  private readonly historyLstatFn: (path: string) => FileStatLike;
  private readonly historyFstatFn: (fd: number) => FileStatLike;
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, CodexHistoryHandoff>();

  constructor(options: CodexAdapterOptions = {}) {
    this.sessionsDir = options.sessionsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.sinceTs = options.sinceTs;
    this.historyReadChunk = options.historyReadChunk;
    this.historyLstatFn = options.historyLstatSync ?? ((path) => lstatSync(path, { bigint: true }));
    this.historyFstatFn = options.historyFstatSync ?? ((fd) => fstatSync(fd, { bigint: true }));
  }

  static descriptorForFile(filePath: string, title?: string): SessionDescriptor {
    let updatedAt: number | undefined;
    try {
      updatedAt = statSync(filePath).mtimeMs;
    } catch {
      updatedAt = undefined;
    }
    const sessionId = basename(filePath, ".jsonl");
    return {
      kind: "codex",
      sessionId,
      title: title ?? `Codex CLI (${sessionId})`,
      updatedAt,
      sourceLocation: filePath,
    };
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    if (!this.sessionsDir) {
      return [];
    }
    const files = collectRolloutFiles(this.sessionsDir, 4);
    const descriptors: SessionDescriptor[] = [];
    for (const filePath of files) {
      let updatedAt = 0;
      try {
        updatedAt = statSync(filePath).mtimeMs;
      } catch {
        continue;
      }
      descriptors.push({
        kind: "codex",
        sessionId: basename(filePath, ".jsonl"),
        title: `Codex CLI (${basename(filePath, ".jsonl")})`,
        updatedAt,
        sourceLocation: filePath,
      });
    }
    return descriptors.sort((a, b) => (b.updatedAt ?? 0) - (a.updatedAt ?? 0));
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    this.historyHandoffs.delete(session);
    const pathStat = this.historyLstatFn(session.sourceLocation);
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      throw new SourceLostError(`Codex session source is a symlink or non-file: ${session.sourceLocation}`);
    }
    const pathDev = normalizeFileIdentityId(pathStat.dev);
    const pathIno = normalizeFileIdentityId(pathStat.ino);
    if (pathDev === null || pathIno === null) {
      throw new SourceLostError(`Codex session source identity is invalid or lossy: ${session.sourceLocation}`);
    }
    const pathSize = statSizeToSafeNumber(pathStat);
    const fd = openSync(
      session.sourceLocation,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    const parser = new CodexSessionParser({ sinceTs: this.sinceTs });
    const events: RawAgentEvent[] = [];
    let dev: bigint;
    let ino: bigint;
    let consumedOffset = 0;
    let consumedSha256 = "";
    let minObservedSize = 0;
    try {
      const st = this.historyFstatFn(fd);
      const stDev = normalizeFileIdentityId(st.dev);
      const stIno = normalizeFileIdentityId(st.ino);
      if (!st.isFile() || stDev === null || stIno === null || stDev !== pathDev || stIno !== pathIno) {
        throw new SourceLostError(`Codex session source identity changed during open: ${session.sourceLocation}`);
      }
      if (isUnlinkedStat(st)) {
        throw new SourceLostError("Codex session source has been unlinked");
      }
      if (session.pinnedDev !== undefined && !fileIdentityEqual(stDev, session.pinnedDev)) {
        throw new SourceLostError("Codex session source device does not match pin");
      }
      if (session.pinnedIno !== undefined && !fileIdentityEqual(stIno, session.pinnedIno)) {
        throw new SourceLostError("Codex session source inode does not match pin");
      }
      const targetSize = statSizeToSafeNumber(st);
      if (targetSize < pathSize) {
        throw new SourceLostError(`Codex session source shrunk during open: ${session.sourceLocation}`);
      }
      dev = stDev;
      ino = stIno;
      const result = streamCompleteJsonlLinesFromFd(
        fd,
        (trimmed) => {
          for (const ev of parser.parseLine(trimmed, Date.now(), { preserveOmittedTimestamp: true })) {
            events.push(ev);
          }
        },
        { maxBytes: targetSize, readChunk: this.historyReadChunk, parseCompleteFinalLine: true },
      );
      if (result.eofEarly) {
        throw new SourceLostError(`Codex session source truncated during read: ${session.sourceLocation}`);
      }
      consumedOffset = result.consumedOffset;
      consumedSha256 = result.consumedSha256;
      minObservedSize = Math.max(targetSize, pathSize, result.bytesRead);
    } finally {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }

    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: consumedOffset,
      minObservedSize,
      prefixSha256: consumedSha256,
      dev,
      ino,
      parser,
    });
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    let handoff: CodexHistoryHandoff | undefined;
    if (session.startOffset !== undefined) {
      this.historyHandoffs.delete(session);
    } else {
      const candidate = this.historyHandoffs.get(session);
      if (candidate) {
        if (candidate.sourceLocation !== session.sourceLocation) {
          this.historyHandoffs.delete(session);
        } else {
          if (
            (session.pinnedDev !== undefined && !fileIdentityEqual(session.pinnedDev, candidate.dev)) ||
            (session.pinnedIno !== undefined && !fileIdentityEqual(session.pinnedIno, candidate.ino))
          ) {
            throw new SourceLostError("Source file identity does not match history handoff");
          }
          handoff = candidate;
        }
      }
    }

    const parser = handoff?.parser ?? new CodexSessionParser({ sinceTs: this.sinceTs });
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
      minObservedSize: session.startOffset === undefined ? handoff?.minObservedSize : undefined,
      expectedPrefixSha256: session.startOffset === undefined ? handoff?.prefixSha256 : undefined,
      expectedPrefixBytes: session.startOffset === undefined ? handoff?.offset : undefined,
    });
    // Consume the handoff only after pinned open/validation succeeds, and strictly before
    // tailer.start() synchronously drains records and invokes onEvent.
    if (handoff) {
      this.historyHandoffs.delete(session);
    }
    let stopped = false;
    const stop = tailer.start(
      (line) => {
        if (stopped) {
          return;
        }
        for (const ev of parser.parseLine(line)) {
          if (stopped) {
            break;
          }
          onEvent(ev);
        }
      },
      onError
        ? (error) => {
            if (stopped) {
              return;
            }
            onError(error);
          }
        : undefined,
    );
    return () => {
      if (stopped) {
        return;
      }
      stopped = true;
      stop();
    };
  }
}
