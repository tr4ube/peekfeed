import { resolveParseLineTimestampConfig, type ParseLineOptions, type RecordTimestampPolicy } from "./timestamp.ts";
import { lstatSync, readdirSync, statSync } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import type { EventContext, RawAgentEvent } from "../core/model.ts";
import { PathSourceBlocklist } from "../security/blocklist.ts";
import { stripSystemReminders } from "./claude.ts";
import {
  statDevBigInt,
  statInoBigInt,
  statMtimeMsNumber,
  statSizeNumber,
  toFsIdentityValue,
} from "./fs-identity.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
  OVERFLOW_OFFENDING_PATH,
  verifyContextWorkspaceContainment,
  verifyPathsWorkspaceContainment,
  WorkspaceDriftError,
} from "./drift-guard.ts";
import {
  computeByteFingerprint,
  computeHistoryObservedFingerprint,
  DEFAULT_MAX_HISTORY_BYTES,
  DEFAULT_MAX_HISTORY_EVENTS,
  DEFAULT_MAX_HISTORY_LINES,
  DEFAULT_MAX_PREFIX_VERIFY_BYTES,
  HistoryLimitError,
  JsonlFileTailer,
  normalizeFsPin,
  readPinnedFile,
  SourceLostError,
  streamPinnedJsonlPrefixForHandoff,
  streamPinnedJsonlPrefixForHandoffAsync,
  type FileStatLike,
  type ObservedByteFingerprint,
  type PinnedFsOps,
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
  maxHistoryBytes?: number;
  maxHistoryLines?: number;
  maxHistoryEvents?: number;
  /** Test seam: invoked right before opening JsonlFileTailer during watch(). */
  beforeTailerStart?: () => void;
  /** Test seam: override synchronous filesystem calls. */
  fsOps?: PinnedFsOps;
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
  if (!isValidCodexTimestamp(ts) && timestampOmitted !== true) {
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
    return preserveOmittedTimestamp ? { ts: Number.NaN, timestampOmitted: true } : { ts: fallback };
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

/**
 * Resolve a relative directory or file path against a base directory (absolute or
 * workspace-relative), preserving dot segments and intermediate symlinks for the drift guard.
 */
function resolveCallDir(dir: string | undefined, base: string | undefined): string | undefined {
  if (dir === undefined || dir.trim() === "") return undefined;
  if (isAbsolute(dir) || !base || base.trim() === "") return dir;
  // Keep dot segments and intermediate symlinks intact for the drift guard's canonicalization.
  return `${base}${base.endsWith(sep) || base.endsWith("/") ? "" : sep}${dir}`;
}

const CODEX_DIR_KEYS = ["workdir", "cwd", "working_directory", "working_dir", "dir", "directory"] as const;
const CODEX_SESSION_DIR_KEYS = [
  "cwd",
  "projectPath",
  "project_path",
  "workdir",
  "working_directory",
  "dir",
  "directory",
] as const;
const CODEX_RAW_DIR_KEYS = [...new Set([...CODEX_SESSION_DIR_KEYS, ...CODEX_DIR_KEYS])];
const CODEX_FILE_PATH_KEYS = [
  "path",
  "file_path",
  "filePath",
  "target_path",
  "targetPath",
  "notebook_path",
  "notebookPath",
  "source_path",
  "sourcePath",
  "dest_path",
  "destPath",
  "old_path",
  "new_path",
  "Path",
] as const;
const CODEX_TOUCHED_FILE_KEYS = ["touchedFiles", "touched_files"] as const;

function asObject(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function collectObjectStrings(
  obj: Record<string, unknown> | undefined,
  keys: readonly string[],
): string[] {
  if (!obj) return [];
  const out: string[] = [];
  for (const key of keys) {
    const value = obj[key];
    if (typeof value === "string" && value.trim() !== "") {
      out.push(value);
    }
  }
  return out;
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
    const body = command.slice(pos).trim();
    const inner = stripSingleOuterQuotes(body);
    return inner !== body ? inner : undefined;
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
    observedCommands: [],
    commandFromEligible: false,
    nameFromEligible: false,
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
  /** File targets from starts and absolute file targets from completions. */
  observedFiles: string[];
  /** Workspace-relative file targets supplied by completions. */
  completionRelativeFiles?: string[];
  /** First completion file, composed against its own base for historical display. */
  primaryCompletionFile?: string;
  /** Distinct raw command spellings observed across starts/completions for this call_id. */
  observedCommands: string[];
  /** Non-empty parsed command observed for this call_id (merged across mirrored starts and exec_command_end). */
  command?: ParsedCommand;
  /** Raw command spelling supplied by an eligible record (safe for public display). */
  eligibleCommand?: string;
  /** Tool name supplied or upgraded by eligible records (safe for public display). */
  eligibleName?: string;
  /** True once an eligible (non-pre-cutoff, valid-timestamp) record supplied `command`. */
  commandFromEligible: boolean;
  /** True once an eligible (non-pre-cutoff, valid-timestamp) record supplied or confirmed the call's tool name. */
  nameFromEligible: boolean;
  /** File path supplied by an eligible record (safe for public display). */
  eligibleFilePath?: string;
  eligibleFileBase?: string | null;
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
  emittedEligiblePaths?: Set<string>;
  emittedDatedPaths?: Set<string>;
}

interface CompletionProvenance {
  dirs: string[];
  commands: ParsedCommand[];
  files: string[];
  touchedFiles: string[];
  invalid: boolean;
}

function extractCompletionProvenance(payload?: Record<string, unknown>): CompletionProvenance {
  const dirs: string[] = [];
  const commands: ParsedCommand[] = [];
  const files: string[] = [];
  const touchedFiles: string[] = [];
  let invalid = false;

  if (!payload) {
    return { dirs, commands, files, touchedFiles, invalid };
  }

  for (const key of CODEX_DIR_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(payload, key) || payload[key] === undefined) continue;
    const value = payload[key];
    if (isValidCodexCwd(value)) {
      dirs.push(value);
    } else {
      invalid = true;
    }
  }

  for (const key of ["command", "cmd"] as const) {
    if (!Object.prototype.hasOwnProperty.call(payload, key) || payload[key] === undefined) continue;
    const command = parseCommand(payload[key]);
    if (!command || (Array.isArray(payload[key]) && !payload[key].every((part) => typeof part === "string"))) {
      invalid = true;
    } else {
      commands.push(command);
    }
  }

  for (const key of CODEX_FILE_PATH_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(payload, key) || payload[key] === undefined) continue;
    const value = payload[key];
    if (typeof value === "string" && value.trim() !== "") {
      files.push(value);
    } else {
      invalid = true;
    }
  }

  for (const key of CODEX_TOUCHED_FILE_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(payload, key) || payload[key] === undefined) continue;
    const value = payload[key];
    if (!Array.isArray(value)) {
      invalid = true;
      continue;
    }
    for (const item of value) {
      if (typeof item === "string" && item.trim() !== "") {
        touchedFiles.push(item);
      } else {
        invalid = true;
      }
    }
  }

  return { dirs, commands, files, touchedFiles, invalid };
}

interface PendingCall {
  name: string;
  command?: string;
  filePath?: string;
  summary: string;
  context: EventContext;
  track: CallTrack;
  /** True when the tool call opened before a `from_now` sharing cutoff. */
  preShare?: boolean;
}

interface PendingSubagent {
  eligibleTitle?: string;
  parentEventId: string;
  context: EventContext;
  explicitDir: boolean;
  observedDirs: string[];
  overflowed: boolean;
}

function mergePendingSubagent(existing: PendingSubagent, incoming: PendingSubagent): PendingSubagent {
  let overflowed =
    existing.overflowed ||
    incoming.overflowed ||
    Boolean(existing.context.observedPathsOverflowed) ||
    Boolean(incoming.context.observedPathsOverflowed);

  if (
    existing.explicitDir &&
    incoming.explicitDir &&
    existing.context.repoPath !== incoming.context.repoPath
  ) {
    overflowed = true;
  }

  const primaryRepoPath = existing.explicitDir
    ? existing.context.repoPath ?? incoming.context.repoPath
    : incoming.explicitDir
      ? incoming.context.repoPath ?? existing.context.repoPath
      : existing.context.repoPath ?? incoming.context.repoPath;

  const observedDirs: string[] = [];
  const addObservedDir = (dir: string | undefined): void => {
    if (dir === undefined || dir.trim() === "" || observedDirs.includes(dir)) return;
    if (observedDirs.length >= MAX_OBSERVED_PATHS_PER_CALL) {
      overflowed = true;
      return;
    }
    observedDirs.push(dir);
  };
  for (const dir of existing.observedDirs) addObservedDir(dir);
  addObservedDir(existing.context.repoPath);
  for (const dir of incoming.observedDirs) addObservedDir(dir);
  addObservedDir(incoming.context.repoPath);

  const mergedContext = cloneContext(existing.context);
  if (primaryRepoPath !== undefined) {
    mergedContext.repoPath = primaryRepoPath;
  }
  if (mergedContext.branch === undefined && incoming.context.branch !== undefined) {
    mergedContext.branch = incoming.context.branch;
  } else if (
    mergedContext.branch !== undefined &&
    incoming.context.branch !== undefined &&
    mergedContext.branch !== incoming.context.branch
  ) {
    overflowed = true;
  }
  if (mergedContext.sourcePath === undefined && incoming.context.sourcePath !== undefined) {
    mergedContext.sourcePath = incoming.context.sourcePath;
  }

  const extraCandidates: string[] = [
    ...observedDirs,
    ...(incoming.context.extraPaths ?? []),
  ];
  if (
    incoming.context.sourcePath !== undefined &&
    incoming.context.sourcePath !== mergedContext.sourcePath
  ) {
    extraCandidates.push(incoming.context.sourcePath);
  }
  appendExtraPaths(mergedContext, extraCandidates);
  if (mergedContext.observedPathsOverflowed) {
    overflowed = true;
  }

  const extraCommands: string[] = [];
  const addCommand = (cmd: string): void => {
    if (extraCommands.includes(cmd)) return;
    if (extraCommands.length >= MAX_OBSERVED_COMMANDS_PER_CALL) {
      overflowed = true;
      return;
    }
    extraCommands.push(cmd);
  };
  for (const cmd of existing.context.extraCommands ?? []) addCommand(cmd);
  for (const cmd of incoming.context.extraCommands ?? []) addCommand(cmd);
  if (extraCommands.length > 0) mergedContext.extraCommands = extraCommands;
  else delete mergedContext.extraCommands;

  if (overflowed) {
    mergedContext.observedPathsOverflowed = true;
  }

  return {
    eligibleTitle: incoming.eligibleTitle ?? existing.eligibleTitle,
    parentEventId: existing.parentEventId,
    context: mergedContext,
    explicitDir: existing.explicitDir || incoming.explicitDir,
    observedDirs,
    overflowed,
  };
}

type MessageSource = "event_msg" | "response_item";
export const MAX_TRACKED_CALL_IDS = 4096;
export const MAX_PENDING_CALLS = 4096;
export const MAX_PENDING_SUBAGENTS = 1024;
export const DEFAULT_MAX_CODEX_PENDING_ENTRIES = 4_096;
export const DEFAULT_MAX_EVICTED_CALL_IDS = 65_536;
/** Cap on distinct observed directories + files retained per call; beyond it the call fails closed. */
const MAX_OBSERVED_PATHS_PER_CALL = 64;
const MAX_OBSERVED_COMMANDS_PER_CALL = 16;

export interface CodexSessionParserOptions {
  timestampPolicy?: RecordTimestampPolicy;
  requireKnownCwd?: boolean;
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

export interface CodexParseLineOptions extends ParseLineOptions {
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
  if (
    track.observedDirs.length + track.observedFiles.length + (track.completionRelativeFiles?.length ?? 0)
      >= MAX_OBSERVED_PATHS_PER_CALL
  ) {
    track.overflowed = true;
    return;
  }
  list.push(path);
}

/** Add a raw command spelling to a track's bounded list, flagging overflow past the cap. */
function recordObservedCommand(track: CallTrack, rawCommand: string): void {
  if (track.observedCommands.includes(rawCommand)) return;
  if (track.observedCommands.length >= MAX_OBSERVED_COMMANDS_PER_CALL) {
    track.overflowed = true;
    return;
  }
  track.observedCommands.push(rawCommand);
}

/** Copy a context so later mutation of one emitted event can never alias another (incl. `extraPaths`). */
function cloneContext(context: EventContext): EventContext {
  const copy: EventContext = { ...context };
  if (context.extraPaths) copy.extraPaths = [...context.extraPaths];
  if (context.workspacePathTargets) copy.workspacePathTargets = [...context.workspacePathTargets];
  if (context.extraCommands) copy.extraCommands = [...context.extraCommands];
  return copy;
}

function appendExtraPaths(
  context: EventContext,
  candidates: readonly string[],
  skip: readonly (string | undefined)[] = [],
  maxPaths = MAX_OBSERVED_PATHS_PER_CALL,
): void {
  const skipSet = new Set<string>();
  if (context.repoPath !== undefined) skipSet.add(context.repoPath);
  for (const item of skip) {
    if (item !== undefined) skipSet.add(item);
  }
  const merged: string[] = [];
  const seen = new Set<string>();
  for (const existing of context.extraPaths ?? []) {
    if (skipSet.has(existing) || seen.has(existing)) continue;
    seen.add(existing);
    merged.push(existing);
  }
  let overflowed = Boolean(context.observedPathsOverflowed);
  for (const candidate of candidates) {
    if (skipSet.has(candidate) || seen.has(candidate)) continue;
    if (merged.length >= maxPaths) {
      overflowed = true;
      continue;
    }
    seen.add(candidate);
    merged.push(candidate);
  }
  if (merged.length > 0) context.extraPaths = merged;
  else delete context.extraPaths;
  if (overflowed) context.observedPathsOverflowed = true;
}

function resolveCallFilePaths(
  rawFiles: readonly string[],
  callDirs: readonly string[],
): { files: string[]; overflowed: boolean } {
  const files: string[] = [];
  const seen = new Set<string>();
  let overflowed = false;
  const add = (candidate: string) => {
    if (seen.has(candidate)) return;
    if (files.length >= MAX_OBSERVED_PATHS_PER_CALL) {
      overflowed = true;
      return;
    }
    seen.add(candidate);
    files.push(candidate);
  };
  for (const rawFile of rawFiles) {
    if (isAbsolute(rawFile) || callDirs.length === 0) {
      add(rawFile);
    } else {
      for (const dir of callDirs) {
        add(resolveCallDir(rawFile, dir) ?? rawFile);
      }
    }
  }
  return { files, overflowed };
}

export interface CodexRawLinePathEvidence {
  paths: string[];
  overflowed: boolean;
}

/**
 * Extract all populated directory and file-path aliases from a raw Codex rollout JSONL line,
 * anchoring relative paths against explicit directories when available. Completions without
 * explicit directories use the retained call base (or workspace root) and active session aliases.
 */
export function extractCodexRawLinePathEvidence(
  rawLine: string,
  sessionDirs?: string | readonly string[],
  retainedCompletionBase?: string,
): CodexRawLinePathEvidence {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawLine);
  } catch {
    return { paths: [], overflowed: false };
  }
  const record = asObject(parsed);
  if (!record) return { paths: [], overflowed: false };

  const payload = asObject(record.payload);
  const paths: string[] = [];
  const seen = new Set<string>();
  let overflowed = false;
  const addPath = (candidate: string | undefined) => {
    if (candidate === undefined || candidate.trim() === "" || seen.has(candidate)) return;
    if (paths.length >= MAX_OBSERVED_PATHS_PER_CALL) {
      overflowed = true;
      return;
    }
    seen.add(candidate);
    paths.push(candidate);
  };

  if (record.type === "session_meta" || record.type === "turn_context") {
    for (const dir of collectObjectStrings(payload, CODEX_SESSION_DIR_KEYS)) {
      addPath(dir);
    }
    for (const dir of collectObjectStrings(record, CODEX_SESSION_DIR_KEYS)) {
      addPath(dir);
    }
    return { paths, overflowed };
  }

  const activeSessionDirs: string[] = [];
  const seenSessionDirs = new Set<string>();
  const rawSessionDirs =
    typeof sessionDirs === "string"
      ? [sessionDirs]
      : Array.isArray(sessionDirs)
        ? sessionDirs
        : [];
  for (const dir of rawSessionDirs) {
    if (typeof dir !== "string" || dir.trim() === "" || seenSessionDirs.has(dir)) continue;
    if (activeSessionDirs.length >= MAX_OBSERVED_PATHS_PER_CALL) {
      overflowed = true;
      break;
    }
    seenSessionDirs.add(dir);
    activeSessionDirs.push(dir);
  }

  const action = asObject(payload?.action);
  const args = parseJsonSafe(payload?.arguments ?? payload?.input);
  const isCompletion =
    (record.type === "event_msg" && payload?.type === "exec_command_end") ||
    (record.type === "response_item" &&
      (payload?.type === "function_call_output" || payload?.type === "custom_tool_call_output"));
  const rawDirs = [
    ...collectObjectStrings(action, CODEX_DIR_KEYS),
    ...collectObjectStrings(args, CODEX_DIR_KEYS),
    ...collectObjectStrings(payload, CODEX_RAW_DIR_KEYS),
    ...collectObjectStrings(record, CODEX_RAW_DIR_KEYS),
  ];
  if (isCompletion && rawDirs.length > 1) {
    const bases = activeSessionDirs.length > 0 ? activeSessionDirs : [undefined];
    overflowed ||= bases.some((base) => {
      const explicitDirs = new Set(rawDirs.map((dir) =>
        normalizeDirForCompare(resolveCallDir(dir, base) ?? dir),
      ));
      return explicitDirs.size > 1;
    });
  }
  const resolvedDirs: string[] = [];
  const seenDirs = new Set<string>();
  const addResolvedDir = (resolved: string) => {
    addPath(resolved);
    if (seenDirs.has(resolved)) return;
    if (resolvedDirs.length >= MAX_OBSERVED_PATHS_PER_CALL) {
      overflowed = true;
      return;
    }
    seenDirs.add(resolved);
    resolvedDirs.push(resolved);
  };
  for (const rawDir of rawDirs) {
    if (isAbsolute(rawDir) || activeSessionDirs.length === 0) {
      addResolvedDir(rawDir);
    } else {
      for (const baseDir of activeSessionDirs) {
        addResolvedDir(resolveCallDir(rawDir, baseDir) ?? rawDir);
      }
    }
  }

  addPath(retainedCompletionBase);
  const fileBases = resolvedDirs.length > 0
    ? resolvedDirs
    : isCompletion
      ? [retainedCompletionBase, ...activeSessionDirs.filter((dir) => dir !== retainedCompletionBase)]
      : activeSessionDirs;

  const addFile = (rawFile: string): void => {
    if (isAbsolute(rawFile) || fileBases.length === 0) {
      addPath(rawFile);
    } else {
      for (const baseDir of fileBases) {
        addPath(resolveCallDir(rawFile, baseDir) ?? rawFile);
      }
    }
  };
  for (const rawFile of [
    ...collectObjectStrings(args, CODEX_FILE_PATH_KEYS),
    ...collectObjectStrings(action, CODEX_FILE_PATH_KEYS),
    ...collectObjectStrings(payload, CODEX_FILE_PATH_KEYS),
  ]) {
    addFile(rawFile);
  }
  for (const key of CODEX_TOUCHED_FILE_KEYS) {
    const files = payload?.[key];
    if (!Array.isArray(files)) continue;
    for (const file of files) {
      if (typeof file === "string" && file.trim() !== "") addFile(file);
      if (overflowed) break;
    }
  }

  return { paths, overflowed };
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
  baseDirs: readonly string[],
): ParsedApplyPatch {
  let primaryPath: string | undefined;
  const headerOps: Array<"Update" | "Add" | "Delete"> = [];
  let hasMove = false;
  const observedPaths: string[] = [];
  const seenPaths = new Set<string>();
  let overflowed = false;
  const effectiveBaseDirs = baseDirs.filter((dir) => dir.trim() !== "");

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

    if (isAbsolute(rawPath) || effectiveBaseDirs.length === 0) {
      add(rawPath);
    } else {
      for (const baseDir of effectiveBaseDirs) {
        const resolved = resolveCallDir(rawPath, baseDir);
        if (resolved !== undefined) add(resolved);
      }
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

  // Only omit `filePath` from `extraPaths` when drift-guard evaluates `filePath` with the same
  // base as `extraPaths` (absolute `filePath` or no active cwd). When a cwd is active and
  // `filePath` is relative, drift-guard anchors `filePath` against the cwd, so a cwd-qualified
  // secondary target that lexically matches `filePath` (e.g. cwd `sub`, primary `sub/item.ts`,
  // secondary `item.ts` -> `sub/item.ts`) must remain in `extraPaths` to be checked directly.
  const extraPaths =
    isAbsolute(filePath) || effectiveBaseDirs.length === 0
      ? observedPaths.filter((p) => p !== filePath)
      : observedPaths;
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
  private defaultTimestampPolicy: RecordTimestampPolicy;
  private readonly requireKnownCwd: boolean;
  private provenanceTruncated = false;
  /**
   * Set when `session_meta` / `turn_context` provides an explicitly present but malformed `cwd`
   * (null, non-string, blank/whitespace, or control chars). Cleared once a subsequent valid `cwd`
   * arrives. While set, `context.repoPath` is tainted (`""`) so downstream drift/scope/blocklist
   * checks fail closed instead of silently inheriting a stale workspace.
   */
  private cwdTainted = false;
  private readonly pendingCalls = new Map<string, PendingCall>();
  private readonly pendingSubagents = new Map<string, PendingSubagent>();
  /** call_ids that already completed, retained (bounded FIFO) to dedupe late mirrored starts. */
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
    | { source: MessageSource; role: string; text: string; datedCount: number; undatedCount: number }
    | undefined;
  private seq = 0;
  private lastTouchedCallId: string | undefined;
  private lastTouchedCallHistorical = false;
  private lastCompletionBase: string | undefined;

  constructor(options: CodexSessionParserOptions = {}) {
    this.maxPendingCalls = normalizeCodexCap(
      options.maxPendingCalls,
      MAX_PENDING_CALLS,
    );
    this.maxPendingSubagents = normalizeCodexCap(
      options.maxPendingSubagents,
      MAX_PENDING_SUBAGENTS,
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
    this.defaultTimestampPolicy = options.timestampPolicy ?? "live";
    this.requireKnownCwd = options.requireKnownCwd === true;
  }

  setTimestampPolicy(policy: RecordTimestampPolicy): void {
    this.defaultTimestampPolicy = policy;
  }

  /** Returns the currently active working directory tracked from `session_meta` / `turn_context`. */
  get currentCwd(): string | undefined {
    return this.context.repoPath || undefined;
  }

  /** Clears the tracked working directory and taints call provenance when prior records were skipped. */
  markContextUnknown(): void {
    this.context = {
      branch: this.context.branch,
    };
    this.provenanceTruncated = true;
    for (const call of this.pendingCalls.values()) {
      call.track.overflowed = true;
    }
    for (const track of this.startedCalls.values()) {
      track.overflowed = true;
    }
    for (const sub of this.pendingSubagents.values()) {
      sub.overflowed = true;
      sub.context.observedPathsOverflowed = true;
    }
  }

  clone(): CodexSessionParser {
    const copy = new CodexSessionParser({
      maxPendingCalls: this.maxPendingCalls,
      maxPendingSubagents: this.maxPendingSubagents,
      maxTrackedCallIds: this.maxTrackedCallIds,
      maxEvictedCallIds: this.maxEvictedCallIds,
      sinceTs: this.sinceTs,
      timestampPolicy: this.defaultTimestampPolicy,
      requireKnownCwd: this.requireKnownCwd,
    });
    copy.context = cloneContext(this.context);
    copy.cwdTainted = this.cwdTainted;
    copy.provenanceTruncated = this.provenanceTruncated;
    copy.hasEvictedCalls = this.hasEvictedCalls;
    copy.hasEvictedCallIdOverflow = this.hasEvictedCallIdOverflow;
    copy.seq = this.seq;
    copy.lastTouchedCallId = this.lastTouchedCallId;
    copy.lastTouchedCallHistorical = this.lastTouchedCallHistorical;
    if (this.pendingMirror) {
      copy.pendingMirror = { ...this.pendingMirror };
    }
    for (const id of this.startedSubagentIds) {
      copy.startedSubagentIds.add(id);
    }
    for (const id of this.evictedCallIds) {
      copy.evictedCallIds.add(id);
    }
    const clonedTracks = new Map<CallTrack, CallTrack>();
    const cloneTrack = (track: CallTrack): CallTrack => {
      let existing = clonedTracks.get(track);
      if (!existing) {
        existing = {
          ...track,
          observedDirs: [...track.observedDirs],
          observedFiles: [...track.observedFiles],
          completionRelativeFiles: track.completionRelativeFiles && [...track.completionRelativeFiles],
          observedCommands: [...track.observedCommands],
          emittedEligiblePaths: track.emittedEligiblePaths && new Set(track.emittedEligiblePaths),
          emittedDatedPaths: track.emittedDatedPaths && new Set(track.emittedDatedPaths),
          ...(track.command ? { command: { ...track.command } } : {}),
        };
        clonedTracks.set(track, existing);
      }
      return existing;
    };
    for (const [callId, track] of this.startedCalls) {
      copy.startedCalls.set(callId, cloneTrack(track));
    }
    for (const [callId, pending] of this.pendingCalls) {
      copy.pendingCalls.set(callId, {
        ...pending,
        context: cloneContext(pending.context),
        track: cloneTrack(pending.track),
      });
    }
    for (const [callId, sub] of this.pendingSubagents) {
      copy.pendingSubagents.set(callId, {
        ...sub,
        context: cloneContext(sub.context),
        observedDirs: [...sub.observedDirs],
      });
    }
    return copy;
  }

  get currentContext(): EventContext {
    return cloneContext(this.context);
  }

  /** Extract raw path evidence for the line just parsed, including a matched completion's base. */
  extractLastLinePathEvidence(rawLine: string): CodexRawLinePathEvidence {
    return extractCodexRawLinePathEvidence(rawLine, this.activeSessionDirs, this.lastCompletionBase);
  }

  /** All distinct active session directory aliases (primary `repoPath` plus alternate `extraPaths`). */
  get activeSessionDirs(): string[] {
    const dirs: string[] = [];
    if (this.context.repoPath !== undefined) dirs.push(this.context.repoPath);
    if (this.context.extraPaths) {
      for (const dir of this.context.extraPaths) {
        if (!dirs.includes(dir)) dirs.push(dir);
      }
    }
    return dirs;
  }

  get retainedStateCounts(): {
    pendingCalls: number;
    pendingSubagents: number;
    startedCalls: number;
  } {
    return {
      pendingCalls: this.pendingCalls.size,
      pendingSubagents: this.pendingSubagents.size,
      startedCalls: this.startedCalls.size,
    };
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

  /**
   * Marks all currently open tool calls and subagents as having started before the `from_now`
   * sharing cutoff, clearing their historical display fields while retaining all observed path
   * and command evidence for workspace drift and blocklist checks upon completion.
   */
  markPreShareCutoff(): void {
    for (const call of this.pendingCalls.values()) {
      call.preShare = true;
      call.command = undefined;
      call.filePath = undefined;
      call.summary = "Prior tool call";
      call.track.commandFromEligible = false;
      call.track.eligibleCommand = undefined;
      call.track.nameFromEligible = false;
      call.track.eligibleName = undefined;
      call.track.eligibleFilePath = undefined;
      call.track.eligibleFileBase = undefined;
    }
    for (const sub of this.pendingSubagents.values()) {
      sub.eligibleTitle = undefined;
    }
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
    entry: PendingSubagent,
  ): PendingSubagent {
    const existing = this.pendingSubagents.get(callId);
    const stored = existing ? mergePendingSubagent(existing, entry) : entry;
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
      return stored;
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
    this.pendingSubagents.set(callId, stored);
    return stored;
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
    observedDirs: string[];
    overflowed: boolean;
    hasMalformedDir: boolean;
  } {
    const sessionDirs = this.activeSessionDirs;
    const resolvedDirs: string[] = [];
    const seen = new Set<string>();
    let overflowed = Boolean(this.context.observedPathsOverflowed);
    let hasMalformedDir = false;

    const addResolvedDir = (candidate: string | undefined) => {
      if (candidate === undefined) {
        hasMalformedDir = true;
        return;
      }
      if (seen.has(candidate)) return;
      if (resolvedDirs.length >= MAX_OBSERVED_PATHS_PER_CALL) {
        overflowed = true;
        return;
      }
      seen.add(candidate);
      resolvedDirs.push(candidate);
    };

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
          addResolvedDir(raw);
        } else {
          hasMalformedDir = true;
        }
        continue;
      }
      if (isAbsolute(raw) || sessionDirs.length === 0) {
        addResolvedDir(raw);
      } else {
        for (const baseDir of sessionDirs) {
          addResolvedDir(resolveCallDir(raw, baseDir));
        }
      }
    }

    const base = cloneContext(this.context);
    if (hasMalformedDir || (resolvedDirs.length > 1 && resolvedDirs.some((d) => !isAbsolute(d)))) {
      const ctx: EventContext = { ...base, repoPath: "" };
      if (resolvedDirs.length > 0) appendExtraPaths(ctx, resolvedDirs);
      if (overflowed) ctx.observedPathsOverflowed = true;
      return {
        context: ctx,
        explicitDir: false,
        observedDirs: ["", ...resolvedDirs],
        overflowed: overflowed || Boolean(ctx.observedPathsOverflowed),
        hasMalformedDir: true,
      };
    }

    if (resolvedDirs.length > 0) {
      const primaryDir = resolvedDirs[0]!;
      const ctx: EventContext = { ...base, repoPath: primaryDir };
      if (resolvedDirs.length > 1) appendExtraPaths(ctx, resolvedDirs.slice(1));
      if (overflowed) ctx.observedPathsOverflowed = true;
      return {
        context: ctx,
        explicitDir: true,
        observedDirs: resolvedDirs,
        overflowed: overflowed || Boolean(ctx.observedPathsOverflowed),
        hasMalformedDir: false,
      };
    }

    if (this.cwdTainted) {
      const ctx: EventContext = { ...base, repoPath: "" };
      if (overflowed) ctx.observedPathsOverflowed = true;
      return {
        context: ctx,
        explicitDir: false,
        observedDirs: [""],
        overflowed: overflowed || Boolean(ctx.observedPathsOverflowed),
        hasMalformedDir: true,
      };
    }

    return {
      context: base,
      explicitDir: false,
      observedDirs: sessionDirs,
      overflowed,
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
    hasConcreteTs: boolean,
  ): boolean {
    const pending = this.pendingMirror;
    if (pending && pending.role === role && pending.text === text) {
      if (pending.source !== source) {
        if (hasConcreteTs) {
          if (pending.datedCount > 0) {
            pending.datedCount -= 1;
            if (pending.datedCount === 0 && pending.undatedCount === 0) {
              this.pendingMirror = undefined;
            }
            return true;
          }
          // Only undated (`tsOmitted`) entries are pending from the other source: pair one off
          // without suppressing this dated mirror so time-based cutoffs keep the concrete timestamp.
          if (pending.undatedCount > 0) {
            pending.undatedCount -= 1;
            if (pending.datedCount === 0 && pending.undatedCount === 0) {
              this.pendingMirror = undefined;
            }
          }
          return false;
        }
        // Incoming mirror is undated (`tsOmitted`): either an undated or a dated copy was already
        // emitted from the other source, so suppress this undated duplicate. Prefer pairing against
        // an undated entry first so remaining dated entries can still dedupe dated mirrors.
        if (pending.undatedCount > 0) {
          pending.undatedCount -= 1;
        } else {
          pending.datedCount -= 1;
        }
        if (pending.datedCount === 0 && pending.undatedCount === 0) {
          this.pendingMirror = undefined;
        }
        return true;
      }
      if (hasConcreteTs) {
        pending.datedCount += 1;
      } else {
        pending.undatedCount += 1;
      }
      return false;
    }
    this.pendingMirror = {
      source,
      role,
      text,
      datedCount: hasConcreteTs ? 1 : 0,
      undatedCount: hasConcreteTs ? 0 : 1,
    };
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
    if (eligibleForMirror && this.isMirroredMessage(source, role, text, timestampOmitted !== true)) {
      return [];
    }
    return [{ id, ts, kind: "message", role, text, context: cloneContext(this.context) }];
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
    rawFilePaths: readonly string[],
    call: {
      context: EventContext;
      explicitDir: boolean;
      observedDirs: string[];
      overflowed: boolean;
      hasMalformedDir: boolean;
    },
    hasInternalConflict = false,
    eligibleForMirror = true,
    timestampOmitted: true | undefined = undefined,
    alternateCommand?: ParsedCommand,
  ): RawAgentEvent[] {
    if (this.evictedCallIds.has(callId)) {
      // Fail closed symmetrically for all start forms (`exec_command_begin`, `function_call`,
      // `custom_tool_call`, `local_shell_call`) when this call_id was previously evicted.
      return [];
    }
    const { context, explicitDir, observedDirs, overflowed: dirOverflowed, hasMalformedDir } = call;
    const dir = context.repoPath;
    const normalizedName = pickString(name) ?? "tool";
    // Anchor every relative file path against every directory observed on THIS start (absolute or
    // workspace-relative, keeping dot segments and symlinks for the drift guard) before retaining
    // it next to other starts' paths. For `event.filePath`, only pre-anchor when `context.repoPath`
    // is absolute so downstream drift checks don't double-anchor a relative `filePath` against a
    // relative `repoPath`; the composed workspace-relative path(s) remain in `context.extraPaths`.
    const { files: resolvedFiles, overflowed: filesOverflowed } = resolveCallFilePaths(
      rawFilePaths,
      observedDirs,
    );
    const primaryRawFile = rawFilePaths[0];
    const absFile =
      primaryRawFile === undefined
        ? undefined
        : isAbsolute(primaryRawFile)
          ? primaryRawFile
          : dir !== undefined && isAbsolute(dir)
            ? (resolveCallDir(primaryRawFile, dir) ?? primaryRawFile)
            : primaryRawFile;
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
      observedCommands: [],
      command,
      eligibleCommand: eligibleForMirror && command !== undefined ? command.raw : undefined,
      eligibleName: eligibleForMirror ? normalizedName : undefined,
      commandFromEligible: eligibleForMirror && command !== undefined,
      nameFromEligible: eligibleForMirror,
      overflowed: this.provenanceTruncated,
      completed: false,
      compromised: false,
      historical: false,
      emittedEligibleStart: false,
      emittedStartTimestampOmitted: false,
    };

    // Fail closed if this start supplies conflicting command fields or disagrees with an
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
    const addsCommandEvidence = command !== undefined && track.command === undefined;
    const addsAlternateEvidence = alternateCommand !== undefined && !track.observedCommands.includes(alternateCommand.raw);
    if (alternateCommand !== undefined) recordObservedCommand(track, alternateCommand.raw);
    if (command !== undefined) {
      recordObservedCommand(track, command.raw);
      if (track.command === undefined) {
        track.command = command;
      }
      if (eligibleForMirror) {
        track.commandFromEligible = true;
        if (track.eligibleCommand === undefined) {
          track.eligibleCommand = command.raw;
        }
      }
    }
    if (eligibleForMirror) {
      if (
        track.eligibleName === undefined ||
        (track.eligibleName === "tool" && normalizedName !== "tool")
      ) {
        track.eligibleName = normalizedName;
      }
      track.nameFromEligible = true;
    }

    // A mirrored start (function_call vs. exec_command_begin) is dropped only when EVERY effective
    // directory and EVERY file path alias it carries was already observed for this call.
    const dirSeen = observedDirs.every((observedDir) => track.observedDirs.includes(observedDir));
    const fileSeen = resolvedFiles.every((observedFile) => track.observedFiles.includes(observedFile));
    const incomingOverflow = dirOverflowed || filesOverflowed;
    for (const observedDir of observedDirs) {
      recordObserved(track, track.observedDirs, observedDir);
      if (track.primaryDir === undefined) track.primaryDir = observedDir;
    }
    if (explicitDir && !hasMalformedDir && track.firstExplicitDir === undefined) {
      track.firstExplicitDir = dir;
    }
    for (const observedFile of resolvedFiles) {
      recordObserved(track, track.observedFiles, observedFile);
      if (track.primaryFile === undefined) track.primaryFile = observedFile;
    }
    if (incomingOverflow) track.overflowed = true;
    const hadEligibleFilePath = track.eligibleFilePath !== undefined;
    if (eligibleForMirror && absFile !== undefined) {
      track.eligibleFilePath ??= absFile;
    }

    if (pending) {
      let metadataUpdated = false;
      if (!pending.preShare) {
        if (eligibleForMirror && !track.historical) {
          const targetName = track.eligibleName ?? normalizedName;
          if (pending.name !== targetName) {
            pending.name = targetName;
            metadataUpdated = true;
          }
        } else if (
          !track.nameFromEligible &&
          pending.name === "tool" &&
          normalizedName !== "tool"
        ) {
          pending.name = normalizedName;
          metadataUpdated = true;
        }
      }
      if (!pending.preShare) {
        if (
          eligibleForMirror &&
          !track.historical &&
          track.eligibleCommand !== undefined &&
          pending.command !== track.eligibleCommand
        ) {
          pending.command = track.eligibleCommand;
          metadataUpdated = true;
        } else if (track.command !== undefined && pending.command === undefined) {
          pending.command = track.eligibleCommand ?? track.command.raw;
          metadataUpdated = true;
        }
      }
      if (
        !pending.preShare &&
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
        pending.summary = formatToolCallSummary(
          pending.name,
          pending.command,
          absFile === pending.filePath ? (primaryRawFile ?? pending.filePath) : pending.filePath,
        );
      }
    }

    const observedPaths = [...observedDirs, ...resolvedFiles];
    const emittedPaths = timestampOmitted ? track.emittedEligiblePaths : track.emittedDatedPaths;
    const addsEligiblePaths =
      eligibleForMirror && !track.historical &&
      observedPaths.some((path) => !emittedPaths?.has(path));
    const isDatedUpgrade =
      eligibleForMirror &&
      !timestampOmitted &&
      track.emittedStartTimestampOmitted &&
      !track.historical;
    const preserveMirroredStart =
      (eligibleForMirror && !track.emittedEligibleStart && !track.historical) || isDatedUpgrade;
    if (
      prior && dirSeen && fileSeen && !incomingOverflow && !preserveMirroredStart &&
      !addsAlternateEvidence && !addsEligiblePaths && !(this.defaultTimestampPolicy === "history" && addsCommandEvidence)
    ) return [];

    // Never inherit pre-cutoff/ineligible tool names or commands onto an eligible live start/mirror
    // unless an eligible record itself supplied them (or `track.historical` delegates tool-name
    // sanitization to the launcher's pre-cutoff tracker); otherwise a commandless live mirror could
    // disclose pre-cutoff command or summary text across a `from_now` cutoff.
    const canInheritName =
      !pending?.preShare && (!eligibleForMirror || track.historical || track.nameFromEligible);
    const effectiveName = pending?.preShare
      ? normalizedName
      : eligibleForMirror && !track.historical
        ? (track.eligibleName ?? normalizedName)
        : canInheritName
          ? (pending?.name ?? normalizedName)
          : normalizedName;
    // Never inherit an earlier command onto a late mirror emitted after the call already completed,
    // nor inherit a pre-cutoff-only command (or pre-cutoff shell wrapper spelling) onto an eligible
    // live start/mirror (conflict checking against `track.command` already ran above).
    const canInheritCommand =
      !pending?.preShare &&
      !track.completed &&
      (!eligibleForMirror || (track.commandFromEligible && !track.historical));
    const inheritedCommandSource =
      eligibleForMirror && !track.historical
        ? track.eligibleCommand
        : (track.command?.raw ?? pending?.command);
    const effectiveCommand =
      command?.raw ?? (canInheritCommand ? inheritedCommandSource : undefined);
    const suppressedPreCutoffCommand =
      eligibleForMirror &&
      command === undefined &&
      !canInheritCommand &&
      (track.command !== undefined || pending?.command !== undefined || track.observedCommands.length > 0);
    const summary = formatToolCallSummary(effectiveName, effectiveCommand, primaryRawFile);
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
    // A retry carries the call's full path evidence, even when it supplies its own display fields.
    const eventContext = cloneContext(context);
    if (track.completionRelativeFiles?.length) {
      eventContext.workspacePathTargets = [...track.completionRelativeFiles];
    }
    appendExtraPaths(
      eventContext,
      [...track.observedDirs, ...track.observedFiles],
      absFile === undefined ? [] : [absFile],
    );
    const extraCommandSet = new Set<string>();
    for (const existing of eventContext.extraCommands ?? []) {
      if (existing !== effectiveCommand) {
        extraCommandSet.add(existing);
      }
    }
    for (const observedCmd of track.observedCommands) {
      if (observedCmd !== effectiveCommand) {
        extraCommandSet.add(observedCmd);
      }
    }
    if (pending?.command !== undefined && pending.command !== effectiveCommand) {
      extraCommandSet.add(pending.command);
    }
    if (extraCommandSet.size > 0) {
      eventContext.extraCommands = [...extraCommandSet];
    } else {
      delete eventContext.extraCommands;
    }
    if (track.overflowed || eventContext.observedPathsOverflowed) {
      track.overflowed = true;
      eventContext.observedPathsOverflowed = true;
    }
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
    if (suppressedPreCutoffCommand && eventContext.extraCommands && eventContext.extraCommands.length > 0) {
      const withoutExtraCommands: RawAgentEvent = {
        ...emittedEvent,
        context: { ...eventContext, extraCommands: undefined },
      };
      if (
        !SHARED_BLOCKLIST.checkEvent(withoutExtraCommands).blocked &&
        SHARED_BLOCKLIST.checkEvent(emittedEvent).blocked
      ) {
        // The withheld pre-cutoff command references a default-blocked path that is not already
        // captured in `eventContext`; fail closed instead of emitting an unblocked commandless mirror.
        return [];
      }
    }
    if (eligibleForMirror) {
      track.emittedEligibleStart = true;
      track.emittedStartTimestampOmitted = timestampOmitted === true;
      for (const path of observedPaths) {
        if (!track.observedDirs.includes(path) && !track.observedFiles.includes(path)) continue;
        (track.emittedEligiblePaths ??= new Set()).add(path);
        if (!timestampOmitted) (track.emittedDatedPaths ??= new Set()).add(path);
      }
    }
    return [emittedEvent];
  }

  private finishToolCall(
    id: string,
    ts: number,
    callId: string,
    output: string,
    payload?: Record<string, unknown>,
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
    if (!call) return [];
    const { track } = call;
    const provenance = extractCompletionProvenance(payload);
    if (provenance.invalid) track.overflowed = true;
    const command = provenance.commands[0];
    let commandConflict = false;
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

    const retainedDir = track.firstExplicitDir ?? call.context.repoPath ?? track.primaryDir;
    this.lastCompletionBase = retainedDir;
    for (const observedCommand of provenance.commands) {
      recordObservedCommand(track, observedCommand.raw);
      if (track.command && !areCommandsEquivalent(track.command, observedCommand)) {
        commandConflict = true;
        track.overflowed = true;
      }
      track.command ??= observedCommand;
    }
    if (command !== undefined) {
      if (eligibleForMirror) {
        call.track.commandFromEligible = true;
        if (call.track.eligibleCommand === undefined) {
          call.track.eligibleCommand = command.raw;
        }
        if (!call.preShare && !call.track.historical && call.command !== call.track.eligibleCommand) {
          call.command = call.track.eligibleCommand;
          call.summary = formatToolCallSummary(call.name, call.command, call.filePath);
        }
      } else if (!call.preShare && call.command === undefined) {
        call.command = track.command?.raw;
        call.summary = formatToolCallSummary(call.name, call.command, call.filePath);
      }
    }
    const currentDirs = this.activeSessionDirs;
    const endDirs = new Set<string>();
    let firstEndDir: string | undefined;
    for (const rawDir of provenance.dirs) {
      // With no session cwd, an explicit start and completion can repeat the same
      // workspace-relative directory.
      const repeatsRelativeStart =
        !this.cwdTainted &&
        currentDirs.length === 0 &&
        track.observedDirs.length === 1 &&
        track.firstExplicitDir !== undefined &&
        !isAbsolute(rawDir) &&
        normalizeDirForCompare(rawDir) === normalizeDirForCompare(track.firstExplicitDir);
      const base = repeatsRelativeStart ? undefined : this.context.repoPath ?? retainedDir;
      if (!repeatsRelativeStart && !isAbsolute(rawDir) &&
        (this.cwdTainted || !base || !isAbsolute(base))) {
        track.overflowed = true;
      }
      const dir = resolveCallDir(rawDir, base) ?? rawDir;
      if (firstEndDir !== undefined && normalizeDirForCompare(firstEndDir) !== normalizeDirForCompare(dir)) {
        track.overflowed = true;
      }
      firstEndDir ??= dir;
      if (track.firstExplicitDir !== undefined &&
        normalizeDirForCompare(track.firstExplicitDir) !== normalizeDirForCompare(dir)) {
        track.overflowed = true;
      }
      endDirs.add(dir);
      if (!isAbsolute(rawDir)) {
        for (const alt of currentDirs) {
          if (alt === base) continue;
          if (!isAbsolute(alt)) track.overflowed = true;
          const resolved = resolveCallDir(rawDir, alt);
          if (resolved) endDirs.add(resolved);
        }
      }
    }
    for (const dir of endDirs) recordObserved(track, track.observedDirs, dir);
    track.firstExplicitDir ??= firstEndDir;
    const repoPath = track.firstExplicitDir ?? track.primaryDir;
    const fileBase = firstEndDir ?? retainedDir ?? this.context.repoPath;
    // Earlier directories and files remain in the track as independent evidence. The
    // completion's relative files use its declared working directory when it specifies one.
    const fileBases = endDirs.size > 0
      ? endDirs
      : new Set([fileBase, ...track.observedDirs, ...currentDirs]);
    const firstEndFile = provenance.files[0];
    const primaryCompletionFile = resolveCallDir(firstEndFile, fileBase);
    track.primaryCompletionFile ??= primaryCompletionFile;
    if (eligibleForMirror && track.eligibleFilePath === undefined && primaryCompletionFile !== undefined) {
      if (isAbsolute(primaryCompletionFile)) {
        track.eligibleFilePath = primaryCompletionFile;
      } else {
        track.eligibleFilePath = firstEndFile;
        track.eligibleFileBase = fileBase ?? null;
      }
    }

    const recordCompletionFile = (path: string): void => {
      const files = isAbsolute(path) ? track.observedFiles : (track.completionRelativeFiles ??= []);
      recordObserved(track, files, path);
    };
    for (const rawPath of [...provenance.files, ...provenance.touchedFiles]) {
      if (isAbsolute(rawPath)) {
        recordCompletionFile(rawPath);
      } else {
        for (const base of fileBases) {
          recordCompletionFile(resolveCallDir(rawPath, base) ?? rawPath);
        }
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
    // The completion is attributed to the first explicit directory any start named (else the first
    // start's own directory). Retain alternate directories and file targets for all security checks.
    const dirs = new Set<string>(track.observedDirs);
    if (track.primaryDir !== undefined) dirs.add(track.primaryDir);
    if (repoPath !== undefined) context.repoPath = repoPath;
    const startFilePath = call.filePath ?? track.primaryFile;
    const rawFilePath = startFilePath ?? track.primaryCompletionFile;
    const rawCommand = call.command ?? track.command?.raw;
    const eligibleCommand =
      command !== undefined && eligibleForMirror
        ? (track.eligibleCommand ?? command.raw)
        : track.commandFromEligible
          ? track.eligibleCommand
          : undefined;
    const hidePreCutoffCommand =
      Boolean(call.preShare) ||
      (eligibleForMirror &&
        !track.historical &&
        eligibleCommand === undefined &&
        (rawCommand !== undefined || track.observedCommands.length > 0));
    const hidePreCutoffName =
      !call.preShare && eligibleForMirror && !track.historical && !track.nameFromEligible;
    const emittedName = call.preShare
      ? "prior_tool_call"
      : eligibleForMirror && !track.historical
        ? (track.eligibleName ?? "tool")
        : call.name;
    const emittedFilePath = call.preShare
      ? undefined
      : eligibleForMirror && !track.historical
        ? track.eligibleFilePath
        : rawFilePath;
    if (emittedFilePath !== undefined && !isAbsolute(emittedFilePath)) {
      const emittedBase = eligibleForMirror && !track.historical
        ? track.eligibleFileBase
        : startFilePath === undefined ? null : undefined;
      if (emittedBase !== undefined) context.fileTargetBase = emittedBase;
    }
    const emittedCommand = call.preShare || commandConflict
      ? undefined
      : eligibleForMirror && !track.historical
        ? eligibleCommand
        : rawCommand;
    const emittedSummary = call.preShare
      ? "Prior tool call (completed)"
      : hidePreCutoffCommand ||
          hidePreCutoffName ||
          emittedName !== call.name ||
          emittedCommand !== call.command ||
          emittedFilePath !== call.filePath
        ? `${formatToolCallSummary(emittedName, emittedCommand, emittedFilePath)} (completed)`
        : `${call.summary} (completed)`;
    // Matching legacy evidence can be skipped only when its base is also the same.
    const redundantExtraPath = emittedFilePath !== undefined && (
      isAbsolute(emittedFilePath) || (repoPath === undefined && context.fileTargetBase == null)
    ) ? emittedFilePath : undefined;
    const extraPathSet = new Set<string>();
    for (const existing of context.extraPaths ?? []) {
      if (existing !== repoPath && existing !== redundantExtraPath) {
        extraPathSet.add(existing);
      }
    }
    for (const observed of dirs) {
      if (observed !== repoPath) extraPathSet.add(observed);
    }
    for (const observed of track.observedFiles) {
      if (observed !== redundantExtraPath) extraPathSet.add(observed);
    }
    if (startFilePath !== undefined && startFilePath !== emittedFilePath) {
      extraPathSet.add(startFilePath);
    }
    if (track.completionRelativeFiles?.length) {
      const displayedTarget = context.fileTargetBase === undefined
        ? undefined
        : resolveCallDir(emittedFilePath, context.fileTargetBase ?? undefined);
      const additionalTargets = track.completionRelativeFiles.filter((path) => path !== displayedTarget);
      if (additionalTargets.length) context.workspacePathTargets = additionalTargets;
    }
    const extraPaths = [...extraPathSet];
    if (extraPaths.length > 0) context.extraPaths = extraPaths;
    else delete context.extraPaths;
    const extraCommandSet = new Set<string>();
    for (const existing of context.extraCommands ?? []) {
      if (existing !== emittedCommand) {
        extraCommandSet.add(existing);
      }
    }
    for (const observedCmd of track.observedCommands) {
      if (observedCmd !== emittedCommand) {
        extraCommandSet.add(observedCmd);
      }
    }
    if (rawCommand !== undefined && rawCommand !== emittedCommand) {
      extraCommandSet.add(rawCommand);
    }
    const extraCommands = [...extraCommandSet];
    if (extraCommands.length > 0) context.extraCommands = extraCommands;
    else delete context.extraCommands;
    if (track.overflowed) context.observedPathsOverflowed = true;
    const emittedEvent: RawAgentEvent = {
      id: `${id}:out`,
      ts,
      kind: "tool_call",
      toolName: emittedName,
      summary: emittedSummary,
      filePath: emittedFilePath,
      command: emittedCommand,
      rawStdout: track.overflowed ? undefined : output || undefined,
      context,
    };
    if (hidePreCutoffCommand && extraCommands.length > 0) {
      const withoutExtraCommands: RawAgentEvent = {
        ...emittedEvent,
        context: { ...context, extraCommands: undefined },
      };
      if (
        !SHARED_BLOCKLIST.checkEvent(withoutExtraCommands).blocked &&
        SHARED_BLOCKLIST.checkEvent(emittedEvent).blocked
      ) {
        return [];
      }
    }
    return [emittedEvent];
  }

  private finishSubagentCall(
    id: string,
    ts: number,
    callId: string,
    sub: PendingSubagent,
    output: string,
    deferCompletion: boolean,
    payload?: Record<string, unknown>,
  ): RawAgentEvent[] {
    const context = cloneContext(sub.context);
    const endProv = extractCompletionProvenance(payload);
    let overflowed = sub.overflowed || Boolean(context.observedPathsOverflowed) || endProv.invalid;

    const observedDirs: string[] = [];
    const observedFiles: string[] = [];
    const relativeFiles = [...(context.workspacePathTargets ?? [])];
    const recordPath = (list: string[], path: string): void => {
      if (list.includes(path)) return;
      if (observedDirs.length + observedFiles.length + relativeFiles.length >= MAX_OBSERVED_PATHS_PER_CALL) {
        overflowed = true;
        return;
      }
      list.push(path);
    };

    const retainedStartDirs: string[] = [];
    for (const startDir of sub.observedDirs) {
      if (!retainedStartDirs.includes(startDir)) retainedStartDirs.push(startDir);
      recordPath(observedDirs, startDir);
    }
    const retainedStartDir = sub.context.repoPath ?? retainedStartDirs[0];
    this.lastCompletionBase = retainedStartDir;
    if (retainedStartDir !== undefined) {
      if (!retainedStartDirs.includes(retainedStartDir)) retainedStartDirs.push(retainedStartDir);
      recordPath(observedDirs, retainedStartDir);
    }

    const currentSessionDirs = this.activeSessionDirs;
    let firstExplicitDir = sub.explicitDir ? retainedStartDir : undefined;
    let firstEndDir: string | undefined;
    for (const rawDir of endProv.dirs) {
      const dirBase = firstExplicitDir ?? retainedStartDir ?? this.context.repoPath;
      if (!isAbsolute(rawDir) && (!dirBase || !isAbsolute(dirBase))) {
        overflowed = true;
      }
      const resolvedDir = resolveCallDir(rawDir, dirBase) ?? rawDir;
      if (firstEndDir === undefined) {
        firstEndDir = resolvedDir;
      }
      recordPath(observedDirs, resolvedDir);
      if (!isAbsolute(rawDir)) {
        for (const altDirBase of [...retainedStartDirs, ...currentSessionDirs]) {
          if (altDirBase === dirBase) continue;
          if (!isAbsolute(altDirBase)) {
            overflowed = true;
          }
          const altResolvedDir = resolveCallDir(rawDir, altDirBase);
          if (altResolvedDir) {
            recordPath(observedDirs, altResolvedDir);
          }
        }
      }
      if (firstExplicitDir === undefined) {
        firstExplicitDir = resolvedDir;
      } else if (firstExplicitDir !== resolvedDir) {
        overflowed = true;
      }
    }

    let primaryCommand: ParsedCommand | undefined;
    const observedCommands: string[] = [];
    for (const priorCommand of sub.context.extraCommands ?? []) {
      if (!observedCommands.includes(priorCommand)) {
        if (observedCommands.length >= MAX_OBSERVED_COMMANDS_PER_CALL) {
          overflowed = true;
        } else {
          observedCommands.push(priorCommand);
        }
      }
    }
    for (const structuredCommand of endProv.commands) {
      if (!observedCommands.includes(structuredCommand.raw)) {
        if (observedCommands.length >= MAX_OBSERVED_COMMANDS_PER_CALL) {
          overflowed = true;
        } else {
          observedCommands.push(structuredCommand.raw);
        }
      }
      if (primaryCommand === undefined) {
        primaryCommand = structuredCommand;
      } else if (!areCommandsEquivalent(primaryCommand, structuredCommand)) {
        overflowed = true;
      }
    }

    const endFileBase = firstEndDir ?? firstExplicitDir ?? retainedStartDir ?? this.context.repoPath;
    const altEndFileBases: string[] = [];
    const addAltFileBase = (candidate: string | undefined): void => {
      if (candidate !== undefined && candidate !== endFileBase && !altEndFileBases.includes(candidate)) {
        altEndFileBases.push(candidate);
      }
    };
    for (const observedDir of observedDirs) {
      addAltFileBase(observedDir);
    }
    for (const sessionDir of currentSessionDirs) {
      addAltFileBase(sessionDir);
    }

    const touchedFiles: string[] = [];
    const recordFile = (path: string): void => recordPath(isAbsolute(path) ? observedFiles : relativeFiles, path);
    const recordCompletionPath = (rawPath: string): void => {
      const absPath = resolveCallDir(rawPath, endFileBase) ?? rawPath;
      recordFile(absPath);
      if (!touchedFiles.includes(absPath) && touchedFiles.length < MAX_OBSERVED_PATHS_PER_CALL) {
        touchedFiles.push(absPath);
      }
      if (!isAbsolute(rawPath)) {
        for (const altBase of altEndFileBases) {
          const altAbs = resolveCallDir(rawPath, altBase);
          if (altAbs) recordFile(altAbs);
        }
      }
    };
    for (const rawFile of endProv.files) {
      recordCompletionPath(rawFile);
    }
    for (const rawTouched of endProv.touchedFiles) {
      recordCompletionPath(rawTouched);
    }

    const repoPath = firstExplicitDir ?? retainedStartDir;
    if (repoPath !== undefined) context.repoPath = repoPath;

    appendExtraPaths(context, [...observedDirs, ...observedFiles]);
    if (relativeFiles.length) context.workspacePathTargets = relativeFiles;
    overflowed ||= Boolean(context.observedPathsOverflowed);
    if (observedCommands.length > 0) context.extraCommands = observedCommands;
    if (overflowed) context.observedPathsOverflowed = true;
    if (deferCompletion) {
      // A later eligible copy can omit the metadata supplied by this completion.
      sub.context = cloneContext(context);
      sub.explicitDir = firstExplicitDir !== undefined;
      sub.observedDirs = observedDirs;
      sub.overflowed = overflowed;
    }
    if (touchedFiles.some((path) => !isAbsolute(path))) {
      context.fileTargetBase = null;
      const additionalTargets = relativeFiles.filter((path) => !touchedFiles.includes(path));
      if (additionalTargets.length) context.workspacePathTargets = additionalTargets;
      else delete context.workspacePathTargets;
    }
    if (touchedFiles.length > 0 && repoPath !== undefined && isAbsolute(repoPath)) {
      context.extraPaths = [...(context.extraPaths ?? []), repoPath];
    }

    return [
      {
        id: `${id}:subdone`,
        ts,
        kind: "subagent_event",
        parentEventId: sub.parentEventId,
        childId: callId,
        title: sub.eligibleTitle ?? "Prior subagent",
        status: "done",
        ...(touchedFiles.length > 0 ? { touchedFiles } : {}),
        summary: overflowed ? undefined : output.length > 240 ? `${output.slice(0, 237)}...` : output || "Completed",
        rawTranscript: overflowed ? undefined : output || undefined,
        context,
      },
    ];
  }

  parseLine(
    rawLine: string,
    fallbackOrOptions?: number | CodexParseLineOptions,
    options: CodexParseLineOptions = {},
  ): RawAgentEvent[] {
    this.lastTouchedCallId = undefined;
    this.lastTouchedCallHistorical = false;
    this.lastCompletionBase = undefined;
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
    const timestampOptions =
      typeof fallbackOrOptions === "number"
        ? fallbackOrOptions
        : { timestampPolicy: this.defaultTimestampPolicy, ...fallbackOrOptions };
    options = typeof fallbackOrOptions === "object" ? { ...options, ...fallbackOrOptions } : options;
    const { fallbackTs, policy } = resolveParseLineTimestampConfig(timestampOptions);
    const hasTimestamp = Object.prototype.hasOwnProperty.call(record, "timestamp");
    const { ts, timestampOmitted } = parseTs(
      record.timestamp,
      hasTimestamp,
      fallbackTs,
      options.preserveOmittedTimestamp === true || policy === "history",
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
          ev.tsOmitted = true;
        }
      }
      return this.requireKnownCwd
        ? list.filter((ev) => isValidCodexCwd(ev.context?.repoPath))
        : list;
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
      const recordObj = record as Record<string, unknown>;
      const payloadMalformed = record.payload !== undefined && payload !== record.payload;
      const cwdMalformed = payloadMalformed || [payload, recordObj].some((entry) =>
        CODEX_SESSION_DIR_KEYS.some((key) => entry[key] !== undefined && !isValidCodexCwd(entry[key])),
      );
      const sessionDirs: string[] = [];
      const seenDirs = new Set<string>();
      for (const dir of [
        ...collectObjectStrings(payload, CODEX_SESSION_DIR_KEYS),
        ...collectObjectStrings(recordObj, CODEX_SESSION_DIR_KEYS),
      ]) {
        if (isValidCodexCwd(dir) && !seenDirs.has(dir)) {
          seenDirs.add(dir);
          sessionDirs.push(dir);
        }
      }
      const effectiveDir = sessionDirs[0];
      const git =
        payload.git && typeof payload.git === "object"
          ? (payload.git as Record<string, unknown>)
          : undefined;
      const branch = typeof git?.branch === "string" ? git.branch : undefined;
      const nextContext: EventContext = {
        ...this.context,
        branch: branch ?? this.context.branch,
      };
      if (cwdMalformed) {
        // Explicitly supplied malformed cwd (null, non-string, blank/whitespace, or control
        // chars): taint tracked cwd with "" so subsequent events fail closed until a valid cwd
        // update arrives.
        this.cwdTainted = true;
        nextContext.repoPath = "";
        delete nextContext.extraPaths;
        delete nextContext.observedPathsOverflowed;
        if (sessionDirs.length > 0) {
          appendExtraPaths(nextContext, sessionDirs);
        }
      } else if (effectiveDir !== undefined) {
        this.cwdTainted = false;
        nextContext.repoPath = effectiveDir;
        delete nextContext.extraPaths;
        delete nextContext.observedPathsOverflowed;
        if (sessionDirs.length > 1) {
          appendExtraPaths(nextContext, sessionDirs.slice(1));
        }
      } else if (this.context.extraPaths) {
        nextContext.extraPaths = [...this.context.extraPaths];
      }
      this.context = nextContext;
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
            context: cloneContext(this.context),
          },
        ]);
      }
      if (msgType === "exec_command_begin") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const command = parseCommand(payload.command);
        const rawFiles = collectObjectStrings(payload, CODEX_FILE_PATH_KEYS);
        return finish(
          this.startToolCall(
            id,
            ts,
            callId,
            "exec_command",
            command,
            rawFiles,
            this.callContext(
              payload.workdir,
              payload.cwd,
              payload.working_directory,
              payload.working_dir,
              payload.dir,
              payload.directory,
            ),
            false,
            eligibleForMirror,
            timestampOmitted,
          ),
        );
      }
      if (msgType === "exec_command_end" && typeof payload.call_id === "string") {
        const output = pickString(payload.aggregated_output, payload.formatted_output, payload.stdout) ?? "";
        return finish(this.finishToolCall(id, ts, payload.call_id, output, payload, suppressedByCutoff, eligibleForMirror));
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
        const rawFiles = [
          ...collectObjectStrings(action, CODEX_FILE_PATH_KEYS),
          ...collectObjectStrings(payload, CODEX_FILE_PATH_KEYS),
        ];
        return finish(
          this.startToolCall(
            id,
            ts,
            callId,
            "local_shell",
            parseCommand(action.command),
            rawFiles,
            this.callContext(
              action.working_directory,
              action.workdir,
              action.cwd,
              action.working_dir,
              action.dir,
              action.directory,
              payload.working_directory,
              payload.workdir,
              payload.cwd,
              payload.working_dir,
              payload.dir,
              payload.directory,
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
          args?.dir,
          args?.directory,
          payload.workdir,
          payload.cwd,
          payload.working_directory,
          payload.working_dir,
          payload.dir,
          payload.directory,
        );
        const context = call.context;
        const rawFiles = [
          ...collectObjectStrings(args, CODEX_FILE_PATH_KEYS),
          ...collectObjectStrings(payload, CODEX_FILE_PATH_KEYS),
        ];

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
          const subContext = cloneContext(context);
          if (rawFiles.length > 0) {
            const { files: resolvedSubFiles, overflowed: subFilesOverflowed } = resolveCallFilePaths(
              rawFiles,
              call.observedDirs,
            );
            appendExtraPaths(subContext, resolvedSubFiles);
            if (subFilesOverflowed) subContext.observedPathsOverflowed = true;
          }
          const overflowed = this.provenanceTruncated || call.overflowed || Boolean(subContext.observedPathsOverflowed);
          if (overflowed) subContext.observedPathsOverflowed = true;
          const storedSub = this.setPendingSubagent(callId, {
            eligibleTitle: eligibleForMirror ? title : undefined,
            parentEventId: id,
            context: subContext,
            explicitDir: call.explicitDir,
            observedDirs: [...call.observedDirs],
            overflowed,
          });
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
              context: cloneContext(storedSub.context),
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
          const parsed = parseApplyPatch(patchText, call.observedDirs);
          const eventContext = cloneContext(context);
          const extraPatchCandidates = [...parsed.extraPaths];
          if (rawFiles.length > 0) {
            const { files: resolvedPatchArgFiles, overflowed: argFilesOverflowed } =
              resolveCallFilePaths(rawFiles, call.observedDirs);
            extraPatchCandidates.push(...resolvedPatchArgFiles);
            if (argFilesOverflowed) eventContext.observedPathsOverflowed = true;
          }
          if (extraPatchCandidates.length > 0) {
            const hasActiveCwd =
              (eventContext.repoPath !== undefined && eventContext.repoPath.trim() !== "") ||
              call.observedDirs.some((dir) => dir.trim() !== "");
            appendExtraPaths(
              eventContext,
              extraPatchCandidates,
              isAbsolute(parsed.filePath) || !hasActiveCwd ? [parsed.filePath] : [],
            );
          }
          if (parsed.overflowed) eventContext.observedPathsOverflowed = true;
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
        const hasInternalConflict =
          cmdArg !== undefined && commandArg !== undefined && !areCommandsEquivalent(cmdArg, commandArg);
        const command = cmdArg ?? commandArg;
        return finish(
          this.startToolCall(
            id,
            ts,
            callId,
            name,
            command,
            rawFiles,
            call,
            hasInternalConflict,
            eligibleForMirror,
            timestampOmitted,
            cmdArg && commandArg ? commandArg : undefined,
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
          const deferCompletion = !eligibleForMirror && !suppressedByCutoff;
          if (!deferCompletion) {
            this.pendingSubagents.delete(callId);
            if (!this.startedSubagentIds.has(callId)) {
              this.recordEvictedCallId(callId);
            }
          }
          this.lastTouchedCallId = callId;
          return finish(this.finishSubagentCall(id, ts, callId, sub, output, deferCompletion, payload));
        }

        return finish(
          this.finishToolCall(id, ts, callId, output, payload, suppressedByCutoff, eligibleForMirror),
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
  observedByteLength: number;
  prefixSha256?: string;
  observedFingerprint?: ObservedByteFingerprint;
  checkpointInvalidated?: boolean;
  dev: bigint;
  ino: bigint;
  parser: CodexSessionParser;
  pendingEvents?: RawAgentEvent[];
  requestedStartOffset?: number;
}

export class CodexCliAdapter implements PublisherAdapter {
  readonly kind = "codex" as const;
  private readonly sessionsDir?: string;
  private readonly pollIntervalMs: number;
  private readonly sinceTs?: number;
  private readonly historyReadChunk?: StreamJsonlOptions["readChunk"];
  private readonly historyLstatFn?: (path: string) => FileStatLike;
  private readonly historyFstatFn?: (fd: number) => FileStatLike;
  private readonly maxHistoryBytes: number;
  private readonly maxHistoryLines: number;
  private readonly maxHistoryEvents: number;
  private readonly beforeTailerStart?: () => void;
  private readonly fsOps?: PinnedFsOps;
  private readonly historyPins = new WeakMap<
    SessionDescriptor,
    {
      path: string;
      dev: bigint;
      ino: bigint;
      observedByteLength: number;
      observedFingerprint?: ObservedByteFingerprint;
    }
  >();
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, CodexHistoryHandoff>();

  constructor(options: CodexAdapterOptions = {}) {
    this.sessionsDir = options.sessionsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.sinceTs = options.sinceTs;
    this.defaultTimestampPolicy = options.timestampPolicy ?? "live";
    this.requireKnownCwd = options.requireKnownCwd === true;
    this.historyReadChunk = options.historyReadChunk;
    this.historyLstatFn = options.historyLstatSync;
    this.historyFstatFn = options.historyFstatSync;
    this.maxHistoryBytes = options.maxHistoryBytes ?? DEFAULT_MAX_HISTORY_BYTES;
    this.maxHistoryLines = options.maxHistoryLines ?? DEFAULT_MAX_HISTORY_LINES;
    this.maxHistoryEvents = options.maxHistoryEvents ?? DEFAULT_MAX_HISTORY_EVENTS;
    this.beforeTailerStart = options.beforeTailerStart;
    this.fsOps = options.fsOps;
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
      let st;
      try {
        st = (this.fsOps?.lstatSync ?? lstatSync)(filePath, { bigint: true });
        if (!st.isFile()) {
          continue;
        }
      } catch {
        continue;
      }
      descriptors.push({
        kind: "codex",
        sessionId: basename(filePath, ".jsonl"),
        title: `Codex CLI (${basename(filePath, ".jsonl")})`,
        updatedAt: statMtimeMsNumber(st),
        sourceLocation: filePath,
        pinnedDev: toFsIdentityValue(statDevBigInt(st)),
        pinnedIno: toFsIdentityValue(statInoBigInt(st)),
      });
    }
    return descriptors.sort((a, b) => (b.updatedAt ?? 0) - (a.updatedAt ?? 0));
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    const canonicalWorkspaceRoot =
      session.workspaceRoot !== undefined
        ? (() => {
            try {
              return canonicalizeWorkspaceRoot(session.workspaceRoot);
            } catch {
              throw new SourceLostError("Selected workspace directory is no longer accessible");
            }
          })()
        : undefined;
    const parser = new CodexSessionParser({ sinceTs: this.sinceTs });
    const events: RawAgentEvent[] = [];

    const consumeLine = (trimmed: string) => {
      const recordEvents = parser.parseLine(trimmed, { timestampPolicy: "history" });
      if (canonicalWorkspaceRoot !== undefined) {
        const ctxCheck = verifyContextWorkspaceContainment(
          parser.currentContext,
          canonicalWorkspaceRoot,
        );
        if (!ctxCheck.allowed) {
          throw new WorkspaceDriftError(ctxCheck.offendingPath);
        }
        const rawEvidence = parser.extractLastLinePathEvidence(trimmed);
        if (rawEvidence.overflowed) {
          throw new WorkspaceDriftError(OVERFLOW_OFFENDING_PATH);
        }
        if (rawEvidence.paths.length > 0) {
          const rawCheck = verifyPathsWorkspaceContainment(
            rawEvidence.paths,
            canonicalWorkspaceRoot,
          );
          if (!rawCheck.allowed) {
            throw new WorkspaceDriftError(rawCheck.offendingPath);
          }
        }
        if (recordEvents.length > 0) {
          const check = checkRecordBatchContainment(recordEvents, canonicalWorkspaceRoot);
          if (!check.allowed) {
            throw new WorkspaceDriftError(check.offendingPath);
          }
        }
      }
      if (recordEvents.length === 0) return;
      if (events.length + recordEvents.length > this.maxHistoryEvents) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum event count of ${this.maxHistoryEvents}; share with --from-now instead`,
        );
      }
      for (const ev of recordEvents) {
        events.push(ev);
      }
    };

    if (this.fsOps) {
      const { raw: fullBuffer, stat: st } = readPinnedFile(session.sourceLocation, {
        pinnedDev: session.pinnedDev,
        pinnedIno: session.pinnedIno,
        fsOps: this.fsOps,
      });
      if (fullBuffer.length > this.maxHistoryBytes) {
        if (
          canonicalWorkspaceRoot !== undefined &&
          this.maxHistoryBytes >= DEFAULT_MAX_PREFIX_VERIFY_BYTES
        ) {
          throw new HistoryLimitError(
            `Codex transcript exceeds maximum verifiable size (${DEFAULT_MAX_PREFIX_VERIFY_BYTES} bytes); start a new Codex session to share`,
          );
        }
        throw new HistoryLimitError(
          `Transcript history exceeds maximum size of ${this.maxHistoryBytes} bytes; share with --from-now instead`,
        );
      }
      let linesSeen = 0;
      let cursor = 0;
      let nlIdx = fullBuffer.indexOf(0x0a, cursor);
      while (nlIdx !== -1) {
        linesSeen += 1;
        if (linesSeen > this.maxHistoryLines) {
          throw new HistoryLimitError(
            `Transcript history exceeds maximum line count of ${this.maxHistoryLines}; share with --from-now instead`,
          );
        }
        let lineEnd = nlIdx;
        if (lineEnd > cursor && fullBuffer[lineEnd - 1] === 0x0d) {
          lineEnd -= 1;
        }
        const trimmed = fullBuffer.subarray(cursor, lineEnd).toString("utf8").trim();
        if (trimmed) {
          consumeLine(trimmed);
        }
        cursor = nlIdx + 1;
        nlIdx = fullBuffer.indexOf(0x0a, cursor);
      }

      let handoffOffset = fullBuffer.length;
      if (cursor < fullBuffer.length) {
        linesSeen += 1;
        if (linesSeen > this.maxHistoryLines) {
          throw new HistoryLimitError(
            `Transcript history exceeds maximum line count of ${this.maxHistoryLines}; share with --from-now instead`,
          );
        }
        const trimmed = fullBuffer.subarray(cursor).toString("utf8").trim();
        if (trimmed) {
          let isValidJson = false;
          try {
            JSON.parse(trimmed);
            isValidJson = true;
          } catch {
            isValidJson = false;
          }
          if (isValidJson) {
            consumeLine(trimmed);
          } else {
            handoffOffset = cursor;
          }
        }
      }

      const observedByteLength = Math.max(statSizeNumber(st), fullBuffer.length);
      const observedFingerprint = computeHistoryObservedFingerprint(fullBuffer, handoffOffset);
      const prefixSha256 =
        handoffOffset > 0 ? computeByteFingerprint(fullBuffer, 0, handoffOffset)?.sha256 : undefined;
      const statDev = statDevBigInt(st);
      const statIno = statInoBigInt(st);
      this.historyPins.set(session, {
        path: session.sourceLocation,
        dev: statDev,
        ino: statIno,
        observedByteLength,
        observedFingerprint,
      });
      this.historyHandoffs.set(session, {
        sourceLocation: session.sourceLocation,
        offset: handoffOffset,
        observedByteLength,
        prefixSha256,
        observedFingerprint,
        dev: statDev,
        ino: statIno,
        parser,
      });
      return events;
    }

    let streamed: ReturnType<typeof streamPinnedJsonlPrefixForHandoff>;
    try {
      streamed = streamPinnedJsonlPrefixForHandoff(
        session.sourceLocation,
        {
          pinnedDev: session.pinnedDev,
          pinnedIno: session.pinnedIno,
          maxFileBytes: this.maxHistoryBytes,
          maxLines: this.maxHistoryLines,
          readChunk: this.historyReadChunk,
          lstatSync: this.historyLstatFn,
          fstatSync: this.historyFstatFn,
        },
        consumeLine,
      );
    } catch (err) {
      if (
        err instanceof HistoryLimitError &&
        canonicalWorkspaceRoot !== undefined &&
        this.maxHistoryBytes >= DEFAULT_MAX_PREFIX_VERIFY_BYTES &&
        err.message.includes("exceeds maximum size")
      ) {
        throw new HistoryLimitError(
          `Codex transcript exceeds maximum verifiable size (${DEFAULT_MAX_PREFIX_VERIFY_BYTES} bytes); start a new Codex session to share`,
        );
      }
      throw err;
    }
    const { handoffOffset, prefixSha256, fullFileSha256, fileSize, minObservedSize, dev, ino } = streamed;
    const observedByteLength = Math.max(fileSize, minObservedSize);
    const observedFingerprint =
      fileSize > 0
        ? { offset: 0, length: fileSize, sha256: fullFileSha256 }
        : undefined;
    this.historyPins.set(session, {
      path: session.sourceLocation,
      dev,
      ino,
      observedByteLength,
      observedFingerprint,
    });
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      observedByteLength,
      prefixSha256,
      observedFingerprint,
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
    const canonicalWorkspaceRoot =
      session.workspaceRoot !== undefined
        ? (() => {
            try {
              return canonicalizeWorkspaceRoot(session.workspaceRoot);
            } catch {
              throw new SourceLostError("Selected workspace directory is no longer accessible");
            }
          })()
        : undefined;

    const requestedPinnedDev = normalizeFsPin(session.pinnedDev, "Source file device pin");
    const requestedPinnedIno = normalizeFsPin(session.pinnedIno, "Source file inode pin");
    const pendingHandoff = this.historyHandoffs.get(session);
    const historyPin = this.historyPins.get(session);
    const matchingHistoryPin =
      historyPin?.path === session.sourceLocation ? historyPin : undefined;
    const matchingPinHandoff =
      pendingHandoff !== undefined &&
      pendingHandoff.sourceLocation === session.sourceLocation
        ? pendingHandoff
        : undefined;
    const pinnedDev = requestedPinnedDev ?? matchingHistoryPin?.dev;
    const pinnedIno = requestedPinnedIno ?? matchingHistoryPin?.ino;
    const strictPin = pinnedDev !== undefined || pinnedIno !== undefined;

    const samePathAndOffsetHandoff =
      matchingPinHandoff !== undefined &&
      matchingPinHandoff.requestedStartOffset === session.startOffset
        ? matchingPinHandoff
        : undefined;

    let currentDev = pinnedDev;
    let currentIno = pinnedIno;
    if (
      samePathAndOffsetHandoff !== undefined &&
      (currentDev === undefined || currentIno === undefined)
    ) {
      try {
        const st = (this.fsOps?.lstatSync ?? lstatSync)(session.sourceLocation, { bigint: true });
        if (!st.isSymbolicLink() && st.isFile()) {
          if (currentDev === undefined) currentDev = statDevBigInt(st);
          if (currentIno === undefined) currentIno = statInoBigInt(st);
        }
      } catch {
        // Leave undefined so the retry checkpoint will not match.
      }
    }

    const handoffMatches =
      samePathAndOffsetHandoff !== undefined &&
      currentDev !== undefined &&
      currentIno !== undefined &&
      currentDev === samePathAndOffsetHandoff.dev &&
      currentIno === samePathAndOffsetHandoff.ino;
    const handoff = handoffMatches ? samePathAndOffsetHandoff : undefined;
    if (samePathAndOffsetHandoff !== undefined && !handoffMatches) {
      const devChanged = currentDev !== samePathAndOffsetHandoff.dev;
      const inoChanged = currentIno !== samePathAndOffsetHandoff.ino;
      const devRefreshed =
        !devChanged || (requestedPinnedDev !== undefined && requestedPinnedDev === currentDev);
      const inoRefreshed =
        !inoChanged || (requestedPinnedIno !== undefined && requestedPinnedIno === currentIno);
      const callerRepinnedAway =
        currentDev !== undefined &&
        currentIno !== undefined &&
        (devChanged || inoChanged) &&
        devRefreshed &&
        inoRefreshed;
      if (!callerRepinnedAway) {
        throw new SourceLostError("Codex transcript identity changed before checkpoint resumption");
      }
      this.historyHandoffs.delete(session);
    } else if (pendingHandoff !== undefined && !handoffMatches) {
      this.historyHandoffs.delete(session);
    }
    if (handoff?.checkpointInvalidated) {
      throw new SourceLostError(
        "Codex transcript content changed before retry checkpoint was captured",
      );
    }

    const historyPinMatchesEffectivePin =
      matchingHistoryPin !== undefined &&
      pinnedDev === matchingHistoryPin.dev &&
      pinnedIno === matchingHistoryPin.ino;
    let observedByteLength =
      handoff !== undefined
        ? Math.max(
            handoff.observedByteLength,
            historyPinMatchesEffectivePin ? matchingHistoryPin.observedByteLength : 0,
          )
        : historyPinMatchesEffectivePin
          ? matchingHistoryPin.observedByteLength
          : undefined;
    const observedFingerprint =
      handoff !== undefined
        ? (handoff.observedFingerprint ??
            (historyPinMatchesEffectivePin ? matchingHistoryPin.observedFingerprint : undefined))
        : historyPinMatchesEffectivePin
          ? matchingHistoryPin.observedFingerprint
          : undefined;

    const parser = handoff ? handoff.parser.clone() : new CodexSessionParser({ sinceTs: this.sinceTs });
    let primedDev: bigint | undefined;
    let primedIno: bigint | undefined;
    let primedOffset: number | undefined;
    let primedMinObservedSize: number | undefined;
    let primedPrefixSha256: string | undefined;
    let fromNowCutoffOffset: number | undefined;
    let deferredMissing = false;
    if (!handoff && canonicalWorkspaceRoot !== undefined && !this.fsOps) {
      const explicitMaxBytes =
        session.startOffset !== undefined
          ? (session.startOffset < 0 ? 0 : session.startOffset)
          : undefined;
      try {
        const { handoffOffset, prefixSha256, fileSize, minObservedSize, dev, ino } =
          await streamPinnedJsonlPrefixForHandoffAsync(
            session.sourceLocation,
            {
              pinnedDev,
              pinnedIno,
              maxBytes: explicitMaxBytes,
              maxFileBytes: DEFAULT_MAX_PREFIX_VERIFY_BYTES,
            },
            (trimmed) => {
              parser.parseLine(trimmed, {
                timestampPolicy: "history",
                suppressedByCutoff: true,
              });
            },
          );
        fromNowCutoffOffset = explicitMaxBytes ?? fileSize;
        parser.markPreShareCutoff();
        primedOffset = handoffOffset;
        primedMinObservedSize = minObservedSize;
        primedPrefixSha256 = prefixSha256;
        primedDev = dev;
        primedIno = ino;
        observedByteLength = Math.max(observedByteLength ?? 0, fileSize, minObservedSize);
      } catch (err) {
        if (err instanceof HistoryLimitError) {
          throw new HistoryLimitError(
            `Codex transcript exceeds maximum verifiable size (${DEFAULT_MAX_PREFIX_VERIFY_BYTES} bytes); start a new Codex session to share`,
          );
        }
        const isDeferredMissing =
          pinnedDev === undefined &&
          pinnedIno === undefined &&
          session.startOffset === undefined &&
          !(err instanceof SourceLostError) &&
          (err as NodeJS.ErrnoException | undefined)?.code === "ENOENT";
        if (!isDeferredMissing) {
          throw err;
        }
        deferredMissing = true;
      }
    }

    if (canonicalWorkspaceRoot !== undefined) {
      const initialCtxCheck = verifyContextWorkspaceContainment(
        parser.currentContext,
        canonicalWorkspaceRoot,
      );
      if (!initialCtxCheck.allowed) {
        throw new WorkspaceDriftError(initialCtxCheck.offendingPath);
      }
    }

    this.beforeTailerStart?.();

    const effectivePinnedDev = handoff !== undefined ? handoff.dev : (pinnedDev ?? primedDev);
    const effectivePinnedIno = handoff !== undefined ? handoff.ino : (pinnedIno ?? primedIno);
    const effectiveStrictPin =
      strictPin || effectivePinnedDev !== undefined || effectivePinnedIno !== undefined;
    const effectiveStartOffset =
      primedOffset ?? (handoff !== undefined ? handoff.offset : session.startOffset);
    const expectedPrefixSha256 =
      primedPrefixSha256 ??
      handoff?.prefixSha256 ??
      (observedFingerprint &&
      observedFingerprint.offset === 0 &&
      observedFingerprint.length === effectiveStartOffset
        ? observedFingerprint.sha256
        : undefined);

    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: deferredMissing ? "start" : "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: effectivePinnedDev,
      pinnedIno: effectivePinnedIno,
      startOffset: effectiveStartOffset,
      minObservedSize: primedMinObservedSize,
      expectedPrefixSha256,
      verifyPrefixContinuity: true,
      continuityMode: expectedPrefixSha256 !== undefined ? "full" : "anchor",
      ...(expectedPrefixSha256 === undefined ? { anchorVerifyBytes: 0 } : {}),
      observedByteLength,
      observedFingerprint,
      fsOps: this.fsOps,
    });
    if (
      handoff !== undefined &&
      (!tailer.isOpen ||
        tailer.openedDevBigInt !== handoff.dev ||
        tailer.openedInoBigInt !== handoff.ino)
    ) {
      tailer.stop();
      throw new SourceLostError("Codex transcript identity changed before checkpoint resumption");
    }
    let starting = true;
    let stopped = false;
    let startupError: Error | undefined;
    const initialEvents: RawAgentEvent[] = handoff?.pendingEvents ? [...handoff.pendingEvents] : [];
    const fail = (err: Error) => {
      if (stopped) return;
      if (starting && (effectiveStrictPin || err instanceof SourceLostError || err instanceof WorkspaceDriftError)) {
        stopped = true;
        tailer.stop();
        startupError ??= err;
        return;
      }
      if (err instanceof WorkspaceDriftError) {
        stopped = true;
        tailer.stop();
      }
      onError?.(err);
    };
    let stop: () => void;
    try {
      stop = tailer.start(
        (line, meta) => {
          if (stopped) return;
          const isBoundaryCrossing =
            fromNowCutoffOffset !== undefined && meta.startOffset < fromNowCutoffOffset;
          const recordEvents = parser.parseLine(
            line,
            Date.now(),
            isBoundaryCrossing ? { suppressedByCutoff: true } : undefined,
          );
          if (canonicalWorkspaceRoot !== undefined) {
            const ctxCheck = verifyContextWorkspaceContainment(
              parser.currentContext,
              canonicalWorkspaceRoot,
            );
            if (!ctxCheck.allowed) {
              fail(new WorkspaceDriftError(ctxCheck.offendingPath));
              return;
            }
            const rawEvidence = parser.extractLastLinePathEvidence(line);
            if (rawEvidence.overflowed) {
              fail(new WorkspaceDriftError(OVERFLOW_OFFENDING_PATH));
              return;
            }
            if (rawEvidence.paths.length > 0) {
              const rawCheck = verifyPathsWorkspaceContainment(
                rawEvidence.paths,
                canonicalWorkspaceRoot,
              );
              if (!rawCheck.allowed) {
                fail(new WorkspaceDriftError(rawCheck.offendingPath));
                return;
              }
            }
            if (recordEvents.length > 0) {
              const check = checkRecordBatchContainment(recordEvents, canonicalWorkspaceRoot);
              if (!check.allowed) {
                fail(new WorkspaceDriftError(check.offendingPath));
                return;
              }
            }
          }
          if (isBoundaryCrossing) {
            // Boundary-crossing record began before the from_now cutoff: preserve its workspace/drift
            // state, scrub any newly opened pre-share calls, and suppress outward emission.
            parser.markPreShareCutoff();
            return;
          }
          for (const ev of recordEvents) {
            if (stopped) break;
            if (starting) {
              initialEvents.push(ev);
            } else {
              onEvent(ev);
            }
          }
        },
        fail,
      );
    } catch (err) {
      stopped = true;
      tailer.stop();
      throw err;
    }
    if (
      startupError ||
      stopped ||
      (effectiveStrictPin && !tailer.isOpen) ||
      (handoff !== undefined &&
        (!tailer.isOpen ||
          tailer.openedDevBigInt !== handoff.dev ||
          tailer.openedInoBigInt !== handoff.ino))
    ) {
      stopped = true;
      stop();
      throw startupError ?? new SourceLostError("Codex transcript failed to open during startup");
    }

    const drainedOffset = Math.max(0, tailer.byteOffset - tailer.pendingByteLength);
    const checkpointObservedByteLength = Math.max(
      observedByteLength ?? 0,
      tailer.observedByteLength,
    );
    const needsHistoryPinUpdate = historyPinMatchesEffectivePin && matchingHistoryPin !== undefined;
    const checkpointDev = tailer.openedDevBigInt ?? effectivePinnedDev;
    const checkpointIno = tailer.openedInoBigInt ?? effectivePinnedIno;
    const saveRetryCheckpoint = (fromIndex: number) => {
      if (checkpointDev === undefined || checkpointIno === undefined) {
        return;
      }
      const captured = tailer.captureCheckpointFingerprint();
      const observedLengthAtCheckpoint = Math.max(
        checkpointObservedByteLength,
        tailer.observedByteLength,
      );
      this.historyHandoffs.set(session, {
        sourceLocation: session.sourceLocation,
        offset: drainedOffset,
        observedByteLength: observedLengthAtCheckpoint,
        observedFingerprint: captured.fingerprint ?? observedFingerprint,
        ...(captured.verified ? {} : { checkpointInvalidated: true }),
        dev: checkpointDev,
        ino: checkpointIno,
        parser,
        pendingEvents: initialEvents.slice(fromIndex),
        requestedStartOffset: session.startOffset,
      });
    };

    // Consume BEFORE delivering synchronous startup events so re-entrant watch() inside onEvent
    // cannot replay the handoff; saveRetryCheckpoint restores the exact remaining checkpoint on throw.
    if (pendingHandoff !== undefined && this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }

    for (let i = 0; i < initialEvents.length; i += 1) {
      if (stopped) {
        try {
          saveRetryCheckpoint(i);
        } finally {
          stop();
        }
        throw startupError ?? new SourceLostError("Codex transcript stopped during startup delivery");
      }
      const ev = initialEvents[i]!;
      if (canonicalWorkspaceRoot !== undefined) {
        const check = checkRecordBatchContainment([ev], canonicalWorkspaceRoot);
        if (!check.allowed) {
          stopped = true;
          stop();
          throw new WorkspaceDriftError(check.offendingPath);
        }
      }
      try {
        onEvent(ev);
      } catch (error) {
        stopped = true;
        try {
          saveRetryCheckpoint(i);
        } finally {
          stop();
        }
        throw error instanceof Error ? error : new Error(String(error));
      }
    }

    starting = false;
    if (needsHistoryPinUpdate) {
      this.historyPins.set(session, {
        ...matchingHistoryPin,
        observedByteLength: Math.max(checkpointObservedByteLength, tailer.observedByteLength),
        observedFingerprint: tailer.getTrailingFingerprint() ?? observedFingerprint,
      });
    }
    return () => {
      stopped = true;
      stop();
    };
  }
}
