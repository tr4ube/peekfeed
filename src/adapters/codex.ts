import { lstatSync, readdirSync, statSync } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import { isValidDateTimestamp, type EventContext, type RawAgentEvent } from "../core/model.ts";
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
  type ObservedByteFingerprint,
  type PinnedFsOps,
} from "./jsonl-tailer.ts";
import {
  isEligibleParsedTimestamp,
  parseRecordTimestamp,
  stampParsedTimestamp,
  type ParsedRecordTimestamp,
  type ParseLineOptions,
  type RecordTimestampPolicy,
} from "./timestamp.ts";

export interface CodexAdapterOptions {
  /**
   * Directory containing Codex CLI rollout JSONL logs (e.g. `<sessionsDir>/YYYY/MM/DD/rollout-*.jsonl`).
   * Kept explicit so tests and users control exactly what path is read.
   */
  sessionsDir?: string;
  pollIntervalMs?: number;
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
  const harnessRole = role.trim().toLowerCase() !== "assistant";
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

const CODEX_DIR_KEYS = ["workdir", "cwd", "working_directory", "dir", "directory"] as const;
const CODEX_SESSION_DIR_KEYS = [
  "cwd",
  "projectPath",
  "project_path",
  "workdir",
  "working_directory",
  "dir",
  "directory",
] as const;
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

type StructuredCommand =
  | { kind: "string"; raw: string; text: string }
  | { kind: "argv"; argv: string[]; text: string };

const VERIFIED_POSIX_SHELL_RE =
  /^(?:(?:\/usr(?:\/local)?|\/opt\/homebrew)?\/bin\/)?(?:ba|z|da|k|a)?sh$/;
const VERIFIED_WIN_CMD_RE =
  /^(?:[a-zA-Z]:[\\/]Windows[\\/]System32[\\/])?cmd(?:\.exe)?$/i;
const VERIFIED_WIN_POWERSHELL_RE =
  /^(?:(?:[a-zA-Z]:[\\/]Windows[\\/]System32[\\/]WindowsPowerShell[\\/]v1\.0[\\/]|[a-zA-Z]:[\\/]Program Files[\\/]PowerShell[\\/]\d+[\\/])|(?:(?:\/usr(?:\/local)?|\/opt\/homebrew)?\/bin\/))?(?:powershell|pwsh)(?:\.exe)?$/i;
const VERIFIED_POWERSHELL_PRE_FLAGS = new Set([
  "-noprofile",
  "-nologo",
  "-noninteractive",
]);

function parseExplicitStructuredCommand(
  value: unknown,
): { command?: StructuredCommand; invalid: boolean } {
  if (typeof value === "string") {
    return value.trim() !== ""
      ? { command: { kind: "string", raw: value, text: value }, invalid: false }
      : { invalid: true };
  }
  if (Array.isArray(value)) {
    if (value.length === 0 || !value.every((part) => typeof part === "string")) {
      return { invalid: true };
    }
    const argv = value as string[];
    const text = argv.join(" ");
    return text.trim() !== ""
      ? { command: { kind: "argv", argv: [...argv], text }, invalid: false }
      : { invalid: true };
  }
  return { invalid: true };
}

interface CompletionProvenance {
  dirs: string[];
  commands: StructuredCommand[];
  files: string[];
  touchedFiles: string[];
  invalid: boolean;
}

function extractCompletionProvenance(payload?: Record<string, unknown>): CompletionProvenance {
  const dirs: string[] = [];
  const commands: StructuredCommand[] = [];
  const files: string[] = [];
  const touchedFiles: string[] = [];
  let invalid = false;

  if (!payload) {
    return { dirs, commands, files, touchedFiles, invalid };
  }

  for (const key of CODEX_DIR_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(payload, key) || payload[key] === undefined) continue;
    const value = payload[key];
    if (typeof value === "string" && value.trim() !== "") {
      dirs.push(value);
    } else {
      invalid = true;
    }
  }

  for (const key of ["command", "cmd"] as const) {
    if (!Object.prototype.hasOwnProperty.call(payload, key) || payload[key] === undefined) continue;
    const parsed = parseExplicitStructuredCommand(payload[key]);
    if (parsed.invalid || !parsed.command) {
      invalid = true;
    } else {
      commands.push(parsed.command);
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

  for (const key of ["touchedFiles", "touched_files"] as const) {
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

function parseStructuredCommand(value: unknown): StructuredCommand | undefined {
  if (typeof value === "string") {
    return value.trim() !== "" ? { kind: "string", raw: value, text: value } : undefined;
  }
  if (Array.isArray(value) && value.length > 0) {
    if (value.every((part) => typeof part === "string")) {
      const argv = value as string[];
      const text = argv.join(" ");
      return text.trim() !== "" ? { kind: "argv", argv: [...argv], text } : undefined;
    }
    const text = value.map(String).join(" ");
    return text.trim() !== "" ? { kind: "string", raw: text, text } : undefined;
  }
  return undefined;
}

/**
 * Unwraps a verified shell wrapper argv (e.g. `["bash", "-lc", "<cmd>"]`, `["sh", "-c", "<cmd>"]`,
 * `["/bin/zsh", "-lc", "<cmd>"]`, `["cmd.exe", "/c", "<cmd>"]`, `["pwsh", "-NoProfile", "-Command", "<cmd>"]`)
 * into its exact inner command string. Returns undefined for unverified executables, extra flags,
 * or trailing positional arguments so non-trivial wrappers still fail closed.
 */
function unwrapVerifiedShellWrapper(argv: readonly string[]): string | undefined {
  if (argv.length < 3) return undefined;
  const bin = argv[0]!;
  if (VERIFIED_POSIX_SHELL_RE.test(bin)) {
    if (
      argv.length === 3 &&
      (argv[1] === "-c" || argv[1] === "-lc" || argv[1] === "-cl") &&
      argv[2]!.trim() !== ""
    ) {
      return argv[2]!;
    }
    if (argv.length === 4 && argv[1] === "-l" && argv[2] === "-c" && argv[3]!.trim() !== "") {
      return argv[3]!;
    }
    return undefined;
  }
  if (VERIFIED_WIN_CMD_RE.test(bin)) {
    if (argv.length === 3 && argv[1]!.toLowerCase() === "/c" && argv[2]!.trim() !== "") {
      return argv[2]!;
    }
    return undefined;
  }
  if (VERIFIED_WIN_POWERSHELL_RE.test(bin)) {
    let idx = 1;
    const seenFlags = new Set<string>();
    while (idx < argv.length - 2) {
      const flag = argv[idx]!.toLowerCase();
      if (!VERIFIED_POWERSHELL_PRE_FLAGS.has(flag) || seenFlags.has(flag)) {
        return undefined;
      }
      seenFlags.add(flag);
      idx += 1;
    }
    if (idx !== argv.length - 2) return undefined;
    const cmdFlag = argv[idx]!.toLowerCase();
    const inner = argv[idx + 1]!;
    if ((cmdFlag === "-command" || cmdFlag === "-c") && inner.trim() !== "") {
      return inner;
    }
    return undefined;
  }
  return undefined;
}

function commandsMatch(a: StructuredCommand, b: StructuredCommand): boolean {
  if (a.kind === "string" && b.kind === "string") {
    return a.raw === b.raw;
  }
  if (a.kind === "argv" && b.kind === "argv") {
    if (a.argv.length === b.argv.length && a.argv.every((part, i) => part === b.argv[i])) {
      return true;
    }
    const ua = unwrapVerifiedShellWrapper(a.argv);
    const ub = unwrapVerifiedShellWrapper(b.argv);
    return ua !== undefined && ub !== undefined && ua === ub;
  }
  if (a.kind === "string" && b.kind === "argv") {
    return unwrapVerifiedShellWrapper(b.argv) === a.raw;
  }
  if (a.kind === "argv" && b.kind === "string") {
    return unwrapVerifiedShellWrapper(a.argv) === b.raw;
  }
  return false;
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
  /** The first non-empty structured command any start named. */
  primaryCommand?: StructuredCommand;
  /** Distinct stringified command forms observed across matching starts (e.g. unwrapped + shell wrapper). */
  observedCommands: string[];
  /** Distinct non-empty commands were observed across starts for this call_id; fail closed. */
  commandConflict: boolean;
  /** The first EXPLICIT directory any start named; preferred for attributing the completion. */
  firstExplicitDir?: string;
  /** Distinct EFFECTIVE directories (implicit session cwd or explicit workdir) of all starts. */
  observedDirs: string[];
  /** Distinct file paths any start named, each resolved against its own start's directory. */
  observedFiles: string[];
  /** More than MAX_OBSERVED_PATHS_PER_CALL distinct paths were named, or provenance was truncated. */
  overflowed: boolean;
  /** Whether at least one eligible-timestamp start (dated or `tsOmitted`) has been emitted. */
  emittedEligibleStart: boolean;
  /** Whether at least one concrete dated start has been emitted. */
  emittedDatedStart: boolean;
  /** Subset of `observedDirs` already emitted on an eligible start (bounded by `observedDirs`). */
  emittedEligibleDirs: Set<string>;
  /** Subset of `observedFiles` already emitted on an eligible start (bounded by `observedFiles`). */
  emittedEligibleFiles: Set<string>;
  /** Command already emitted on an eligible start (when non-conflicting). */
  emittedEligibleCommand?: StructuredCommand;
  /** Subset of `observedDirs` already emitted on a concrete dated start (bounded by `observedDirs`). */
  emittedDatedDirs: Set<string>;
  /** Subset of `observedFiles` already emitted on a concrete dated start (bounded by `observedFiles`). */
  emittedDatedFiles: Set<string>;
  /** Command already emitted on a concrete dated start (when non-conflicting). */
  emittedDatedCommand?: StructuredCommand;
}

function buildCodexToolSummary(name: string, command: string | undefined, filePath: string | undefined): string {
  return command
    ? `${name}: ${command.length > 80 ? `${command.slice(0, 77)}...` : command}`
    : filePath
      ? `${name} ${filePath}`
      : `${name} call`;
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
  title: string;
  parentEventId: string;
  context: EventContext;
  explicitDir: boolean;
  observedDirs: string[];
  overflowed: boolean;
  /** True when the subagent call opened before a `from_now` sharing cutoff. */
  preShare?: boolean;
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

  const preShare = Boolean(existing.preShare || incoming.preShare);
  return {
    title: existing.preShare ? existing.title : incoming.title,
    parentEventId: existing.parentEventId,
    context: mergedContext,
    explicitDir: existing.explicitDir || incoming.explicitDir,
    observedDirs,
    overflowed,
    ...(preShare ? { preShare: true } : {}),
  };
}

type MessageSource = "event_msg" | "response_item";
export const MAX_TRACKED_CALL_IDS = 4096;
export const MAX_PENDING_CALLS = 4096;
export const MAX_PENDING_SUBAGENTS = 1024;
/** Cap on distinct observed directories + files retained per call; beyond it the call fails closed. */
const MAX_OBSERVED_PATHS_PER_CALL = 64;
/** Cap on distinct observed command forms retained per call; beyond it the call fails closed. */
const MAX_OBSERVED_COMMANDS_PER_CALL = 16;

/** Add a path to one of a track's lists, flagging overflow instead of growing past the cap. */
function recordObserved(track: CallTrack, list: string[], path: string): void {
  if (list.includes(path)) return;
  if (track.observedDirs.length + track.observedFiles.length >= MAX_OBSERVED_PATHS_PER_CALL) {
    track.overflowed = true;
    return;
  }
  list.push(path);
}

/** Add a command form to a track's observed command list, flagging overflow past the cap. */
function recordObservedCommand(track: CallTrack, commandText: string): void {
  if (track.observedCommands.includes(commandText)) return;
  if (track.observedCommands.length >= MAX_OBSERVED_COMMANDS_PER_CALL) {
    track.overflowed = true;
    return;
  }
  track.observedCommands.push(commandText);
}

/** Copy a context so later mutation of one emitted event can never alias another (incl. `extraPaths` / `extraCommands`). */
function cloneContext(context: EventContext): EventContext {
  const copy: EventContext = { ...context };
  if (context.extraPaths) copy.extraPaths = [...context.extraPaths];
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
 * anchoring relative paths against every populated directory on the record (or every active
 * session directory alias) so contradictory/escaping aliases cannot be masked by field-precedence
 * selection.
 */
export function extractCodexRawLinePathEvidence(
  rawLine: string,
  sessionDirs?: string | readonly string[],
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
  const rawDirs = [
    ...collectObjectStrings(action, CODEX_DIR_KEYS),
    ...collectObjectStrings(args, CODEX_DIR_KEYS),
    ...collectObjectStrings(payload, CODEX_SESSION_DIR_KEYS),
    ...collectObjectStrings(record, CODEX_SESSION_DIR_KEYS),
  ];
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

  const effectiveDirs = resolvedDirs.length > 0 ? resolvedDirs : activeSessionDirs;

  const rawFiles = [
    ...collectObjectStrings(args, CODEX_FILE_PATH_KEYS),
    ...collectObjectStrings(action, CODEX_FILE_PATH_KEYS),
    ...collectObjectStrings(payload, CODEX_FILE_PATH_KEYS),
  ];
  for (const rawFile of rawFiles) {
    if (isAbsolute(rawFile) || effectiveDirs.length === 0) {
      addPath(rawFile);
    } else {
      for (const baseDir of effectiveDirs) {
        addPath(resolveCallDir(rawFile, baseDir) ?? rawFile);
      }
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

export interface CodexSessionParserOptions {
  /** Default timestamp policy used when `parseLine` is called without explicit options. */
  timestampPolicy?: RecordTimestampPolicy;
  /**
   * When true, context-dependent events whose effective `context.repoPath` is unknown
   * (no prior `session_meta`/`turn_context` cwd and no explicit call `workdir`/`cwd`)
   * are withheld rather than emitted with an empty context.
   */
  requireKnownCwd?: boolean;
}

/**
 * Stateful parser for Codex CLI rollout JSONL records (`session_meta`, `turn_context`,
 * `response_item`, `event_msg`).
 *
 * Tool calls carry their own working directory (`workdir`/`cwd`) in `context.repoPath`, so the
 * workspace drift guard sees the directory a command actually ran in rather than the session cwd.
 */
export class CodexSessionParser {
  private context: EventContext = {};
  private readonly pendingCalls = new Map<string, PendingCall>();
  private readonly pendingSubagents = new Map<string, PendingSubagent>();
  /** call_ids that already completed, retained (bounded FIFO) to dedupe late mirrored starts. */
  private readonly startedCalls = new Map<string, CallTrack>();
  /**
   * The current run of identical emitted messages still awaiting their mirror from the other
   * record source. Scoped to the current turn: cleared by any turn/tool boundary or other message.
   * Tracks dated and undated (`tsOmitted`) counts separately so an undated copy never suppresses a
   * paired dated mirror that time-based cutoffs (`from_now`, `time_window`) require.
   */
  private pendingMirror:
    | { source: MessageSource; role: string; text: string; datedCount: number; undatedCount: number }
    | undefined;
  private seq = 0;
  private defaultTimestampPolicy: RecordTimestampPolicy;
  private readonly requireKnownCwd: boolean;
  /** Set when historical records were skipped (e.g. oversized line or priming disabled) so call provenance fails closed. */
  private provenanceTruncated = false;

  constructor(options?: CodexSessionParserOptions) {
    this.defaultTimestampPolicy = options?.timestampPolicy ?? "live";
    this.requireKnownCwd = options?.requireKnownCwd === true;
  }

  /** Switches the default timestamp policy (e.g. `"history"` -> `"live"`) without resetting session state. */
  setTimestampPolicy(policy: RecordTimestampPolicy): void {
    this.defaultTimestampPolicy = policy;
  }

  /** Returns the currently active working directory tracked from `session_meta` / `turn_context`. */
  get currentCwd(): string | undefined {
    return this.context.repoPath;
  }

  /** Clears the tracked working directory and taints call provenance when prior records were skipped. */
  markContextUnknown(): void {
    this.context = {
      ...this.context,
      repoPath: undefined,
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
    }
  }

  clone(): CodexSessionParser {
    const copy = new CodexSessionParser({
      timestampPolicy: this.defaultTimestampPolicy,
      requireKnownCwd: this.requireKnownCwd,
    });
    copy.context = cloneContext(this.context);
    copy.seq = this.seq;
    copy.provenanceTruncated = this.provenanceTruncated;
    if (this.pendingMirror) {
      copy.pendingMirror = { ...this.pendingMirror };
    }
    const cloneCommand = (
      cmd: StructuredCommand | undefined,
    ): StructuredCommand | undefined => {
      if (!cmd) return undefined;
      return cmd.kind === "argv" ? { ...cmd, argv: [...cmd.argv] } : { ...cmd };
    };
    const clonedTracks = new Map<CallTrack, CallTrack>();
    const cloneTrack = (track: CallTrack): CallTrack => {
      let existing = clonedTracks.get(track);
      if (!existing) {
        existing = {
          ...track,
          primaryCommand: cloneCommand(track.primaryCommand),
          observedCommands: [...track.observedCommands],
          observedDirs: [...track.observedDirs],
          observedFiles: [...track.observedFiles],
          emittedEligibleDirs: new Set(track.emittedEligibleDirs),
          emittedEligibleFiles: new Set(track.emittedEligibleFiles),
          emittedEligibleCommand: cloneCommand(track.emittedEligibleCommand),
          emittedDatedDirs: new Set(track.emittedDatedDirs),
          emittedDatedFiles: new Set(track.emittedDatedFiles),
          emittedDatedCommand: cloneCommand(track.emittedDatedCommand),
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

  /**
   * Marks all currently open tool calls and subagents as having started before the `from_now`
   * sharing cutoff, clearing their historical display fields while retaining all observed path
   * evidence for workspace drift and blocklist checks upon completion.
   */
  markPreShareCutoff(): void {
    for (const call of this.pendingCalls.values()) {
      call.preShare = true;
      call.command = undefined;
      call.filePath = undefined;
      call.summary = "Prior tool call";
      call.track.primaryCommand = undefined;
      call.track.observedCommands.length = 0;
    }
    for (const sub of this.pendingSubagents.values()) {
      sub.preShare = true;
      sub.title = "Prior subagent";
    }
  }

  private callContext(
    ...dirs: unknown[]
  ): {
    context: EventContext;
    explicitDir: boolean;
    observedDirs: string[];
    overflowed: boolean;
  } {
    const sessionDirs = this.activeSessionDirs;
    const resolvedDirs: string[] = [];
    const seen = new Set<string>();
    let overflowed = Boolean(this.context.observedPathsOverflowed);
    const addResolvedDir = (candidate: string | undefined) => {
      if (candidate === undefined || seen.has(candidate)) return;
      if (resolvedDirs.length >= MAX_OBSERVED_PATHS_PER_CALL) {
        overflowed = true;
        return;
      }
      seen.add(candidate);
      resolvedDirs.push(candidate);
    };
    for (const value of dirs) {
      if (typeof value !== "string" || value.trim() === "") continue;
      if (isAbsolute(value) || sessionDirs.length === 0) {
        addResolvedDir(value);
      } else {
        for (const baseDir of sessionDirs) {
          addResolvedDir(resolveCallDir(value, baseDir));
        }
      }
    }
    const base = cloneContext(this.context);
    if (resolvedDirs.length === 0) {
      return {
        context: base,
        explicitDir: false,
        observedDirs: sessionDirs,
        overflowed,
      };
    }
    const primaryDir = resolvedDirs[0]!;
    const context: EventContext = { ...base, repoPath: primaryDir };
    appendExtraPaths(context, resolvedDirs.slice(1));
    if (overflowed) context.observedPathsOverflowed = true;
    return {
      context,
      explicitDir: true,
      observedDirs: resolvedDirs,
      overflowed: overflowed || Boolean(context.observedPathsOverflowed),
    };
  }

  private recordCompletedCall(callId: string, track: CallTrack): void {
    this.startedCalls.delete(callId);
    if (this.startedCalls.size >= MAX_TRACKED_CALL_IDS) {
      const oldest = this.startedCalls.keys().next().value;
      if (oldest !== undefined) {
        this.startedCalls.delete(oldest);
      }
    }
    this.startedCalls.set(callId, track);
  }

  private setPendingCall(callId: string, call: PendingCall): void {
    this.pendingCalls.delete(callId);
    if (this.pendingCalls.size >= MAX_PENDING_CALLS) {
      const oldest = this.pendingCalls.keys().next().value;
      if (oldest !== undefined) {
        this.pendingCalls.delete(oldest);
      }
    }
    this.pendingCalls.set(callId, call);
  }

  private setPendingSubagent(
    callId: string,
    subagent: PendingSubagent,
  ): PendingSubagent {
    const existing = this.pendingSubagents.get(callId);
    const next = existing ? mergePendingSubagent(existing, subagent) : subagent;
    this.pendingSubagents.delete(callId);
    if (this.pendingSubagents.size >= MAX_PENDING_SUBAGENTS) {
      const oldest = this.pendingSubagents.keys().next().value;
      if (oldest !== undefined) {
        this.pendingSubagents.delete(oldest);
      }
    }
    this.pendingSubagents.set(callId, next);
    return next;
  }

  /**
   * Codex records most turns twice: once as an `event_msg` (`user_message`/`agent_message`) and once
   * as a `response_item` `message`. Emit whichever arrives first and drop its mirror from the other
   * source, but only within the same turn: a mirror must match the pending run's role and text and
   * arrive before any turn/tool boundary or other message. Repeats from the same source (a user
   * genuinely saying "yes" twice) are kept and pair up one-to-one with their mirrors.
   *
   * An undated (`tsOmitted`) pending entry must NOT suppress a paired dated mirror from the other
   * source, because time-based cutoffs (`from_now`, `time_window`) reject the undated copy; a
   * dated pending entry CAN suppress a subsequent undated mirror since the dated copy was already
   * emitted.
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
    parsedTs: ParsedRecordTimestamp,
    role: "user" | "assistant" | "system" | "developer",
    rawText: string,
  ): RawAgentEvent[] {
    const text = scrubCodexMessageText(rawText, role);
    const eligibleTs = isEligibleParsedTimestamp(parsedTs);
    if (!text) {
      // A scrubbed-away record still ends the pending mirror run, so it can't pair across it.
      if (eligibleTs) {
        this.pendingMirror = undefined;
      }
      return [];
    }
    if (!eligibleTs) {
      // An ineligible/invalid-timestamp record is always rejected by ingestion; never let it
      // update or consume `pendingMirror` and suppress a valid mirror from the other source.
      return [{ id, ts: parsedTs.ts, kind: "message", role, text, context: cloneContext(this.context) }];
    }
    const hasConcreteTs = isValidDateTimestamp(parsedTs.ts);
    if (this.isMirroredMessage(source, role, text, hasConcreteTs)) return [];
    return [{ id, ts: parsedTs.ts, kind: "message", role, text, context: cloneContext(this.context) }];
  }

  private startToolCall(
    id: string,
    parsedTs: ParsedRecordTimestamp,
    callId: string,
    name: string,
    structuredCommand: StructuredCommand | undefined,
    rawFilePaths: readonly string[],
    call: {
      context: EventContext;
      explicitDir: boolean;
      observedDirs: string[];
      overflowed: boolean;
    },
  ): RawAgentEvent[] {
    const ts = parsedTs.ts;
    const eligibleTs = isEligibleParsedTimestamp(parsedTs);
    const hasConcreteTs = isValidDateTimestamp(ts);
    const { context, explicitDir, observedDirs, overflowed: dirOverflowed } = call;
    const dir = context.repoPath;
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
    const track: CallTrack = prior ?? {
      primaryDir: dir,
      primaryFile: absFile,
      observedCommands: [],
      commandConflict: false,
      observedDirs: [],
      observedFiles: [],
      overflowed: this.provenanceTruncated,
      emittedEligibleStart: false,
      emittedDatedStart: false,
      emittedEligibleDirs: new Set(),
      emittedEligibleFiles: new Set(),
      emittedDatedDirs: new Set(),
      emittedDatedFiles: new Set(),
    };

    const normalizedCommand = structuredCommand?.text;
    const incomingOverflow = dirOverflowed || filesOverflowed;
    // Always record observed directories, files, and command provenance BEFORE deduplication
    // (even when this start has an ineligible timestamp) so the call's completion and fail-closed
    // guards inspect every path and command across all mirrored starts.
    for (const observedDir of observedDirs) recordObserved(track, track.observedDirs, observedDir);
    if (dir !== undefined) recordObserved(track, track.observedDirs, dir);
    if (explicitDir && track.firstExplicitDir === undefined) track.firstExplicitDir = dir;
    for (const file of resolvedFiles) recordObserved(track, track.observedFiles, file);
    if (absFile !== undefined) recordObserved(track, track.observedFiles, absFile);
    if (incomingOverflow) track.overflowed = true;
    if (structuredCommand !== undefined) {
      recordObservedCommand(track, structuredCommand.text);
      if (track.primaryCommand === undefined) {
        track.primaryCommand = structuredCommand;
      } else if (!commandsMatch(track.primaryCommand, structuredCommand)) {
        track.commandConflict = true;
      }
    }

    const collidingSub = this.pendingSubagents.get(callId);
    if (collidingSub) {
      track.overflowed = true;
      collidingSub.overflowed = true;
      collidingSub.context.observedPathsOverflowed = true;
      for (const subDir of collidingSub.observedDirs) {
        recordObserved(track, track.observedDirs, subDir);
      }
      if (collidingSub.context.repoPath !== undefined) {
        recordObserved(track, track.observedDirs, collidingSub.context.repoPath);
      }
      for (const subExtra of collidingSub.context.extraPaths ?? []) {
        recordObserved(track, track.observedFiles, subExtra);
      }
      for (const subCmd of collidingSub.context.extraCommands ?? []) {
        recordObservedCommand(track, subCmd);
      }
    }

    if (pending) {
      if (track.commandConflict) {
        pending.command = undefined;
      } else if (track.primaryCommand !== undefined && !pending.command && !pending.preShare) {
        pending.command = track.primaryCommand.text;
        pending.summary = buildCodexToolSummary(pending.name, track.primaryCommand.text, pending.filePath);
      }
      if (absFile !== undefined && track.primaryFile === undefined) {
        track.primaryFile = absFile;
        if (!pending.preShare) {
          pending.filePath = absFile;
        }
      }
    } else if (prior) {
      this.recordCompletedCall(callId, track);
    }

    // A mirrored start (function_call vs. exec_command_begin) is dropped only when EVERY effective
    // directory, EVERY file path alias, and non-conflicting command it carries were already emitted
    // for this call with at least as strong timestamp eligibility:
    // - Malformed-timestamp starts (`!eligibleTs`) are always rejected by ingestion, so they never
    //   mark a start as emitted and never suppress a subsequent valid start.
    // - Omitted-timestamp starts (`tsOmitted`) suppress duplicate undated starts, but never suppress
    //   a subsequent dated start that time-based cutoffs (`from_now`, `time_window`) require.
    // - Concrete dated starts suppress both subsequent dated and undated duplicates of the same
    //   directories, files, and command (including verified shell wrappers around the exact command).
    const dirsEmitted =
      observedDirs.every((observedDir) =>
        hasConcreteTs
          ? track.emittedDatedDirs.has(observedDir)
          : track.emittedEligibleDirs.has(observedDir),
      ) &&
      (dir === undefined ||
        (hasConcreteTs ? track.emittedDatedDirs.has(dir) : track.emittedEligibleDirs.has(dir)));
    const filesEmitted =
      resolvedFiles.every((file) =>
        hasConcreteTs
          ? track.emittedDatedFiles.has(file)
          : track.emittedEligibleFiles.has(file),
      ) &&
      (absFile === undefined ||
        (hasConcreteTs ? track.emittedDatedFiles.has(absFile) : track.emittedEligibleFiles.has(absFile)));
    const commandEmitted =
      structuredCommand === undefined ||
      (!track.commandConflict &&
        (hasConcreteTs
          ? track.emittedDatedCommand !== undefined && commandsMatch(track.emittedDatedCommand, structuredCommand)
          : track.emittedEligibleCommand !== undefined && commandsMatch(track.emittedEligibleCommand, structuredCommand)));
    const priorEmitted = hasConcreteTs ? track.emittedDatedStart : track.emittedEligibleStart;
    if (
      eligibleTs &&
      priorEmitted &&
      dirsEmitted &&
      filesEmitted &&
      commandEmitted &&
      !track.commandConflict &&
      !incomingOverflow
    ) {
      return [];
    }

    name = pending && !pending.preShare ? pending.name : name;
    const effectiveCommand = track.commandConflict
      ? normalizedCommand ?? track.primaryCommand?.text
      : normalizedCommand ?? (pending && !pending.preShare ? pending.command : undefined) ?? track.primaryCommand?.text;
    const effectiveStructuredCommand = track.commandConflict
      ? structuredCommand ?? track.primaryCommand
      : structuredCommand ?? track.primaryCommand;
    const summary = buildCodexToolSummary(name, effectiveCommand, primaryRawFile);
    // A start arriving after its call already completed is still emitted but opens no new call.
    if (!prior) {
      this.setPendingCall(callId, {
        name,
        command: track.commandConflict ? undefined : effectiveCommand,
        filePath: absFile,
        summary,
        context: cloneContext(context),
        track,
      });
    }
    if (eligibleTs) {
      track.emittedEligibleStart = true;
      for (const observedDir of observedDirs) {
        if (track.observedDirs.includes(observedDir)) {
          track.emittedEligibleDirs.add(observedDir);
        }
      }
      if (dir !== undefined && track.observedDirs.includes(dir)) {
        track.emittedEligibleDirs.add(dir);
      }
      for (const file of resolvedFiles) {
        if (track.observedFiles.includes(file)) {
          track.emittedEligibleFiles.add(file);
        }
      }
      if (absFile !== undefined && track.observedFiles.includes(absFile)) {
        track.emittedEligibleFiles.add(absFile);
      }
      if (!track.commandConflict && effectiveStructuredCommand !== undefined) {
        track.emittedEligibleCommand = effectiveStructuredCommand;
      }
      if (hasConcreteTs) {
        track.emittedDatedStart = true;
        for (const observedDir of observedDirs) {
          if (track.observedDirs.includes(observedDir)) {
            track.emittedDatedDirs.add(observedDir);
          }
        }
        if (dir !== undefined && track.observedDirs.includes(dir)) {
          track.emittedDatedDirs.add(dir);
        }
        for (const file of resolvedFiles) {
          if (track.observedFiles.includes(file)) {
            track.emittedDatedFiles.add(file);
          }
        }
        if (absFile !== undefined && track.observedFiles.includes(absFile)) {
          track.emittedDatedFiles.add(absFile);
        }
        if (!track.commandConflict && effectiveStructuredCommand !== undefined) {
          track.emittedDatedCommand = effectiveStructuredCommand;
        }
      }
    }
    // The emitted start carries all directories, file aliases, and additional observed command
    // forms from THIS record (O(1) bounded); the completion carries the call's full observed set.
    const eventContext = cloneContext(context);
    if (resolvedFiles.length > 0) {
      appendExtraPaths(
        eventContext,
        resolvedFiles,
        absFile !== undefined ? [absFile] : [],
      );
    }
    const startExtraCommands = track.observedCommands.filter((observed) => observed !== effectiveCommand);
    if (startExtraCommands.length > 0) eventContext.extraCommands = startExtraCommands;
    if (track.overflowed || track.commandConflict) eventContext.observedPathsOverflowed = true;
    return [
      {
        id: `${id}:call`,
        ts,
        kind: "tool_call",
        toolName: name,
        summary,
        filePath: absFile,
        command: effectiveCommand,
        context: eventContext,
      },
    ];
  }

  private finishToolCall(
    id: string,
    ts: number,
    callId: string,
    output: string,
    payload?: Record<string, unknown>,
  ): RawAgentEvent[] {
    const call = this.pendingCalls.get(callId);
    if (!call) return [];
    this.pendingCalls.delete(callId);
    this.recordCompletedCall(callId, call.track);
    const context = cloneContext(call.context);
    const { track } = call;

    const endProv = extractCompletionProvenance(payload);
    if (endProv.invalid) {
      track.overflowed = true;
    }

    const retainedStartDirs = [...track.observedDirs];
    const retainedStartDir =
      track.firstExplicitDir ?? call.context.repoPath ?? track.primaryDir ?? retainedStartDirs[0];
    if (retainedStartDir !== undefined && !retainedStartDirs.includes(retainedStartDir)) {
      retainedStartDirs.push(retainedStartDir);
    }
    const currentSessionDirs = this.activeSessionDirs;
    let firstEndDir: string | undefined;
    for (const rawDir of endProv.dirs) {
      const dirBase = retainedStartDir ?? this.context.repoPath;
      if (!isAbsolute(rawDir) && (!dirBase || !isAbsolute(dirBase))) {
        track.overflowed = true;
      }
      const resolvedDir = resolveCallDir(rawDir, dirBase) ?? rawDir;
      if (firstEndDir === undefined) {
        firstEndDir = resolvedDir;
      }
      recordObserved(track, track.observedDirs, resolvedDir);
      if (!isAbsolute(rawDir)) {
        for (const altDirBase of [...retainedStartDirs, ...currentSessionDirs]) {
          if (altDirBase === dirBase) continue;
          if (!isAbsolute(altDirBase)) {
            track.overflowed = true;
          }
          const altResolvedDir = resolveCallDir(rawDir, altDirBase);
          if (altResolvedDir) {
            recordObserved(track, track.observedDirs, altResolvedDir);
          }
        }
      }
      if (track.firstExplicitDir === undefined) {
        track.firstExplicitDir = resolvedDir;
      } else if (track.firstExplicitDir !== resolvedDir) {
        track.overflowed = true;
      }
    }

    for (const structuredCommand of endProv.commands) {
      recordObservedCommand(track, structuredCommand.text);
      if (track.primaryCommand === undefined) {
        track.primaryCommand = structuredCommand;
      } else if (!commandsMatch(track.primaryCommand, structuredCommand)) {
        track.commandConflict = true;
      }
    }

    const endFileBase = firstEndDir ?? retainedStartDir ?? this.context.repoPath;
    const altEndFileBases: string[] = [];
    const addAltFileBase = (candidate: string | undefined): void => {
      if (candidate !== undefined && candidate !== endFileBase && !altEndFileBases.includes(candidate)) {
        altEndFileBases.push(candidate);
      }
    };
    for (const observedDir of track.observedDirs) {
      addAltFileBase(observedDir);
    }
    for (const sessionDir of currentSessionDirs) {
      addAltFileBase(sessionDir);
    }

    const recordCompletionPath = (rawPath: string, setPrimaryFile: boolean): void => {
      const absPath = resolveCallDir(rawPath, endFileBase) ?? rawPath;
      recordObserved(track, track.observedFiles, absPath);
      if (setPrimaryFile && track.primaryFile === undefined) {
        track.primaryFile = absPath;
      }
      if (!isAbsolute(rawPath)) {
        for (const altBase of altEndFileBases) {
          const altAbs = resolveCallDir(rawPath, altBase);
          if (altAbs) recordObserved(track, track.observedFiles, altAbs);
        }
      }
    };
    for (const rawFile of endProv.files) {
      recordCompletionPath(rawFile, true);
    }
    for (const rawTouched of endProv.touchedFiles) {
      recordCompletionPath(rawTouched, false);
    }

    // The completion is attributed to the first explicit directory any start or completion named
    // (else the first start's own directory). Every other observed directory and every file beyond
    // the primary one goes into `extraPaths`, so scope, drift and blocklist checks see ALL of them,
    // and `sourcePath` keeps its transcript-path meaning. Built once per call, so it is O(K) in
    // the capped set.
    const dirs = new Set<string>(track.observedDirs);
    if (track.primaryDir !== undefined) dirs.add(track.primaryDir);
    const repoPath = track.firstExplicitDir ?? track.primaryDir;
    if (repoPath !== undefined) context.repoPath = repoPath;
    // The primary file was anchored to its own record's directory when that record was parsed.
    // For calls opened before the `from_now` cutoff, suppress historical display fields while
    // retaining ALL observed directories and files in `context` for drift/blocklist checks.
    const filePath = call.preShare ? undefined : (call.filePath ?? track.primaryFile);
    const extraPathSet = new Set<string>();
    for (const existing of context.extraPaths ?? []) {
      if (existing !== repoPath && (call.preShare || existing !== filePath)) {
        extraPathSet.add(existing);
      }
    }
    for (const observed of dirs) {
      if (observed !== repoPath) extraPathSet.add(observed);
    }
    for (const observed of track.observedFiles) {
      if (call.preShare || observed !== filePath) extraPathSet.add(observed);
    }
    if (call.preShare && track.primaryFile !== undefined) {
      extraPathSet.add(track.primaryFile);
    }
    const extraPaths = [...extraPathSet];
    if (extraPaths.length > 0) context.extraPaths = extraPaths;
    else delete context.extraPaths;
    const command =
      call.preShare || track.commandConflict ? undefined : (call.command ?? track.primaryCommand?.text);
    const extraCommands = track.observedCommands.filter((observed) => observed !== command);
    if (extraCommands.length > 0) context.extraCommands = extraCommands;
    else delete context.extraCommands;
    if (track.overflowed || track.commandConflict) context.observedPathsOverflowed = true;
    const summaryBase =
      !call.preShare && !track.commandConflict && !call.command && command !== undefined
        ? buildCodexToolSummary(call.name, command, filePath)
        : call.summary;
    return [
      {
        id: `${id}:out`,
        ts,
        kind: "tool_call",
        toolName: call.preShare ? "prior_tool_call" : call.name,
        summary: call.preShare ? "Prior tool call (completed)" : `${summaryBase} (completed)`,
        filePath,
        command,
        rawStdout: output || undefined,
        context,
      },
    ];
  }

  private finishSubagentCall(
    id: string,
    ts: number,
    callId: string,
    sub: PendingSubagent,
    output: string,
    payload?: Record<string, unknown>,
  ): RawAgentEvent[] {
    const context = cloneContext(sub.context);
    const endProv = extractCompletionProvenance(payload);
    let overflowed = sub.overflowed || Boolean(context.observedPathsOverflowed) || endProv.invalid;

    const observedDirs: string[] = [];
    const observedFiles: string[] = [];
    const recordPath = (list: string[], path: string): void => {
      if (list.includes(path)) return;
      if (observedDirs.length + observedFiles.length >= MAX_OBSERVED_PATHS_PER_CALL) {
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

    let primaryCommand: StructuredCommand | undefined;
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
      if (!observedCommands.includes(structuredCommand.text)) {
        if (observedCommands.length >= MAX_OBSERVED_COMMANDS_PER_CALL) {
          overflowed = true;
        } else {
          observedCommands.push(structuredCommand.text);
        }
      }
      if (primaryCommand === undefined) {
        primaryCommand = structuredCommand;
      } else if (!commandsMatch(primaryCommand, structuredCommand)) {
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
    const recordCompletionPath = (rawPath: string): void => {
      const absPath = resolveCallDir(rawPath, endFileBase) ?? rawPath;
      recordPath(observedFiles, absPath);
      if (!touchedFiles.includes(absPath) && touchedFiles.length < MAX_OBSERVED_PATHS_PER_CALL) {
        touchedFiles.push(absPath);
      }
      if (!isAbsolute(rawPath)) {
        for (const altBase of altEndFileBases) {
          const altAbs = resolveCallDir(rawPath, altBase);
          if (altAbs) recordPath(observedFiles, altAbs);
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

    const extraPathSet = new Set<string>();
    for (const existing of context.extraPaths ?? []) {
      if (existing !== repoPath) extraPathSet.add(existing);
    }
    for (const observed of observedDirs) {
      if (observed !== repoPath) extraPathSet.add(observed);
    }
    for (const observed of observedFiles) {
      extraPathSet.add(observed);
    }
    if (touchedFiles.length > 0 && repoPath !== undefined) {
      extraPathSet.add(repoPath);
    }
    const extraPaths = [...extraPathSet];
    if (extraPaths.length > 0) context.extraPaths = extraPaths;
    else delete context.extraPaths;
    if (observedCommands.length > 0) context.extraCommands = observedCommands;
    if (overflowed) context.observedPathsOverflowed = true;

    return [
      {
        id: `${id}:subdone`,
        ts,
        kind: "subagent_event",
        parentEventId: sub.parentEventId,
        childId: callId,
        title: sub.title,
        status: "done",
        ...(touchedFiles.length > 0 ? { touchedFiles } : {}),
        summary: output.length > 240 ? `${output.slice(0, 237)}...` : output || "Completed",
        rawTranscript: output || undefined,
        context,
      },
    ];
  }

  parseLine(rawLine: string, fallbackOrOptions?: number | ParseLineOptions): RawAgentEvent[] {
    let record: CodexRolloutLine;
    try {
      record = JSON.parse(rawLine) as CodexRolloutLine;
    } catch {
      return [];
    }
    if (!record || typeof record !== "object") {
      return [];
    }

    const effectiveOptions =
      fallbackOrOptions !== undefined
        ? fallbackOrOptions
        : this.defaultTimestampPolicy === "history"
          ? { timestampPolicy: "history" as const }
          : undefined;
    const parsedTs = parseRecordTimestamp(record.timestamp, effectiveOptions);
    const events = this.parseRecord(record, parsedTs);
    const filtered = this.requireKnownCwd
      ? events.filter((ev) => typeof ev.context?.repoPath === "string" && ev.context.repoPath.trim().length > 0)
      : events;
    return stampParsedTimestamp(filtered, parsedTs);
  }

  private parseRecord(record: CodexRolloutLine, parsedTs: ParsedRecordTimestamp): RawAgentEvent[] {
    const ts = parsedTs.ts;
    this.seq += 1;
    const id = `codex-${this.seq}`;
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
      const payloadIsMalformed =
        record.payload !== undefined &&
        (record.payload === null || typeof record.payload !== "object" || Array.isArray(record.payload));
      if (payloadIsMalformed) {
        const nextContext: EventContext = {
          ...this.context,
          repoPath: undefined,
        };
        delete nextContext.extraPaths;
        delete nextContext.observedPathsOverflowed;
        this.context = nextContext;
        return [];
      }
      const recordObj = record as Record<string, unknown>;
      const sessionDirs: string[] = [];
      const seenDirs = new Set<string>();
      for (const dir of [
        ...collectObjectStrings(payload, CODEX_SESSION_DIR_KEYS),
        ...collectObjectStrings(recordObj, CODEX_SESSION_DIR_KEYS),
      ]) {
        if (!seenDirs.has(dir)) {
          seenDirs.add(dir);
          sessionDirs.push(dir);
        }
      }
      const effectiveDir = sessionDirs[0];
      const hasExplicitSessionDir = CODEX_SESSION_DIR_KEYS.some(
        (key) =>
          (Object.prototype.hasOwnProperty.call(payload, key) && payload[key] !== undefined) ||
          (Object.prototype.hasOwnProperty.call(recordObj, key) && recordObj[key] !== undefined),
      );
      const git =
        payload.git && typeof payload.git === "object" && !Array.isArray(payload.git)
          ? (payload.git as Record<string, unknown>)
          : undefined;
      const hasExplicitBranch =
        git !== undefined &&
        Object.prototype.hasOwnProperty.call(git, "branch") &&
        git.branch !== undefined;
      const nextBranch = hasExplicitBranch ? pickString(git.branch) : this.context.branch;
      const nextContext: EventContext = {
        ...this.context,
        branch: nextBranch,
      };
      if (effectiveDir !== undefined) {
        nextContext.repoPath = effectiveDir;
        delete nextContext.extraPaths;
        delete nextContext.observedPathsOverflowed;
        if (sessionDirs.length > 1) {
          appendExtraPaths(nextContext, sessionDirs.slice(1));
        }
      } else if (hasExplicitSessionDir) {
        nextContext.repoPath = undefined;
        delete nextContext.extraPaths;
        delete nextContext.observedPathsOverflowed;
      } else if (this.context.extraPaths) {
        nextContext.extraPaths = [...this.context.extraPaths];
      }
      this.context = nextContext;
      return [];
    }

    if (record.type === "event_msg") {
      const msgType = typeof payload.type === "string" ? payload.type : "";
      if (msgType === "user_message" && typeof payload.message === "string") {
        return this.messageEvent("event_msg", `${id}:user`, parsedTs, "user", payload.message);
      }
      if (msgType === "agent_message" && typeof payload.message === "string") {
        return this.messageEvent("event_msg", `${id}:agent`, parsedTs, "assistant", payload.message);
      }
      if (msgType === "task_started" && typeof payload.goal === "string" && payload.goal.trim()) {
        return [
          {
            id: `${id}:goal`,
            ts,
            kind: "goal_update",
            goal: payload.goal.trim(),
            context: cloneContext(this.context),
          },
        ];
      }
      if (msgType === "exec_command_begin") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const command = parseStructuredCommand(payload.command);
        const rawFiles = collectObjectStrings(payload, CODEX_FILE_PATH_KEYS);
        return this.startToolCall(
          id,
          parsedTs,
          callId,
          "exec_command",
          command,
          rawFiles,
          this.callContext(
            payload.workdir,
            payload.cwd,
            payload.working_directory,
            payload.dir,
            payload.directory,
          ),
        );
      }
      if (msgType === "exec_command_end" && typeof payload.call_id === "string") {
        const output = pickString(payload.aggregated_output, payload.formatted_output, payload.stdout) ?? "";
        return this.finishToolCall(id, ts, payload.call_id, output, payload);
      }
      return [];
    }

    if (record.type === "response_item") {
      const itemType = typeof payload.type === "string" ? payload.type : "";

      if (itemType === "message") {
        let role: "user" | "assistant" | "system" | "developer";
        if (payload.role === undefined) {
          role = "assistant";
        } else if (typeof payload.role === "string") {
          const normalizedRole = payload.role.trim().toLowerCase();
          if (
            normalizedRole === "user" ||
            normalizedRole === "assistant" ||
            normalizedRole === "system" ||
            normalizedRole === "developer"
          ) {
            role = normalizedRole;
          } else {
            if (isEligibleParsedTimestamp(parsedTs)) {
              this.pendingMirror = undefined;
            }
            return [];
          }
        } else {
          if (isEligibleParsedTimestamp(parsedTs)) {
            this.pendingMirror = undefined;
          }
          return [];
        }
        return this.messageEvent("response_item", `${id}:msg`, parsedTs, role, extractCodexContentText(payload.content));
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
        return this.startToolCall(
          id,
          parsedTs,
          callId,
          "local_shell",
          parseStructuredCommand(action.command),
          rawFiles,
          this.callContext(
            action.working_directory,
            action.workdir,
            action.cwd,
            action.dir,
            action.directory,
            payload.working_directory,
            payload.workdir,
            payload.cwd,
            payload.dir,
            payload.directory,
          ),
        );
      }

      if (itemType === "function_call" || itemType === "custom_tool_call") {
        const name = typeof payload.name === "string" ? payload.name : "tool";
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const args = parseJsonSafe(payload.arguments ?? payload.input);
        const call = this.callContext(
          args?.workdir,
          args?.cwd,
          args?.working_directory,
          args?.dir,
          args?.directory,
          payload.workdir,
          payload.cwd,
          payload.working_directory,
          payload.dir,
          payload.directory,
        );
        const context = call.context;
        const rawFiles = [
          ...collectObjectStrings(args, CODEX_FILE_PATH_KEYS),
          ...collectObjectStrings(payload, CODEX_FILE_PATH_KEYS),
        ];

        if (name === "spawn_agent" || name === "subagent") {
          const title =
            (typeof args?.role === "string" && args.role) ||
            (typeof args?.title === "string" && args.title) ||
            "Codex subagent";
          const subContext = cloneContext(context);
          let startOverflowed =
            this.provenanceTruncated || call.overflowed || Boolean(subContext.observedPathsOverflowed);
          if (rawFiles.length > 0) {
            const { files: resolvedSubFiles, overflowed: subFilesOverflowed } = resolveCallFilePaths(
              rawFiles,
              call.observedDirs,
            );
            appendExtraPaths(subContext, resolvedSubFiles);
            if (subFilesOverflowed || subContext.observedPathsOverflowed) {
              startOverflowed = true;
            }
          }
          const startObservedDirs: string[] = [];
          for (const observedDir of call.observedDirs) {
            if (!startObservedDirs.includes(observedDir)) startObservedDirs.push(observedDir);
          }
          if (subContext.repoPath !== undefined && !startObservedDirs.includes(subContext.repoPath)) {
            startObservedDirs.push(subContext.repoPath);
          }
          const collidingCall = this.pendingCalls.get(callId);
          if (collidingCall) {
            startOverflowed = true;
            collidingCall.track.overflowed = true;
            for (const callDir of collidingCall.track.observedDirs) {
              if (startObservedDirs.includes(callDir)) continue;
              if (startObservedDirs.length >= MAX_OBSERVED_PATHS_PER_CALL) {
                startOverflowed = true;
              } else {
                startObservedDirs.push(callDir);
              }
            }
            const callExtras: string[] = [
              ...collidingCall.track.observedDirs,
              ...collidingCall.track.observedFiles,
              ...(collidingCall.context.extraPaths ?? []),
            ];
            if (collidingCall.context.repoPath !== undefined) {
              callExtras.push(collidingCall.context.repoPath);
            }
            if (collidingCall.filePath !== undefined) {
              callExtras.push(collidingCall.filePath);
            }
            appendExtraPaths(subContext, callExtras);
            const callCommands: string[] = [...(subContext.extraCommands ?? [])];
            for (const cmd of collidingCall.track.observedCommands) {
              if (!callCommands.includes(cmd) && callCommands.length < MAX_OBSERVED_COMMANDS_PER_CALL) {
                callCommands.push(cmd);
              }
            }
            if (callCommands.length > 0) subContext.extraCommands = callCommands;
          }
          if (startOverflowed) subContext.observedPathsOverflowed = true;
          const storedSub = this.setPendingSubagent(callId, {
            title,
            parentEventId: id,
            context: cloneContext(subContext),
            explicitDir: call.explicitDir,
            observedDirs: startObservedDirs,
            overflowed: startOverflowed,
          });
          if (storedSub.overflowed) {
            subContext.observedPathsOverflowed = true;
          }
          return [
            {
              id: `${id}:substart`,
              ts,
              kind: "subagent_event",
              parentEventId: id,
              childId: callId,
              title,
              status: "running",
              rawToolLog: typeof args?.task === "string" ? args.task : undefined,
              context: subContext,
            },
          ];
        }

        if (name === "apply_patch") {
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
          return [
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
          ];
        }

        const command = parseStructuredCommand(args?.cmd) ?? parseStructuredCommand(args?.command);
        return this.startToolCall(id, parsedTs, callId, name, command, rawFiles, call);
      }

      if (itemType === "function_call_output" || itemType === "custom_tool_call_output") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : "";
        const output = typeof payload.output === "string" ? payload.output : "";

        const sub = this.pendingSubagents.get(callId);
        if (sub) {
          this.pendingSubagents.delete(callId);
          return this.finishSubagentCall(id, ts, callId, sub, output, payload);
        }

        return this.finishToolCall(id, ts, callId, output, payload);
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
    const parser = new CodexSessionParser();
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
        const rawEvidence = extractCodexRawLinePathEvidence(
          trimmed,
          parser.activeSessionDirs,
        );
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
      events.push(...recordEvents);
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
    const { handoffOffset, prefixSha256, fullFileSha256, fileSize, dev, ino } = streamed;
    const observedFingerprint =
      fileSize > 0
        ? { offset: 0, length: fileSize, sha256: fullFileSha256 }
        : undefined;
    this.historyPins.set(session, {
      path: session.sourceLocation,
      dev,
      ino,
      observedByteLength: fileSize,
      observedFingerprint,
    });
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      observedByteLength: fileSize,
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

    const parser = handoff ? handoff.parser.clone() : new CodexSessionParser();
    let primedDev: bigint | undefined;
    let primedIno: bigint | undefined;
    let primedOffset: number | undefined;
    let primedPrefixSha256: string | undefined;
    let fromNowCutoffOffset: number | undefined;
    let deferredMissing = false;
    if (!handoff && canonicalWorkspaceRoot !== undefined && !this.fsOps) {
      const explicitMaxBytes =
        session.startOffset !== undefined
          ? (session.startOffset < 0 ? 0 : session.startOffset)
          : undefined;
      try {
        const { handoffOffset, prefixSha256, fileSize, dev, ino } =
          await streamPinnedJsonlPrefixForHandoffAsync(
            session.sourceLocation,
            {
              pinnedDev,
              pinnedIno,
              maxBytes: explicitMaxBytes,
              maxFileBytes: DEFAULT_MAX_PREFIX_VERIFY_BYTES,
            },
            (trimmed) => {
              parser.parseLine(trimmed, { timestampPolicy: "history" });
            },
          );
        fromNowCutoffOffset = explicitMaxBytes ?? fileSize;
        parser.markPreShareCutoff();
        primedOffset = handoffOffset;
        primedPrefixSha256 = prefixSha256;
        primedDev = dev;
        primedIno = ino;
        observedByteLength = Math.max(observedByteLength ?? 0, fileSize);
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
          const recordEvents = parser.parseLine(line);
          if (canonicalWorkspaceRoot !== undefined) {
            const ctxCheck = verifyContextWorkspaceContainment(
              parser.currentContext,
              canonicalWorkspaceRoot,
            );
            if (!ctxCheck.allowed) {
              fail(new WorkspaceDriftError(ctxCheck.offendingPath));
              return;
            }
            const rawEvidence = extractCodexRawLinePathEvidence(
              line,
              parser.activeSessionDirs,
            );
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
          if (fromNowCutoffOffset !== undefined && meta.startOffset < fromNowCutoffOffset) {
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
    // Only consume the one-shot offset/parser handoff AFTER the pinned tailer has opened,
    // validated the file identity, and delivered all buffered startup events.
    if (pendingHandoff !== undefined && this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }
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
