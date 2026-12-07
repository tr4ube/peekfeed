import { closeSync, constants, fstatSync, openSync, readdirSync, readSync, statSync } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import { isValidDateTimestamp, type EventContext, type RawAgentEvent } from "../core/model.ts";
import { stripSystemReminders } from "./claude.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import { JsonlFileTailer, SourceLostError } from "./jsonl-tailer.ts";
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

  for (const key of ["workdir", "cwd", "working_directory"] as const) {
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

  for (const key of ["path", "file_path", "filePath"] as const) {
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
}

interface PendingSubagent {
  title: string;
  parentEventId: string;
  context: EventContext;
  explicitDir: boolean;
  overflowed: boolean;
}

type MessageSource = "event_msg" | "response_item";
const MAX_TRACKED_CALL_IDS = 4096;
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
  /** call_ids that already produced a tool_call start (function_call vs. exec_command_begin). */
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

  private callContext(...dirs: unknown[]): { context: EventContext; explicitDir: boolean } {
    const dir = resolveCallDir(pickString(...dirs), this.context.repoPath);
    return dir
      ? { context: { ...this.context, repoPath: dir }, explicitDir: true }
      : { context: { ...this.context }, explicitDir: false };
  }

  private markCallStarted(callId: string, track: CallTrack): void {
    this.startedCalls.delete(callId);
    if (this.startedCalls.size >= MAX_TRACKED_CALL_IDS) {
      // Prefer evicting a completed call; a pending call keeps its own track regardless.
      let victim: string | undefined;
      for (const key of this.startedCalls.keys()) {
        victim ??= key;
        if (!this.pendingCalls.has(key)) {
          victim = key;
          break;
        }
      }
      if (victim !== undefined) this.startedCalls.delete(victim);
    }
    this.startedCalls.set(callId, track);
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
      return [{ id, ts: parsedTs.ts, kind: "message", role, text, context: { ...this.context } }];
    }
    const hasConcreteTs = isValidDateTimestamp(parsedTs.ts);
    if (this.isMirroredMessage(source, role, text, hasConcreteTs)) return [];
    return [{ id, ts: parsedTs.ts, kind: "message", role, text, context: { ...this.context } }];
  }

  private startToolCall(
    id: string,
    parsedTs: ParsedRecordTimestamp,
    callId: string,
    name: string,
    structuredCommand: StructuredCommand | undefined,
    filePath: string | undefined,
    call: { context: EventContext; explicitDir: boolean },
  ): RawAgentEvent[] {
    const ts = parsedTs.ts;
    const eligibleTs = isEligibleParsedTimestamp(parsedTs);
    const hasConcreteTs = isValidDateTimestamp(ts);
    const { context, explicitDir } = call;
    const dir = context.repoPath;
    // A relative file belongs to THIS start's directory: resolve it there (keeping dot segments and
    // symlinks for the drift guard) before it is retained next to other starts' paths. Without an
    // absolute directory it stays relative and fails closed downstream.
    const absFile = filePath !== undefined ? (resolveCallDir(filePath, dir) ?? filePath) : undefined;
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
    // Always record observed directories, files, and command provenance BEFORE deduplication
    // (even when this start has an ineligible timestamp) so the call's completion and fail-closed
    // guards inspect every path and command across all mirrored starts.
    if (dir !== undefined) recordObserved(track, track.observedDirs, dir);
    if (explicitDir && track.firstExplicitDir === undefined) track.firstExplicitDir = dir;
    if (absFile !== undefined) recordObserved(track, track.observedFiles, absFile);
    if (structuredCommand !== undefined) {
      recordObservedCommand(track, structuredCommand.text);
      if (track.primaryCommand === undefined) {
        track.primaryCommand = structuredCommand;
      } else if (!commandsMatch(track.primaryCommand, structuredCommand)) {
        track.commandConflict = true;
      }
    }

    if (pending) {
      if (track.commandConflict) {
        pending.command = undefined;
      } else if (track.primaryCommand !== undefined && !pending.command) {
        pending.command = track.primaryCommand.text;
        pending.summary = buildCodexToolSummary(pending.name, track.primaryCommand.text, pending.filePath);
      }
      if (absFile !== undefined && track.primaryFile === undefined) {
        track.primaryFile = absFile;
        pending.filePath = absFile;
      }
    }

    // A mirrored start (function_call vs. exec_command_begin) is dropped only when its effective
    // directory (implicit session cwd or explicit workdir), file, and non-conflicting command were
    // already emitted for this call with at least as strong timestamp eligibility:
    // - Malformed-timestamp starts (`!eligibleTs`) are always rejected by ingestion, so they never
    //   mark a start as emitted and never suppress a subsequent valid start.
    // - Omitted-timestamp starts (`tsOmitted`) suppress duplicate undated starts, but never suppress
    //   a subsequent dated start that time-based cutoffs (`from_now`, `time_window`) require.
    // - Concrete dated starts suppress both subsequent dated and undated duplicates of the same
    //   directory, file, and command (including verified shell wrappers around the exact command).
    const dirEmitted =
      dir === undefined ||
      (hasConcreteTs ? track.emittedDatedDirs.has(dir) : track.emittedEligibleDirs.has(dir));
    const fileEmitted =
      absFile === undefined ||
      (hasConcreteTs ? track.emittedDatedFiles.has(absFile) : track.emittedEligibleFiles.has(absFile));
    const commandEmitted =
      structuredCommand === undefined ||
      (!track.commandConflict &&
        (hasConcreteTs
          ? track.emittedDatedCommand !== undefined && commandsMatch(track.emittedDatedCommand, structuredCommand)
          : track.emittedEligibleCommand !== undefined && commandsMatch(track.emittedEligibleCommand, structuredCommand)));
    const priorEmitted = hasConcreteTs ? track.emittedDatedStart : track.emittedEligibleStart;
    if (eligibleTs && priorEmitted && dirEmitted && fileEmitted && commandEmitted && !track.commandConflict) {
      return [];
    }

    name = pending?.name ?? name;
    const effectiveCommand = track.commandConflict
      ? normalizedCommand ?? track.primaryCommand?.text
      : normalizedCommand ?? pending?.command ?? track.primaryCommand?.text;
    const effectiveStructuredCommand = track.commandConflict
      ? structuredCommand ?? track.primaryCommand
      : structuredCommand ?? track.primaryCommand;
    const summary = buildCodexToolSummary(name, effectiveCommand, filePath);
    // A start arriving after its call already completed is still emitted but opens no new call.
    if (!prior) {
      if (this.pendingCalls.size >= MAX_TRACKED_CALL_IDS) {
        this.provenanceTruncated = true;
        const oldest = this.pendingCalls.keys().next().value;
        if (oldest !== undefined) this.pendingCalls.delete(oldest);
        for (const existing of this.pendingCalls.values()) {
          existing.track.overflowed = true;
        }
        track.overflowed = true;
      }
      this.pendingCalls.set(callId, {
        name,
        command: track.commandConflict ? undefined : effectiveCommand,
        filePath: absFile,
        summary,
        context: { ...context },
        track,
      });
    }
    if (eligibleTs) {
      track.emittedEligibleStart = true;
      if (dir !== undefined && track.observedDirs.includes(dir)) {
        track.emittedEligibleDirs.add(dir);
      }
      if (absFile !== undefined && track.observedFiles.includes(absFile)) {
        track.emittedEligibleFiles.add(absFile);
      }
      if (!track.commandConflict && effectiveStructuredCommand !== undefined) {
        track.emittedEligibleCommand = effectiveStructuredCommand;
      }
      if (hasConcreteTs) {
        track.emittedDatedStart = true;
        if (dir !== undefined && track.observedDirs.includes(dir)) {
          track.emittedDatedDirs.add(dir);
        }
        if (absFile !== undefined && track.observedFiles.includes(absFile)) {
          track.emittedDatedFiles.add(absFile);
        }
        if (!track.commandConflict && effectiveStructuredCommand !== undefined) {
          track.emittedDatedCommand = effectiveStructuredCommand;
        }
      }
    }
    this.markCallStarted(callId, track);
    // The emitted start carries its own directory/file plus any additional observed command forms
    // (O(1) bounded); the completion carries the call's full observed path and command sets.
    const eventContext = cloneContext(context);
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
    const context = cloneContext(call.context);
    const { track } = call;

    const endProv = extractCompletionProvenance(payload);
    if (endProv.invalid) {
      track.overflowed = true;
    }

    const retainedStartDir =
      track.firstExplicitDir ?? call.context.repoPath ?? track.primaryDir ?? track.observedDirs[0];
    let firstEndDir: string | undefined;
    let firstEndDirAlt: string | undefined;
    for (const rawDir of endProv.dirs) {
      const dirBase = retainedStartDir ?? this.context.repoPath;
      if (!isAbsolute(rawDir) && (!dirBase || !isAbsolute(dirBase))) {
        track.overflowed = true;
      }
      const resolvedDir = resolveCallDir(rawDir, dirBase) ?? rawDir;
      const isFirstEndDir = firstEndDir === undefined;
      if (isFirstEndDir) {
        firstEndDir = resolvedDir;
      }
      recordObserved(track, track.observedDirs, resolvedDir);
      if (
        !isAbsolute(rawDir) &&
        this.context.repoPath !== undefined &&
        this.context.repoPath !== dirBase
      ) {
        const sessionResolvedDir = resolveCallDir(rawDir, this.context.repoPath);
        if (sessionResolvedDir) {
          recordObserved(track, track.observedDirs, sessionResolvedDir);
          if (isFirstEndDir && sessionResolvedDir !== resolvedDir) {
            firstEndDirAlt = sessionResolvedDir;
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
    if (firstEndDir === undefined) {
      for (const observedDir of track.observedDirs) {
        if (observedDir !== endFileBase && !altEndFileBases.includes(observedDir)) {
          altEndFileBases.push(observedDir);
        }
      }
      if (
        this.context.repoPath !== undefined &&
        this.context.repoPath !== endFileBase &&
        !altEndFileBases.includes(this.context.repoPath)
      ) {
        altEndFileBases.push(this.context.repoPath);
      }
    } else if (firstEndDirAlt !== undefined && firstEndDirAlt !== endFileBase) {
      altEndFileBases.push(firstEndDirAlt);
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
    const filePath = call.filePath ?? track.primaryFile;
    const extraPaths = [
      ...[...dirs].filter((observed) => observed !== repoPath),
      ...track.observedFiles.filter((observed) => observed !== filePath),
    ];
    if (extraPaths.length > 0) context.extraPaths = extraPaths;
    const command = track.commandConflict ? undefined : call.command ?? track.primaryCommand?.text;
    const extraCommands = track.observedCommands.filter((observed) => observed !== command);
    if (extraCommands.length > 0) context.extraCommands = extraCommands;
    if (track.overflowed || track.commandConflict) context.observedPathsOverflowed = true;
    const summaryBase =
      !track.commandConflict && !call.command && command !== undefined
        ? buildCodexToolSummary(call.name, command, filePath)
        : call.summary;
    return [
      {
        id: `${id}:out`,
        ts,
        kind: "tool_call",
        toolName: call.name,
        summary: `${summaryBase} (completed)`,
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

    const retainedStartDir = sub.context.repoPath;
    if (retainedStartDir !== undefined) {
      recordPath(observedDirs, retainedStartDir);
    }

    let firstExplicitDir = sub.explicitDir ? retainedStartDir : undefined;
    let firstEndDir: string | undefined;
    let firstEndDirAlt: string | undefined;
    for (const rawDir of endProv.dirs) {
      const dirBase = firstExplicitDir ?? retainedStartDir ?? this.context.repoPath;
      if (!isAbsolute(rawDir) && (!dirBase || !isAbsolute(dirBase))) {
        overflowed = true;
      }
      const resolvedDir = resolveCallDir(rawDir, dirBase) ?? rawDir;
      const isFirstEndDir = firstEndDir === undefined;
      if (isFirstEndDir) {
        firstEndDir = resolvedDir;
      }
      recordPath(observedDirs, resolvedDir);
      if (
        !isAbsolute(rawDir) &&
        this.context.repoPath !== undefined &&
        this.context.repoPath !== dirBase
      ) {
        const sessionResolvedDir = resolveCallDir(rawDir, this.context.repoPath);
        if (sessionResolvedDir) {
          recordPath(observedDirs, sessionResolvedDir);
          if (isFirstEndDir && sessionResolvedDir !== resolvedDir) {
            firstEndDirAlt = sessionResolvedDir;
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
    if (firstEndDir === undefined) {
      for (const observedDir of observedDirs) {
        if (observedDir !== endFileBase && !altEndFileBases.includes(observedDir)) {
          altEndFileBases.push(observedDir);
        }
      }
      if (
        this.context.repoPath !== undefined &&
        this.context.repoPath !== endFileBase &&
        !altEndFileBases.includes(this.context.repoPath)
      ) {
        altEndFileBases.push(this.context.repoPath);
      }
    } else if (firstEndDirAlt !== undefined && firstEndDirAlt !== endFileBase) {
      altEndFileBases.push(firstEndDirAlt);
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

    const extraPaths = [
      ...observedDirs.filter((observed) => observed !== repoPath),
      ...observedFiles,
    ];
    if (touchedFiles.length > 0 && repoPath !== undefined && !extraPaths.includes(repoPath)) {
      extraPaths.push(repoPath);
    }
    if (extraPaths.length > 0) context.extraPaths = extraPaths;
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
        this.context = {
          ...this.context,
          repoPath: undefined,
        };
        return [];
      }
      const hasExplicitCwd =
        Object.prototype.hasOwnProperty.call(payload, "cwd") && payload.cwd !== undefined;
      const nextRepoPath = hasExplicitCwd ? pickString(payload.cwd) : this.context.repoPath;
      const git =
        payload.git && typeof payload.git === "object" && !Array.isArray(payload.git)
          ? (payload.git as Record<string, unknown>)
          : undefined;
      const hasExplicitBranch =
        git !== undefined &&
        Object.prototype.hasOwnProperty.call(git, "branch") &&
        git.branch !== undefined;
      const nextBranch = hasExplicitBranch ? pickString(git.branch) : this.context.branch;
      this.context = {
        ...this.context,
        repoPath: nextRepoPath,
        branch: nextBranch,
      };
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
            context: { ...this.context },
          },
        ];
      }
      if (msgType === "exec_command_begin") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const command = parseStructuredCommand(payload.command);
        return this.startToolCall(
          id, parsedTs, callId, "exec_command", command, undefined,
          this.callContext(payload.workdir, payload.cwd),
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
        return this.startToolCall(
          id, parsedTs, callId, "local_shell", parseStructuredCommand(action.command), undefined,
          this.callContext(action.working_directory, action.workdir, payload.workdir, payload.cwd),
        );
      }

      if (itemType === "function_call" || itemType === "custom_tool_call") {
        const name = typeof payload.name === "string" ? payload.name : "tool";
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const args = parseJsonSafe(payload.arguments ?? payload.input);
        const call = this.callContext(args?.workdir, args?.cwd, payload.workdir, payload.cwd);
        const context = call.context;

        if (name === "spawn_agent" || name === "subagent") {
          const title =
            (typeof args?.role === "string" && args.role) ||
            (typeof args?.title === "string" && args.title) ||
            "Codex subagent";
          let startOverflowed = this.provenanceTruncated;
          if (this.pendingSubagents.size >= MAX_TRACKED_CALL_IDS) {
            this.provenanceTruncated = true;
            startOverflowed = true;
            const oldest = this.pendingSubagents.keys().next().value;
            if (oldest !== undefined) this.pendingSubagents.delete(oldest);
            for (const existing of this.pendingSubagents.values()) {
              existing.overflowed = true;
            }
          }
          const subContext = cloneContext(context);
          if (startOverflowed) subContext.observedPathsOverflowed = true;
          this.pendingSubagents.set(callId, {
            title,
            parentEventId: id,
            context: cloneContext(context),
            explicitDir: call.explicitDir,
            overflowed: startOverflowed,
          });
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
          const parsed = parseApplyPatch(patchText, context.repoPath);
          const eventContext = cloneContext(context);
          if (parsed.extraPaths.length > 0) eventContext.extraPaths = parsed.extraPaths;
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
        const filePath =
          typeof args?.path === "string"
            ? args.path
            : typeof args?.file_path === "string"
              ? args.file_path
              : undefined;
        return this.startToolCall(id, parsedTs, callId, name, command, filePath, call);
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
  dev: number;
  ino: number;
  parser: CodexSessionParser;
}

export class CodexCliAdapter implements PublisherAdapter {
  readonly kind = "codex" as const;
  private readonly sessionsDir?: string;
  private readonly pollIntervalMs: number;
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, CodexHistoryHandoff>();

  constructor(options: CodexAdapterOptions = {}) {
    this.sessionsDir = options.sessionsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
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
    const fd = openSync(
      session.sourceLocation,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    let st;
    let bytesRead = 0;
    const chunks: Buffer[] = [];
    try {
      st = fstatSync(fd);
      if (!st.isFile()) {
        throw new SourceLostError("Codex session source is not a regular file");
      }
      if (session.pinnedDev !== undefined && st.dev !== session.pinnedDev) {
        throw new SourceLostError("Codex session source device does not match pin");
      }
      if (session.pinnedIno !== undefined && st.ino !== session.pinnedIno) {
        throw new SourceLostError("Codex session source inode does not match pin");
      }
      if (st.nlink === 0) {
        throw new SourceLostError("Codex session source has been unlinked");
      }
      const chunkSize = 65536;
      while (bytesRead < st.size) {
        const toRead = Math.min(chunkSize, st.size - bytesRead);
        const buf = Buffer.allocUnsafe(toRead);
        const n = readSync(fd, buf, 0, toRead, bytesRead);
        if (n <= 0) {
          break;
        }
        chunks.push(buf.subarray(0, n));
        bytesRead += n;
      }
    } finally {
      closeSync(fd);
    }

    const fullBuffer = chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, bytesRead);
    const parser = new CodexSessionParser();
    const events: RawAgentEvent[] = [];

    let cursor = 0;
    let nlIdx = fullBuffer.indexOf(0x0a, cursor);
    while (nlIdx !== -1) {
      let lineEnd = nlIdx;
      if (lineEnd > cursor && fullBuffer[lineEnd - 1] === 0x0d) {
        lineEnd -= 1;
      }
      const trimmed = fullBuffer.subarray(cursor, lineEnd).toString("utf8").trim();
      if (trimmed) {
        events.push(...parser.parseLine(trimmed, { timestampPolicy: "history" }));
      }
      cursor = nlIdx + 1;
      nlIdx = fullBuffer.indexOf(0x0a, cursor);
    }

    let handoffOffset = bytesRead;
    if (cursor < fullBuffer.length) {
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
          events.push(...parser.parseLine(trimmed, { timestampPolicy: "history" }));
        } else {
          // Leave offset at the start of an incomplete trailing line so watch() parses it once finished.
          handoffOffset = cursor;
        }
      }
    }

    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      dev: st.dev,
      ino: st.ino,
      parser,
    });
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const pendingHandoff = this.historyHandoffs.get(session);
    this.historyHandoffs.delete(session);

    const handoff =
      session.startOffset === undefined &&
      pendingHandoff !== undefined &&
      pendingHandoff.sourceLocation === session.sourceLocation &&
      (session.pinnedDev === undefined || session.pinnedDev === pendingHandoff.dev) &&
      (session.pinnedIno === undefined || session.pinnedIno === pendingHandoff.ino)
        ? pendingHandoff
        : undefined;

    const parser = handoff?.parser ?? new CodexSessionParser();
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
    });
    return tailer.start((line) => {
      for (const ev of parser.parseLine(line)) {
        onEvent(ev);
      }
    }, onError);
  }
}
