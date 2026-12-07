import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, statSync, type Stats } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import type { EventContext, RawAgentEvent } from "../core/model.ts";
import { stripSystemReminders } from "./claude.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  JsonlFileTailer,
  SourceLostError,
  streamCompleteJsonlLinesFromFd,
  type StreamJsonlOptions,
} from "./jsonl-tailer.ts";

export interface CodexAdapterOptions {
  /**
   * Directory containing Codex CLI rollout JSONL logs (e.g. `<sessionsDir>/YYYY/MM/DD/rollout-*.jsonl`).
   * Kept explicit so tests and users control exactly what path is read.
   */
  sessionsDir?: string;
  pollIntervalMs?: number;
  historyReadChunk?: StreamJsonlOptions["readChunk"];
  historyLstatSync?: (path: string) => Stats;
  historyFstatSync?: (fd: number) => Stats;
}

interface CodexRolloutLine {
  timestamp?: string | number;
  type?: string;
  payload?: Record<string, unknown>;
}

function parseTs(value: string | number | undefined, fallback: number): number {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string") {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return fallback;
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
  const harnessRole = role !== "assistant";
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

function normalizeCommand(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed === "" ? undefined : trimmed;
}

function commandToString(value: unknown): string | undefined {
  if (typeof value === "string") return normalizeCommand(value);
  if (Array.isArray(value)) return normalizeCommand(value.map(String).join(" "));
  return undefined;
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
  /** Non-empty normalized command observed for this call_id (merged across mirrored starts). */
  command?: string;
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
  private context: EventContext = {};
  private readonly pendingCalls = new Map<string, PendingCall>();
  private readonly pendingSubagents = new Map<
    string,
    { title: string; parentEventId: string; context: EventContext }
  >();
  /** call_ids that already produced a tool_call start (function_call vs. exec_command_begin). */
  private readonly startedCalls = new Map<string, CallTrack>();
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
  private pendingMirror: { source: MessageSource; role: string; text: string; count: number } | undefined;
  private seq = 0;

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
      this.recordEvictedCallId(oldest);
    }
    this.pendingSubagents.set(callId, entry);
  }

  private callContext(...dirs: unknown[]): { context: EventContext; explicitDir: boolean } {
    const dir = resolveCallDir(pickString(...dirs), this.context.repoPath);
    return dir
      ? { context: { ...this.context, repoPath: dir }, explicitDir: true }
      : { context: { ...this.context }, explicitDir: false };
  }

  private markCallStarted(callId: string, track: CallTrack): void {
    this.startedCalls.delete(callId);
    if (this.maxTrackedCallIds <= 0) {
      this.hasEvictedCalls = true;
      if (!this.pendingCalls.has(callId)) {
        this.pendingSubagents.delete(callId);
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
  private isMirroredMessage(source: MessageSource, role: string, text: string): boolean {
    const pending = this.pendingMirror;
    if (pending && pending.role === role && pending.text === text) {
      if (pending.source !== source) {
        pending.count -= 1;
        if (pending.count === 0) this.pendingMirror = undefined;
        return true;
      }
      pending.count += 1;
      return false;
    }
    this.pendingMirror = { source, role, text, count: 1 };
    return false;
  }

  private messageEvent(
    source: MessageSource,
    id: string,
    ts: number,
    role: "user" | "assistant" | "system" | "developer",
    rawText: string,
  ): RawAgentEvent[] {
    const text = scrubCodexMessageText(rawText, role);
    if (!text) {
      // A scrubbed-away record still ends the pending mirror run, so it can't pair across it.
      this.pendingMirror = undefined;
      return [];
    }
    if (this.isMirroredMessage(source, role, text)) return [];
    return [{ id, ts, kind: "message", role, text, context: { ...this.context } }];
  }

  private compromiseCall(callId: string, track: CallTrack): void {
    track.compromised = true;
    this.pendingCalls.delete(callId);
    this.pendingSubagents.delete(callId);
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
    command: string | undefined,
    filePath: string | undefined,
    call: { context: EventContext; explicitDir: boolean },
    hasInternalConflict = false,
  ): RawAgentEvent[] {
    if (this.evictedCallIds.has(callId)) {
      // Fail closed symmetrically for all start forms (`exec_command_begin`, `function_call`,
      // `custom_tool_call`, `local_shell_call`) when this call_id was previously evicted.
      return [];
    }
    const { context, explicitDir } = call;
    const dir = context.repoPath;
    const normalizedCommand = normalizeCommand(command);
    const normalizedName = pickString(name) ?? "tool";
    // A relative file belongs to THIS start's directory: resolve it there (keeping dot segments and
    // symlinks for the drift guard) before it is retained next to other starts' paths. Without an
    // absolute directory it stays relative and fails closed downstream.
    const absFile = filePath !== undefined ? (resolveCallDir(filePath, dir) ?? filePath) : undefined;
    const pending = this.pendingCalls.get(callId);
    const prior = pending?.track ?? this.startedCalls.get(callId);
    if (prior?.compromised) {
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
      command: normalizedCommand,
      overflowed: false,
      completed: false,
      compromised: false,
    };

    // Fail closed if this start supplies conflicting command/path fields or disagrees with an
    // already-observed non-empty command for the same call_id.
    const hasCommandConflict =
      hasInternalConflict ||
      (prior !== undefined &&
        track.command !== undefined &&
        normalizedCommand !== undefined &&
        track.command !== normalizedCommand);
    if (hasCommandConflict) {
      this.compromiseCall(callId, track);
      return [];
    }

    // Merge missing command and security-relevant metadata into the track and pending call BEFORE
    // deduplicating a mirrored start, so a mirror supplying a blocked command (or missing
    // file/cwd/toolName) is never dropped before the completion inherits it.
    if (normalizedCommand !== undefined && track.command === undefined) {
      track.command = normalizedCommand;
    }

    // A mirrored start (function_call vs. exec_command_begin) is dropped only when its effective
    // directory (implicit session cwd or explicit workdir) and file were already observed for this
    // call. A changed session cwd between two implicit starts is therefore a new, emitted directory.
    const dirSeen = dir === undefined || track.observedDirs.includes(dir);
    const fileSeen = absFile === undefined || track.observedFiles.includes(absFile);
    if (dir !== undefined) {
      recordObserved(track, track.observedDirs, dir);
      if (track.primaryDir === undefined) track.primaryDir = dir;
    }
    if (explicitDir && track.firstExplicitDir === undefined) track.firstExplicitDir = dir;
    if (absFile !== undefined) {
      recordObserved(track, track.observedFiles, absFile);
      if (track.primaryFile === undefined) track.primaryFile = absFile;
    }

    if (pending) {
      let metadataUpdated = false;
      if (pending.name === "tool" && normalizedName !== "tool") {
        pending.name = normalizedName;
        metadataUpdated = true;
      }
      if (track.command !== undefined && pending.command === undefined) {
        pending.command = track.command;
        metadataUpdated = true;
      }
      if (absFile !== undefined && pending.filePath === undefined) {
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

    if (prior && dirSeen && fileSeen) return [];

    const effectiveName = pending?.name ?? normalizedName;
    const effectiveCommand = normalizedCommand ?? track.command ?? pending?.command;
    const summary = formatToolCallSummary(effectiveName, effectiveCommand, filePath);
    // A start arriving after its call already completed is still emitted but opens no new call.
    if (!prior) {
      this.setPendingCall(callId, {
        name: effectiveName,
        command: effectiveCommand,
        filePath: absFile,
        summary,
        context: { ...context },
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
    // The emitted start carries only its own directory and file (O(1)); the completion carries the
    // call's full observed set, built once from the track.
    const eventContext = cloneContext(context);
    if (track.overflowed) eventContext.observedPathsOverflowed = true;
    return [
      {
        id: `${id}:call`,
        ts,
        kind: "tool_call",
        toolName: effectiveName,
        summary,
        filePath: absFile,
        command: effectiveCommand,
        context: eventContext,
      },
    ];
  }

  private finishToolCall(id: string, ts: number, callId: string, output: string): RawAgentEvent[] {
    if (this.evictedCallIds.has(callId)) return [];
    const call = this.pendingCalls.get(callId);
    if (!call) return [];
    this.pendingCalls.delete(callId);
    if (call.track.compromised) return [];
    call.track.completed = true;
    if (!this.startedCalls.has(callId)) {
      // If this call was previously evicted from `startedCalls` while still pending (e.g.
      // `maxTrackedCallIds < maxPendingCalls`), tombstone it upon completion so a late mirror
      // cannot reopen it after it leaves `pendingCalls`.
      this.pendingSubagents.delete(callId);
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
    const filePath = call.filePath ?? track.primaryFile;
    const command = call.command ?? track.command;
    const extraPaths = [
      ...[...dirs].filter((observed) => observed !== repoPath),
      ...track.observedFiles.filter((observed) => observed !== track.primaryFile),
    ];
    if (extraPaths.length > 0) context.extraPaths = extraPaths;
    if (track.overflowed) context.observedPathsOverflowed = true;
    return [
      {
        id: `${id}:out`,
        ts,
        kind: "tool_call",
        toolName: call.name,
        summary: `${call.summary} (completed)`,
        filePath,
        command,
        rawStdout: output || undefined,
        context,
      },
    ];
  }

  parseLine(rawLine: string, fallbackTs = Date.now()): RawAgentEvent[] {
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
    const ts = parseTs(record.timestamp, fallbackTs);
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
      const cwd = pickString(payload.cwd);
      const git =
        payload.git && typeof payload.git === "object"
          ? (payload.git as Record<string, unknown>)
          : undefined;
      const branch = typeof git?.branch === "string" ? git.branch : undefined;
      this.context = {
        ...this.context,
        repoPath: cwd ?? this.context.repoPath,
        branch: branch ?? this.context.branch,
      };
      return [];
    }

    if (record.type === "event_msg") {
      const msgType = typeof payload.type === "string" ? payload.type : "";
      if (msgType === "user_message" && typeof payload.message === "string") {
        return this.messageEvent("event_msg", `${id}:user`, ts, "user", payload.message);
      }
      if (msgType === "agent_message" && typeof payload.message === "string") {
        return this.messageEvent("event_msg", `${id}:agent`, ts, "assistant", payload.message);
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
        const command = commandToString(payload.command);
        return this.startToolCall(
          id, ts, callId, "exec_command", command, undefined,
          this.callContext(payload.workdir, payload.cwd),
        );
      }
      if (msgType === "exec_command_end" && typeof payload.call_id === "string") {
        const output = pickString(payload.aggregated_output, payload.formatted_output, payload.stdout) ?? "";
        return this.finishToolCall(id, ts, payload.call_id, output);
      }
      return [];
    }

    if (record.type === "response_item") {
      const itemType = typeof payload.type === "string" ? payload.type : "";

      if (itemType === "message") {
        const roleRaw = typeof payload.role === "string" ? payload.role : "assistant";
        const role =
          roleRaw === "user" || roleRaw === "assistant" || roleRaw === "system" || roleRaw === "developer"
            ? roleRaw
            : "assistant";
        return this.messageEvent("response_item", `${id}:msg`, ts, role, extractCodexContentText(payload.content));
      }

      if (itemType === "local_shell_call") {
        const action =
          payload.action && typeof payload.action === "object" && !Array.isArray(payload.action)
            ? (payload.action as Record<string, unknown>)
            : {};
        const callId = pickString(payload.call_id, payload.id) ?? id;
        return this.startToolCall(
          id, ts, callId, "local_shell", commandToString(action.command), undefined,
          this.callContext(action.working_directory, action.workdir, payload.workdir, payload.cwd),
        );
      }

      if (itemType === "function_call" || itemType === "custom_tool_call") {
        const name = pickString(payload.name) ?? "tool";
        const callId = typeof payload.call_id === "string" ? payload.call_id : id;
        const args = parseJsonSafe(payload.arguments ?? payload.input);
        const call = this.callContext(args?.workdir, args?.cwd, payload.workdir, payload.cwd);
        const context = call.context;

        if (name === "spawn_agent" || name === "subagent") {
          if (
            this.evictedCallIds.has(callId) ||
            this.pendingCalls.get(callId)?.track.compromised ||
            this.startedCalls.get(callId)?.compromised ||
            (this.hasEvictedCallIdOverflow && !this.pendingSubagents.has(callId))
          ) {
            return [];
          }
          const title =
            (typeof args?.role === "string" && args.role) ||
            (typeof args?.title === "string" && args.title) ||
            "Codex subagent";
          this.setPendingSubagent(callId, { title, parentEventId: id, context });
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
              context: { ...context },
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

        const cmdArg = typeof args?.cmd === "string" ? normalizeCommand(args.cmd) : undefined;
        const commandArg = commandToString(args?.command);
        const pathArg = typeof args?.path === "string" ? args.path : undefined;
        const filePathArg = typeof args?.file_path === "string" ? args.file_path : undefined;
        const hasInternalConflict =
          (cmdArg !== undefined && commandArg !== undefined && cmdArg !== commandArg) ||
          (pathArg !== undefined && filePathArg !== undefined && pathArg !== filePathArg);
        const command = cmdArg ?? commandArg;
        const filePath = pathArg ?? filePathArg;
        return this.startToolCall(id, ts, callId, name, command, filePath, call, hasInternalConflict);
      }

      if (itemType === "function_call_output" || itemType === "custom_tool_call_output") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : "";
        const output = typeof payload.output === "string" ? payload.output : "";

        if (this.evictedCallIds.has(callId)) {
          return [];
        }

        const sub = this.pendingSubagents.get(callId);
        if (sub) {
          this.pendingSubagents.delete(callId);
          return [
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
              context: { ...sub.context },
            },
          ];
        }

        return this.finishToolCall(id, ts, callId, output);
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
  dev: number;
  ino: number;
  parser: CodexSessionParser;
}

export class CodexCliAdapter implements PublisherAdapter {
  readonly kind = "codex" as const;
  private readonly sessionsDir?: string;
  private readonly pollIntervalMs: number;
  private readonly historyReadChunk?: StreamJsonlOptions["readChunk"];
  private readonly historyLstatFn: (path: string) => Stats;
  private readonly historyFstatFn: (fd: number) => Stats;
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, CodexHistoryHandoff>();

  constructor(options: CodexAdapterOptions = {}) {
    this.sessionsDir = options.sessionsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.historyReadChunk = options.historyReadChunk;
    this.historyLstatFn = options.historyLstatSync ?? ((path) => lstatSync(path));
    this.historyFstatFn = options.historyFstatSync ?? ((fd) => fstatSync(fd));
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
    const fd = openSync(
      session.sourceLocation,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    const parser = new CodexSessionParser();
    const events: RawAgentEvent[] = [];
    let dev: number;
    let ino: number;
    let consumedOffset = 0;
    let minObservedSize = 0;
    try {
      const st = this.historyFstatFn(fd);
      if (!st.isFile() || st.dev !== pathStat.dev || st.ino !== pathStat.ino) {
        throw new SourceLostError(`Codex session source identity changed during open: ${session.sourceLocation}`);
      }
      if (st.nlink === 0) {
        throw new SourceLostError("Codex session source has been unlinked");
      }
      if (session.pinnedDev !== undefined && st.dev !== session.pinnedDev) {
        throw new SourceLostError("Codex session source device does not match pin");
      }
      if (session.pinnedIno !== undefined && st.ino !== session.pinnedIno) {
        throw new SourceLostError("Codex session source inode does not match pin");
      }
      if (st.size < pathStat.size) {
        throw new SourceLostError(`Codex session source shrunk during open: ${session.sourceLocation}`);
      }
      dev = st.dev;
      ino = st.ino;
      const targetSize = st.size;
      const result = streamCompleteJsonlLinesFromFd(
        fd,
        (trimmed) => {
          events.push(...parser.parseLine(trimmed));
        },
        { maxBytes: targetSize, readChunk: this.historyReadChunk, parseCompleteFinalLine: true },
      );
      if (result.eofEarly) {
        throw new SourceLostError(`Codex session source truncated during read: ${session.sourceLocation}`);
      }
      consumedOffset = result.consumedOffset;
      minObservedSize = Math.max(targetSize, pathStat.size, result.bytesRead);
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
            (session.pinnedDev !== undefined && session.pinnedDev !== candidate.dev) ||
            (session.pinnedIno !== undefined && session.pinnedIno !== candidate.ino)
          ) {
            throw new SourceLostError("Source file identity does not match history handoff");
          }
          handoff = candidate;
        }
      }
    }

    const parser = handoff?.parser ?? new CodexSessionParser();
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
      minObservedSize: session.startOffset === undefined ? handoff?.minObservedSize : undefined,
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
