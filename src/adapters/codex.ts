import { readdirSync, statSync } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import type { EventContext, RawAgentEvent } from "../core/model.ts";
import { stripSystemReminders } from "./claude.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
  verifyContextWorkspaceContainment,
  WorkspaceDriftError,
} from "./drift-guard.ts";
import {
  DEFAULT_MAX_HISTORY_BYTES,
  DEFAULT_MAX_HISTORY_EVENTS,
  DEFAULT_MAX_HISTORY_LINES,
  DEFAULT_MAX_PREFIX_VERIFY_BYTES,
  HistoryLimitError,
  JsonlFileTailer,
  SourceLostError,
  streamPinnedJsonlPrefixForHandoff,
  streamPinnedJsonlPrefixForHandoffAsync,
} from "./jsonl-tailer.ts";
import { sameStatId } from "./stat-id.ts";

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

function commandToString(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(String).join(" ");
  return undefined;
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
  /** More than MAX_OBSERVED_PATHS_PER_CALL distinct paths were named; the lists are incomplete. */
  overflowed: boolean;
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

type MessageSource = "event_msg" | "response_item";
export const MAX_TRACKED_CALL_IDS = 4096;
export const MAX_PENDING_CALLS = 4096;
export const MAX_PENDING_SUBAGENTS = 1024;
/** Cap on distinct observed directories + files retained per call; beyond it the call fails closed. */
const MAX_OBSERVED_PATHS_PER_CALL = 64;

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
  private context: EventContext = {};
  private readonly pendingCalls = new Map<string, PendingCall>();
  private readonly pendingSubagents = new Map<
    string,
    { title: string; parentEventId: string; context: EventContext; preShare?: boolean }
  >();
  /** call_ids that already completed, retained (bounded FIFO) to dedupe late mirrored starts. */
  private readonly startedCalls = new Map<string, CallTrack>();
  /**
   * The current run of identical emitted messages still awaiting their mirror from the other
   * record source. Scoped to the current turn: cleared by any turn/tool boundary or other message.
   */
  private pendingMirror: { source: MessageSource; role: string; text: string; count: number } | undefined;
  private seq = 0;

  get currentContext(): EventContext {
    return cloneContext(this.context);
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
    }
    for (const sub of this.pendingSubagents.values()) {
      sub.preShare = true;
      sub.title = "Prior subagent";
    }
  }

  private callContext(...dirs: unknown[]): { context: EventContext; explicitDir: boolean } {
    const dir = resolveCallDir(pickString(...dirs), this.context.repoPath);
    const base = cloneContext(this.context);
    return dir
      ? { context: { ...base, repoPath: dir }, explicitDir: true }
      : { context: base, explicitDir: false };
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
    subagent: { title: string; parentEventId: string; context: EventContext; preShare?: boolean },
  ): void {
    this.pendingSubagents.delete(callId);
    if (this.pendingSubagents.size >= MAX_PENDING_SUBAGENTS) {
      const oldest = this.pendingSubagents.keys().next().value;
      if (oldest !== undefined) {
        this.pendingSubagents.delete(oldest);
      }
    }
    this.pendingSubagents.set(callId, subagent);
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
    return [{ id, ts, kind: "message", role, text, context: cloneContext(this.context) }];
  }

  private startToolCall(
    id: string,
    ts: number,
    callId: string,
    name: string,
    command: string | undefined,
    filePath: string | undefined,
    call: { context: EventContext; explicitDir: boolean },
  ): RawAgentEvent[] {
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
      observedDirs: [],
      observedFiles: [],
      overflowed: false,
    };

    // A mirrored start (function_call vs. exec_command_begin) is dropped only when its effective
    // directory (implicit session cwd or explicit workdir) and file were already observed for this
    // call. A changed session cwd between two implicit starts is therefore a new, emitted directory.
    const dirSeen = dir === undefined || track.observedDirs.includes(dir);
    const fileSeen = absFile === undefined || track.observedFiles.includes(absFile);
    if (dir !== undefined) recordObserved(track, track.observedDirs, dir);
    if (explicitDir && track.firstExplicitDir === undefined) track.firstExplicitDir = dir;
    if (absFile !== undefined) recordObserved(track, track.observedFiles, absFile);
    if (prior && dirSeen && fileSeen) return [];

    name = pending && !pending.preShare ? pending.name : name;
    command = command ?? pending?.command;
    const summary = command
      ? `${name}: ${command.length > 80 ? `${command.slice(0, 77)}...` : command}`
      : filePath
        ? `${name} ${filePath}`
        : `${name} call`;
    // A start arriving after its call already completed is still emitted but opens no new call.
    if (!prior) {
      this.setPendingCall(callId, {
        name,
        command,
        filePath: absFile,
        summary,
        context: { ...context },
        track,
      });
    } else if (pending) {
      if (command && !pending.command && !pending.preShare) {
        pending.command = command;
        pending.summary = summary;
      }
      if (absFile !== undefined && track.primaryFile === undefined) {
        track.primaryFile = absFile;
        if (!pending.preShare) {
          pending.filePath = absFile;
        }
      }
    } else {
      this.recordCompletedCall(callId, track);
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
        toolName: name,
        summary,
        filePath: absFile,
        command,
        context: eventContext,
      },
    ];
  }

  private finishToolCall(id: string, ts: number, callId: string, output: string): RawAgentEvent[] {
    const call = this.pendingCalls.get(callId);
    if (!call) return [];
    this.pendingCalls.delete(callId);
    this.recordCompletedCall(callId, call.track);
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
    // For calls opened before the `from_now` cutoff, suppress historical display fields while
    // retaining ALL observed directories and files in `context` for drift/blocklist checks.
    const filePath = call.preShare ? undefined : (call.filePath ?? track.primaryFile);
    const extraPathSet = new Set<string>(context.extraPaths ?? []);
    for (const observed of dirs) {
      if (observed !== repoPath) extraPathSet.add(observed);
    }
    for (const observed of track.observedFiles) {
      if (call.preShare || observed !== track.primaryFile) extraPathSet.add(observed);
    }
    if (call.preShare && track.primaryFile !== undefined) {
      extraPathSet.add(track.primaryFile);
    }
    const extraPaths = [...extraPathSet];
    if (extraPaths.length > 0) context.extraPaths = extraPaths;
    else delete context.extraPaths;
    if (track.overflowed) context.observedPathsOverflowed = true;
    return [
      {
        id: `${id}:out`,
        ts,
        kind: "tool_call",
        toolName: call.preShare ? "prior_tool_call" : call.name,
        summary: call.preShare ? "Prior tool call (completed)" : `${call.summary} (completed)`,
        filePath,
        command: call.preShare ? undefined : call.command,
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
      const projectPath = pickString(payload.projectPath);
      const effectiveDir = cwd ?? projectPath;
      const git =
        payload.git && typeof payload.git === "object"
          ? (payload.git as Record<string, unknown>)
          : undefined;
      const branch = typeof git?.branch === "string" ? git.branch : undefined;
      const nextContext: EventContext = {
        ...this.context,
        branch: branch ?? this.context.branch,
      };
      if (effectiveDir !== undefined) {
        nextContext.repoPath = effectiveDir;
        if (cwd !== undefined && projectPath !== undefined && projectPath !== cwd) {
          nextContext.extraPaths = [projectPath];
        } else {
          delete nextContext.extraPaths;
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
            context: cloneContext(this.context),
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
              context: cloneContext(context),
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

        const command = typeof args?.cmd === "string" ? args.cmd : commandToString(args?.command);
        const filePath =
          typeof args?.path === "string"
            ? args.path
            : typeof args?.file_path === "string"
              ? args.file_path
              : undefined;
        return this.startToolCall(id, ts, callId, name, command, filePath, call);
      }

      if (itemType === "function_call_output" || itemType === "custom_tool_call_output") {
        const callId = typeof payload.call_id === "string" ? payload.call_id : "";
        const output = typeof payload.output === "string" ? payload.output : "";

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
              context: cloneContext(sub.context),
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
  dev: bigint;
  ino: bigint;
  prefixSha256: string;
  parser: CodexSessionParser;
  invalidated?: boolean;
}

export class CodexCliAdapter implements PublisherAdapter {
  readonly kind = "codex" as const;
  private readonly sessionsDir?: string;
  private readonly pollIntervalMs: number;
  private readonly maxHistoryBytes: number;
  private readonly maxHistoryLines: number;
  private readonly maxHistoryEvents: number;
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, CodexHistoryHandoff>();

  constructor(options: CodexAdapterOptions = {}) {
    this.sessionsDir = options.sessionsDir;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.maxHistoryBytes = options.maxHistoryBytes ?? DEFAULT_MAX_HISTORY_BYTES;
    this.maxHistoryLines = options.maxHistoryLines ?? DEFAULT_MAX_HISTORY_LINES;
    this.maxHistoryEvents = options.maxHistoryEvents ?? DEFAULT_MAX_HISTORY_EVENTS;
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
        (trimmed) => {
          const recordEvents = parser.parseLine(trimmed);
          if (canonicalWorkspaceRoot !== undefined) {
            const ctxCheck = verifyContextWorkspaceContainment(
              parser.currentContext,
              canonicalWorkspaceRoot,
            );
            if (!ctxCheck.allowed) {
              throw new WorkspaceDriftError(ctxCheck.offendingPath);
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
        },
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
    const { handoffOffset, prefixSha256, dev, ino } = streamed;

    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      dev,
      ino,
      prefixSha256,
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

    const handoff =
      session.startOffset === undefined &&
      pendingHandoff !== undefined &&
      pendingHandoff.sourceLocation === session.sourceLocation &&
      (session.pinnedDev === undefined || sameStatId(session.pinnedDev, pendingHandoff.dev)) &&
      (session.pinnedIno === undefined || sameStatId(session.pinnedIno, pendingHandoff.ino))
        ? pendingHandoff
        : undefined;

    if (handoff?.invalidated) {
      throw new SourceLostError(
        "History handoff was invalidated by a previous failed watch; re-read history before retrying",
      );
    }

    const parser = handoff?.parser ?? new CodexSessionParser();
    let primedDev: bigint | undefined;
    let primedIno: bigint | undefined;
    let primedOffset: number | undefined;
    let primedPrefixSha256: string | undefined;
    let fromNowCutoffOffset: number | undefined;
    let deferredMissing = false;
    if (!handoff && canonicalWorkspaceRoot !== undefined) {
      const explicitMaxBytes =
        session.startOffset !== undefined
          ? (session.startOffset < 0 ? 0 : session.startOffset)
          : undefined;
      try {
        const { handoffOffset, prefixSha256, fileSize, dev, ino } =
          await streamPinnedJsonlPrefixForHandoffAsync(
            session.sourceLocation,
            {
              pinnedDev: session.pinnedDev,
              pinnedIno: session.pinnedIno,
              maxBytes: explicitMaxBytes,
              maxFileBytes: DEFAULT_MAX_PREFIX_VERIFY_BYTES,
            },
            (trimmed) => {
              parser.parseLine(trimmed);
            },
          );
        fromNowCutoffOffset = explicitMaxBytes ?? fileSize;
        parser.markPreShareCutoff();
        primedOffset = handoffOffset;
        primedPrefixSha256 = prefixSha256;
        primedDev = dev;
        primedIno = ino;
      } catch (err) {
        if (err instanceof HistoryLimitError) {
          throw new HistoryLimitError(
            `Codex transcript exceeds maximum verifiable size (${DEFAULT_MAX_PREFIX_VERIFY_BYTES} bytes); start a new Codex session to share`,
          );
        }
        const isDeferredMissing =
          session.pinnedDev === undefined &&
          session.pinnedIno === undefined &&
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

    const expectedPrefixSha256 = primedPrefixSha256 ?? handoff?.prefixSha256;
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: deferredMissing ? "start" : "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev ?? primedDev,
      pinnedIno: session.pinnedIno ?? handoff?.ino ?? primedIno,
      startOffset: primedOffset ?? handoff?.offset ?? session.startOffset,
      expectedPrefixSha256,
      verifyPrefixContinuity: true,
      continuityMode: expectedPrefixSha256 !== undefined ? "full" : "anchor",
    });
    let stopped = false;
    let starting = true;
    let parserMutated = false;
    let startupError: Error | undefined;
    let stop: (() => void) | undefined;
    try {
      const fail = (error: Error) => {
        if (stopped) return;
        stopped = true;
        tailer.stop();
        if (starting) {
          startupError ??= error;
          return;
        }
        onError?.(error);
      };
      stop = tailer.start((line, meta) => {
        if (stopped) return;
        parserMutated = true;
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
        if (recordEvents.length === 0) return;
        for (const ev of recordEvents) {
          if (stopped) break;
          onEvent(ev);
        }
      }, fail);
      starting = false;
      if (startupError) {
        throw startupError;
      }
      if (stopped) stop();
    } catch (err) {
      stopped = true;
      if (handoff && parserMutated) {
        handoff.invalidated = true;
      }
      if (stop) {
        stop();
      } else {
        tailer.stop();
      }
      throw err;
    }
    if (this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }
    return () => {
      stopped = true;
      stop?.();
    };
  }
}
