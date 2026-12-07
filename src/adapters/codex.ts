import { lstatSync, readdirSync, statSync } from "node:fs";
import { basename, isAbsolute, join, sep } from "node:path";
import type { EventContext, RawAgentEvent } from "../core/model.ts";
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
  computeHistoryObservedFingerprint,
  JsonlFileTailer,
  normalizeFsPin,
  readPinnedFile,
  SourceLostError,
  type ObservedByteFingerprint,
  type PinnedFsOps,
} from "./jsonl-tailer.ts";

export interface CodexAdapterOptions {
  /**
   * Directory containing Codex CLI rollout JSONL logs (e.g. `<sessionsDir>/YYYY/MM/DD/rollout-*.jsonl`).
   * Kept explicit so tests and users control exactly what path is read.
   */
  sessionsDir?: string;
  pollIntervalMs?: number;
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
}

type MessageSource = "event_msg" | "response_item";
const MAX_TRACKED_CALL_IDS = 4096;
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
    { title: string; parentEventId: string; context: EventContext }
  >();
  /** call_ids that already produced a tool_call start (function_call vs. exec_command_begin). */
  private readonly startedCalls = new Map<string, CallTrack>();
  /**
   * The current run of identical emitted messages still awaiting their mirror from the other
   * record source. Scoped to the current turn: cleared by any turn/tool boundary or other message.
   */
  private pendingMirror: { source: MessageSource; role: string; text: string; count: number } | undefined;
  private seq = 0;

  clone(): CodexSessionParser {
    const copy = new CodexSessionParser();
    copy.context = cloneContext(this.context);
    copy.seq = this.seq;
    if (this.pendingMirror) {
      copy.pendingMirror = { ...this.pendingMirror };
    }
    const clonedTracks = new Map<CallTrack, CallTrack>();
    const cloneTrack = (track: CallTrack): CallTrack => {
      let existing = clonedTracks.get(track);
      if (!existing) {
        existing = {
          ...track,
          observedDirs: [...track.observedDirs],
          observedFiles: [...track.observedFiles],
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
      });
    }
    return copy;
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

    name = pending?.name ?? name;
    command = command ?? pending?.command;
    const summary = command
      ? `${name}: ${command.length > 80 ? `${command.slice(0, 77)}...` : command}`
      : filePath
        ? `${name} ${filePath}`
        : `${name} call`;
    // A start arriving after its call already completed is still emitted but opens no new call.
    if (!prior) {
      this.pendingCalls.set(callId, { name, command, filePath: absFile, summary, context: { ...context }, track });
    } else if (pending) {
      if (command && !pending.command) {
        pending.command = command;
        pending.summary = summary;
      }
      if (absFile !== undefined && track.primaryFile === undefined) {
        track.primaryFile = absFile;
        pending.filePath = absFile;
      }
    }
    this.markCallStarted(callId, track);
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
        command: call.command,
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
          this.pendingSubagents.set(callId, { title, parentEventId: id, context });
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
  observedByteLength: number;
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
    const { raw: fullBuffer, stat: st } = readPinnedFile(session.sourceLocation, {
      pinnedDev: session.pinnedDev,
      pinnedIno: session.pinnedIno,
      fsOps: this.fsOps,
    });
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
        events.push(...parser.parseLine(trimmed));
      }
      cursor = nlIdx + 1;
      nlIdx = fullBuffer.indexOf(0x0a, cursor);
    }

    let handoffOffset = fullBuffer.length;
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
          events.push(...parser.parseLine(trimmed));
        } else {
          // Leave offset at the start of an incomplete trailing line so watch() parses it once finished.
          handoffOffset = cursor;
        }
      }
    }

    const observedByteLength = Math.max(statSizeNumber(st), fullBuffer.length);
    const observedFingerprint = computeHistoryObservedFingerprint(fullBuffer, handoffOffset);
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
      observedFingerprint,
      dev: statDev,
      ino: statIno,
      parser,
    });
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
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
    let handoff = handoffMatches ? samePathAndOffsetHandoff : undefined;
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
    const observedByteLength =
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

    this.beforeTailerStart?.();

    const effectivePinnedDev = handoff !== undefined ? handoff.dev : pinnedDev;
    const effectivePinnedIno = handoff !== undefined ? handoff.ino : pinnedIno;
    const effectiveStrictPin =
      strictPin || effectivePinnedDev !== undefined || effectivePinnedIno !== undefined;

    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: effectivePinnedDev,
      pinnedIno: effectivePinnedIno,
      startOffset: handoff !== undefined ? handoff.offset : session.startOffset,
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
    const parser = handoff ? handoff.parser.clone() : new CodexSessionParser();
    let starting = true;
    let stopped = false;
    let startupError: Error | undefined;
    const initialEvents: RawAgentEvent[] = handoff?.pendingEvents ? [...handoff.pendingEvents] : [];
    let stop: () => void;
    try {
      stop = tailer.start(
        (line) => {
          if (stopped) return;
          for (const ev of parser.parseLine(line)) {
            if (stopped) break;
            if (starting) {
              initialEvents.push(ev);
            } else {
              onEvent(ev);
            }
          }
        },
        (err) => {
          if (stopped) return;
          if (starting && (effectiveStrictPin || err instanceof SourceLostError)) {
            stopped = true;
            tailer.stop();
            startupError = err;
            return;
          }
          onError?.(err);
        },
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
      try {
        onEvent(initialEvents[i]!);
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
    if (pendingHandoff !== undefined) {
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
