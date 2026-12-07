import { createHash, randomUUID } from "node:crypto";
import {
  closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, realpathSync,
  type BigIntStats,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { RawAgentEvent, RawSubagentEvent } from "../core/model.ts";
import { stripSystemReminders } from "./claude.ts";
import {
  DEFAULT_MAX_LIVE_LINE_BYTES,
  JsonlFileTailer,
  SourceLostError,
  fileIdentityEqual,
  isUnlinkedStat,
  statSizeToSafeNumber,
  streamCompleteJsonlLinesFromFd,
} from "./jsonl-tailer.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

export interface AntigravityAdapterOptions {
  /** Opt-in directory of conversation folders and/or direct JSONL transcript files. */
  brainDir?: string;
  pollIntervalMs?: number;
  /** Optional post-open lstat hook for testing watch() handoff validation failures. */
  watchPostOpenLstatSync?: (path: string) => BigIntStats;
}

// Capture recognized tag prefixes even when their attributes or closing ">" are truncated.
// A bracketed identifier such as RULE[/path/with>chars.md] is consumed as a unit so ">" or "/"
// inside it is never mistaken for the tag end or a self-closing "/>". An unterminated "[" stops
// the match without a ">" so callers fail closed.
const INTERNAL_TAG = /<\s*(\/?)\s*(ADDITIONAL_METADATA|CONTEXT_SUMMARY|t3_context|t3_code_instructions|runtime_info|RULE|user_rules|USER_SETTINGS_CHANGE|system-reminder|SYSTEM_MESSAGE)(?=[\s/\[>]|$)\s*(\[[^\]]*\])?(?:(?:[^<>"'\[]|"[^"]*"|'[^']*'|\[[^\]]*\])*(>))?/gi;
const USER_REQUEST_TAG = /<\s*(\/?)\s*USER_REQUEST\s*>/gi;
const DELEGATED_TASK = /^Delegated task (\S+) \(([^\r\n]*?)\) \[([^\]\r\n]+)\]:/;

function cleanWhitespace(text: string): string {
  return text.replace(/\r\n/g, "\n").replace(/[ \t]+$/gm, "").replace(/\n{3,}/g, "\n\n").trim();
}

function stripInternalBlocks(text: string): string {
  const openTags: string[] = [];
  const visible: string[] = [];
  let cursor = 0;
  for (const match of text.matchAll(INTERNAL_TAG)) {
    if (openTags.length === 0) visible.push(text.slice(cursor, match.index));
    // Treat malformed tags and mismatched closes conservatively.
    if (!match[4]) return visible.join("");
    // Track the exact bracketed identifier so only an identical closing tag pops the block.
    const key = match[2]!.toLowerCase() + (match[3] ?? "");
    if (!match[1]) {
      if (!/\/\s*>$/.test(match[0])) openTags.push(key);
    } else if (openTags.at(-1) === key) {
      openTags.pop();
    }
    cursor = match.index + match[0].length;
  }
  if (openTags.length === 0) visible.push(text.slice(cursor));
  return visible.join("");
}

function scrubText(value: unknown): string {
  return typeof value === "string"
    ? cleanWhitespace(stripSystemReminders(stripInternalBlocks(value)))
    : "";
}

export function sanitizeAntigravityUserContent(raw: string): string {
  const visible = scrubText(raw);
  const requests: string[] = [];
  let depth = 0;
  let cursor = 0;
  let request = "";
  for (const match of visible.matchAll(USER_REQUEST_TAG)) {
    if (depth > 0) request += visible.slice(cursor, match.index);
    cursor = match.index + match[0].length;
    if (!match[1]) {
      depth += 1;
    } else if (depth > 0 && --depth === 0) {
      requests.push(cleanWhitespace(request));
      request = "";
    }
  }
  if (depth > 0) requests.push(cleanWhitespace(request + visible.slice(cursor)));
  return requests.length > 0 ? requests.filter(Boolean).join("\n\n") : visible;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function unwrapArgString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  let text = value;
  if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) {
    try {
      const parsed = JSON.parse(text);
      if (typeof parsed === "string") text = parsed;
    } catch {
      // Keep original string if not valid JSON string literal.
    }
  }
  return text.trim() ? text : undefined;
}

function nonEmptyString(value: unknown): string | undefined {
  return unwrapArgString(value);
}

/** Maximum valid ECMAScript Date time value in milliseconds (±8.64e15). */
const MAX_VALID_DATE_MS = 8_640_000_000_000_000;

function parseTimestamp(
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

function childIdForTask(taskId: string): string {
  return `agy-task-${createHash("sha256").update(taskId).digest("hex").slice(0, 32)}`;
}

function parseToolCall(
  call: unknown,
  id: string,
  ts: number,
  parentEventId: string,
): RawAgentEvent | undefined {
  const tool = asRecord(call);
  const name = scrubText(tool?.name);
  if (!name) return undefined;
  const args = asRecord(tool?.args);
  const filePath = nonEmptyString(args?.Path);
  const cwd = nonEmptyString(args?.Cwd ?? args?.cwd);
  const summary = scrubText(unwrapArgString(args?.toolSummary));
  const context = cwd ? { repoPath: cwd } : undefined;

  switch (name) {
    case "edit_file":
    case "write_file":
      if (!filePath) return undefined;
      return {
        id, ts, kind: "file_change", filePath,
        ...(context ? { context } : {}),
        changeType: name === "write_file" ? "create" : "modify",
        diffSummary: name,
      };
    case "run_command": {
      const command = nonEmptyString(args?.CommandLine);
      const shortCommand = scrubText(command).slice(0, 80);
      return {
        id, ts, kind: "tool_call", toolName: name, command,
        ...(context ? { context } : {}),
        summary: summary || shortCommand || "run_command call",
      };
    }
    case "read_file":
      return {
        id, ts, kind: "tool_call", toolName: name, filePath,
        ...(context ? { context } : {}),
        summary: filePath ? `Read ${filePath}` : "read_file call",
      };
    case "update_steps": {
      let rawSteps: unknown = args?.steps;
      if (typeof rawSteps === "string") {
        try { rawSteps = JSON.parse(rawSteps); } catch { rawSteps = undefined; }
      }
      if (!Array.isArray(rawSteps)) break;
      const steps = rawSteps.map(asRecord);
      const goal = scrubText(steps.find((step) => step?.status === "in_progress")?.title);
      if (goal) return { id, ts, kind: "goal_update", goal, ...(context ? { context } : {}) };
      const done = steps.filter((step) => step?.status === "done" || step?.status === "completed").length;
      return { id, ts, kind: "tool_call", toolName: name, ...(context ? { context } : {}), summary: `${done}/${steps.length} steps done` };
    }
    case "mcp_t3-code_delegate_task":
    case "invoke_subagent": {
      const role = scrubText(unwrapArgString(args?.Role));
      const taskId = nonEmptyString(args?.taskId);
      return {
        id, ts, kind: "subagent_event", parentEventId,
        childId: taskId ? childIdForTask(taskId) : id,
        ...(context ? { context } : {}),
        title: (scrubText(unwrapArgString(args?.title)) || role || "Subagent task").slice(0, 80),
        status: "running",
        summary: summary || role,
      };
    }
  }
  return { id, ts, kind: "tool_call", toolName: name, summary: summary || `${name} call`, filePath, ...(context ? { context } : {}) };
}

export class AntigravitySessionParser {
  private readonly unindexedPrefix = `agy-unindexed-${randomUUID()}`;
  private unindexedSequence = 0;

  parseLine(
    rawLine: string,
    fallbackTs = Date.now(),
    options: { preserveOmittedTimestamp?: boolean } = {},
  ): RawAgentEvent[] {
    let record: Record<string, unknown> | undefined;
    try {
      record = asRecord(JSON.parse(rawLine));
    } catch {
      return [];
    }
    if (!record || (record.type !== "USER_INPUT" && record.type !== "PLANNER_RESPONSE")) return [];

    const baseId = Number.isSafeInteger(record.step_index)
      ? `agy-${record.step_index}`
      : `${this.unindexedPrefix}-${++this.unindexedSequence}`;
    const hasTimestamp = Object.prototype.hasOwnProperty.call(record, "created_at");
    const { ts, timestampOmitted } = parseTimestamp(
      record.created_at,
      hasTimestamp,
      fallbackTs,
      options.preserveOmittedTimestamp ?? false,
    );
    const finish = (list: RawAgentEvent[]): RawAgentEvent[] => {
      if (timestampOmitted) {
        for (const ev of list) {
          ev.timestampOmitted = true;
        }
      }
      return list;
    };
    if (record.type === "USER_INPUT") {
      const cleaned = typeof record.content === "string" ? sanitizeAntigravityUserContent(record.content) : "";
      if (!cleaned) return [];
      const delegation = DELEGATED_TASK.exec(cleaned);
      if (delegation) {
        const [, taskId, title, status] = delegation;
        const event: RawSubagentEvent = {
          id: `${baseId}-subagent`,
          ts,
          kind: "subagent_event",
          parentEventId: baseId,
          childId: childIdForTask(taskId!),
          title: scrubText(title).slice(0, 80) || "Subagent task",
          status: status === "completed" ? "done" : status === "failed" ? "failed" : "running",
          summary: scrubText(cleaned.slice(delegation[0].length)).slice(0, 280),
        };
        return finish([event]);
      }
      return finish([{ id: `${baseId}-user`, ts, kind: "message", role: "user", text: cleaned }]);
    }

    const events: RawAgentEvent[] = [];
    const text = scrubText(record.content);
    const messageId = `${baseId}-assistant`;
    if (text) events.push({ id: messageId, ts, kind: "message", role: "assistant", text });
    if (Array.isArray(record.tool_calls)) {
      record.tool_calls.forEach((call, i) => {
        const id = `${baseId}-${i}`;
        const event = parseToolCall(call, id, ts, text ? messageId : id);
        if (event) events.push(event);
      });
    }
    return finish(events);
  }
}

function isWithin(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function sameFile(actual: BigIntStats, expected: BigIntStats): boolean {
  return actual.isFile() && actual.dev === expected.dev && actual.ino === expected.ino;
}

function checkedSource(filePath: string, root?: string): { path: string; stat: BigIntStats } {
  const stat = lstatSync(filePath, { bigint: true });
  if (!stat.isFile()) throw new Error("Antigravity transcript must be a regular file");
  const path = realpathSync(filePath);
  if (root !== undefined && !isWithin(root, path)) {
    throw new Error("Antigravity transcript is outside brainDir");
  }
  if (!sameFile(lstatSync(path, { bigint: true }), stat)) {
    throw new Error("Antigravity transcript changed during path validation");
  }
  return { path, stat };
}

interface AntigravityHistoryState {
  sourceLocation: string;
  canonicalPath: string;
  offset: number;
  minObservedSize: number;
  prefixSha256: string;
  trailingPendingBytes?: Buffer;
  dev: bigint;
  ino: bigint;
  parser: AntigravitySessionParser;
}

function describeFile(filePath: string, title?: string, updatedAt?: number): SessionDescriptor {
  const logDir = dirname(filePath);
  const generatedDir = dirname(logDir);
  const nestedTranscript = basename(filePath) === "transcript.jsonl" &&
    basename(logDir) === "logs" && basename(generatedDir) === ".system_generated";
  const sessionId = nestedTranscript ? basename(dirname(generatedDir)) : basename(filePath, ".jsonl");
  return {
    kind: "custom",
    sessionId,
    title: title ?? `Antigravity (${sessionId})`,
    sourceLocation: filePath,
    updatedAt,
  };
}

export class AntigravityTranscriptAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly brainDir?: string;
  private readonly pollIntervalMs: number;
  private readonly watchPostOpenLstatFn: (path: string) => BigIntStats;
  private readonly historyStates = new WeakMap<SessionDescriptor, AntigravityHistoryState>();

  constructor(options: AntigravityAdapterOptions = {}) {
    this.brainDir = options.brainDir ? resolve(options.brainDir) : undefined;
    this.pollIntervalMs = options.pollIntervalMs ?? 200;
    this.watchPostOpenLstatFn =
      options.watchPostOpenLstatSync ?? ((path) => lstatSync(path, { bigint: true }));
  }

  static descriptorForFile(filePath: string, title?: string): SessionDescriptor {
    let updatedAt: number | undefined;
    try {
      const stat = lstatSync(filePath);
      if (stat.isFile()) updatedAt = stat.mtimeMs;
    } catch {
      // A descriptor can be created before its source exists.
    }
    return describeFile(filePath, title, updatedAt);
  }

  private canonicalBrainDir(): string | undefined {
    if (this.brainDir === undefined) return undefined;
    if (!lstatSync(this.brainDir).isDirectory()) {
      throw new Error("Antigravity brainDir must be a directory");
    }
    return realpathSync(this.brainDir);
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    const sessions: SessionDescriptor[] = [];
    try {
      const root = this.canonicalBrainDir();
      if (root === undefined) return [];
      for (const entry of readdirSync(root, { withFileTypes: true })) {
        try {
          let filePath = join(root, entry.name);
          if (entry.isDirectory()) {
            const generated = join(filePath, ".system_generated");
            const logs = join(generated, "logs");
            if (!lstatSync(generated).isDirectory() || !lstatSync(logs).isDirectory()) continue;
            filePath = join(logs, "transcript.jsonl");
          } else if (!entry.isFile() || !entry.name.endsWith(".jsonl")) {
            continue;
          }
          const { stat } = checkedSource(filePath, root);
          sessions.push(describeFile(filePath, undefined, Number(stat.mtimeMs)));
        } catch {
          // Skip incomplete, inaccessible, or unsafe transcript paths.
        }
      }
    } catch {
      return [];
    }
    return sessions.sort((a, b) => b.updatedAt! - a.updatedAt!);
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    this.historyStates.delete(session);
    const { path, stat } = checkedSource(session.sourceLocation, this.canonicalBrainDir());
    const statSize = statSizeToSafeNumber(stat);
    const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    const parser = new AntigravitySessionParser();
    const events: RawAgentEvent[] = [];
    let dev: bigint;
    let ino: bigint;
    let offset = 0;
    let prefixSha256 = "";
    let minObservedSize = 0;
    let trailingPendingBytes: Buffer | undefined;
    try {
      const opened = fstatSync(fd, { bigint: true });
      if (!sameFile(opened, stat)) {
        throw new SourceLostError("Antigravity transcript changed before history read");
      }
      if (isUnlinkedStat(opened)) {
        throw new SourceLostError("Antigravity transcript has been unlinked");
      }
      if (session.pinnedDev !== undefined && !fileIdentityEqual(opened.dev, session.pinnedDev)) {
        throw new SourceLostError("Antigravity transcript device does not match pin");
      }
      if (session.pinnedIno !== undefined && !fileIdentityEqual(opened.ino, session.pinnedIno)) {
        throw new SourceLostError("Antigravity transcript inode does not match pin");
      }
      const openedSize = statSizeToSafeNumber(opened);
      if (openedSize < statSize) {
        throw new SourceLostError("Antigravity transcript shrunk before history read");
      }
      dev = opened.dev;
      ino = opened.ino;
      const result = streamCompleteJsonlLinesFromFd(
        fd,
        (trimmed) => {
          for (const ev of parser.parseLine(trimmed, Date.now(), { preserveOmittedTimestamp: true })) {
            events.push(ev);
          }
        },
        {
          maxBytes: openedSize,
          maxLineBytes: DEFAULT_MAX_LIVE_LINE_BYTES,
          parseCompleteFinalLine: true,
        },
      );
      if (result.eofEarly) {
        throw new SourceLostError("Antigravity transcript truncated during history read");
      }
      offset = result.bytesRead;
      prefixSha256 = result.bytesReadSha256;
      trailingPendingBytes = result.trailingPendingBytes;
      minObservedSize = Math.max(openedSize, statSize, result.bytesRead);
    } finally {
      closeSync(fd);
    }
    this.historyStates.set(session, {
      sourceLocation: session.sourceLocation,
      canonicalPath: path,
      offset,
      minObservedSize,
      prefixSha256,
      trailingPendingBytes,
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
    let handoff: AntigravityHistoryState | undefined;
    if (session.startOffset !== undefined) {
      this.historyStates.delete(session);
    } else {
      const candidate = this.historyStates.get(session);
      if (candidate) {
        if (candidate.sourceLocation !== session.sourceLocation) {
          this.historyStates.delete(session);
        } else {
          if (
            (session.pinnedDev !== undefined && !fileIdentityEqual(session.pinnedDev, candidate.dev)) ||
            (session.pinnedIno !== undefined && !fileIdentityEqual(session.pinnedIno, candidate.ino))
          ) {
            throw new SourceLostError("Antigravity transcript identity does not match history handoff");
          }
          handoff = candidate;
        }
      }
    }

    const root = this.canonicalBrainDir();
    const source = resolve(session.sourceLocation);
    const { path, stat } = checkedSource(source, root);
    if (
      handoff &&
      (handoff.canonicalPath !== path ||
        !fileIdentityEqual(stat.dev, handoff.dev) ||
        !fileIdentityEqual(stat.ino, handoff.ino))
    ) {
      throw new SourceLostError("Antigravity transcript changed between readHistory and watch");
    }

    const parser = handoff?.parser ?? new AntigravitySessionParser();
    const tailer = new JsonlFileTailer(path, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev ?? stat.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino ?? stat.ino,
      startOffset: session.startOffset ?? handoff?.offset,
      minObservedSize: session.startOffset === undefined ? handoff?.minObservedSize : undefined,
      expectedPrefixSha256: session.startOffset === undefined ? handoff?.prefixSha256 : undefined,
      expectedPrefixBytes: session.startOffset === undefined ? handoff?.offset : undefined,
      initialPendingBytes: session.startOffset === undefined ? handoff?.trailingPendingBytes : undefined,
    });
    let returnedHandle = false;
    try {
      let postOpenStat: BigIntStats;
      try {
        postOpenStat = this.watchPostOpenLstatFn(path);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException)?.code;
        if (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP") {
          throw new SourceLostError("Antigravity transcript disappeared before live tailing");
        }
        throw error;
      }
      if (!sameFile(postOpenStat, stat)) {
        throw new SourceLostError("Antigravity transcript changed before live tailing");
      }
      // Consume the handoff only after pinned open/validation succeeds, and strictly before
      // tailer.start() synchronously drains records and invokes onEvent.
      if (handoff) {
        this.historyStates.delete(session);
      }
      let stopped = false;
      const fail = (error: Error) => {
        if (stopped) return;
        stopped = true;
        tailer.stop();
        onError?.(error);
      };
      const stop = tailer.start((line) => {
        if (stopped) return;
        try {
          const current = checkedSource(source, root);
          if (current.path !== path || !sameFile(current.stat, stat)) {
            throw new Error("Antigravity transcript changed during live tailing");
          }
        } catch (error) {
          fail(error instanceof Error ? error : new Error(String(error)));
          return;
        }
        for (const event of parser.parseLine(line)) {
          if (stopped) break;
          onEvent(event);
        }
      }, fail);
      // start() may detect a change in its synchronous first drain.
      if (stopped) stop();
      returnedHandle = true;
      return () => {
        stopped = true;
        stop();
      };
    } finally {
      if (!returnedHandle) {
        tailer.stop();
      }
    }
  }
}
