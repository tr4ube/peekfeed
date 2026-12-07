import { createHash, randomUUID } from "node:crypto";
import { lstatSync, readdirSync, realpathSync, type BigIntStats } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { EventContext, RawAgentEvent, RawSubagentEvent } from "../core/model.ts";
import { stripSystemReminders } from "./claude.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
  OVERFLOW_OFFENDING_PATH,
  verifyPathsWorkspaceContainment,
  WorkspaceDriftError,
} from "./drift-guard.ts";
import {
  DEFAULT_MAX_HISTORY_BYTES,
  DEFAULT_MAX_HISTORY_EVENTS,
  DEFAULT_MAX_HISTORY_LINES,
  HistoryLimitError,
  JsonlFileTailer,
  SourceLostError,
  streamPinnedJsonlPrefixForHandoff,
} from "./jsonl-tailer.ts";
import { sameStatId, statMtimeMs } from "./stat-id.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

export interface AntigravityAdapterOptions {
  /** Opt-in directory of conversation folders and/or direct JSONL transcript files. */
  brainDir?: string;
  pollIntervalMs?: number;
  /** Optional post-open lstat hook for testing watch() handoff validation failures. */
  watchPostOpenLstatSync?: (path: string) => BigIntStats;
  maxHistoryBytes?: number;
  maxHistoryLines?: number;
  maxHistoryEvents?: number;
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

export interface AntigravityToolCallPathEvidence {
  /** All extracted and cwd-composed paths for live containment checking. */
  allPaths: string[];
  /** Absolute paths, including relative `Path` composed against absolute `Cwd`/`cwd`. */
  absolutePaths: string[];
  /** True when a relative `Cwd`/`cwd` or a relative `Path` lacking any absolute `Cwd`/`cwd` was present. */
  hasUnanchoredRelative: boolean;
}

export function extractAntigravityToolCallPathEvidence(
  args: Record<string, unknown> | undefined,
): AntigravityToolCallPathEvidence {
  if (!args) {
    return { allPaths: [], absolutePaths: [], hasUnanchoredRelative: false };
  }
  const cwdPrimary = nonEmptyString(args.Cwd);
  const cwdAlt = nonEmptyString(args.cwd);
  const filePath = nonEmptyString(args.Path);
  const cwds = [cwdPrimary, cwdAlt].filter((base): base is string => base !== undefined);
  const allPaths: string[] = [];
  const absolutePaths: string[] = [];
  const addAll = (candidate: string | undefined) => {
    if (candidate !== undefined && !allPaths.includes(candidate)) {
      allPaths.push(candidate);
    }
  };
  const addAbs = (candidate: string | undefined) => {
    if (candidate !== undefined && isAbsolute(candidate) && !absolutePaths.includes(candidate)) {
      absolutePaths.push(candidate);
    }
  };
  addAll(cwdPrimary);
  addAll(cwdAlt);
  addAbs(cwdPrimary);
  addAbs(cwdAlt);

  let hasUnanchoredRelative =
    (cwdPrimary !== undefined && !isAbsolute(cwdPrimary)) ||
    (cwdAlt !== undefined && !isAbsolute(cwdAlt));

  if (filePath !== undefined) {
    if (isAbsolute(filePath)) {
      addAll(filePath);
      addAbs(filePath);
    } else if (cwds.length > 0) {
      let anchoredToAbsoluteBase = false;
      for (const base of cwds) {
        const composed = `${base}${base.endsWith(sep) || base.endsWith("/") ? "" : sep}${filePath}`;
        addAll(composed);
        if (isAbsolute(base)) {
          addAbs(composed);
          anchoredToAbsoluteBase = true;
        }
      }
      if (!anchoredToAbsoluteBase) {
        hasUnanchoredRelative = true;
      }
    } else {
      // No Cwd/cwd present: keep bare relative Path for workspace-root containment check,
      // and mark unanchored so discovery fails closed.
      addAll(filePath);
      hasUnanchoredRelative = true;
    }
  }
  return { allPaths, absolutePaths, hasUnanchoredRelative };
}

function extractToolCallPaths(args: Record<string, unknown> | undefined): string[] {
  return extractAntigravityToolCallPathEvidence(args).allPaths;
}

/** Maximum distinct path strings retained from a single Antigravity record before failing closed. */
export const MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD = 64;
/** Maximum total path references retained across all emitted events of a single Antigravity record. */
export const MAX_ANTIGRAVITY_PATH_REFS_PER_RECORD = 512;

export interface AntigravityRawLinePathEvidence {
  paths: string[];
  overflowed: boolean;
}

function extractAntigravityRecordPathEvidence(
  record: Record<string, unknown>,
  maxDistinctPaths = MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD,
): AntigravityRawLinePathEvidence {
  if (record.type !== "PLANNER_RESPONSE" || !Array.isArray(record.tool_calls)) {
    return { paths: [], overflowed: false };
  }
  const paths: string[] = [];
  const seen = new Set<string>();
  for (const call of record.tool_calls) {
    const args = asRecord(asRecord(call)?.args);
    for (const path of extractToolCallPaths(args)) {
      if (!seen.has(path)) {
        if (paths.length >= maxDistinctPaths) {
          return { paths, overflowed: true };
        }
        seen.add(path);
        paths.push(path);
      }
    }
  }
  return { paths, overflowed: false };
}

export function extractAntigravityRawLinePathEvidence(
  rawLine: string,
  maxDistinctPaths = MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD,
): AntigravityRawLinePathEvidence {
  let record: Record<string, unknown> | undefined;
  try {
    record = asRecord(JSON.parse(rawLine));
  } catch {
    return { paths: [], overflowed: false };
  }
  return record
    ? extractAntigravityRecordPathEvidence(record, maxDistinctPaths)
    : { paths: [], overflowed: false };
}

export function extractAntigravityRawLinePaths(rawLine: string): string[] {
  return extractAntigravityRawLinePathEvidence(rawLine).paths;
}

function mergeExtraPaths(
  context: EventContext | undefined,
  extra: readonly string[],
): EventContext | undefined {
  if (extra.length === 0) return context;
  const merged: string[] = context?.extraPaths ? [...context.extraPaths] : [];
  const seen = new Set<string>(merged);
  if (context?.repoPath !== undefined) seen.add(context.repoPath);
  for (const path of extra) {
    if (!seen.has(path)) {
      seen.add(path);
      merged.push(path);
    }
  }
  if (merged.length === 0) return context;
  return {
    ...(context ?? {}),
    extraPaths: merged,
  };
}

function collectEventPathRefs(event: RawAgentEvent): string[] {
  const refs: string[] = [];
  if (event.context?.repoPath !== undefined) refs.push(event.context.repoPath);
  if (event.context?.sourcePath !== undefined) refs.push(event.context.sourcePath);
  if (event.context?.extraPaths) refs.push(...event.context.extraPaths);
  if ((event.kind === "tool_call" || event.kind === "file_change") && event.filePath !== undefined) {
    refs.push(event.filePath);
  }
  return refs;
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
  const cwdPrimary = nonEmptyString(args?.Cwd);
  const cwdAlt = nonEmptyString(args?.cwd);
  const cwd = cwdPrimary ?? cwdAlt;
  const allCallPaths = extractToolCallPaths(args);
  const summary = scrubText(unwrapArgString(args?.toolSummary));
  const buildContext = (emittedFilePath?: string): EventContext | undefined => {
    const extraPaths = allCallPaths.filter(
      (path) => path !== cwd && path !== emittedFilePath,
    );
    if (!cwd && extraPaths.length === 0) return undefined;
    return {
      ...(cwd ? { repoPath: cwd } : {}),
      ...(extraPaths.length > 0 ? { extraPaths } : {}),
    };
  };

  switch (name) {
    case "edit_file":
    case "write_file": {
      if (!filePath) return undefined;
      const context = buildContext(filePath);
      return {
        id, ts, kind: "file_change", filePath,
        ...(context ? { context } : {}),
        changeType: name === "write_file" ? "create" : "modify",
        diffSummary: name,
      };
    }
    case "run_command": {
      const command = nonEmptyString(args?.CommandLine);
      const shortCommand = scrubText(command).slice(0, 80);
      const context = buildContext(undefined);
      return {
        id, ts, kind: "tool_call", toolName: name, command,
        ...(context ? { context } : {}),
        summary: summary || shortCommand || "run_command call",
      };
    }
    case "read_file": {
      const context = buildContext(filePath);
      return {
        id, ts, kind: "tool_call", toolName: name, filePath,
        ...(context ? { context } : {}),
        summary: filePath ? `Read ${filePath}` : "read_file call",
      };
    }
    case "update_steps": {
      let rawSteps: unknown = args?.steps;
      if (typeof rawSteps === "string") {
        try { rawSteps = JSON.parse(rawSteps); } catch { rawSteps = undefined; }
      }
      if (!Array.isArray(rawSteps)) break;
      const steps = rawSteps.map(asRecord);
      const context = buildContext(undefined);
      const goal = scrubText(steps.find((step) => step?.status === "in_progress")?.title);
      if (goal) return { id, ts, kind: "goal_update", goal, ...(context ? { context } : {}) };
      const done = steps.filter((step) => step?.status === "done" || step?.status === "completed").length;
      return { id, ts, kind: "tool_call", toolName: name, ...(context ? { context } : {}), summary: `${done}/${steps.length} steps done` };
    }
    case "mcp_t3-code_delegate_task":
    case "invoke_subagent": {
      const role = scrubText(unwrapArgString(args?.Role));
      const taskId = nonEmptyString(args?.taskId);
      const context = buildContext(undefined);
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
  const context = buildContext(filePath);
  return { id, ts, kind: "tool_call", toolName: name, summary: summary || `${name} call`, filePath, ...(context ? { context } : {}) };
}

export class AntigravitySessionParser {
  private readonly unindexedPrefix = `agy-unindexed-${randomUUID()}`;
  private unindexedSequence = 0;
  private _lastRecordOverflowed = false;
  private _overflowCount = 0;

  /** True when the most recent `parseLine()` call failed closed due to path evidence overflow. */
  get lastRecordOverflowed(): boolean {
    return this._lastRecordOverflowed;
  }

  /** Total number of records that failed closed due to path evidence overflow on this parser. */
  get overflowCount(): number {
    return this._overflowCount;
  }

  private recordOverflow(): RawAgentEvent[] {
    this._lastRecordOverflowed = true;
    this._overflowCount += 1;
    return [];
  }

  parseLine(
    rawLine: string,
    fallbackTs = Date.now(),
    options: { preserveOmittedTimestamp?: boolean } = {},
  ): RawAgentEvent[] {
    this._lastRecordOverflowed = false;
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

    const distinctPaths = new Set<string>();
    const droppedPaths: string[] = [];
    const seenDropped = new Set<string>();
    let ownPathRefs = 0;

    const trackDistinctPath = (path: string): boolean => {
      if (distinctPaths.has(path)) return true;
      if (distinctPaths.size >= MAX_ANTIGRAVITY_DISTINCT_PATHS_PER_RECORD) {
        return false;
      }
      distinctPaths.add(path);
      return true;
    };

    if (Array.isArray(record.tool_calls)) {
      for (let i = 0; i < record.tool_calls.length; i += 1) {
        const call = record.tool_calls[i];
        const id = `${baseId}-${i}`;
        const event = parseToolCall(call, id, ts, text ? messageId : id);
        if (event) {
          const eventRefs = collectEventPathRefs(event);
          for (const path of eventRefs) {
            if (!trackDistinctPath(path)) {
              return this.recordOverflow();
            }
          }
          ownPathRefs += eventRefs.length;
          events.push(event);
        } else {
          const args = asRecord(asRecord(call)?.args);
          for (const path of extractToolCallPaths(args)) {
            if (!trackDistinctPath(path)) {
              return this.recordOverflow();
            }
            if (!seenDropped.has(path)) {
              seenDropped.add(path);
              droppedPaths.push(path);
            }
          }
        }
        if (
          ownPathRefs + events.length * droppedPaths.length >
          MAX_ANTIGRAVITY_PATH_REFS_PER_RECORD
        ) {
          return this.recordOverflow();
        }
      }
    }
    if (droppedPaths.length > 0 && events.length > 0) {
      if (
        ownPathRefs + events.length * droppedPaths.length >
        MAX_ANTIGRAVITY_PATH_REFS_PER_RECORD
      ) {
        return this.recordOverflow();
      }
      for (const event of events) {
        const merged = mergeExtraPaths(event.context, droppedPaths);
        if (merged) event.context = merged;
      }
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
  private readonly maxHistoryBytes: number;
  private readonly maxHistoryLines: number;
  private readonly maxHistoryEvents: number;
  private readonly historyHandoffs = new WeakMap<
    SessionDescriptor,
    {
      sourceLocation: string;
      canonicalPath: string;
      offset: number;
      minObservedSize: number;
      dev: bigint;
      ino: bigint;
      prefixSha256: string;
      trailingPendingBytes?: Buffer;
      parser: AntigravitySessionParser;
      invalidated?: boolean;
    }
  >();

  constructor(options: AntigravityAdapterOptions = {}) {
    this.brainDir = options.brainDir ? resolve(options.brainDir) : undefined;
    this.pollIntervalMs = options.pollIntervalMs ?? 200;
    this.watchPostOpenLstatFn =
      options.watchPostOpenLstatSync ?? ((path) => lstatSync(path, { bigint: true }));
    this.maxHistoryBytes = options.maxHistoryBytes ?? DEFAULT_MAX_HISTORY_BYTES;
    this.maxHistoryLines = options.maxHistoryLines ?? DEFAULT_MAX_HISTORY_LINES;
    this.maxHistoryEvents = options.maxHistoryEvents ?? DEFAULT_MAX_HISTORY_EVENTS;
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
          sessions.push(describeFile(filePath, undefined, statMtimeMs(stat)));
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
    const root = this.canonicalBrainDir();
    const { path, stat } = checkedSource(session.sourceLocation, root);
    if (session.pinnedDev !== undefined && !sameStatId(session.pinnedDev, stat.dev)) {
      throw new SourceLostError("Antigravity transcript device does not match pin");
    }
    if (session.pinnedIno !== undefined && !sameStatId(session.pinnedIno, stat.ino)) {
      throw new SourceLostError("Antigravity transcript inode does not match pin");
    }
    const parser = new AntigravitySessionParser();
    const events: RawAgentEvent[] = [];
    const { handoffOffset, prefixSha256, bytesRead, bytesReadSha256, trailingPendingBytes, minObservedSize, dev, ino } =
      streamPinnedJsonlPrefixForHandoff(
        path,
        {
          pinnedDev: session.pinnedDev ?? stat.dev,
          pinnedIno: session.pinnedIno ?? stat.ino,
          maxFileBytes: this.maxHistoryBytes,
          maxLines: this.maxHistoryLines,
        },
        (trimmed) => {
          if (canonicalWorkspaceRoot !== undefined) {
            const rawEvidence = extractAntigravityRawLinePathEvidence(trimmed);
            if (rawEvidence.overflowed) {
              throw new WorkspaceDriftError(OVERFLOW_OFFENDING_PATH);
            }
            if (rawEvidence.paths.length > 0) {
              const rawCheck = verifyPathsWorkspaceContainment(rawEvidence.paths, canonicalWorkspaceRoot);
              if (!rawCheck.allowed) {
                throw new WorkspaceDriftError(rawCheck.offendingPath);
              }
            }
          }
          const recordEvents = parser.parseLine(trimmed, Date.now(), { preserveOmittedTimestamp: true });
          if (parser.lastRecordOverflowed) {
            if (canonicalWorkspaceRoot !== undefined) {
              throw new WorkspaceDriftError(OVERFLOW_OFFENDING_PATH);
            }
            return;
          }
          if (recordEvents.length === 0) return;
          if (canonicalWorkspaceRoot !== undefined) {
            const check = checkRecordBatchContainment(recordEvents, canonicalWorkspaceRoot);
            if (!check.allowed) {
              throw new WorkspaceDriftError(check.offendingPath);
            }
          }
          if (events.length + recordEvents.length > this.maxHistoryEvents) {
            throw new HistoryLimitError(
              `Transcript history exceeds maximum event count of ${this.maxHistoryEvents}; share with --from-now instead`,
            );
          }
          for (const ev of recordEvents) {
            events.push(ev);
          }
        },
      );
    const post = checkedSource(session.sourceLocation, root);
    if (post.path !== path || post.stat.dev !== dev || post.stat.ino !== ino) {
      throw new SourceLostError("Antigravity transcript changed during history read");
    }
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      canonicalPath: path,
      offset: bytesRead ?? handoffOffset,
      minObservedSize,
      dev,
      ino,
      prefixSha256: bytesReadSha256 ?? prefixSha256,
      trailingPendingBytes,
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

    const root = this.canonicalBrainDir();
    const source = resolve(session.sourceLocation);
    const { path, stat } = checkedSource(source, root);
    if (
      handoff &&
      (handoff.canonicalPath !== path ||
        !sameStatId(stat.dev, handoff.dev) ||
        !sameStatId(stat.ino, handoff.ino))
    ) {
      throw new SourceLostError("Antigravity transcript changed between readHistory and watch");
    }
    const expectedDev = session.pinnedDev ?? handoff?.dev ?? stat.dev;
    const expectedIno = session.pinnedIno ?? handoff?.ino ?? stat.ino;
    if (!sameStatId(expectedDev, stat.dev) || !sameStatId(expectedIno, stat.ino)) {
      throw new SourceLostError("Antigravity transcript identity does not match pin");
    }
    const parser = handoff?.parser ?? new AntigravitySessionParser();
    const tailer = new JsonlFileTailer(path, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: expectedDev,
      pinnedIno: expectedIno,
      startOffset: session.startOffset ?? handoff?.offset,
      minObservedSize: session.startOffset === undefined ? handoff?.minObservedSize : undefined,
      expectedPrefixSha256: handoff?.prefixSha256,
      initialPendingBytes: session.startOffset === undefined ? handoff?.trailingPendingBytes : undefined,
      verifyPrefixContinuity: true,
      continuityMode: handoff ? "full" : "anchor",
    });
    if (handoff && this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }
    let stopped = false;
    let starting = true;
    let parserMutated = false;
    let startupError: Error | undefined;
    let stop: (() => void) | undefined;
    try {
      let currentStat: BigIntStats;
      try {
        currentStat = this.watchPostOpenLstatFn(path);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP") {
          throw new SourceLostError("Antigravity transcript disappeared before live tailing");
        }
        throw err;
      }
      if (!sameFile(currentStat, stat)) {
        throw new SourceLostError("Antigravity transcript changed before live tailing");
      }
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
      stop = tailer.start((line) => {
        if (stopped) return;
        try {
          const current = checkedSource(source, root);
          if (current.path !== path || !sameFile(current.stat, stat)) {
            throw new SourceLostError("Antigravity transcript changed during live tailing");
          }
        } catch (error) {
          fail(error instanceof Error ? error : new Error(String(error)));
          return;
        }
        if (canonicalWorkspaceRoot !== undefined) {
          const rawEvidence = extractAntigravityRawLinePathEvidence(line);
          if (rawEvidence.overflowed) {
            fail(new WorkspaceDriftError(OVERFLOW_OFFENDING_PATH));
            return;
          }
          if (rawEvidence.paths.length > 0) {
            const rawCheck = verifyPathsWorkspaceContainment(rawEvidence.paths, canonicalWorkspaceRoot);
            if (!rawCheck.allowed) {
              fail(new WorkspaceDriftError(rawCheck.offendingPath));
              return;
            }
          }
        }
        parserMutated = true;
        const recordEvents = parser.parseLine(line);
        if (parser.lastRecordOverflowed) {
          if (canonicalWorkspaceRoot !== undefined) {
            fail(new WorkspaceDriftError(OVERFLOW_OFFENDING_PATH));
          }
          return;
        }
        if (recordEvents.length === 0) return;
        if (canonicalWorkspaceRoot !== undefined) {
          const check = checkRecordBatchContainment(recordEvents, canonicalWorkspaceRoot);
          if (!check.allowed) {
            fail(new WorkspaceDriftError(check.offendingPath));
            return;
          }
        }
        for (const event of recordEvents) {
          if (stopped) break;
          onEvent(event);
        }
      }, fail);
      starting = false;
      // start() may detect a change in its synchronous first drain.
      if (startupError) {
        throw startupError;
      }
      if (stopped) stop();
    } catch (err) {
      stopped = true;
      if (handoff) {
        if (parserMutated) {
          handoff.invalidated = true;
        }
        if (!this.historyHandoffs.has(session)) {
          this.historyHandoffs.set(session, handoff);
        }
      }
      if (stop) {
        stop();
      } else {
        tailer.stop();
      }
      throw err;
    }
    if (!handoff && pendingHandoff !== undefined && this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }
    return () => {
      stopped = true;
      stop?.();
    };
  }
}
