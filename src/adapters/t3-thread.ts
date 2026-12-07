import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { promisify } from "node:util";
import type { RawAgentEvent } from "../core/model.ts";
import { PathSourceBlocklist } from "../security/blocklist.ts";
import { PollingSyncBridge } from "./live-sync.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

export interface T3ThreadItem {
  itemId: string;
  position: number;
  type: string;
  status?: string;
  text?: string | null;
  textTruncated?: boolean;
  nextTextOffset?: number | null;
  title?: string | null;
  updatedAt?: string;
  sourceThreadId?: string;
  threadId?: string;
  toolName?: string;
  name?: string;
  summary?: string;
  input?: unknown;
  output?: unknown;
  command?: string;
  aggregatedOutput?: string;
  payload?: unknown;
  [key: string]: unknown;
}

export interface T3ThreadReadResult {
  threadId?: string;
  thread?: {
    threadId?: string;
    title?: string;
    parentThreadId?: string | null;
    [key: string]: unknown;
  };
  items: readonly T3ThreadItem[];
  hasMore: boolean;
  nextPosition: number | null;
  [key: string]: unknown;
}

export interface T3ThreadReadRequest {
  threadId: string;
  environmentId?: string;
  afterPosition?: number;
  itemId?: string;
  textOffset?: number;
}

export type T3ThreadFetcher = (
  request: T3ThreadReadRequest,
  signal?: AbortSignal,
) => Promise<T3ThreadReadResult>;

const SHARED_BLOCKLIST = new PathSourceBlocklist();
const NON_TERMINAL_STATUSES = new Set(["running", "pending", "waiting", "starting", "queued"]);
export const MAX_TEXT_CONTINUATION_PAGES = 32;
export const MAX_HYDRATION_TOTAL_BYTES = 2 * 1024 * 1024;
export const HYDRATION_TRUNCATION_MARKER = "\n...[truncated: exceeded 2 MiB hydration limit]";
export const MAX_ACTIVE_HYDRATIONS = 64;
const MAX_DIFF_HEADER_LENGTH = 4096;
const MAX_DIFF_GIT_SPLIT_CANDIDATES = 16;
const MAX_DIFF_GIT_TOKENS = 32;
export const MAX_OBSERVED_DIFF_PATHS = 64;
const HUNK_HEADER_RE = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@(?:\s|$)/;

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
}

function decodeJson(value: unknown): unknown {
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return value;
  }
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" ? value.trim() || undefined : undefined;
}

function serialize(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  return typeof value === "string" ? value : JSON.stringify(value);
}

function isDelegatedChildThreadId(threadId: unknown): boolean {
  return nonEmptyString(threadId)?.startsWith("thread:delegated-task:") ?? false;
}

function unquoteDiffPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length < 2 || !trimmed.startsWith('"') || !trimmed.endsWith('"')) {
    return trimmed;
  }
  const inner = trimmed.slice(1, -1);
  const chunks: Buffer[] = [];
  let literalStart = 0;

  const flushLiteral = (end: number) => {
    if (end > literalStart) {
      chunks.push(Buffer.from(inner.slice(literalStart, end), "utf8"));
    }
  };

  for (let i = 0; i < inner.length; i += 1) {
    if (inner[i] === "\\" && i + 1 < inner.length) {
      const next = inner[i + 1]!;
      if (next >= "0" && next <= "7") {
        flushLiteral(i);
        const oct = inner.slice(i + 1, i + 4).match(/^[0-7]{1,3}/)?.[0] ?? next;
        chunks.push(Buffer.from([parseInt(oct, 8) & 0xff]));
        i += oct.length;
        literalStart = i + 1;
        continue;
      }
      const mapped =
        next === "a" ? 0x07 :
        next === "b" ? 0x08 :
        next === "f" ? 0x0c :
        next === "t" ? 0x09 :
        next === "n" ? 0x0a :
        next === "r" ? 0x0d :
        next === "v" ? 0x0b :
        next === '"' ? 0x22 :
        next === "\\" ? 0x5c :
        undefined;
      if (mapped !== undefined) {
        flushLiteral(i);
        chunks.push(Buffer.from([mapped]));
        i += 1;
        literalStart = i + 1;
        continue;
      }
    }
  }
  flushLiteral(inner.length);
  return Buffer.concat(chunks).toString("utf8");
}

function normalizeDiffHeaderPaths(raw: string): string[] {
  const unquoted = unquoteDiffPath(raw);
  if (!unquoted || unquoted === "/dev/null") return [];
  const candidates = [unquoted];
  if (/^[ab]\//.test(unquoted)) {
    const stripped = unquoted.slice(2);
    if (stripped && stripped !== "/dev/null") {
      candidates.push(stripped);
    }
  }
  return candidates;
}

interface DiffHeaderInspection {
  blocked: boolean;
  paths: string[];
  overflowed: boolean;
}

function recordDiffPaths(
  paths: readonly string[],
  observedPaths: Set<string>,
  state: { overflowed: boolean },
): boolean {
  for (const path of paths) {
    if (!path) continue;
    if (SHARED_BLOCKLIST.isBlockedPath(path)) {
      return true;
    }
    if (!observedPaths.has(path)) {
      if (observedPaths.size >= MAX_OBSERVED_DIFF_PATHS) {
        state.overflowed = true;
      } else {
        observedPaths.add(path);
      }
    }
  }
  return false;
}

function inspectDiffGitHeader(
  rest: string,
  observedPaths: Set<string>,
  state: { overflowed: boolean },
): boolean {
  if (rest.length > MAX_DIFF_HEADER_LENGTH) {
    return true;
  }
  const trimmed = rest.trim();
  if (!trimmed) return false;

  if (trimmed.includes('"')) {
    let tokenCount = 0;
    const tokenRe = /"(?:\\.|[^"\\])*"|\S+/g;
    for (const match of trimmed.matchAll(tokenRe)) {
      tokenCount += 1;
      if (tokenCount > MAX_DIFF_GIT_TOKENS) {
        return true;
      }
      const token = match[0];
      if (token.startsWith('"') && (token.length < 2 || !token.endsWith('"'))) {
        return true;
      }
      if (recordDiffPaths(normalizeDiffHeaderPaths(token), observedPaths, state)) {
        return true;
      }
    }
    return false;
  }

  if (trimmed.startsWith("a/")) {
    const firstIdx = trimmed.indexOf(" b/", 2);
    if (firstIdx !== -1) {
      const splitIndices: number[] = [];
      let idx = firstIdx;
      while (idx !== -1) {
        splitIndices.push(idx);
        if (splitIndices.length > MAX_DIFF_GIT_SPLIT_CANDIDATES) {
          return true;
        }
        idx = trimmed.indexOf(" b/", idx + 3);
      }
      for (const splitIdx of splitIndices) {
        if (recordDiffPaths(normalizeDiffHeaderPaths(trimmed.slice(0, splitIdx)), observedPaths, state)) {
          return true;
        }
        if (recordDiffPaths(normalizeDiffHeaderPaths(trimmed.slice(splitIdx + 1)), observedPaths, state)) {
          return true;
        }
      }
      return false;
    }
  }

  if (trimmed.length >= 3 && trimmed.length % 2 === 1) {
    const mid = (trimmed.length - 1) / 2;
    if (trimmed[mid] === " ") {
      const half = trimmed.slice(0, mid);
      if (half.includes(" ") && half === trimmed.slice(mid + 1)) {
        if (recordDiffPaths(normalizeDiffHeaderPaths(half), observedPaths, state)) {
          return true;
        }
      }
    }
  }

  let tokenCount = 0;
  for (const match of trimmed.matchAll(/\S+/g)) {
    tokenCount += 1;
    if (tokenCount > MAX_DIFF_GIT_TOKENS) {
      return true;
    }
    if (recordDiffPaths(normalizeDiffHeaderPaths(match[0]), observedPaths, state)) {
      return true;
    }
  }
  return false;
}

function inspectDiffHeaders(text: string): DiffHeaderInspection {
  let oldRemaining = 0;
  let newRemaining = 0;
  const observedPaths = new Set<string>();
  const state = { overflowed: false };

  for (const line of text.split(/\r?\n/)) {
    if (oldRemaining > 0 || newRemaining > 0) {
      const prefix = line[0];
      if (prefix === " " || line.length === 0) {
        if (oldRemaining > 0 && newRemaining > 0) {
          oldRemaining -= 1;
          newRemaining -= 1;
          continue;
        }
      } else if (prefix === "-") {
        if (oldRemaining > 0) {
          oldRemaining -= 1;
          continue;
        }
      } else if (prefix === "+") {
        if (newRemaining > 0) {
          newRemaining -= 1;
          continue;
        }
      } else if (prefix === "\\") {
        continue;
      }
      // Line cannot belong to the active hunk; exit hunk and inspect it as a header line.
      oldRemaining = 0;
      newRemaining = 0;
    }

    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      oldRemaining = hunkMatch[1] === undefined ? 1 : Number(hunkMatch[1]);
      newRemaining = hunkMatch[2] === undefined ? 1 : Number(hunkMatch[2]);
      continue;
    }

    if (line.startsWith("diff --git ")) {
      if (inspectDiffGitHeader(line.slice("diff --git ".length), observedPaths, state)) {
        return { blocked: true, paths: [], overflowed: false };
      }
      continue;
    }
    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      if (line.length > MAX_DIFF_HEADER_LENGTH) {
        return { blocked: true, paths: [], overflowed: false };
      }
      const rawPath = line.slice(4).split("\t", 1)[0]?.trim() ?? "";
      if (recordDiffPaths(normalizeDiffHeaderPaths(rawPath), observedPaths, state)) {
        return { blocked: true, paths: [], overflowed: false };
      }
      continue;
    }
    if (line.startsWith("rename from ") || line.startsWith("rename to ")) {
      if (line.length > MAX_DIFF_HEADER_LENGTH) {
        return { blocked: true, paths: [], overflowed: false };
      }
      const rawPath = line.slice(line.indexOf(" ", 7) + 1).trim();
      if (recordDiffPaths(normalizeDiffHeaderPaths(rawPath), observedPaths, state)) {
        return { blocked: true, paths: [], overflowed: false };
      }
      continue;
    }
    if (line.startsWith("copy from ") || line.startsWith("copy to ")) {
      if (line.length > MAX_DIFF_HEADER_LENGTH) {
        return { blocked: true, paths: [], overflowed: false };
      }
      const rawPath = line.slice(line.indexOf(" ", 5) + 1).trim();
      if (recordDiffPaths(normalizeDiffHeaderPaths(rawPath), observedPaths, state)) {
        return { blocked: true, paths: [], overflowed: false };
      }
    }
  }
  return {
    blocked: false,
    paths: Array.from(observedPaths),
    overflowed: state.overflowed,
  };
}

function referencesBlockedArtifact(values: readonly unknown[]): boolean {
  for (const value of values) {
    if (typeof value !== "string" || !value.trim()) continue;
    if (SHARED_BLOCKLIST.isBlockedPath(value) || SHARED_BLOCKLIST.containsBlockedPathReference(value)) {
      return true;
    }
  }
  return false;
}

function getItemSourceThreadId(item: T3ThreadItem): { valid: boolean; value?: string } {
  const rawSource = item.sourceThreadId;
  const rawThread = item.threadId;
  if (rawSource != null && typeof rawSource !== "string") return { valid: false };
  if (rawThread != null && typeof rawThread !== "string") return { valid: false };
  const sourceId = nonEmptyString(rawSource);
  const threadId = nonEmptyString(rawThread);
  if (rawSource != null && !sourceId) return { valid: false };
  if (rawThread != null && !threadId) return { valid: false };
  if (sourceId && threadId && sourceId !== threadId) return { valid: false };
  return { valid: true, value: sourceId ?? threadId };
}

function truncateUtf8ToBytes(text: string, maxBytes: number): string {
  if (maxBytes <= 0 || text.length === 0) return "";
  // Every UTF-16 code unit encodes to at least 1 UTF-8 byte, so the prefix within maxBytes
  // cannot exceed maxBytes UTF-16 code units. Avoid slicing in the middle of a surrogate pair.
  let sliceEnd = Math.min(text.length, maxBytes);
  if (sliceEnd < text.length) {
    const lastCode = text.charCodeAt(sliceEnd - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      sliceEnd -= 1;
    }
  }
  const candidate = sliceEnd < text.length ? text.slice(0, sliceEnd) : text;
  const buf = Buffer.from(candidate, "utf8");
  if (buf.length <= maxBytes) return candidate;
  let end = maxBytes;
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, end).toString("utf8");
}

function capHydratedText(prefixText: string, prefixBytes: number, nextChunk?: string): string {
  const markerBytes = Buffer.byteLength(HYDRATION_TRUNCATION_MARKER, "utf8");
  const maxContentBytes = Math.max(0, MAX_HYDRATION_TOTAL_BYTES - markerBytes);
  if (prefixBytes >= maxContentBytes) {
    return `${truncateUtf8ToBytes(prefixText, maxContentBytes)}${HYDRATION_TRUNCATION_MARKER}`;
  }
  const remainingBytes = maxContentBytes - prefixBytes;
  const chunkPrefix = nextChunk ? truncateUtf8ToBytes(nextChunk, remainingBytes) : "";
  return `${prefixText}${chunkPrefix}${HYDRATION_TRUNCATION_MARKER}`;
}

function parseItem(item: T3ThreadItem, fallbackTs = Date.now()): RawAgentEvent | undefined {
  const sourceThread = getItemSourceThreadId(item);
  if (!sourceThread.valid) {
    return;
  }
  const timestamp = Date.parse(item.updatedAt ?? "");
  const base = {
    id: item.itemId,
    ts: Number.isFinite(timestamp) ? timestamp : fallbackTs,
    context: sourceThread.value ? { threadId: sourceThread.value } : undefined,
  };
  switch (item.type) {
    case "user_message":
    case "assistant_message": {
      const text = item.text;
      if (!text?.trim() || (item.type === "assistant_message" && /^workspace ready\.?$/i.test(text.trim()))) {
        return;
      }
      const role = item.type === "user_message" ? "user" : "assistant";
      return {
        ...base,
        kind: "message",
        role,
        speaker: { name: role, kind: role === "user" ? "human" : "agent" },
        text,
      };
    }
    case "dynamic_tool":
    case "command_execution": {
      if (item.type === "command_execution" && /^workspace ready\.?$/i.test((item.title ?? "").trim())) {
        return;
      }
      const payload = asRecord(decodeJson(item.payload)) ?? asRecord(decodeJson(item.text));
      const input = decodeJson(item.input ?? payload?.input);
      const args = asRecord(input);
      let commandFromText: string | undefined;
      let stdoutFromText: string | undefined;
      if (item.type === "command_execution" && typeof item.text === "string") {
        const lines = item.text.split(/\r?\n/);
        if (lines[0]?.startsWith("$ ")) {
          commandFromText = lines[0].slice(2).trim() || undefined;
          stdoutFromText = lines.slice(1).join("\n").trim() || undefined;
        }
      }
      const toolName =
        nonEmptyString(item.toolName ?? item.name ?? payload?.toolName ?? payload?.name ?? args?.toolName) ??
        item.type;
      const summary =
        nonEmptyString(item.summary ?? payload?.summary ?? args?.summary ?? args?.description ?? item.title) ??
        toolName;
      const filePath = nonEmptyString(args?.filePath ?? args?.file_path ?? args?.path ?? args?.Path);
      const command = nonEmptyString(
        item.command ?? payload?.command ?? args?.command ?? args?.CommandLine ?? commandFromText,
      );
      const output =
        item.output ?? payload?.output ?? item.aggregatedOutput ?? payload?.aggregatedOutput ?? stdoutFromText;
      const references = [
        toolName,
        summary,
        item.title,
        filePath,
        command,
        serialize(input),
        item.type === "dynamic_tool" && !payload ? item.text : undefined,
      ];
      if (referencesBlockedArtifact(references)) {
        return;
      }
      return {
        ...base,
        kind: "tool_call",
        toolName,
        summary,
        filePath,
        command,
        rawStdout: serialize(output),
      };
    }
    case "file_change": {
      const text = typeof item.text === "string" ? item.text : "";
      const firstLine = text.split(/\r?\n/, 1)[0]?.trim();
      const filePath = nonEmptyString(item.filePath ?? firstLine);
      if (!filePath || referencesBlockedArtifact([filePath, item.title])) {
        return;
      }
      const diffInspection = inspectDiffHeaders(text);
      if (diffInspection.blocked) {
        return;
      }
      const extraPaths = diffInspection.paths.filter((path) => path !== filePath);
      const context =
        base.context || extraPaths.length > 0 || diffInspection.overflowed
          ? {
              ...base.context,
              ...(extraPaths.length > 0 ? { extraPaths } : {}),
              ...(diffInspection.overflowed ? { observedPathsOverflowed: true as const } : {}),
            }
          : undefined;
      const changeType = text.includes("--- /dev/null")
        ? "create"
        : text.includes("+++ /dev/null")
          ? "delete"
          : "modify";
      return {
        ...base,
        ...(context ? { context } : {}),
        kind: "file_change",
        filePath,
        changeType,
        diffPatch: text.includes("\n") ? text : undefined,
      };
    }
    case "subagent": {
      const title = nonEmptyString(item.title) ?? "Subagent";
      const text = typeof item.text === "string" ? item.text.trim() : "";
      if (referencesBlockedArtifact([title])) {
        return;
      }
      const firstLine = text.split(/\r?\n/).find((line) => line.trim().length > 0)?.trim();
      const summary = firstLine ? (firstLine.length > 220 ? `${firstLine.slice(0, 217)}...` : firstLine) : title;
      const status =
        item.status === "completed" ? "done" : item.status === "failed" ? "failed" : "running";
      const parentChildId = nonEmptyString(item.parentChildId ?? item.parentSubagentId);
      return {
        ...base,
        kind: "subagent_event",
        parentEventId: nonEmptyString(item.runId) ?? item.itemId,
        ...(parentChildId ? { parentChildId } : {}),
        childId: nonEmptyString(item.subagentId) ?? item.itemId,
        title,
        status,
        summary,
        rawTranscript: text || undefined,
      };
    }
  }
}

export function parseT3ThreadItems(
  items: readonly T3ThreadItem[],
  _options?: { threadTitle?: string },
): RawAgentEvent[] {
  const events: RawAgentEvent[] = [];
  for (const item of items) {
    const event = parseItem(item);
    if (event) events.push(event);
  }
  return events;
}

const execFileAsync = promisify(execFile);

export function createAcpT3ThreadFetcher(
  options: { nodeBin?: string; entrypoint?: string } = {},
): T3ThreadFetcher {
  const nodeBin = options.nodeBin ?? process.env.T3_ACP_MCP_NODE;
  const entrypoint = options.entrypoint ?? process.env.T3_ACP_MCP_ENTRYPOINT;

  return async (request, signal) => {
    if (!nodeBin) throw new Error("Set T3_ACP_MCP_NODE to the T3 ACP runtime executable");
    if (signal?.aborted) throw new Error("T3 thread read aborted");

    let stdout: string;
    try {
      ({ stdout } = await execFileAsync(
        nodeBin,
        [
          ...(entrypoint ? [entrypoint] : []),
          "acp-mcp-call",
          "t3_thread_read",
          JSON.stringify({ ...request, view: "activity" }),
        ],
        {
          env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
          encoding: "utf8",
          timeout: 30_000,
          maxBuffer: 16 * 1024 * 1024,
          signal,
        },
      ));
    } catch (caught) {
      if (signal?.aborted) {
        throw new Error("T3 thread read aborted");
      }
      // Subprocess errors can contain raw thread output and invocation arguments.
      const code = (caught as NodeJS.ErrnoException).code;
      throw new Error(
        code === undefined ? "T3 thread read command failed" : `T3 thread read command failed (${code})`,
      );
    }

    return unwrapT3ThreadRead(stdout);
  };
}

export function unwrapT3ThreadRead(raw: unknown): T3ThreadReadResult {
  const envelope = asRecord(decodeJson(raw));
  const result = asRecord(envelope?.result) ?? envelope;
  const textContent = Array.isArray(result?.content)
    ? result.content.find((content: unknown) => asRecord(content)?.type === "text")
    : undefined;
  const payload =
    asRecord(result?.structuredContent) ??
    asRecord(decodeJson(asRecord(textContent)?.text)) ??
    result;
  if (
    result?.isError ||
    !payload ||
    !Array.isArray(payload.items) ||
    typeof payload.hasMore !== "boolean" ||
    !(payload.nextPosition === null || Number.isSafeInteger(payload.nextPosition))
  ) {
    throw new Error("Invalid response from t3_thread_read");
  }
  for (const item of payload.items) {
    if (
      !asRecord(item) ||
      !Number.isSafeInteger(item.position) ||
      typeof item.itemId !== "string" ||
      typeof item.type !== "string" ||
      (item.text != null && typeof item.text !== "string") ||
      (item.title != null && typeof item.title !== "string") ||
      (item.updatedAt != null && typeof item.updatedAt !== "string") ||
      (item.sourceThreadId != null && typeof item.sourceThreadId !== "string") ||
      (item.threadId != null && typeof item.threadId !== "string")
    ) {
      throw new Error("Invalid item in t3_thread_read");
    }
  }
  return payload as unknown as T3ThreadReadResult;
}

export interface T3HydrationProgress {
  baseFingerprint: string;
  text: string;
  nextTextOffset: number;
  byteLength: number;
}

export interface T3DeltaCursor {
  afterPosition: number;
  baseline: Map<string, string>;
  positions?: Map<string, number>;
  mutablePositions?: Map<string, number>;
  hydrations?: Map<string, T3HydrationProgress>;
  hydratedFingerprints?: Map<string, string>;
  cappedHydrationFingerprints?: Map<string, string>;
  suppressedPreShareFingerprints?: Map<string, string>;
  unresolvedFloor?: number;
  unresolvedCeiling?: number;
}

interface T3DeltaOptions {
  threadId?: string;
  allowChildThread?: boolean;
}

type T3Update = { event: RawAgentEvent; revision: string };

const CHILD_THREAD_ERROR =
  "Refusing to read a delegated child thread because t3_thread_read marks child results as delivered. Share the parent thread instead.";
const THREAD_MISMATCH_ERROR = "T3 page does not match the shared thread";
const CONTINUATION_SOURCE_MISMATCH_ERROR =
  "T3 continuation chunk sourceThreadId does not match item";

function assertShareableThread(page: T3ThreadReadResult, options?: T3DeltaOptions): void {
  if (
    !options?.allowChildThread &&
    (page.thread?.parentThreadId != null ||
      page.parentThreadId != null ||
      [options?.threadId, page.thread?.threadId, page.threadId].some(isDelegatedChildThreadId))
  ) {
    throw new Error(CHILD_THREAD_ERROR);
  }

  const rawPageThreadId = page.threadId;
  const rawNestedThreadId = page.thread?.threadId;
  if (rawPageThreadId != null && typeof rawPageThreadId !== "string") {
    throw new Error(THREAD_MISMATCH_ERROR);
  }
  if (rawNestedThreadId != null && typeof rawNestedThreadId !== "string") {
    throw new Error(THREAD_MISMATCH_ERROR);
  }
  const pageThreadId = nonEmptyString(rawPageThreadId);
  const nestedThreadId = nonEmptyString(rawNestedThreadId);
  if (pageThreadId && nestedThreadId && pageThreadId !== nestedThreadId) {
    throw new Error(THREAD_MISMATCH_ERROR);
  }
  const expectedThreadId = nonEmptyString(options?.threadId);
  if (expectedThreadId) {
    if (
      (rawPageThreadId != null && pageThreadId !== expectedThreadId) ||
      (rawNestedThreadId != null && nestedThreadId !== expectedThreadId)
    ) {
      throw new Error(THREAD_MISMATCH_ERROR);
    }
  }
}

function isRunningItem(item: T3ThreadItem): boolean {
  return NON_TERMINAL_STATUSES.has(item.status ?? "");
}

function isHydratableItemType(type: string): boolean {
  return type === "user_message" || type === "assistant_message";
}

function isHydratableTruncatedItem(item: T3ThreadItem): boolean {
  return (
    isHydratableItemType(item.type) &&
    getItemSourceThreadId(item).valid &&
    item.textTruncated === true &&
    typeof item.nextTextOffset === "number" &&
    Number.isSafeInteger(item.nextTextOffset) &&
    item.nextTextOffset >= 0
  );
}

function isMutableItem(
  item: T3ThreadItem,
  options?: { requireNextTextOffset?: boolean },
): boolean {
  if (isRunningItem(item)) return true;
  if (!isHydratableItemType(item.type) || !getItemSourceThreadId(item).valid || item.textTruncated !== true) {
    return false;
  }
  if (options?.requireNextTextOffset) {
    return isHydratableTruncatedItem(item);
  }
  return true;
}

function selectMatchingContinuationChunk(
  original: T3ThreadItem,
  candidates: readonly T3ThreadItem[],
  enclosingThreadId: string,
): T3ThreadItem | undefined {
  const sameId = candidates.filter((it) => it.itemId === original.itemId);
  if (sameId.length === 0) return undefined;

  const origSource = getItemSourceThreadId(original);
  if (!origSource.valid) {
    throw new Error(CONTINUATION_SOURCE_MISMATCH_ERROR);
  }
  const expectedEnclosing = nonEmptyString(enclosingThreadId);

  let unspecifiedFallback: T3ThreadItem | undefined;
  let sawConflict = false;

  for (const candidate of sameId) {
    const chunkSource = getItemSourceThreadId(candidate);
    if (!chunkSource.valid) {
      sawConflict = true;
      continue;
    }
    if (origSource.value !== undefined) {
      if (chunkSource.value === origSource.value) {
        return candidate;
      }
      if (chunkSource.value === undefined) {
        unspecifiedFallback ??= candidate;
      } else {
        sawConflict = true;
      }
    } else {
      if (chunkSource.value === undefined) {
        unspecifiedFallback ??= candidate;
      } else if (expectedEnclosing && chunkSource.value === expectedEnclosing) {
        return candidate;
      } else {
        sawConflict = true;
      }
    }
  }

  if (sawConflict) {
    throw new Error(CONTINUATION_SOURCE_MISMATCH_ERROR);
  }
  return unspecifiedFallback;
}

function qualifyThreadId(threadId: string, id: string): string {
  return `${threadId.length}:${threadId}:${id}`;
}

function computeHydrationBaseFingerprint(item: T3ThreadItem): string {
  const itemThreadId =
    typeof item.threadId === "string"
      ? item.threadId
      : item.threadId == null
        ? null
        : `non-string:${typeof item.threadId}`;
  return createHash("sha256")
    .update(
      JSON.stringify([
        item.type,
        item.position,
        item.sourceThreadId ?? null,
        itemThreadId,
        item.updatedAt ?? null,
        item.text ?? "",
        item.nextTextOffset ?? null,
      ]),
    )
    .digest("hex");
}

function collectPageDelta(
  page: T3ThreadReadResult,
  baseline: ReadonlyMap<string, string> | undefined,
  afterPosition: number,
  threadId: string | undefined,
  fallbackTs: number,
  skipItemIndices?: ReadonlySet<number>,
) {
  const updates: T3Update[] = [];
  const pageRevisions = new Map<string, string>();
  const truncatedItemIds: string[] = [];
  const runningItemIds: string[] = [];
  let skipped = 0;
  let highWaterMark = Math.max(afterPosition, page.nextPosition ?? -1);
  let firstMutablePosition = Infinity;

  for (let idx = 0; idx < page.items.length; idx += 1) {
    const item = page.items[idx]!;
    highWaterMark = Math.max(highWaterMark, item.position);
    if (skipItemIndices?.has(idx)) {
      skipped += 1;
      continue;
    }
    if (item.textTruncated === true) truncatedItemIds.push(item.itemId);
    if (isRunningItem(item)) {
      runningItemIds.push(item.itemId);
    }
    if (isMutableItem(item)) {
      firstMutablePosition = Math.min(firstMutablePosition, item.position);
    }

    const event = parseItem(item, fallbackTs);
    if (!event) continue;

    const fallbackThreadId = nonEmptyString(threadId);
    if (fallbackThreadId) {
      event.context = event.context
        ? { ...event.context, threadId: event.context.threadId ?? fallbackThreadId }
        : { threadId: fallbackThreadId };
    }
    // Ignore timestamps so a status-only transition with identical content is a duplicate.
    const { ts: _ts, ...content } = event;
    const revision = createHash("sha256").update(JSON.stringify(content)).digest("hex");
    if ((pageRevisions.get(event.id) ?? baseline?.get(event.id)) === revision) {
      skipped += 1;
    } else {
      updates.push({ event, revision });
      pageRevisions.set(event.id, revision);
    }
  }

  return { updates, skipped, highWaterMark, firstMutablePosition, truncatedItemIds, runningItemIds };
}

export const MAX_TRACKED_ITEMS_PER_THREAD = 5000;
export const MAX_REPLAY_WINDOW_REVISIONS = 10_000;
const MAX_OVERFLOW_OBSERVED_POSITIONS = 10_000;
const REPLAY_WINDOW_CAPACITY_ERROR =
  `T3 thread replay window exceeded maximum tracked revisions (${MAX_REPLAY_WINDOW_REVISIONS}); refusing to evict unverified history`;

function trimMapToMax<K, V>(map: Map<K, V>, max: number): void {
  while (map.size > max) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

interface UnresolvedOverflowState {
  unresolvedFloor?: number;
  unresolvedCeiling?: number;
}

interface OverflowPollTracker {
  remainingFloor: number;
  remainingCeiling: number;
  pendingPositions: Set<number>;
  newOverflowFloor: number;
  newOverflowCeiling: number;
}

function createOverflowPollTracker(
  mutablePositions: Map<string, number>,
  prev: UnresolvedOverflowState | undefined,
): OverflowPollTracker {
  let prevFloor = prev?.unresolvedFloor ?? Infinity;
  let prevCeiling = prev?.unresolvedCeiling ?? (Number.isFinite(prevFloor) ? prevFloor : -Infinity);
  while (mutablePositions.size > MAX_TRACKED_ITEMS_PER_THREAD) {
    const oldest = mutablePositions.entries().next().value;
    if (oldest === undefined) break;
    const [key, pos] = oldest;
    mutablePositions.delete(key);
    prevFloor = Math.min(prevFloor, pos);
    prevCeiling = Math.max(prevCeiling, pos);
  }
  return {
    remainingFloor: prevFloor,
    remainingCeiling: prevCeiling,
    pendingPositions: new Set<number>(),
    newOverflowFloor: Infinity,
    newOverflowCeiling: -Infinity,
  };
}

function observeOverflowPosition(tracker: OverflowPollTracker, pos: number): void {
  if (tracker.remainingFloor > tracker.remainingCeiling) return;
  if (pos < tracker.remainingFloor || pos > tracker.remainingCeiling) return;
  if (pos === tracker.remainingFloor) {
    tracker.remainingFloor += 1;
    while (
      tracker.remainingFloor <= tracker.remainingCeiling &&
      tracker.pendingPositions.delete(tracker.remainingFloor)
    ) {
      tracker.remainingFloor += 1;
    }
  } else if (pos === tracker.remainingCeiling) {
    tracker.remainingCeiling -= 1;
    while (
      tracker.remainingFloor <= tracker.remainingCeiling &&
      tracker.pendingPositions.delete(tracker.remainingCeiling)
    ) {
      tracker.remainingCeiling -= 1;
    }
  } else if (tracker.pendingPositions.size < MAX_OVERFLOW_OBSERVED_POSITIONS) {
    tracker.pendingPositions.add(pos);
  }
}

function applyPageMutableItems(
  mutablePositions: Map<string, number>,
  items: readonly T3ThreadItem[],
  tracker: OverflowPollTracker,
  completedIdsOut?: string[],
  rawItemsForObservation?: readonly T3ThreadItem[],
  options?: { requireNextTextOffset?: boolean },
): void {
  for (const item of rawItemsForObservation ?? items) {
    observeOverflowPosition(tracker, item.position);
  }

  // Last occurrence per itemId wins; process terminal deletions first so freed slots
  // can absorb previously overflowed mutable items in the same page.
  const latestByItem = new Map<string, { position: number; mutable: boolean }>();
  for (const item of items) {
    latestByItem.set(item.itemId, { position: item.position, mutable: isMutableItem(item, options) });
  }

  for (const [itemId, entry] of latestByItem) {
    if (!entry.mutable) {
      mutablePositions.delete(itemId);
      if (completedIdsOut) {
        completedIdsOut.push(itemId);
      }
    }
  }

  for (const [itemId, entry] of latestByItem) {
    if (!entry.mutable) continue;
    if (mutablePositions.has(itemId) || mutablePositions.size < MAX_TRACKED_ITEMS_PER_THREAD) {
      mutablePositions.delete(itemId);
      mutablePositions.set(itemId, entry.position);
    } else {
      tracker.newOverflowFloor = Math.min(tracker.newOverflowFloor, entry.position);
      tracker.newOverflowCeiling = Math.max(tracker.newOverflowCeiling, entry.position);
    }
  }
}

function finalizeOverflowPoll(
  mutablePositions: Map<string, number>,
  tracker: OverflowPollTracker,
): UnresolvedOverflowState {
  while (mutablePositions.size > MAX_TRACKED_ITEMS_PER_THREAD) {
    const oldest = mutablePositions.entries().next().value;
    if (oldest === undefined) break;
    const [key, pos] = oldest;
    mutablePositions.delete(key);
    tracker.newOverflowFloor = Math.min(tracker.newOverflowFloor, pos);
    tracker.newOverflowCeiling = Math.max(tracker.newOverflowCeiling, pos);
  }

  let nextFloor: number;
  let nextCeiling: number;

  if (tracker.remainingFloor <= tracker.remainingCeiling) {
    // At least one integer position in [remainingFloor, remainingCeiling] was not observed.
    nextFloor = Math.min(tracker.remainingFloor, tracker.newOverflowFloor);
    nextCeiling = Math.max(tracker.remainingCeiling, tracker.newOverflowCeiling);
  } else {
    // The previously overflowed range was contiguously covered: every position in it has
    // either completed, been admitted into mutablePositions, or re-overflowed.
    nextFloor = tracker.newOverflowFloor;
    nextCeiling = tracker.newOverflowCeiling;
  }

  return {
    ...(Number.isFinite(nextFloor) ? { unresolvedFloor: nextFloor } : {}),
    ...(Number.isFinite(nextCeiling) && nextCeiling !== nextFloor
      ? { unresolvedCeiling: nextCeiling }
      : {}),
  };
}

function computeTrackerFirstMutable(
  mutablePositions: ReadonlyMap<string, number>,
  tracker: OverflowPollTracker,
): number {
  let first =
    tracker.remainingFloor <= tracker.remainingCeiling
      ? Math.min(tracker.remainingFloor, tracker.newOverflowFloor)
      : tracker.newOverflowFloor;
  for (const pos of mutablePositions.values()) {
    first = Math.min(first, pos);
  }
  return first;
}

function pruneSettledReplayEntries(
  baseline: Map<string, string>,
  positions: Map<string, number>,
  mutablePositions: ReadonlyMap<string, number>,
  settledThrough: number,
  hydrations?: Map<string, T3HydrationProgress>,
  hydratedFingerprints?: Map<string, string>,
  cappedHydrationFingerprints?: Map<string, string>,
  suppressedPreShareFingerprints?: Map<string, string>,
): void {
  for (const id of baseline.keys()) {
    if ((positions.get(id) ?? -1) <= settledThrough && !mutablePositions.has(id)) {
      baseline.delete(id);
      positions.delete(id);
      hydrations?.delete(id);
      hydratedFingerprints?.delete(id);
      cappedHydrationFingerprints?.delete(id);
      suppressedPreShareFingerprints?.delete(id);
    }
  }
  for (const id of positions.keys()) {
    if ((positions.get(id) ?? -1) <= settledThrough && !mutablePositions.has(id)) {
      positions.delete(id);
      hydrations?.delete(id);
      hydratedFingerprints?.delete(id);
      cappedHydrationFingerprints?.delete(id);
      suppressedPreShareFingerprints?.delete(id);
    }
  }
  if (hydrations) {
    for (const id of hydrations.keys()) {
      if ((positions.get(id) ?? -1) <= settledThrough && !mutablePositions.has(id)) {
        hydrations.delete(id);
      }
    }
  }
  if (hydratedFingerprints) {
    for (const id of hydratedFingerprints.keys()) {
      if ((positions.get(id) ?? -1) <= settledThrough && !mutablePositions.has(id)) {
        hydratedFingerprints.delete(id);
      }
    }
  }
  if (cappedHydrationFingerprints) {
    for (const id of cappedHydrationFingerprints.keys()) {
      if ((positions.get(id) ?? -1) <= settledThrough && !mutablePositions.has(id)) {
        cappedHydrationFingerprints.delete(id);
      }
    }
  }
  if (suppressedPreShareFingerprints) {
    for (const id of suppressedPreShareFingerprints.keys()) {
      if ((positions.get(id) ?? -1) <= settledThrough && !mutablePositions.has(id)) {
        suppressedPreShareFingerprints.delete(id);
      }
    }
  }
}

function getTotalHydrationBytes(
  hydrations: ReadonlyMap<string, T3HydrationProgress>,
  excludeId?: string,
): number {
  let total = 0;
  for (const [id, entry] of hydrations) {
    if (id !== excludeId) total += entry.byteLength;
  }
  return total;
}

function trimSetToMax<V>(set: Set<V>, max: number): void {
  while (set.size > max) {
    const oldest = set.values().next().value;
    if (oldest === undefined) break;
    set.delete(oldest);
  }
}

/** Reduce one page without changing the cursor. Items without a valid timestamp use zero. */
export function reduceT3ThreadPage(
  page: T3ThreadReadResult,
  cursor: T3DeltaCursor | undefined,
  options?: T3DeltaOptions,
) {
  assertShareableThread(page, options);
  const threadId = options?.threadId ?? page.thread?.threadId ?? page.threadId;
  const { highWaterMark, firstMutablePosition: _pageFirstMutable, ...delta } = collectPageDelta(
    page, cursor?.baseline, cursor?.afterPosition ?? -1, threadId, 0,
  );
  const baseline = new Map(cursor?.baseline);
  const positions = new Map(cursor?.positions);
  const mutablePositions = new Map(cursor?.mutablePositions);
  const pagePositions = new Map<string, number>();
  for (const item of page.items) {
    pagePositions.set(item.itemId, item.position);
    if (baseline.has(item.itemId)) {
      positions.delete(item.itemId);
      positions.set(item.itemId, item.position);
    }
  }
  const overflowTracker = createOverflowPollTracker(mutablePositions, cursor);
  applyPageMutableItems(mutablePositions, page.items, overflowTracker);
  const overflow = finalizeOverflowPoll(mutablePositions, overflowTracker);
  for (const { event, revision } of delta.updates) {
    baseline.delete(event.id);
    baseline.set(event.id, revision);
    const pos = pagePositions.get(event.id);
    if (pos !== undefined) {
      positions.delete(event.id);
      positions.set(event.id, pos);
    }
  }
  let firstMutablePosition = overflow.unresolvedFloor ?? Infinity;
  for (const pos of mutablePositions.values()) {
    firstMutablePosition = Math.min(firstMutablePosition, pos);
  }
  const nextAfterPosition = Math.min(highWaterMark, firstMutablePosition - 1);
  if (baseline.size > MAX_REPLAY_WINDOW_REVISIONS) {
    const excess = baseline.size - MAX_REPLAY_WINDOW_REVISIONS;
    const prunable: Array<{ id: string; pos: number }> = [];
    for (const id of baseline.keys()) {
      const pos = positions.get(id);
      if (pos !== undefined && pos <= nextAfterPosition && !mutablePositions.has(id)) {
        prunable.push({ id, pos });
      }
    }
    if (prunable.length < excess) {
      throw new Error(REPLAY_WINDOW_CAPACITY_ERROR);
    }
    prunable.sort((a, b) => a.pos - b.pos);
    for (let i = 0; i < excess; i += 1) {
      const { id } = prunable[i]!;
      baseline.delete(id);
      positions.delete(id);
    }
  }
  return {
    ...delta,
    nextCursor: {
      afterPosition: nextAfterPosition,
      baseline,
      ...(positions.size > 0 ? { positions } : {}),
      ...(mutablePositions.size > 0 ? { mutablePositions } : {}),
      ...overflow,
    },
  };
}

export type T3DeltaReducer = typeof reduceT3ThreadPage;

interface T3IngestThread extends UnresolvedOverflowState {
  baseline: Map<string, string>;
  baselinePositions: Map<string, number>;
  runningPositions: Map<string, number>;
  completedIds: Set<string>;
  highWaterMark: number;
  prunedThroughPosition: number;
}

const MAX_INGEST_THREADS = 128;

/** Keep recently used thread cursors and revisions for the lifetime of the sidecar. */
export class T3IngestState {
  private readonly threads = new Map<string, T3IngestThread>();

  ingestPage(rawPayload: unknown, options?: { allowChildThread?: boolean; threadId?: string }) {
    const page = unwrapT3ThreadRead(rawPayload);
    assertShareableThread(page, options);
    const threadId = nonEmptyString(page.thread?.threadId ?? page.threadId);
    if (!threadId) throw new Error("Missing thread ID in t3_thread_read");
    if (options?.threadId && threadId !== options.threadId) {
      throw new Error("T3 page does not match the shared thread");
    }

    const state = this.threads.get(threadId) ?? {
      baseline: new Map<string, string>(),
      baselinePositions: new Map<string, number>(),
      runningPositions: new Map<string, number>(),
      completedIds: new Set<string>(),
      highWaterMark: -1,
      prunedThroughPosition: -1,
    };

    // Ignore stale mutable (running/pending) retries of items already seen completed,
    // and ignore already-settled items behind prunedThroughPosition whose revisions
    // were evicted to keep the settled deduplication window bounded.
    let staleSkipped = 0;
    const filteredItems: T3ThreadItem[] = [];
    for (const item of page.items) {
      if (isMutableItem(item) && state.completedIds.has(item.itemId)) {
        staleSkipped += 1;
        continue;
      }
      if (!state.baseline.has(item.itemId) && item.position <= state.prunedThroughPosition) {
        staleSkipped += 1;
        continue;
      }
      filteredItems.push(item);
    }

    const filteredPage: T3ThreadReadResult =
      staleSkipped > 0 ? { ...page, items: filteredItems } : page;
    const delta = collectPageDelta(filteredPage, state.baseline, state.highWaterMark, threadId, Date.now());
    const nextHighWaterMark = Math.max(state.highWaterMark, delta.highWaterMark);

    const pagePositions = new Map<string, number>();
    const stagedPositionUpdates = new Map<string, number>();
    for (const item of filteredItems) {
      pagePositions.set(item.itemId, item.position);
      if (state.baseline.has(item.itemId)) {
        stagedPositionUpdates.set(item.itemId, item.position);
      }
    }

    const nextRunningPositions = new Map(state.runningPositions);
    const newlyCompletedIds: string[] = [];
    const overflowTracker = createOverflowPollTracker(nextRunningPositions, state);
    applyPageMutableItems(
      nextRunningPositions,
      filteredItems,
      overflowTracker,
      newlyCompletedIds,
      page.items,
    );
    const overflow = finalizeOverflowPoll(nextRunningPositions, overflowTracker);

    let nextAfterPosition = Math.min(nextHighWaterMark, (overflow.unresolvedFloor ?? Infinity) - 1);
    for (const position of nextRunningPositions.values()) {
      nextAfterPosition = Math.min(nextAfterPosition, position - 1);
    }

    const stagedBaselineUpdates = new Map<string, string>();
    const updates: RawAgentEvent[] = [];
    const namespaceIds = !options?.threadId;
    for (const { event, revision } of delta.updates) {
      stagedBaselineUpdates.set(event.id, revision);
      const pos = pagePositions.get(event.id);
      if (pos !== undefined) {
        stagedPositionUpdates.set(event.id, pos);
      }
      // Namespace event and subagent IDs in unpinned multi-thread push mode with an injective
      // length-prefixed encoding so distinct (threadId, id) pairs can never collide.
      if (!namespaceIds) {
        updates.push(event);
      } else if (event.kind === "subagent_event") {
        updates.push({
          ...event,
          id: qualifyThreadId(threadId, event.id),
          childId: qualifyThreadId(threadId, event.childId),
          parentEventId: qualifyThreadId(threadId, event.parentEventId),
          ...(event.parentChildId !== undefined
            ? { parentChildId: qualifyThreadId(threadId, event.parentChildId) }
            : {}),
        });
      } else {
        updates.push({ ...event, id: qualifyThreadId(threadId, event.id) });
      }
    }

    // Validate capacity and compute oldest settled entries to prune BEFORE mutating `state`.
    let newEntriesCount = 0;
    for (const id of stagedBaselineUpdates.keys()) {
      if (!state.baseline.has(id)) newEntriesCount += 1;
    }
    const projectedSize = state.baseline.size + newEntriesCount;
    let idsToPrune: Array<{ id: string; pos: number }> = [];
    if (projectedSize > MAX_REPLAY_WINDOW_REVISIONS) {
      const excess = projectedSize - MAX_REPLAY_WINDOW_REVISIONS;
      const prunable: Array<{ id: string; pos: number }> = [];
      for (const id of state.baseline.keys()) {
        if (stagedBaselineUpdates.has(id)) continue;
        const pos = stagedPositionUpdates.get(id) ?? state.baselinePositions.get(id);
        if (pos !== undefined && pos <= nextAfterPosition && !nextRunningPositions.has(id)) {
          prunable.push({ id, pos });
        }
      }
      for (const id of stagedBaselineUpdates.keys()) {
        const pos = stagedPositionUpdates.get(id) ?? state.baselinePositions.get(id);
        if (pos !== undefined && pos <= nextAfterPosition && !nextRunningPositions.has(id)) {
          prunable.push({ id, pos });
        }
      }
      if (prunable.length < excess) {
        throw new Error(REPLAY_WINDOW_CAPACITY_ERROR);
      }
      prunable.sort((a, b) => a.pos - b.pos);
      idsToPrune = prunable.slice(0, excess);
    }

    // Commit atomically after all capacity checks succeed.
    state.highWaterMark = nextHighWaterMark;
    state.runningPositions = nextRunningPositions;
    state.unresolvedFloor = overflow.unresolvedFloor;
    state.unresolvedCeiling = overflow.unresolvedCeiling;
    for (const id of newlyCompletedIds) {
      state.completedIds.delete(id);
      state.completedIds.add(id);
    }
    trimSetToMax(state.completedIds, MAX_TRACKED_ITEMS_PER_THREAD);
    for (const [id, pos] of stagedPositionUpdates) {
      state.baselinePositions.delete(id);
      state.baselinePositions.set(id, pos);
    }
    for (const [id, revision] of stagedBaselineUpdates) {
      state.baseline.delete(id);
      state.baseline.set(id, revision);
    }
    for (const { id, pos } of idsToPrune) {
      state.baseline.delete(id);
      state.baselinePositions.delete(id);
      state.prunedThroughPosition = Math.max(state.prunedThroughPosition, pos);
    }

    this.threads.delete(threadId);
    this.threads.set(threadId, state);
    trimMapToMax(this.threads, MAX_INGEST_THREADS);
    return {
      threadId,
      updates,
      skipped: delta.skipped + staleSkipped,
      nextAfterPosition,
      hasMore: page.hasMore,
      truncatedItemIds: delta.truncatedItemIds,
      runningItemIds: delta.runningItemIds,
    };
  }
}

interface ThreadDelta {
  cursor: T3DeltaCursor;
  updates: Map<string, T3Update>;
}

export interface T3ThreadAdapterOptions {
  threadId: string;
  environmentId?: string;
  pollIntervalMs?: number;
  /** Optional cutoff timestamp; when watching fresh without history, events >= sinceTs are emitted. */
  sinceTs?: number;
  /**
   * Reading a delegated child thread via `t3_thread_read` marks its result as delivered.
   * Keep false (default) to avoid orchestration side effects.
   */
  allowChildThread?: boolean;
  fetcher?: T3ThreadFetcher;
}

export class T3ThreadAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly options: T3ThreadAdapterOptions;
  private readonly fetcher: T3ThreadFetcher;
  private historyCursor?: T3DeltaCursor;

  constructor(options: T3ThreadAdapterOptions) {
    if (!options.allowChildThread && isDelegatedChildThreadId(options.threadId)) {
      throw new Error(CHILD_THREAD_ERROR);
    }
    this.options = options;
    this.fetcher = options.fetcher ?? createAcpT3ThreadFetcher();
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    return [
      {
        kind: this.kind,
        sessionId: this.options.threadId,
        sourceLocation: `t3://thread/${encodeURIComponent(this.options.threadId)}`,
      },
    ];
  }

  private saveHydrationProgress(
    hydrations: Map<string, T3HydrationProgress>,
    itemId: string,
    baseFingerprint: string,
    baseOffset: number,
    text: string,
    nextTextOffset: number,
    byteLength: number,
  ): void {
    if (nextTextOffset <= baseOffset) {
      hydrations.delete(itemId);
      return;
    }
    const otherBytes = getTotalHydrationBytes(hydrations, itemId);
    const hasExisting = hydrations.has(itemId);
    if (
      (!hasExisting && hydrations.size >= MAX_ACTIVE_HYDRATIONS) ||
      otherBytes + byteLength > MAX_HYDRATION_TOTAL_BYTES
    ) {
      hydrations.delete(itemId);
      return;
    }
    hydrations.delete(itemId);
    hydrations.set(itemId, { baseFingerprint, text, nextTextOffset, byteLength });
  }

  private async hydrateTruncatedText(
    item: T3ThreadItem,
    hydrations: Map<string, T3HydrationProgress>,
    hydratedFingerprints: Map<string, string>,
    cappedHydrationFingerprints: Map<string, string>,
    baseFingerprint: string,
    signal?: AbortSignal,
  ): Promise<T3ThreadItem> {
    if (!isHydratableTruncatedItem(item)) {
      hydrations.delete(item.itemId);
      return item;
    }

    const baseText = item.text ?? "";
    const baseOffset = item.nextTextOffset!;

    const existing = hydrations.get(item.itemId);
    let fullText: string;
    let offset: number;
    let byteLength: number;

    if (
      existing &&
      existing.baseFingerprint === baseFingerprint &&
      existing.nextTextOffset > baseOffset
    ) {
      fullText = existing.text;
      offset = existing.nextTextOffset;
      byteLength = existing.byteLength;
    } else {
      hydrations.delete(item.itemId);
      fullText = baseText;
      offset = baseOffset;
      byteLength = Buffer.byteLength(baseText, "utf8");
    }

    const finishCapped = (nextChunk?: string): T3ThreadItem => {
      const cappedText = capHydratedText(fullText, byteLength, nextChunk);
      hydrations.delete(item.itemId);
      hydratedFingerprints.delete(item.itemId);
      cappedHydrationFingerprints.delete(item.itemId);
      cappedHydrationFingerprints.set(item.itemId, baseFingerprint);
      return { ...item, text: cappedText, textTruncated: true, nextTextOffset: null };
    };

    if (byteLength >= MAX_HYDRATION_TOTAL_BYTES) {
      return finishCapped();
    }

    let pages = 0;

    while (pages < MAX_TEXT_CONTINUATION_PAGES) {
      if (signal?.aborted) throw new Error("T3 thread read aborted");
      pages += 1;
      const cont = unwrapT3ThreadRead(await this.fetcher(
        {
          threadId: this.options.threadId,
          environmentId: this.options.environmentId,
          itemId: item.itemId,
          textOffset: offset,
        },
        signal,
      ));
      assertShareableThread(cont, this.options);
      const chunkItem = selectMatchingContinuationChunk(item, cont.items, this.options.threadId);
      if (!chunkItem || typeof chunkItem.text !== "string") {
        this.saveHydrationProgress(hydrations, item.itemId, baseFingerprint, baseOffset, fullText, offset, byteLength);
        return { ...item, text: fullText, textTruncated: true, nextTextOffset: offset };
      }

      // Validate offset advancement BEFORE appending a truncated continuation chunk so a
      // non-advancing response never mutates accumulated text and causes duplication on retry.
      if (chunkItem.textTruncated) {
        if (
          typeof chunkItem.nextTextOffset !== "number" ||
          !Number.isSafeInteger(chunkItem.nextTextOffset) ||
          chunkItem.nextTextOffset <= offset
        ) {
          this.saveHydrationProgress(hydrations, item.itemId, baseFingerprint, baseOffset, fullText, offset, byteLength);
          return { ...item, text: fullText, textTruncated: true, nextTextOffset: offset };
        }
      }

      const chunkBytes = Buffer.byteLength(chunkItem.text, "utf8");
      if (
        byteLength + chunkBytes > MAX_HYDRATION_TOTAL_BYTES ||
        (byteLength + chunkBytes === MAX_HYDRATION_TOTAL_BYTES && chunkItem.textTruncated)
      ) {
        return finishCapped(chunkItem.text);
      }

      fullText += chunkItem.text;
      byteLength += chunkBytes;

      if (!chunkItem.textTruncated) {
        hydrations.delete(item.itemId);
        cappedHydrationFingerprints.delete(item.itemId);
        hydratedFingerprints.delete(item.itemId);
        hydratedFingerprints.set(item.itemId, baseFingerprint);
        return { ...item, text: fullText, textTruncated: false, nextTextOffset: null };
      }
      offset = chunkItem.nextTextOffset!;
    }

    this.saveHydrationProgress(hydrations, item.itemId, baseFingerprint, baseOffset, fullText, offset, byteLength);
    return { ...item, text: fullText, textTruncated: true, nextTextOffset: offset };
  }

  private async readDelta(
    cursor?: T3DeltaCursor,
    signal?: AbortSignal,
    options?: { suppressPreShare?: boolean; sinceTs?: number },
  ): Promise<ThreadDelta> {
    const { threadId, environmentId } = this.options;
    const updates: ThreadDelta["updates"] = new Map();
    const baseline = new Map(cursor?.baseline);
    const positions = new Map(cursor?.positions);
    const mutablePositions = new Map(cursor?.mutablePositions);
    const hydrations = new Map(cursor?.hydrations);
    const hydratedFingerprints = new Map(cursor?.hydratedFingerprints);
    const cappedHydrationFingerprints = new Map(cursor?.cappedHydrationFingerprints);
    const suppressedPreShareFingerprints = new Map(cursor?.suppressedPreShareFingerprints);
    const overflowTracker = createOverflowPollTracker(mutablePositions, cursor);
    let afterPosition = cursor?.afterPosition ?? -1;
    let highWaterMark = afterPosition;

    while (true) {
      if (signal?.aborted) throw new Error("T3 thread read aborted");
      const page = unwrapT3ThreadRead(await this.fetcher({ threadId, environmentId, afterPosition }, signal));
      assertShareableThread(page, this.options);

      const items: T3ThreadItem[] = [];
      const skipDeltaIndices = new Set<number>();
      const suppressedOnThisPage = new Set<string>();
      const pagePositions = new Map<string, number>();
      const pageNow = Date.now();
      for (let idx = 0; idx < page.items.length; idx += 1) {
        const item = page.items[idx]!;
        pagePositions.set(item.itemId, item.position);
        if (
          baseline.has(item.itemId) ||
          mutablePositions.has(item.itemId) ||
          hydrations.has(item.itemId) ||
          hydratedFingerprints.has(item.itemId) ||
          cappedHydrationFingerprints.has(item.itemId) ||
          suppressedPreShareFingerprints.has(item.itemId)
        ) {
          positions.delete(item.itemId);
          positions.set(item.itemId, item.position);
        }
        if (isRunningItem(item)) {
          hydrations.delete(item.itemId);
          hydratedFingerprints.delete(item.itemId);
          cappedHydrationFingerprints.delete(item.itemId);
          suppressedPreShareFingerprints.delete(item.itemId);
          suppressedOnThisPage.delete(item.itemId);
          items.push(item);
        } else if (isHydratableTruncatedItem(item)) {
          const baseFingerprint = computeHydrationBaseFingerprint(item);
          const alreadyHydrated = hydratedFingerprints.get(item.itemId) === baseFingerprint;
          const alreadyCapped =
            !alreadyHydrated && cappedHydrationFingerprints.get(item.itemId) === baseFingerprint;
          if (alreadyHydrated || alreadyCapped) {
            // Already settled (fully hydrated or capped at MAX_HYDRATION_TOTAL_BYTES) for this
            // exact base item: avoid restarting hydration or emitting a shorter baseText when an
            // earlier running item pins the cursor.
            hydrations.delete(item.itemId);
            suppressedPreShareFingerprints.delete(item.itemId);
            positions.delete(item.itemId);
            positions.set(item.itemId, item.position);
            skipDeltaIndices.add(idx);
            items.push({ ...item, textTruncated: alreadyCapped, nextTextOffset: null });
          } else {
            hydratedFingerprints.delete(item.itemId);
            cappedHydrationFingerprints.delete(item.itemId);
            let isSuppressedPreShare = suppressedPreShareFingerprints.get(item.itemId) === baseFingerprint;
            if (!isSuppressedPreShare) {
              suppressedPreShareFingerprints.delete(item.itemId);
              if (options?.suppressPreShare) {
                const parsedTs = Date.parse(item.updatedAt ?? "");
                const itemTs = Number.isFinite(parsedTs) ? parsedTs : pageNow;
                if (options.sinceTs === undefined || itemTs < options.sinceTs) {
                  isSuppressedPreShare = true;
                }
              }
            }
            const hydrated = await this.hydrateTruncatedText(
              item,
              hydrations,
              hydratedFingerprints,
              cappedHydrationFingerprints,
              baseFingerprint,
              signal,
            );
            if (isSuppressedPreShare) {
              suppressedOnThisPage.add(item.itemId);
              if (
                hydratedFingerprints.get(item.itemId) === baseFingerprint ||
                cappedHydrationFingerprints.get(item.itemId) === baseFingerprint
              ) {
                // Hydration settled; fingerprint + baseline now suppress future polls.
                suppressedPreShareFingerprints.delete(item.itemId);
              } else {
                // Hydration spans another poll; remember suppression so finishing later never emits pre-share history.
                suppressedPreShareFingerprints.delete(item.itemId);
                suppressedPreShareFingerprints.set(item.itemId, baseFingerprint);
              }
            } else {
              suppressedOnThisPage.delete(item.itemId);
            }
            if (
              hydrations.has(item.itemId) ||
              hydratedFingerprints.has(item.itemId) ||
              cappedHydrationFingerprints.has(item.itemId) ||
              suppressedPreShareFingerprints.has(item.itemId)
            ) {
              positions.delete(item.itemId);
              positions.set(item.itemId, item.position);
            }
            items.push(hydrated);
          }
        } else {
          hydrations.delete(item.itemId);
          hydratedFingerprints.delete(item.itemId);
          cappedHydrationFingerprints.delete(item.itemId);
          suppressedPreShareFingerprints.delete(item.itemId);
          suppressedOnThisPage.delete(item.itemId);
          items.push(item);
        }
      }
      applyPageMutableItems(
        mutablePositions,
        items,
        overflowTracker,
        undefined,
        page.items,
        { requireNextTextOffset: true },
      );
      for (const [id, pos] of mutablePositions) {
        positions.delete(id);
        positions.set(id, pos);
      }
      const delta = collectPageDelta(
        { ...page, items },
        baseline,
        afterPosition,
        threadId,
        pageNow,
        skipDeltaIndices.size > 0 ? skipDeltaIndices : undefined,
      );
      highWaterMark = Math.max(highWaterMark, delta.highWaterMark);
      for (const update of delta.updates) {
        if (!suppressedOnThisPage.has(update.event.id)) {
          updates.set(update.event.id, update);
        }
        baseline.delete(update.event.id);
        baseline.set(update.event.id, update.revision);
        const pos = pagePositions.get(update.event.id);
        if (pos !== undefined) {
          positions.delete(update.event.id);
          positions.set(update.event.id, pos);
        }
      }

      if (!page.hasMore) {
        const overflow = finalizeOverflowPoll(mutablePositions, overflowTracker);
        let firstMutablePosition = overflow.unresolvedFloor ?? Infinity;
        for (const pos of mutablePositions.values()) {
          firstMutablePosition = Math.min(firstMutablePosition, pos);
        }
        const nextAfterPosition = Math.min(highWaterMark, firstMutablePosition - 1);
        // Prune revisions, positions, and hydration progress only for entries strictly behind the cursor.
        pruneSettledReplayEntries(
          baseline,
          positions,
          mutablePositions,
          nextAfterPosition,
          hydrations,
          hydratedFingerprints,
          cappedHydrationFingerprints,
          suppressedPreShareFingerprints,
        );
        // Never evict entries still inside the active replay window; fail closed instead of
        // risking silent re-emission of unchanged history on subsequent polls.
        if (baseline.size > MAX_REPLAY_WINDOW_REVISIONS || positions.size > MAX_REPLAY_WINDOW_REVISIONS) {
          throw new Error(REPLAY_WINDOW_CAPACITY_ERROR);
        }
        return {
          cursor: {
            afterPosition: nextAfterPosition,
            baseline,
            positions,
            mutablePositions,
            ...(hydrations.size > 0 ? { hydrations } : {}),
            ...(hydratedFingerprints.size > 0 ? { hydratedFingerprints } : {}),
            ...(cappedHydrationFingerprints.size > 0 ? { cappedHydrationFingerprints } : {}),
            ...(suppressedPreShareFingerprints.size > 0 ? { suppressedPreShareFingerprints } : {}),
            ...overflow,
          },
          updates,
        };
      }
      if (page.nextPosition === null || page.nextPosition <= afterPosition) {
        throw new Error("T3 thread pagination cursor did not advance");
      }
      afterPosition = page.nextPosition;

      if (baseline.size > MAX_REPLAY_WINDOW_REVISIONS || positions.size > MAX_REPLAY_WINDOW_REVISIONS) {
        const currentFirstMutable = computeTrackerFirstMutable(mutablePositions, overflowTracker);
        const settledThrough = Math.min(afterPosition, currentFirstMutable - 1);
        pruneSettledReplayEntries(
          baseline,
          positions,
          mutablePositions,
          settledThrough,
          hydrations,
          hydratedFingerprints,
          cappedHydrationFingerprints,
          suppressedPreShareFingerprints,
        );
        if (baseline.size > MAX_REPLAY_WINDOW_REVISIONS || positions.size > MAX_REPLAY_WINDOW_REVISIONS) {
          throw new Error(REPLAY_WINDOW_CAPACITY_ERROR);
        }
      }
    }
  }

  async readHistory(_session: SessionDescriptor): Promise<RawAgentEvent[]> {
    const { cursor, updates } = await this.readDelta();
    this.historyCursor = cursor;
    return Array.from(updates.values(), ({ event }) => event);
  }

  async watch(
    _session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const initialCursor = this.historyCursor;
    let resolveReady: (() => void) | undefined;
    let rejectReady: ((err: Error) => void) | undefined;
    const ready = new Promise<void>((resolve, reject) => {
      resolveReady = resolve;
      rejectReady = reject;
    });

    let settledInitial = Boolean(initialCursor);
    if (settledInitial) {
      resolveReady?.();
    }

    const bridge = new PollingSyncBridge<T3DeltaCursor | undefined>({
      initialCursor,
      pollIntervalMs: this.options.pollIntervalMs,
      maxTrackedIds: MAX_REPLAY_WINDOW_REVISIONS,
      fetchDelta: async (cursor, signal) => {
        try {
          const delta = await this.readDelta(
            cursor,
            signal,
            cursor ? undefined : { suppressPreShare: true, sinceTs: this.options.sinceTs },
          );
          let emittedEntries: Array<[string, { event: RawAgentEvent; revision: string }]>;
          if (cursor) {
            emittedEntries = Array.from(delta.updates.entries());
          } else if (this.options.sinceTs !== undefined) {
            emittedEntries = Array.from(delta.updates.entries()).filter(
              ([, { event }]) => event.ts >= this.options.sinceTs!,
            );
          } else {
            emittedEntries = [];
          }

          const events = emittedEntries.map(([, { event }]) => event);
          const revisionKeys =
            emittedEntries.length > 0
              ? Object.fromEntries(emittedEntries.map(([id, { revision }]) => [id, revision]))
              : undefined;

          if (!settledInitial) {
            settledInitial = true;
            resolveReady?.();
          }
          return { events, nextCursor: delta.cursor, revisionKeys };
        } catch (err) {
          const error = err instanceof Error ? err : new Error(String(err));
          if (!settledInitial) {
            settledInitial = true;
            rejectReady?.(error);
          }
          throw error;
        }
      },
      onEvent,
      onError,
    });

    const stop = bridge.start();
    if (!initialCursor) {
      try {
        await ready;
      } catch (err) {
        stop();
        throw err;
      }
    }
    return stop;
  }
}
