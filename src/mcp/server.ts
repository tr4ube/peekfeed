import { Writable } from "node:stream";
import type {
  AdmissionMode,
  AttachmentPolicy,
  DisclosureConfig,
  DisclosureLevel,
  EventSpeaker,
  GuestViewMode,
  ProjectedAttachment,
  ProjectedStreamEvent,
  PublisherKind,
  RedactionCategory,
  RedactionReport,
  SpeakerKind,
  StreamFreshness,
  StreamFreshnessMode,
  StreamLifecycleState,
  StreamPublisher,
  SubagentStatus,
  SubagentTrack,
} from "../core/model.ts";
import {
  AccessDeniedError,
  SharedStreamSession,
  type DiffFileSummary,
  type StreamStatusSnapshot,
} from "../core/stream.ts";

export interface ReadOnlyStreamClient {
  getStatus(): Promise<StreamStatusSnapshot> | StreamStatusSnapshot;
  getRecentEvents(options?: {
    afterSeq?: number;
    limit?: number;
  }): Promise<ProjectedStreamEvent[]> | ProjectedStreamEvent[];
  getDiffSummary(): Promise<DiffFileSummary[]> | DiffFileSummary[];
  searchEvents(
    query: string,
    options?: { limit?: number },
  ): Promise<ProjectedStreamEvent[]> | ProjectedStreamEvent[];
}

export class LocalGuestStreamClient implements ReadOnlyStreamClient {
  private readonly session: SharedStreamSession;
  private readonly guestId: string;

  constructor(session: SharedStreamSession, guestId: string) {
    this.session = session;
    this.guestId = guestId;
  }

  getStatus(): StreamStatusSnapshot {
    return this.session.getStatusForGuest(this.guestId);
  }

  getRecentEvents(options?: { afterSeq?: number; limit?: number }): ProjectedStreamEvent[] {
    const afterSeq = parseOptionalAfterSeq(options?.afterSeq);
    const limit =
      typeof options?.limit === "number" && Number.isFinite(options.limit)
        ? Math.min(MAX_RECENT_EVENTS_LIMIT, Math.max(1, Math.floor(options.limit)))
        : MAX_RECENT_EVENTS_LIMIT;
    return this.session
      .getRecentEventsForGuest(this.guestId, { afterSeq, limit })
      .slice(0, limit);
  }

  getDiffSummary(): DiffFileSummary[] {
    return this.session.getDiffSummaryForGuest(this.guestId).slice(0, MAX_DIFF_FILES);
  }

  searchEvents(query: string, options?: { limit?: number }): ProjectedStreamEvent[] {
    const limit =
      typeof options?.limit === "number" && Number.isFinite(options.limit)
        ? Math.min(MAX_SEARCH_EVENTS, Math.max(1, Math.floor(options.limit)))
        : MAX_SEARCH_EVENTS;
    return this.session.searchEventsForGuest(this.guestId, query, { limit }).slice(0, limit);
  }
}

function parseOptionalAfterSeq(raw: unknown): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    throw new Error("afterSeq must be a non-negative safe integer");
  }
  return raw;
}

function parseOptionalSearchLimit(raw: unknown): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 1 ||
    raw > MAX_SEARCH_EVENTS
  ) {
    throw new Error(`limit must be an integer between 1 and ${MAX_SEARCH_EVENTS}`);
  }
  return raw;
}

const DEFAULT_REMOTE_TIMEOUT_MS = 15_000;
const MAX_REMOTE_TIMEOUT_MS = 2_147_483_647;
const MAX_SUBAGENT_TREE_NODES = 50_000;
export const MAX_REMOTE_RESPONSE_BYTES = 2 * 1024 * 1024;
export const MAX_REMOTE_ERROR_BYTES = 64 * 1024;
export const MAX_MCP_TOOL_OUTPUT_BYTES = 2 * 1024 * 1024;
export const MAX_MCP_STDIO_REQUEST_BYTES = 256 * 1024;
export const MAX_MCP_STDIO_IN_FLIGHT_REQUESTS = 16;
const MAX_MCP_STDIO_FRAME_BYTES = MAX_MCP_TOOL_OUTPUT_BYTES * 3 + 64 * 1024;

const CANONICAL_PARSE_ERROR_RESPONSE: JsonRpcResponse = {
  jsonrpc: "2.0",
  id: null,
  error: { code: -32700, message: "Parse error" },
};

const CANONICAL_INTERNAL_ERROR_RESPONSE: JsonRpcResponse = {
  jsonrpc: "2.0",
  id: null,
  error: { code: -32603, message: "Internal error" },
};

function buildOversizedRequestErrorResponse(limit: number): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id: null,
    error: {
      code: -32600,
      message: `Request frame exceeded ${limit} byte limit`,
    },
  };
}

/**
 * Smallest accepted `maxResponseFrameBytes` value: guaranteed to fit every canonical null-ID
 * protocol error frame (including its trailing newline) for any valid `maxLineBytes`.
 */
export const MIN_MCP_STDIO_RESPONSE_FRAME_BYTES = Math.max(
  Buffer.byteLength(`${JSON.stringify(CANONICAL_PARSE_ERROR_RESPONSE)}\n`, "utf8"),
  Buffer.byteLength(`${JSON.stringify(CANONICAL_INTERNAL_ERROR_RESPONSE)}\n`, "utf8"),
  Buffer.byteLength(
    `${JSON.stringify(buildOversizedRequestErrorResponse(Number.MAX_SAFE_INTEGER))}\n`,
    "utf8",
  ),
);
const MAX_RECENT_EVENTS_LIMIT = 200;
const MAX_SEARCH_EVENTS = 200;
const MAX_DIFF_FILES = 500;
const MAX_ACTIVE_FILES = 500;
const INVALID_REMOTE_RESPONSE_MSG = "Invalid JSON response from peekfeed host";

export class ResponseTooLargeError extends Error {
  readonly maxBytes: number;

  constructor(maxBytes: number) {
    super(`Response body exceeded ${maxBytes} byte limit`);
    this.name = "ResponseTooLargeError";
    this.maxBytes = maxBytes;
  }
}

/**
 * Iteratively serializes a value to compact JSON while enforcing an explicit UTF-8 byte cap.
 * Uses an explicit stack (no JS call-stack recursion) so deeply nested trees cannot stack-overflow
 * or expand quadratically via pretty-print indentation.
 */
export function serializeBoundedCompactJson(
  value: unknown,
  maxBytes: number = MAX_MCP_TOOL_OUTPUT_BYTES,
): string {
  const parts: string[] = [];
  let totalBytes = 0;

  const push = (fragment: string): void => {
    totalBytes += Buffer.byteLength(fragment, "utf8");
    if (totalBytes > maxBytes) {
      throw new ResponseTooLargeError(maxBytes);
    }
    parts.push(fragment);
  };

  type Frame =
    | { kind: "value"; value: unknown; resolvedToJson: boolean }
    | { kind: "array"; items: unknown[]; index: number }
    | {
        kind: "object";
        obj: Record<string, unknown>;
        keys: string[];
        index: number;
        wroteAny: boolean;
      };

  const active = new Set<object>();
  const stack: Frame[] = [{ kind: "value", value, resolvedToJson: false }];

  while (stack.length > 0) {
    const frame = stack[stack.length - 1]!;

    if (frame.kind === "value") {
      stack.pop();
      let current = frame.value;
      if (
        !frame.resolvedToJson &&
        current !== null &&
        (typeof current === "object" || typeof current === "function") &&
        typeof (current as { toJSON?: unknown }).toJSON === "function"
      ) {
        current = (current as { toJSON: () => unknown }).toJSON();
      }
      if (current === null) {
        push("null");
      } else if (typeof current === "boolean") {
        push(current ? "true" : "false");
      } else if (typeof current === "number") {
        push(Number.isFinite(current) ? String(current) : "null");
      } else if (typeof current === "string") {
        if (Buffer.byteLength(current, "utf8") + 2 > maxBytes - totalBytes) {
          throw new ResponseTooLargeError(maxBytes);
        }
        push(JSON.stringify(current));
      } else if (
        typeof current === "undefined" ||
        typeof current === "function" ||
        typeof current === "symbol"
      ) {
        push("null");
      } else if (typeof current === "bigint") {
        throw new TypeError("Do not know how to serialize a BigInt");
      } else if (Array.isArray(current)) {
        if (active.has(current)) {
          throw new TypeError("Converting circular structure to JSON");
        }
        active.add(current);
        push("[");
        stack.push({ kind: "array", items: current, index: 0 });
      } else if (typeof current === "object") {
        if (active.has(current)) {
          throw new TypeError("Converting circular structure to JSON");
        }
        active.add(current);
        push("{");
        const obj = current as Record<string, unknown>;
        stack.push({ kind: "object", obj, keys: Object.keys(obj), index: 0, wroteAny: false });
      }
      continue;
    }

    if (frame.kind === "array") {
      if (frame.index >= frame.items.length) {
        active.delete(frame.items);
        stack.pop();
        push("]");
        continue;
      }
      if (frame.index > 0) {
        push(",");
      }
      const item = frame.items[frame.index++];
      stack.push({ kind: "value", value: item, resolvedToJson: false });
      continue;
    }

    let pushedProp = false;
    while (frame.index < frame.keys.length) {
      const key = frame.keys[frame.index++]!;
      let propVal = frame.obj[key];
      let resolvedToJson = false;
      if (
        propVal !== null &&
        (typeof propVal === "object" || typeof propVal === "function") &&
        typeof (propVal as { toJSON?: unknown }).toJSON === "function"
      ) {
        propVal = (propVal as { toJSON: (k?: string) => unknown }).toJSON(key);
        resolvedToJson = true;
      }
      if (
        propVal === undefined ||
        typeof propVal === "function" ||
        typeof propVal === "symbol"
      ) {
        continue;
      }
      if (frame.wroteAny) {
        push(",");
      }
      frame.wroteAny = true;
      if (Buffer.byteLength(key, "utf8") + 3 > maxBytes - totalBytes) {
        throw new ResponseTooLargeError(maxBytes);
      }
      push(`${JSON.stringify(key)}:`);
      stack.push({ kind: "value", value: propVal, resolvedToJson });
      pushedProp = true;
      break;
    }
    if (!pushedProp) {
      active.delete(frame.obj);
      stack.pop();
      push("}");
    }
  }

  return parts.join("");
}

export async function readBoundedResponseText(res: Response, maxBytes: number): Promise<string> {
  const contentLengthHeader = res.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    if (/^\d+$/.test(trimmed) && Number(trimmed) > maxBytes) {
      await res.body?.cancel("Response Content-Length exceeded byte limit").catch(() => {});
      throw new ResponseTooLargeError(maxBytes);
    }
  }

  if (!res.body) {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new ResponseTooLargeError(maxBytes);
    }
    return buf.toString("utf8");
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel("Response body exceeded byte limit").catch(() => {});
        throw new ResponseTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Reader already released or errored.
    }
  }
  return Buffer.concat(chunks, totalBytes).toString("utf8");
}

const PUBLISHER_KINDS: ReadonlySet<PublisherKind> = new Set([
  "claude",
  "codex",
  "bot",
  "custom",
]);
const STREAM_LIFECYCLE_STATES: ReadonlySet<StreamLifecycleState> = new Set([
  "active",
  "expired",
  "stopped",
]);
const ADMISSION_MODES: ReadonlySet<AdmissionMode> = new Set(["manual", "auto"]);
const DISCLOSURE_LEVELS: ReadonlySet<DisclosureLevel> = new Set([
  "activity_only",
  "chat_only",
  "activity_plus_chat",
]);
const GUEST_VIEW_MODES: ReadonlySet<GuestViewMode> = new Set([
  "all",
  "chat_only",
  "activity_only",
]);
const ATTACHMENT_POLICIES: ReadonlySet<AttachmentPolicy> = new Set([
  "summary_only",
  "per_item_approve",
  "auto_share",
]);
const STREAM_FRESHNESS_MODES: ReadonlySet<StreamFreshnessMode> = new Set([
  "transcript_live",
  "workspace_live",
  "hybrid_live",
  "snapshot_push",
  "demo",
]);
const SUBAGENT_STATUSES: ReadonlySet<SubagentStatus> = new Set([
  "running",
  "done",
  "failed",
]);
const DIFF_CHANGE_TYPES: ReadonlySet<DiffFileSummary["lastChangeType"]> = new Set([
  "create",
  "modify",
  "delete",
  "rename",
  "tool_touch",
]);
const FILE_CHANGE_TYPES: ReadonlySet<"create" | "modify" | "delete" | "rename"> = new Set([
  "create",
  "modify",
  "delete",
  "rename",
]);
const CHAT_ROLES: ReadonlySet<"user" | "assistant"> = new Set(["user", "assistant"]);
const SPEAKER_KINDS: ReadonlySet<SpeakerKind> = new Set([
  "human",
  "agent",
  "bot",
  "subagent",
]);
const ATTACHMENT_KINDS: ReadonlySet<"image" | "file"> = new Set(["image", "file"]);
const ACTIVITY_SUPPRESSED_FIELDS: ReadonlySet<"rawStdout" | "rawFileContent"> = new Set([
  "rawStdout",
  "rawFileContent",
]);
const FILE_CHANGE_SUPPRESSED_FIELDS: ReadonlySet<"rawFileContent"> = new Set([
  "rawFileContent",
]);
const REDACTION_CATEGORIES: ReadonlySet<RedactionCategory> = new Set([
  "env_literal",
  "api_key",
  "bearer_token",
  "jwt",
  "connection_string",
  "private_key",
  "secret_field",
  "high_entropy",
  "pii_email",
  "pii_phone",
  "local_path",
  "blocked_path",
]);

export type StringScrubber = (value: string) => string;

const IDENTITY_SCRUBBER: StringScrubber = (value) => value;

export function createTokenScrubber(token: string): StringScrubber {
  return token ? (value: string) => value.split(token).join("[REDACTED:TOKEN]") : IDENTITY_SCRUBBER;
}

function invalidRemoteResponse(): never {
  throw new Error(INVALID_REMOTE_RESPONSE_MSG);
}

function expectString(value: unknown, scrub: StringScrubber = IDENTITY_SCRUBBER): string {
  if (typeof value !== "string") invalidRemoteResponse();
  return scrub(value);
}

function expectNonEmptyString(value: unknown, scrub: StringScrubber = IDENTITY_SCRUBBER): string {
  if (typeof value !== "string" || value.length === 0) invalidRemoteResponse();
  return scrub(value);
}

function expectOptionalString(
  value: unknown,
  scrub: StringScrubber = IDENTITY_SCRUBBER,
): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string") invalidRemoteResponse();
  return scrub(value);
}

function expectFiniteNumber(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value)) invalidRemoteResponse();
  return value;
}

function expectNonNegativeFiniteNumber(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) invalidRemoteResponse();
  return value;
}

function expectNonNegativeSafeInteger(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    invalidRemoteResponse();
  }
  return value;
}

function expectOptionalFiniteNumber(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value)) invalidRemoteResponse();
  return value;
}

function expectBoolean(value: unknown): boolean {
  if (typeof value !== "boolean") invalidRemoteResponse();
  return value;
}

function expectOptionalBoolean(value: unknown): boolean | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "boolean") invalidRemoteResponse();
  return value;
}

function expectEnum<T extends string>(value: unknown, allowed: ReadonlySet<T>): T {
  if (typeof value !== "string" || !allowed.has(value as T)) invalidRemoteResponse();
  return value as T;
}

function expectStringArray(value: unknown, scrub: StringScrubber = IDENTITY_SCRUBBER): string[] {
  if (!Array.isArray(value)) invalidRemoteResponse();
  const out: string[] = [];
  for (const item of value) {
    out.push(expectString(item, scrub));
  }
  return out;
}

function expectEnumArray<T extends string>(value: unknown, allowed: ReadonlySet<T>): T[] {
  if (!Array.isArray(value)) invalidRemoteResponse();
  const out: T[] = [];
  for (const item of value) {
    out.push(expectEnum(item, allowed));
  }
  return out;
}

function parseSubagentTrackList(
  raw: unknown,
  scrub: StringScrubber = IDENTITY_SCRUBBER,
): SubagentTrack[] {
  if (!Array.isArray(raw)) invalidRemoteResponse();

  const roots: SubagentTrack[] = [];
  const stack: Array<{ rawItems: unknown[]; target: SubagentTrack[]; index: number }> = [
    { rawItems: raw, target: roots, index: 0 },
  ];
  let visitedNodes = 0;

  while (stack.length > 0) {
    const frame = stack[stack.length - 1]!;
    if (frame.index >= frame.rawItems.length) {
      stack.pop();
      continue;
    }

    const item = frame.rawItems[frame.index++];
    visitedNodes += 1;
    if (visitedNodes > MAX_SUBAGENT_TREE_NODES || !isPlainObject(item)) {
      invalidRemoteResponse();
    }
    if (!Array.isArray(item.children)) {
      invalidRemoteResponse();
    }

    const children: SubagentTrack[] = [];
    const track: SubagentTrack = {
      childId: expectString(item.childId, scrub),
      parentEventId: expectString(item.parentEventId, scrub),
      title: expectString(item.title, scrub),
      status: expectEnum(item.status, SUBAGENT_STATUSES),
      touchedFiles: expectStringArray(item.touchedFiles, scrub),
      startedAt: expectFiniteNumber(item.startedAt),
      updatedAt: expectFiniteNumber(item.updatedAt),
      children,
    };
    const parentChildId = expectOptionalString(item.parentChildId, scrub);
    if (parentChildId !== undefined) track.parentChildId = parentChildId;
    const finalSummary = expectOptionalString(item.finalSummary, scrub);
    if (finalSummary !== undefined) track.finalSummary = finalSummary;

    frame.target.push(track);
    if (item.children.length > 0) {
      stack.push({ rawItems: item.children, target: children, index: 0 });
    }
  }

  return roots;
}

export function parseStreamStatusSnapshot(
  raw: unknown,
  scrub: StringScrubber = IDENTITY_SCRUBBER,
): StreamStatusSnapshot {
  if (!isPlainObject(raw)) invalidRemoteResponse();

  if (!isPlainObject(raw.publisher)) invalidRemoteResponse();
  const publisher: StreamPublisher = {
    kind: expectEnum(raw.publisher.kind, PUBLISHER_KINDS),
  };
  const sessionId = expectOptionalString(raw.publisher.sessionId, scrub);
  if (sessionId !== undefined) publisher.sessionId = sessionId;
  const agentVersion = expectOptionalString(raw.publisher.agentVersion, scrub);
  if (agentVersion !== undefined) publisher.agentVersion = agentVersion;

  if (!isPlainObject(raw.disclosure)) invalidRemoteResponse();
  const disclosure: DisclosureConfig = {
    level: expectEnum(raw.disclosure.level, DISCLOSURE_LEVELS),
    includeRawStdout: expectBoolean(raw.disclosure.includeRawStdout),
    includeRawFileContent: expectBoolean(raw.disclosure.includeRawFileContent),
    includeSubagentLogs: expectBoolean(raw.disclosure.includeSubagentLogs),
    attachmentPolicy: expectEnum(raw.disclosure.attachmentPolicy, ATTACHMENT_POLICIES),
    redactPii: expectBoolean(raw.disclosure.redactPii),
  };

  let freshness: StreamFreshness | undefined;
  if (raw.freshness !== undefined) {
    if (!isPlainObject(raw.freshness)) invalidRemoteResponse();
    freshness = {
      mode: expectEnum(raw.freshness.mode, STREAM_FRESHNESS_MODES),
      label: expectString(raw.freshness.label, scrub),
    };
    const workspaceLive = expectOptionalBoolean(raw.freshness.workspaceLive);
    if (workspaceLive !== undefined) freshness.workspaceLive = workspaceLive;
    const chatLive = expectOptionalBoolean(raw.freshness.chatLive);
    if (chatLive !== undefined) freshness.chatLive = chatLive;
    const lastChatSyncAt = expectOptionalFiniteNumber(raw.freshness.lastChatSyncAt);
    if (lastChatSyncAt !== undefined) freshness.lastChatSyncAt = lastChatSyncAt;
  }

  const rawActiveFiles = expectStringArray(raw.activeFiles, scrub);
  const subagents = parseSubagentTrackList(raw.subagents, scrub);
  if (disclosure.level === "chat_only" && (rawActiveFiles.length > 0 || subagents.length > 0)) {
    invalidRemoteResponse();
  }

  const status: StreamStatusSnapshot = {
    streamId: expectNonEmptyString(raw.streamId, scrub),
    publisher,
    state: expectEnum(raw.state, STREAM_LIFECYCLE_STATES),
    admissionMode: expectEnum(raw.admissionMode, ADMISSION_MODES),
    disclosure,
    allowedGuestViews: expectEnumArray(raw.allowedGuestViews, GUEST_VIEW_MODES),
    createdAt: expectFiniteNumber(raw.createdAt),
    expiresAt: expectFiniteNumber(raw.expiresAt),
    remainingMs: expectNonNegativeFiniteNumber(raw.remainingMs),
    viewerCount: expectNonNegativeSafeInteger(raw.viewerCount),
    pendingKnockCount: expectNonNegativeSafeInteger(raw.pendingKnockCount),
    activeFiles: rawActiveFiles.slice(0, MAX_ACTIVE_FILES),
    subagents,
    latestSeq: expectNonNegativeSafeInteger(raw.latestSeq),
  };
  const title = expectOptionalString(raw.title, scrub);
  if (title !== undefined) status.title = title;
  if (raw.disclosureRevision !== undefined) {
    status.disclosureRevision = expectNonNegativeSafeInteger(raw.disclosureRevision);
  }
  if (freshness !== undefined) status.freshness = freshness;
  const currentGoal = expectOptionalString(raw.currentGoal, scrub);
  if (currentGoal !== undefined) status.currentGoal = currentGoal;
  return status;
}

function parseRedactionReport(raw: unknown): RedactionReport {
  if (!isPlainObject(raw)) invalidRemoteResponse();
  return {
    count: expectNonNegativeSafeInteger(raw.count),
    categories: expectEnumArray(raw.categories, REDACTION_CATEGORIES),
  };
}

function parseProjectedAttachment(
  raw: unknown,
  scrub: StringScrubber = IDENTITY_SCRUBBER,
): ProjectedAttachment {
  if (!isPlainObject(raw)) invalidRemoteResponse();
  const shared = expectBoolean(raw.shared);
  const attachment: ProjectedAttachment = {
    id: expectString(raw.id, scrub),
    name: expectString(raw.name, scrub),
    mimeType: expectString(raw.mimeType, scrub),
    kind: expectEnum(raw.kind, ATTACHMENT_KINDS),
    shared,
  };
  const summary = expectOptionalString(raw.summary, scrub);
  if (summary !== undefined) attachment.summary = summary;
  const url = expectOptionalString(raw.url, scrub);
  if (url !== undefined) {
    if (!shared) invalidRemoteResponse();
    attachment.url = url;
  }
  return attachment;
}

export function parseProjectedStreamEvent(
  raw: unknown,
  scrub: StringScrubber = IDENTITY_SCRUBBER,
): ProjectedStreamEvent {
  if (!isPlainObject(raw) || typeof raw.kind !== "string" || !isPlainObject(raw.payload)) {
    invalidRemoteResponse();
  }

  const seq = expectNonNegativeSafeInteger(raw.seq);
  const ts = expectFiniteNumber(raw.ts);
  const id = raw.id !== undefined ? expectNonEmptyString(raw.id, scrub) : `evt_${seq}`;
  const redactions: RedactionReport =
    raw.redactions !== undefined
      ? parseRedactionReport(raw.redactions)
      : { count: 0, categories: [] };
  const p = raw.payload;

  const base = { seq, id, ts, redactions };

  switch (raw.kind) {
    case "goal_update":
      return {
        ...base,
        kind: "goal_update",
        payload: { goal: expectString(p.goal, scrub) },
      };
    case "activity": {
      const suppressedFields = expectEnumArray(p.suppressedFields, ACTIVITY_SUPPRESSED_FIELDS);
      const suppressed = new Set(suppressedFields);
      const payload: Extract<ProjectedStreamEvent, { kind: "activity" }>["payload"] = {
        toolName: expectString(p.toolName, scrub),
        summary: expectString(p.summary, scrub),
        suppressedFields,
      };
      const filePath = expectOptionalString(p.filePath, scrub);
      if (filePath !== undefined) payload.filePath = filePath;
      const command = expectOptionalString(p.command, scrub);
      if (command !== undefined) payload.command = command;
      const diffSummary = expectOptionalString(p.diffSummary, scrub);
      if (diffSummary !== undefined) payload.diffSummary = diffSummary;
      const diffPatch = expectOptionalString(p.diffPatch, scrub);
      if (diffPatch !== undefined) payload.diffPatch = diffPatch;
      const rawStdout = expectOptionalString(p.rawStdout, scrub);
      if (rawStdout !== undefined) {
        if (suppressed.has("rawStdout")) invalidRemoteResponse();
        payload.rawStdout = rawStdout;
      }
      const rawFileContent = expectOptionalString(p.rawFileContent, scrub);
      if (rawFileContent !== undefined) {
        if (suppressed.has("rawFileContent")) invalidRemoteResponse();
        payload.rawFileContent = rawFileContent;
      }
      return { ...base, kind: "activity", payload };
    }
    case "file_change": {
      const suppressedFields = expectEnumArray(p.suppressedFields, FILE_CHANGE_SUPPRESSED_FIELDS);
      const suppressed = new Set(suppressedFields);
      const payload: Extract<ProjectedStreamEvent, { kind: "file_change" }>["payload"] = {
        filePath: expectString(p.filePath, scrub),
        changeType: expectEnum(p.changeType, FILE_CHANGE_TYPES),
        suppressedFields,
      };
      const diffSummary = expectOptionalString(p.diffSummary, scrub);
      if (diffSummary !== undefined) payload.diffSummary = diffSummary;
      const diffPatch = expectOptionalString(p.diffPatch, scrub);
      if (diffPatch !== undefined) payload.diffPatch = diffPatch;
      const rawFileContent = expectOptionalString(p.rawFileContent, scrub);
      if (rawFileContent !== undefined) {
        if (suppressed.has("rawFileContent")) invalidRemoteResponse();
        payload.rawFileContent = rawFileContent;
      }
      return { ...base, kind: "file_change", payload };
    }
    case "chat": {
      if (!isPlainObject(p.speaker)) invalidRemoteResponse();
      const speaker: EventSpeaker = {
        name: expectString(p.speaker.name, scrub),
        kind: expectEnum(p.speaker.kind, SPEAKER_KINDS),
      };
      const speakerId = expectOptionalString(p.speaker.id, scrub);
      if (speakerId !== undefined) speaker.id = speakerId;
      const payload: Extract<ProjectedStreamEvent, { kind: "chat" }>["payload"] = {
        role: expectEnum(p.role, CHAT_ROLES),
        speaker,
        text: expectString(p.text, scrub),
      };
      if (p.attachments !== undefined) {
        if (!Array.isArray(p.attachments)) invalidRemoteResponse();
        payload.attachments = p.attachments.map((att) => parseProjectedAttachment(att, scrub));
      }
      return { ...base, kind: "chat", payload };
    }
    case "subagent_summary": {
      const logsHidden = expectBoolean(p.logsHidden);
      const payload: Extract<ProjectedStreamEvent, { kind: "subagent_summary" }>["payload"] = {
        parentEventId: expectString(p.parentEventId, scrub),
        childId: expectString(p.childId, scrub),
        title: expectString(p.title, scrub),
        status: expectEnum(p.status, SUBAGENT_STATUSES),
        touchedFiles: expectStringArray(p.touchedFiles, scrub),
        logsHidden,
      };
      const parentChildId = expectOptionalString(p.parentChildId, scrub);
      if (parentChildId !== undefined) payload.parentChildId = parentChildId;
      const summary = expectOptionalString(p.summary, scrub);
      if (summary !== undefined) payload.summary = summary;
      const transcript = expectOptionalString(p.transcript, scrub);
      if (transcript !== undefined) {
        if (logsHidden) invalidRemoteResponse();
        payload.transcript = transcript;
      }
      const toolLog = expectOptionalString(p.toolLog, scrub);
      if (toolLog !== undefined) {
        if (logsHidden) invalidRemoteResponse();
        payload.toolLog = toolLog;
      }
      return { ...base, kind: "subagent_summary", payload };
    }
    default:
      invalidRemoteResponse();
  }
}

function parseDiffFileSummary(
  raw: unknown,
  scrub: StringScrubber = IDENTITY_SCRUBBER,
): DiffFileSummary {
  if (!isPlainObject(raw)) invalidRemoteResponse();
  const summary: DiffFileSummary = {
    filePath: expectString(raw.filePath, scrub),
    lastChangeType: expectEnum(raw.lastChangeType, DIFF_CHANGE_TYPES),
    touchCount: expectNonNegativeSafeInteger(raw.touchCount),
    lastUpdatedAt: expectFiniteNumber(raw.lastUpdatedAt),
  };
  const lastDiffSummary = expectOptionalString(raw.lastDiffSummary, scrub);
  if (lastDiffSummary !== undefined) summary.lastDiffSummary = lastDiffSummary;
  return summary;
}

export interface RemoteHttpStreamClientOptions {
  timeoutMs?: number;
}

export function normalizeRemoteBaseUrl(raw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("peekfeed remote baseUrl is not a valid URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("peekfeed remote baseUrl must use http or https");
  }
  if (parsed.username || parsed.password) {
    throw new Error("peekfeed remote baseUrl must not contain credentials");
  }
  parsed.hash = "";
  parsed.pathname = parsed.pathname.replace(/\/+$/, "") || "/";
  return parsed;
}

function decodeQuerySegmentKey(rawSegment: string): string | undefined {
  if (!rawSegment) {
    return undefined;
  }
  const eqIdx = rawSegment.indexOf("=");
  const rawKey = eqIdx === -1 ? rawSegment : rawSegment.slice(0, eqIdx);
  if (rawKey.length === 0) {
    return "";
  }
  const parsedKey = new URLSearchParams(`?${rawKey}`).keys().next().value;
  return parsedKey ?? "";
}

const STREAM_EVENTS_OWNED_QUERY_KEYS = ["afterSeq", "limit", "waitMs"] as const;

function setRawQuerySegment(segments: string[], key: string, encodedSegment: string): void {
  let replaced = false;
  for (let i = 0; i < segments.length; i += 1) {
    if (decodeQuerySegmentKey(segments[i]!) === key) {
      if (!replaced) {
        segments[i] = encodedSegment;
        replaced = true;
      } else {
        segments.splice(i, 1);
        i -= 1;
      }
    }
  }
  if (!replaced) {
    segments.push(encodedSegment);
  }
}

function deleteRawQueryKey(segments: string[], key: string): void {
  for (let i = segments.length - 1; i >= 0; i -= 1) {
    if (decodeQuerySegmentKey(segments[i]!) === key) {
      segments.splice(i, 1);
    }
  }
}

export function buildEndpointUrl(
  baseUrl: string | URL,
  endpointPath: string,
  query?: Record<string, string | undefined>,
): string {
  const url =
    baseUrl instanceof URL ? new URL(baseUrl.toString()) : normalizeRemoteBaseUrl(baseUrl);
  const hashIdx = endpointPath.indexOf("#");
  const endpointWithoutHash = hashIdx === -1 ? endpointPath : endpointPath.slice(0, hashIdx);
  const qIdx = endpointWithoutHash.indexOf("?");
  const rawPath = qIdx === -1 ? endpointWithoutHash : endpointWithoutHash.slice(0, qIdx);
  const rawEndpointQuery = qIdx === -1 ? "" : endpointWithoutHash.slice(qIdx + 1);
  const basePath = url.pathname.replace(/\/+$/, "");
  const cleanEndpointPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  url.pathname = `${basePath}${cleanEndpointPath}`;
  url.hash = "";

  // Merge query parameters directly onto url.search without mutating url.searchParams so raw
  // bytes of untouched routing/signed query segments (e.g. %20, %2F, and empty segments &&)
  // stay verbatim while colliding or endpoint-owned keys are replaced or deleted.
  const rawBaseQuery = url.search.startsWith("?") ? url.search.slice(1) : "";
  const isStreamEventsEndpoint =
    cleanEndpointPath === "/api/stream/events" ||
    cleanEndpointPath.endsWith("/api/stream/events");
  const hasMutations =
    Boolean(rawEndpointQuery) ||
    (query !== undefined && Object.keys(query).length > 0) ||
    (isStreamEventsEndpoint && rawBaseQuery.length > 0);
  if (hasMutations) {
    const segments = rawBaseQuery.length > 0 ? rawBaseQuery.split("&") : [];
    const suppliedKeys = new Set<string>();
    if (rawEndpointQuery) {
      for (const rawSeg of rawEndpointQuery.split("&")) {
        if (!rawSeg) continue;
        const key = decodeQuerySegmentKey(rawSeg);
        if (key !== undefined) {
          suppliedKeys.add(key);
          setRawQuerySegment(segments, key, rawSeg);
        }
      }
    }
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined) {
          deleteRawQueryKey(segments, key);
        } else {
          suppliedKeys.add(key);
          setRawQuerySegment(segments, key, new URLSearchParams([[key, value]]).toString());
        }
      }
    }
    if (isStreamEventsEndpoint) {
      for (const ownedKey of STREAM_EVENTS_OWNED_QUERY_KEYS) {
        if (!suppliedKeys.has(ownedKey)) {
          deleteRawQueryKey(segments, ownedKey);
        }
      }
    }
    url.search = segments.length > 0 ? `?${segments.join("&")}` : "";
  }
  return url.toString();
}

export class RemoteHttpStreamClient implements ReadOnlyStreamClient {
  private readonly baseUrl: URL;
  private readonly guestToken: string;
  private readonly timeoutMs: number;
  private readonly scrubValue: StringScrubber;

  constructor(
    baseUrl: string,
    guestToken: string,
    options?: RemoteHttpStreamClientOptions,
  ) {
    this.baseUrl = normalizeRemoteBaseUrl(baseUrl);
    this.guestToken = guestToken;
    this.scrubValue = createTokenScrubber(guestToken);
    const rawTimeout = options?.timeoutMs;
    this.timeoutMs =
      typeof rawTimeout === "number" && Number.isFinite(rawTimeout) && rawTimeout > 0
        ? Math.min(MAX_REMOTE_TIMEOUT_MS, Math.max(1, Math.floor(rawTimeout)))
        : DEFAULT_REMOTE_TIMEOUT_MS;
  }

  private scrubToken(text: string): string {
    return this.guestToken ? text.split(this.guestToken).join("[REDACTED]") : text;
  }

  private buildEndpointUrl(
    endpointPath: string,
    query?: Record<string, string | undefined>,
  ): string {
    return buildEndpointUrl(this.baseUrl, endpointPath, query);
  }

  private async fetchJson<T>(
    path: string,
    query?: Record<string, string | undefined>,
  ): Promise<T> {
    let res: Response;
    try {
      res = await fetch(this.buildEndpointUrl(path, query), {
        headers: {
          Authorization: `Bearer ${this.guestToken}`,
          Accept: "application/json",
        },
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      if (err instanceof Error) {
        if (this.guestToken && err.message.includes(this.guestToken)) {
          throw new Error(this.scrubToken(err.message));
        }
        throw err;
      }
      throw new Error(this.scrubToken(String(err)));
    }
    if (!res.ok) {
      let detail = `${res.status} ${res.statusText}`;
      try {
        const rawErrorText = await readBoundedResponseText(res, MAX_REMOTE_ERROR_BYTES);
        const body = JSON.parse(rawErrorText) as { error?: unknown };
        if (typeof body?.error === "string" && body.error) {
          detail = body.error;
        }
      } catch (err) {
        if (err instanceof ResponseTooLargeError) {
          throw new Error(`peekfeed remote error (${res.status}): response body exceeded size limit`);
        }
        // ignore body parse failure
      }
      throw new Error(`peekfeed remote error (${res.status}): ${this.scrubToken(detail)}`);
    }
    let text: string;
    try {
      text = await readBoundedResponseText(res, MAX_REMOTE_RESPONSE_BYTES);
    } catch (err) {
      if (err instanceof ResponseTooLargeError) {
        throw new Error(`Response from peekfeed host exceeded size limit (${res.status})`);
      }
      throw new Error(`Invalid JSON response from peekfeed host (${res.status})`);
    }
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new Error(`Invalid JSON response from peekfeed host (${res.status})`);
    }
  }

  async getStatus(): Promise<StreamStatusSnapshot> {
    const res = await this.fetchJson<unknown>("/api/stream/status");
    return parseStreamStatusSnapshot(res, this.scrubValue);
  }

  async getRecentEvents(options?: {
    afterSeq?: number;
    limit?: number;
  }): Promise<ProjectedStreamEvent[]> {
    const afterSeq = parseOptionalAfterSeq(options?.afterSeq);
    const limit =
      typeof options?.limit === "number" && Number.isFinite(options.limit)
        ? Math.min(MAX_RECENT_EVENTS_LIMIT, Math.max(1, Math.floor(options.limit)))
        : undefined;
    const res = await this.fetchJson<unknown>("/api/stream/events", {
      afterSeq: afterSeq !== undefined ? String(afterSeq) : undefined,
      limit: limit !== undefined ? String(limit) : undefined,
      waitMs: undefined,
    });
    if (!isPlainObject(res) || !Array.isArray(res.events)) {
      invalidRemoteResponse();
    }
    const maxEvents = limit ?? MAX_RECENT_EVENTS_LIMIT;
    return res.events.slice(0, maxEvents).map((ev) => parseProjectedStreamEvent(ev, this.scrubValue));
  }

  async getDiffSummary(): Promise<DiffFileSummary[]> {
    const res = await this.fetchJson<unknown>("/api/stream/diff");
    if (!isPlainObject(res) || !Array.isArray(res.files)) {
      invalidRemoteResponse();
    }
    return res.files.slice(0, MAX_DIFF_FILES).map((item) => parseDiffFileSummary(item, this.scrubValue));
  }

  async searchEvents(
    query: string,
    options?: { limit?: number },
  ): Promise<ProjectedStreamEvent[]> {
    const limit =
      typeof options?.limit === "number" && Number.isFinite(options.limit)
        ? Math.min(MAX_SEARCH_EVENTS, Math.max(1, Math.floor(options.limit)))
        : MAX_SEARCH_EVENTS;
    const res = await this.fetchJson<unknown>("/api/stream/search", {
      q: query,
      limit: String(limit),
    });
    if (!isPlainObject(res) || !Array.isArray(res.events)) {
      invalidRemoteResponse();
    }
    return res.events
      .slice(0, limit)
      .map((ev) => parseProjectedStreamEvent(ev, this.scrubValue));
  }
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export const READONLY_MCP_TOOLS = [
  {
    name: "peek_status",
    description:
      "Read-only: inspect the shared agent stream's current goal, active files, collapsed subagent tree, disclosure level, and latest event sequence cursor.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "peek_recent_events",
    description:
      "Read-only: fetch the latest redacted events from the shared agent session. Pass afterSeq for incremental polling.",
    inputSchema: {
      type: "object",
      properties: {
        afterSeq: {
          type: "integer",
          minimum: 0,
          description:
            "Return only events with seq > afterSeq using forward pagination (e.g. 0 for earliest page). Omit to fetch the latest page.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 200,
          description: "Maximum number of recent events to return (default 50).",
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "peek_diff_summary",
    description:
      "Read-only: list files touched so far in the shared session along with redacted change summaries.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "peek_search",
    description:
      "Read-only: search redacted events in the shared agent session by keyword (e.g. file name, API route, error message).",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          minLength: 1,
          description: "Case-insensitive substring to search across redacted event payloads.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_SEARCH_EVENTS,
          description: `Maximum number of matching events to return (1-${MAX_SEARCH_EVENTS}, default ${MAX_SEARCH_EVENTS}).`,
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
] as const;

function isValidJsonRpcId(id: unknown): id is string | number | null | undefined {
  if (id === undefined || id === null || typeof id === "string") {
    return true;
  }
  return typeof id === "number" && Number.isFinite(id);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isValidJsonRpcParamsEnvelope(params: unknown): boolean {
  return params === undefined || isPlainObject(params) || Array.isArray(params);
}

export function validateMcpMethodParams(
  method: string,
  rawParams: unknown,
): { ok: true; params: Record<string, unknown> } | { ok: false } {
  if (method === "initialize") {
    if (rawParams !== undefined && !isPlainObject(rawParams)) {
      return { ok: false };
    }
    const params = rawParams ?? {};
    if (params.protocolVersion !== undefined && typeof params.protocolVersion !== "string") {
      return { ok: false };
    }
    if (params.capabilities !== undefined && !isPlainObject(params.capabilities)) {
      return { ok: false };
    }
    if (params.clientInfo !== undefined) {
      if (
        !isPlainObject(params.clientInfo) ||
        typeof params.clientInfo.name !== "string" ||
        typeof params.clientInfo.version !== "string"
      ) {
        return { ok: false };
      }
    }
    if (params._meta !== undefined && !isPlainObject(params._meta)) {
      return { ok: false };
    }
    return { ok: true, params };
  }
  if (method === "ping") {
    if (rawParams !== undefined && !isPlainObject(rawParams)) {
      return { ok: false };
    }
    const params = rawParams ?? {};
    if (params._meta !== undefined && !isPlainObject(params._meta)) {
      return { ok: false };
    }
    return { ok: true, params };
  }
  if (method === "tools/list") {
    if (rawParams !== undefined && !isPlainObject(rawParams)) {
      return { ok: false };
    }
    const params = rawParams ?? {};
    if (params.cursor !== undefined && typeof params.cursor !== "string") {
      return { ok: false };
    }
    if (params._meta !== undefined && !isPlainObject(params._meta)) {
      return { ok: false };
    }
    return { ok: true, params };
  }
  if (method === "tools/call") {
    if (!isPlainObject(rawParams)) {
      return { ok: false };
    }
    if (typeof rawParams.name !== "string" || rawParams.name.length === 0) {
      return { ok: false };
    }
    if (rawParams.arguments !== undefined && !isPlainObject(rawParams.arguments)) {
      return { ok: false };
    }
    if (rawParams._meta !== undefined && !isPlainObject(rawParams._meta)) {
      return { ok: false };
    }
    return { ok: true, params: rawParams };
  }
  return { ok: true, params: isPlainObject(rawParams) ? rawParams : {} };
}

export async function handleMcpJsonRpcRequest(
  request: JsonRpcRequest,
  client: ReadOnlyStreamClient,
): Promise<JsonRpcResponse | null> {
  // JSON.parse can yield null, arrays, strings, or numbers; none are valid JSON-RPC requests.
  if (!request || typeof request !== "object" || Array.isArray(request)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }
  if (!isValidJsonRpcId((request as { id?: unknown }).id)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request id" },
    };
  }
  const isNotification = !("id" in request) || request.id === undefined;
  const id = request.id ?? null;

  if (request.jsonrpc !== "2.0" || typeof request.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
    };
  }

  const reply = (response: JsonRpcResponse): JsonRpcResponse | null =>
    isNotification ? null : response;

  if (request.method === "notifications/initialized" || request.method === "notifications/cancelled") {
    return reply({
      jsonrpc: "2.0",
      id,
      error: {
        code: -32600,
        message: `Notification method must not include an id: ${request.method}`,
      },
    });
  }

  const rawParams: unknown = (request as { params?: unknown }).params;
  if (!isValidJsonRpcParamsEnvelope(rawParams)) {
    return reply({
      jsonrpc: "2.0",
      id,
      error: { code: -32602, message: "Invalid params" },
    });
  }

  const validated = validateMcpMethodParams(request.method, rawParams);
  if (!validated.ok) {
    return reply({
      jsonrpc: "2.0",
      id,
      error: { code: -32602, message: "Invalid params" },
    });
  }

  if (request.method === "initialize") {
    return reply({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "peekfeed-readonly-mcp",
          version: "0.0.1",
        },
      },
    });
  }

  if (request.method === "ping") {
    return reply({ jsonrpc: "2.0", id, result: {} });
  }

  if (request.method === "tools/list") {
    return reply({
      jsonrpc: "2.0",
      id,
      result: {
        tools: READONLY_MCP_TOOLS,
      },
    });
  }

  if (request.method === "tools/call") {
    const params = validated.params;
    const rawArgs: unknown = params.arguments;
    const toolName = params.name as string;
    const args = isPlainObject(rawArgs) ? rawArgs : {};

    try {
      let data: unknown;
      switch (toolName) {
        case "peek_status": {
          data = await client.getStatus();
          break;
        }
        case "peek_recent_events": {
          const afterSeq = parseOptionalAfterSeq(args.afterSeq);
          const limit =
            typeof args.limit === "number" && Number.isFinite(args.limit)
              ? Math.min(MAX_RECENT_EVENTS_LIMIT, Math.max(1, Math.floor(args.limit)))
              : 50;
          const events = (
            await client.getRecentEvents(
              afterSeq !== undefined ? { afterSeq, limit } : { limit },
            )
          ).slice(0, limit);
          const lastSeq = events.length > 0 ? events[events.length - 1]!.seq : undefined;
          const nextCursor =
            typeof lastSeq === "number" && Number.isSafeInteger(lastSeq) && lastSeq >= 0
              ? lastSeq
              : (afterSeq ?? 0);
          data = { events, nextCursor };
          break;
        }
        case "peek_diff_summary": {
          const files = (await client.getDiffSummary()).slice(0, MAX_DIFF_FILES);
          data = { files };
          break;
        }
        case "peek_search": {
          const query = typeof args.query === "string" ? args.query : "";
          if (!query.trim()) {
            return reply({
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: "query must be a non-empty string" }],
              },
            });
          }
          const limit = parseOptionalSearchLimit(args.limit);
          const effectiveLimit = limit ?? MAX_SEARCH_EVENTS;
          const events = (
            await client.searchEvents(query, limit !== undefined ? { limit } : undefined)
          ).slice(0, effectiveLimit);
          data = { query, count: events.length, events };
          break;
        }
        default: {
          return reply({
            jsonrpc: "2.0",
            id,
            error: {
              code: -32601,
              message: `Unknown tool: ${toolName}`,
            },
          });
        }
      }

      const serializedText = serializeBoundedCompactJson(data, MAX_MCP_TOOL_OUTPUT_BYTES);
      return reply({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: serializedText }],
          structuredContent: data,
          isError: false,
        },
      });
    } catch (err) {
      const message =
        err instanceof AccessDeniedError
          ? `Access denied (${err.code}): ${err.message}`
          : err instanceof ResponseTooLargeError
            ? `MCP tool output exceeded ${err.maxBytes} byte limit`
            : err instanceof Error
              ? err.message
              : String(err);

      return reply({
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: message }],
        },
      });
    }
  }

  return reply({
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${request.method}` },
  });
}

export interface BoundedStdioLineReaderOptions {
  maxLineBytes?: number;
  onLine: (line: string) => void;
  onOversizedLine: (maxLineBytes: number) => void;
  onEofComplete?: () => void;
}

export interface BoundedStdioLineReaderHandle {
  close: () => void;
  pause: () => void;
  resume: () => void;
}

/**
 * Reads newline-delimited UTF-8 frames from a ReadableStream while strictly bounding
 * in-memory buffering per line. If a frame exceeds `maxLineBytes` (even before any newline
 * arrives), buffered chunks are immediately discarded, `onOversizedLine` is invoked once,
 * and remaining bytes until the next `\n` are ignored in O(1) memory.
 *
 * Supports backpressure via `pause()` / `resume()`, stopping mid-chunk if paused during
 * `onLine` / `onOversizedLine` and deferring EOF until queued chunk remainders drain.
 */
export function attachBoundedStdioLineReader(
  input: NodeJS.ReadableStream,
  options: BoundedStdioLineReaderOptions,
): BoundedStdioLineReaderHandle {
  const maxLineBytes =
    typeof options.maxLineBytes === "number" &&
    Number.isSafeInteger(options.maxLineBytes) &&
    options.maxLineBytes > 0
      ? options.maxLineBytes
      : MAX_MCP_STDIO_REQUEST_BYTES;
  const chunks: Buffer[] = [];
  const pendingChunks: Array<{ buf: Buffer; offset: number }> = [];
  let bufferedBytes = 0;
  // Tracks a single trailing CR right after an exact-limit payload, valid only if immediately followed by LF.
  let pendingTrailingCr = false;
  let discarding = false;
  let paused = false;
  let inputPaused = false;
  let endPending = false;
  let eofNotified = false;
  let draining = false;
  let closed = false;

  const resetBuffer = () => {
    chunks.length = 0;
    bufferedBytes = 0;
    pendingTrailingCr = false;
  };

  const takeBufferedLine = (): Buffer => {
    const lineBuf = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, bufferedBytes);
    resetBuffer();
    return lineBuf;
  };

  const emitLine = (lineBuf: Buffer, stripTrailingCr: boolean) => {
    const stripped =
      stripTrailingCr && lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d
        ? lineBuf.subarray(0, lineBuf.length - 1)
        : lineBuf;
    options.onLine(stripped.toString("utf8"));
  };

  const processChunk = (entry: { buf: Buffer; offset: number }) => {
    const { buf } = entry;
    while (entry.offset < buf.length && !closed && !paused) {
      const nlIdx = buf.indexOf(0x0a, entry.offset);

      if (discarding) {
        if (nlIdx === -1) {
          entry.offset = buf.length;
          break;
        }
        discarding = false;
        entry.offset = nlIdx + 1;
        continue;
      }

      if (pendingTrailingCr) {
        if (buf[entry.offset] === 0x0a) {
          const lineBuf = takeBufferedLine();
          entry.offset += 1;
          emitLine(lineBuf, false);
          continue;
        }
        resetBuffer();
        if (nlIdx === -1) {
          discarding = true;
          entry.offset = buf.length;
          options.onOversizedLine(maxLineBytes);
          break;
        }
        entry.offset = nlIdx + 1;
        options.onOversizedLine(maxLineBytes);
        continue;
      }

      if (nlIdx === -1) {
        const remaining = buf.length - entry.offset;
        const nextTotal = bufferedBytes + remaining;
        if (nextTotal > maxLineBytes) {
          if (nextTotal === maxLineBytes + 1 && buf[buf.length - 1] === 0x0d) {
            const payloadRemaining = remaining - 1;
            if (payloadRemaining > 0) {
              // Copy slice so a small tail cannot retain a much larger backing chunk buffer.
              chunks.push(Buffer.from(buf.subarray(entry.offset, buf.length - 1)));
              bufferedBytes += payloadRemaining;
            }
            pendingTrailingCr = true;
            entry.offset = buf.length;
          } else {
            resetBuffer();
            discarding = true;
            entry.offset = buf.length;
            options.onOversizedLine(maxLineBytes);
          }
        } else if (remaining > 0) {
          // Copy slice so a small tail cannot retain a much larger backing chunk buffer.
          chunks.push(Buffer.from(buf.subarray(entry.offset)));
          bufferedBytes += remaining;
          entry.offset = buf.length;
        }
        break;
      }

      const segmentLen = nlIdx - entry.offset;
      const hasTrailingCrInBuf = segmentLen > 0 && buf[nlIdx - 1] === 0x0d;
      const effectiveSegmentLen = hasTrailingCrInBuf ? segmentLen - 1 : segmentLen;
      if (bufferedBytes + effectiveSegmentLen > maxLineBytes) {
        resetBuffer();
        entry.offset = nlIdx + 1;
        options.onOversizedLine(maxLineBytes);
        continue;
      }

      let lineBuf: Buffer;
      if (chunks.length === 0) {
        lineBuf = buf.subarray(entry.offset, entry.offset + effectiveSegmentLen);
      } else {
        if (effectiveSegmentLen > 0) {
          chunks.push(buf.subarray(entry.offset, entry.offset + effectiveSegmentLen));
        }
        lineBuf = Buffer.concat(chunks, bufferedBytes + effectiveSegmentLen);
      }
      resetBuffer();
      entry.offset = nlIdx + 1;
      emitLine(lineBuf, segmentLen === 0);
    }
  };

  const finishEnd = () => {
    if (closed) {
      return;
    }
    if (!discarding && pendingTrailingCr) {
      resetBuffer();
      options.onOversizedLine(maxLineBytes);
    } else if (!discarding && bufferedBytes > 0) {
      const lineBuf = takeBufferedLine();
      emitLine(lineBuf, true);
    } else {
      resetBuffer();
      discarding = false;
    }
    if (!closed && !eofNotified) {
      eofNotified = true;
      options.onEofComplete?.();
    }
  };

  const drainPending = () => {
    if (draining || paused || closed) {
      return;
    }
    draining = true;
    try {
      while (!paused && !closed) {
        if (pendingChunks.length > 0) {
          const head = pendingChunks[0]!;
          processChunk(head);
          if (head.offset >= head.buf.length) {
            pendingChunks.shift();
          }
          continue;
        }
        if (endPending) {
          endPending = false;
          finishEnd();
          continue;
        }
        break;
      }
    } finally {
      draining = false;
    }

    if (
      !paused &&
      !closed &&
      !eofNotified &&
      pendingChunks.length === 0 &&
      !endPending &&
      inputPaused
    ) {
      inputPaused = false;
      if (typeof input.resume === "function") {
        input.resume();
      }
    }
  };

  const onData = (chunk: Buffer | Uint8Array | string) => {
    if (closed) {
      return;
    }
    const buf = Buffer.isBuffer(chunk)
      ? chunk
      : typeof chunk === "string"
        ? Buffer.from(chunk, "utf8")
        : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    if (buf.length === 0) {
      return;
    }
    pendingChunks.push({ buf, offset: 0 });
    drainPending();
  };

  const onEnd = () => {
    if (closed) {
      return;
    }
    if (paused || draining || pendingChunks.length > 0) {
      endPending = true;
      return;
    }
    finishEnd();
  };

  const pause = () => {
    if (closed || paused) {
      return;
    }
    paused = true;
    if (!inputPaused && typeof input.pause === "function") {
      inputPaused = true;
      input.pause();
    }
  };

  const resume = () => {
    if (closed || !paused) {
      return;
    }
    paused = false;
    drainPending();
  };

  input.on("data", onData);
  input.on("end", onEnd);

  return {
    pause,
    resume,
    close: () => {
      if (closed) {
        return;
      }
      closed = true;
      paused = false;
      inputPaused = false;
      endPending = false;
      pendingChunks.length = 0;
      resetBuffer();
      discarding = false;
      if (typeof input.off === "function") {
        input.off("data", onData);
        input.off("end", onEnd);
      } else if (typeof input.removeListener === "function") {
        input.removeListener("data", onData);
        input.removeListener("end", onEnd);
      }
      if (
        typeof input.pause === "function" &&
        typeof input.listenerCount === "function" &&
        input.listenerCount("data") === 0
      ) {
        input.pause();
      }
    },
  };
}

export interface StdioJsonRpcServerOptions {
  maxLineBytes?: number;
  maxResponseFrameBytes?: number;
  maxInFlightRequests?: number;
}

function extractValidatedJsonRpcId(
  resp: JsonRpcResponse | null | undefined,
  req: unknown,
): string | number | null {
  if (isPlainObject(resp) && "id" in resp && resp.id !== undefined && isValidJsonRpcId(resp.id)) {
    return resp.id;
  }
  if (isPlainObject(req) && "id" in req && req.id !== undefined && isValidJsonRpcId(req.id)) {
    return req.id;
  }
  return null;
}

function serializeBoundedResponseFrame(
  resp: JsonRpcResponse,
  maxResponseFrameBytes: number,
): string {
  return `${serializeBoundedCompactJson(resp, maxResponseFrameBytes - 1)}\n`;
}

function buildFallbackInternalErrorFrame(
  id: string | number | null,
  maxResponseFrameBytes: number,
): string {
  if (id !== null) {
    const withIdResp: JsonRpcResponse = {
      jsonrpc: "2.0",
      id,
      error: { code: -32603, message: "Internal error" },
    };
    try {
      return serializeBoundedResponseFrame(withIdResp, maxResponseFrameBytes);
    } catch {
      // Fall back to id: null if even the error response with the request id exceeds the frame cap.
    }
  }
  return serializeBoundedResponseFrame(CANONICAL_INTERNAL_ERROR_RESPONSE, maxResponseFrameBytes);
}

/**
 * Runs a newline-delimited JSON-RPC handler over stdio with bounded in-flight concurrency
 * and output backpressure (`output.write() === false` pauses input until `drain`).
 */
export function serveJsonRpcOverStdio(
  handleRequest: (request: JsonRpcRequest) => Promise<JsonRpcResponse | null>,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
  options: StdioJsonRpcServerOptions = {},
): { close: () => void } {
  const maxLineBytes =
    typeof options.maxLineBytes === "number" &&
    Number.isSafeInteger(options.maxLineBytes) &&
    options.maxLineBytes > 0
      ? options.maxLineBytes
      : MAX_MCP_STDIO_REQUEST_BYTES;
  let maxResponseFrameBytes = MAX_MCP_STDIO_FRAME_BYTES;
  if (options.maxResponseFrameBytes !== undefined) {
    if (
      typeof options.maxResponseFrameBytes !== "number" ||
      !Number.isSafeInteger(options.maxResponseFrameBytes) ||
      options.maxResponseFrameBytes < MIN_MCP_STDIO_RESPONSE_FRAME_BYTES
    ) {
      throw new RangeError(
        `maxResponseFrameBytes must be a safe integer >= ${MIN_MCP_STDIO_RESPONSE_FRAME_BYTES}`,
      );
    }
    maxResponseFrameBytes = options.maxResponseFrameBytes;
  }
  const maxInFlight =
    typeof options.maxInFlightRequests === "number" &&
    Number.isSafeInteger(options.maxInFlightRequests) &&
    options.maxInFlightRequests > 0
      ? options.maxInFlightRequests
      : MAX_MCP_STDIO_IN_FLIGHT_REQUESTS;

  const tracksWriteCallbacks = output instanceof Writable;
  let closed = false;
  let eofComplete = false;
  let inFlight = 0;
  let waitingForDrain = false;
  let unflushedWrites = 0;
  let awaitingOutputError = false;
  let inWriteCall = false;
  const pendingWrites: string[] = [];

  let reader: BoundedStdioLineReaderHandle | undefined;

  const updateBackpressure = () => {
    if (closed || !reader) {
      return;
    }
    if (inFlight >= maxInFlight || waitingForDrain || pendingWrites.length > 0) {
      reader.pause();
    } else if (!eofComplete) {
      reader.resume();
    }
  };

  const detachOutputDrain = () => {
    waitingForDrain = false;
    if (typeof output.off === "function") {
      output.off("drain", onDrain);
    } else if (typeof output.removeListener === "function") {
      output.removeListener("drain", onDrain);
    }
  };

  const detachOutputLifecycleListeners = () => {
    if (typeof output.off === "function") {
      output.off("close", onOutputClose);
      output.off("error", onOutputError);
    } else if (typeof output.removeListener === "function") {
      output.removeListener("close", onOutputClose);
      output.removeListener("error", onOutputError);
    }
  };

  const hasPendingOutputError = () => (output as { errored?: unknown }).errored != null;

  const maybeDetachOutputLifecycleListeners = () => {
    if (closed && unflushedWrites === 0 && !awaitingOutputError && !hasPendingOutputError()) {
      detachOutputLifecycleListeners();
    }
  };

  const close = () => {
    if (closed) {
      maybeDetachOutputLifecycleListeners();
      return;
    }
    closed = true;
    pendingWrites.length = 0;
    detachOutputDrain();
    reader?.close();
    // Retain onOutputError/onOutputClose while in-flight writes can still emit an async error;
    // detach them as soon as unflushedWrites reaches 0 cleanly or onOutputError/onOutputClose fires.
    maybeDetachOutputLifecycleListeners();
  };

  const maybeCloseOnEofComplete = () => {
    if (
      !closed &&
      eofComplete &&
      !inWriteCall &&
      inFlight === 0 &&
      pendingWrites.length === 0 &&
      !waitingForDrain &&
      unflushedWrites === 0 &&
      !awaitingOutputError
    ) {
      close();
    }
  };

  const onOutputClose = () => {
    awaitingOutputError = false;
    close();
    detachOutputLifecycleListeners();
  };

  const onOutputError = () => {
    awaitingOutputError = false;
    close();
    detachOutputLifecycleListeners();
  };

  const writeRawFrame = (frame: string) => {
    if (closed) {
      return;
    }
    inWriteCall = true;
    let settled = false;
    try {
      let ok: boolean;
      if (tracksWriteCallbacks) {
        unflushedWrites += 1;
        ok = output.write(frame, (err?: Error | null) => {
          if (settled) {
            return;
          }
          settled = true;
          unflushedWrites = Math.max(0, unflushedWrites - 1);
          if (err) {
            // If output was cleanly destroyed before this write, no error event will follow;
            // otherwise retain onOutputError until the stream's error event fires so removing
            // the error listener never leaves an uncaught error event.
            const destroyedCleanly =
              Boolean((output as { destroyed?: boolean }).destroyed) &&
              !(output as { errored?: unknown }).errored;
            if (destroyedCleanly) {
              close();
            } else {
              awaitingOutputError = true;
            }
            return;
          }
          if (closed) {
            maybeDetachOutputLifecycleListeners();
            return;
          }
          maybeCloseOnEofComplete();
        });
      } else {
        ok = output.write(frame);
      }
      if (ok === false && !closed && typeof output.once === "function") {
        waitingForDrain = true;
        output.once("drain", onDrain);
      }
    } catch {
      // Output stream is gone; nothing more to do.
      if (tracksWriteCallbacks && !settled) {
        settled = true;
        unflushedWrites = Math.max(0, unflushedWrites - 1);
      }
      pendingWrites.length = 0;
      detachOutputDrain();
      if ((output as { destroyed?: boolean }).destroyed) {
        close();
      }
    } finally {
      inWriteCall = false;
    }
  };

  const flushPendingWrites = () => {
    while (!closed && !waitingForDrain && pendingWrites.length > 0) {
      const frame = pendingWrites.shift()!;
      writeRawFrame(frame);
    }
  };

  const onDrain = () => {
    if (closed) {
      return;
    }
    waitingForDrain = false;
    flushPendingWrites();
    updateBackpressure();
    maybeCloseOnEofComplete();
  };

  const enqueueWrite = (frame: string) => {
    if (closed) {
      return;
    }
    if (waitingForDrain || pendingWrites.length > 0) {
      pendingWrites.push(frame);
    } else {
      writeRawFrame(frame);
    }
    updateBackpressure();
    maybeCloseOnEofComplete();
  };

  if (typeof output.on === "function") {
    output.on("error", onOutputError);
  } else if (typeof output.once === "function") {
    output.once("error", onOutputError);
  }
  if (typeof output.once === "function") {
    output.once("close", onOutputClose);
  }

  reader = attachBoundedStdioLineReader(input, {
    maxLineBytes,
    onEofComplete: () => {
      eofComplete = true;
      maybeCloseOnEofComplete();
    },
    onOversizedLine: (limit) => {
      const errResp = buildOversizedRequestErrorResponse(limit);
      enqueueWrite(serializeBoundedResponseFrame(errResp, maxResponseFrameBytes));
    },
    onLine: (line) => {
      const trimmed = line.trim();
      if (!trimmed) {
        return;
      }
      let req: JsonRpcRequest | undefined;
      try {
        req = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        enqueueWrite(
          serializeBoundedResponseFrame(CANONICAL_PARSE_ERROR_RESPONSE, maxResponseFrameBytes),
        );
        return;
      }

      inFlight += 1;
      updateBackpressure();

      void (async () => {
        let resp: JsonRpcResponse | null | undefined;
        try {
          resp = await handleRequest(req);
          if (resp && !closed) {
            enqueueWrite(serializeBoundedResponseFrame(resp, maxResponseFrameBytes));
          }
        } catch {
          const isValidNotification =
            req !== undefined &&
            isPlainObject(req) &&
            req.jsonrpc === "2.0" &&
            typeof req.method === "string" &&
            (!("id" in req) || req.id === undefined);
          if ((resp != null || !isValidNotification) && !closed) {
            // Never let a malformed or unexpected request become an unhandled rejection.
            const errId = extractValidatedJsonRpcId(resp, req);
            enqueueWrite(buildFallbackInternalErrorFrame(errId, maxResponseFrameBytes));
          }
        } finally {
          inFlight = Math.max(0, inFlight - 1);
          updateBackpressure();
          maybeCloseOnEofComplete();
        }
      })();
    },
  });

  if (closed) {
    reader.close();
  }

  return { close };
}

/**
 * Runs a standard read-only MCP server over newline-delimited JSON-RPC on stdin/stdout,
 * compatible with Claude Code, Codex CLI, Cursor, Gemini CLI, OpenCode, and any MCP host.
 */
export function serveMcpOverStdio(
  client: ReadOnlyStreamClient,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
  options?: StdioJsonRpcServerOptions,
): { close: () => void } {
  return serveJsonRpcOverStdio(
    (req) => handleMcpJsonRpcRequest(req, client),
    input,
    output,
    {
      maxLineBytes: MAX_MCP_STDIO_REQUEST_BYTES,
      maxResponseFrameBytes: MAX_MCP_STDIO_FRAME_BYTES,
      ...options,
    },
  );
}
