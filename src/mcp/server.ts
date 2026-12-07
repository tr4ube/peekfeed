import { createInterface } from "node:readline";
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
  searchEvents(query: string): Promise<ProjectedStreamEvent[]> | ProjectedStreamEvent[];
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
    return this.session.getRecentEventsForGuest(this.guestId, options);
  }

  getDiffSummary(): DiffFileSummary[] {
    return this.session.getDiffSummaryForGuest(this.guestId);
  }

  searchEvents(query: string): ProjectedStreamEvent[] {
    return this.session.searchEventsForGuest(this.guestId, query);
  }
}

const DEFAULT_REMOTE_TIMEOUT_MS = 15_000;
const MAX_REMOTE_TIMEOUT_MS = 2_147_483_647;
const MAX_SUBAGENT_TREE_DEPTH = 32;
const INVALID_REMOTE_RESPONSE_MSG = "Invalid JSON response from peekfeed host";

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

function invalidRemoteResponse(): never {
  throw new Error(INVALID_REMOTE_RESPONSE_MSG);
}

function expectString(value: unknown): string {
  if (typeof value !== "string") invalidRemoteResponse();
  return value;
}

function expectNonEmptyString(value: unknown): string {
  if (typeof value !== "string" || value.length === 0) invalidRemoteResponse();
  return value;
}

function expectOptionalString(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string") invalidRemoteResponse();
  return value;
}

function expectFiniteNumber(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value)) invalidRemoteResponse();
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

function expectStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) invalidRemoteResponse();
  const out: string[] = [];
  for (const item of value) {
    out.push(expectString(item));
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

function parseSubagentTrack(raw: unknown, depth: number): SubagentTrack {
  if (depth > MAX_SUBAGENT_TREE_DEPTH || !isPlainObject(raw)) {
    invalidRemoteResponse();
  }
  const track: SubagentTrack = {
    childId: expectString(raw.childId),
    parentEventId: expectString(raw.parentEventId),
    title: expectString(raw.title),
    status: expectEnum(raw.status, SUBAGENT_STATUSES),
    touchedFiles: expectStringArray(raw.touchedFiles),
    startedAt: expectFiniteNumber(raw.startedAt),
    updatedAt: expectFiniteNumber(raw.updatedAt),
    children: parseSubagentTrackList(raw.children, depth + 1),
  };
  const parentChildId = expectOptionalString(raw.parentChildId);
  if (parentChildId !== undefined) track.parentChildId = parentChildId;
  const finalSummary = expectOptionalString(raw.finalSummary);
  if (finalSummary !== undefined) track.finalSummary = finalSummary;
  return track;
}

function parseSubagentTrackList(raw: unknown, depth: number): SubagentTrack[] {
  if (!Array.isArray(raw)) invalidRemoteResponse();
  const out: SubagentTrack[] = [];
  for (const item of raw) {
    out.push(parseSubagentTrack(item, depth));
  }
  return out;
}

function parseStreamStatusSnapshot(raw: unknown): StreamStatusSnapshot {
  if (!isPlainObject(raw)) invalidRemoteResponse();

  if (!isPlainObject(raw.publisher)) invalidRemoteResponse();
  const publisher: StreamPublisher = {
    kind: expectEnum(raw.publisher.kind, PUBLISHER_KINDS),
  };
  const sessionId = expectOptionalString(raw.publisher.sessionId);
  if (sessionId !== undefined) publisher.sessionId = sessionId;
  const agentVersion = expectOptionalString(raw.publisher.agentVersion);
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
      label: expectString(raw.freshness.label),
    };
    const workspaceLive = expectOptionalBoolean(raw.freshness.workspaceLive);
    if (workspaceLive !== undefined) freshness.workspaceLive = workspaceLive;
    const chatLive = expectOptionalBoolean(raw.freshness.chatLive);
    if (chatLive !== undefined) freshness.chatLive = chatLive;
    const lastChatSyncAt = expectOptionalFiniteNumber(raw.freshness.lastChatSyncAt);
    if (lastChatSyncAt !== undefined) freshness.lastChatSyncAt = lastChatSyncAt;
  }

  const status: StreamStatusSnapshot = {
    streamId: expectNonEmptyString(raw.streamId),
    publisher,
    state: expectEnum(raw.state, STREAM_LIFECYCLE_STATES),
    admissionMode: expectEnum(raw.admissionMode, ADMISSION_MODES),
    disclosure,
    allowedGuestViews: expectEnumArray(raw.allowedGuestViews, GUEST_VIEW_MODES),
    createdAt: expectFiniteNumber(raw.createdAt),
    expiresAt: expectFiniteNumber(raw.expiresAt),
    remainingMs: expectFiniteNumber(raw.remainingMs),
    viewerCount: expectFiniteNumber(raw.viewerCount),
    pendingKnockCount: expectFiniteNumber(raw.pendingKnockCount),
    activeFiles: expectStringArray(raw.activeFiles),
    subagents: parseSubagentTrackList(raw.subagents, 0),
    latestSeq: expectFiniteNumber(raw.latestSeq),
  };
  const title = expectOptionalString(raw.title);
  if (title !== undefined) status.title = title;
  if (freshness !== undefined) status.freshness = freshness;
  const currentGoal = expectOptionalString(raw.currentGoal);
  if (currentGoal !== undefined) status.currentGoal = currentGoal;
  return status;
}

function parseRedactionReport(raw: unknown): RedactionReport {
  if (!isPlainObject(raw)) invalidRemoteResponse();
  return {
    count: expectFiniteNumber(raw.count),
    categories: expectEnumArray(raw.categories, REDACTION_CATEGORIES),
  };
}

function parseProjectedAttachment(raw: unknown): ProjectedAttachment {
  if (!isPlainObject(raw)) invalidRemoteResponse();
  const attachment: ProjectedAttachment = {
    id: expectString(raw.id),
    name: expectString(raw.name),
    mimeType: expectString(raw.mimeType),
    kind: expectEnum(raw.kind, ATTACHMENT_KINDS),
    shared: expectBoolean(raw.shared),
  };
  const summary = expectOptionalString(raw.summary);
  if (summary !== undefined) attachment.summary = summary;
  const url = expectOptionalString(raw.url);
  if (url !== undefined) attachment.url = url;
  return attachment;
}

const KNOWN_EVENT_PAYLOAD_KEYS: ReadonlySet<string> = new Set([
  "goal",
  "toolName",
  "summary",
  "filePath",
  "command",
  "diffSummary",
  "diffPatch",
  "rawStdout",
  "rawFileContent",
  "suppressedFields",
  "changeType",
  "role",
  "speaker",
  "text",
  "attachments",
  "parentEventId",
  "parentChildId",
  "childId",
  "title",
  "status",
  "touchedFiles",
  "logsHidden",
  "transcript",
  "toolLog",
]);

function parseProjectedStreamEvent(raw: unknown): ProjectedStreamEvent {
  if (!isPlainObject(raw) || typeof raw.kind !== "string" || !isPlainObject(raw.payload)) {
    invalidRemoteResponse();
  }

  // Strictly validate standard ProjectedStreamEvent objects emitted by peekfeed hosts,
  // while tolerating minimal watch-stream fixtures that omit optional envelope metadata
  // (e.g. id/redactions/speaker) as long as only known event/payload keys are forwarded.
  if (raw.id !== undefined && raw.redactions !== undefined) {
    const seq = expectFiniteNumber(raw.seq);
    const id = expectString(raw.id);
    const ts = expectFiniteNumber(raw.ts);
    const redactions = parseRedactionReport(raw.redactions);
    const p = raw.payload;

    switch (raw.kind) {
      case "goal_update":
        return {
          seq,
          id,
          ts,
          kind: "goal_update",
          payload: { goal: expectString(p.goal) },
          redactions,
        };
      case "activity": {
        const payload: Extract<ProjectedStreamEvent, { kind: "activity" }>["payload"] = {
          toolName: expectString(p.toolName),
          summary: expectString(p.summary),
          suppressedFields: expectEnumArray(p.suppressedFields, ACTIVITY_SUPPRESSED_FIELDS),
        };
        const filePath = expectOptionalString(p.filePath);
        if (filePath !== undefined) payload.filePath = filePath;
        const command = expectOptionalString(p.command);
        if (command !== undefined) payload.command = command;
        const diffSummary = expectOptionalString(p.diffSummary);
        if (diffSummary !== undefined) payload.diffSummary = diffSummary;
        const diffPatch = expectOptionalString(p.diffPatch);
        if (diffPatch !== undefined) payload.diffPatch = diffPatch;
        const rawStdout = expectOptionalString(p.rawStdout);
        if (rawStdout !== undefined) payload.rawStdout = rawStdout;
        const rawFileContent = expectOptionalString(p.rawFileContent);
        if (rawFileContent !== undefined) payload.rawFileContent = rawFileContent;
        return { seq, id, ts, kind: "activity", payload, redactions };
      }
      case "file_change": {
        const payload: Extract<ProjectedStreamEvent, { kind: "file_change" }>["payload"] = {
          filePath: expectString(p.filePath),
          changeType: expectEnum(p.changeType, FILE_CHANGE_TYPES),
          suppressedFields: expectEnumArray(p.suppressedFields, FILE_CHANGE_SUPPRESSED_FIELDS),
        };
        const diffSummary = expectOptionalString(p.diffSummary);
        if (diffSummary !== undefined) payload.diffSummary = diffSummary;
        const diffPatch = expectOptionalString(p.diffPatch);
        if (diffPatch !== undefined) payload.diffPatch = diffPatch;
        const rawFileContent = expectOptionalString(p.rawFileContent);
        if (rawFileContent !== undefined) payload.rawFileContent = rawFileContent;
        return { seq, id, ts, kind: "file_change", payload, redactions };
      }
      case "chat": {
        if (!isPlainObject(p.speaker)) invalidRemoteResponse();
        const speaker: EventSpeaker = {
          name: expectString(p.speaker.name),
          kind: expectEnum(p.speaker.kind, SPEAKER_KINDS),
        };
        const speakerId = expectOptionalString(p.speaker.id);
        if (speakerId !== undefined) speaker.id = speakerId;
        const payload: Extract<ProjectedStreamEvent, { kind: "chat" }>["payload"] = {
          role: expectEnum(p.role, CHAT_ROLES),
          speaker,
          text: expectString(p.text),
        };
        if (p.attachments !== undefined) {
          if (!Array.isArray(p.attachments)) invalidRemoteResponse();
          payload.attachments = p.attachments.map(parseProjectedAttachment);
        }
        return { seq, id, ts, kind: "chat", payload, redactions };
      }
      case "subagent_summary": {
        const payload: Extract<ProjectedStreamEvent, { kind: "subagent_summary" }>["payload"] = {
          parentEventId: expectString(p.parentEventId),
          childId: expectString(p.childId),
          title: expectString(p.title),
          status: expectEnum(p.status, SUBAGENT_STATUSES),
          touchedFiles: expectStringArray(p.touchedFiles),
          logsHidden: expectBoolean(p.logsHidden),
        };
        const parentChildId = expectOptionalString(p.parentChildId);
        if (parentChildId !== undefined) payload.parentChildId = parentChildId;
        const summary = expectOptionalString(p.summary);
        if (summary !== undefined) payload.summary = summary;
        const transcript = expectOptionalString(p.transcript);
        if (transcript !== undefined) payload.transcript = transcript;
        const toolLog = expectOptionalString(p.toolLog);
        if (toolLog !== undefined) payload.toolLog = toolLog;
        return { seq, id, ts, kind: "subagent_summary", payload, redactions };
      }
      default:
        invalidRemoteResponse();
    }
  }

  // Fallback for minimal stream event payloads (e.g. CLI watch compatibility):
  // still construct a fresh object copying ONLY known event and payload keys so
  // error envelopes and unknown fields (such as reflected tokens) are never forwarded.
  const sanitizedPayload: Record<string, unknown> = {};
  for (const key of Object.keys(raw.payload)) {
    if (!KNOWN_EVENT_PAYLOAD_KEYS.has(key)) continue;
    const val = raw.payload[key];
    if (key === "speaker" && isPlainObject(val)) {
      const speaker: EventSpeaker = {
        name: expectString(val.name),
        kind: expectEnum(val.kind, SPEAKER_KINDS),
      };
      const speakerId = expectOptionalString(val.id);
      if (speakerId !== undefined) speaker.id = speakerId;
      sanitizedPayload.speaker = speaker;
    } else if (key === "attachments") {
      if (!Array.isArray(val)) invalidRemoteResponse();
      sanitizedPayload.attachments = val.map(parseProjectedAttachment);
    } else if (val !== undefined) {
      sanitizedPayload[key] = val;
    }
  }
  if (Object.keys(sanitizedPayload).length === 0) {
    invalidRemoteResponse();
  }

  const out: Record<string, unknown> = {
    kind: raw.kind,
    payload: sanitizedPayload,
  };
  if (raw.seq !== undefined) out.seq = raw.seq;
  if (raw.id !== undefined) out.id = expectString(raw.id);
  if (raw.ts !== undefined) out.ts = raw.ts;
  if (raw.redactions !== undefined) out.redactions = parseRedactionReport(raw.redactions);
  return out as ProjectedStreamEvent;
}

function parseDiffFileSummary(raw: unknown): DiffFileSummary {
  if (!isPlainObject(raw)) invalidRemoteResponse();
  const summary: DiffFileSummary = {
    filePath: expectString(raw.filePath),
    lastChangeType: expectEnum(raw.lastChangeType, DIFF_CHANGE_TYPES),
    touchCount: expectFiniteNumber(raw.touchCount),
    lastUpdatedAt: expectFiniteNumber(raw.lastUpdatedAt),
  };
  const lastDiffSummary = expectOptionalString(raw.lastDiffSummary);
  if (lastDiffSummary !== undefined) summary.lastDiffSummary = lastDiffSummary;
  return summary;
}

export interface RemoteHttpStreamClientOptions {
  timeoutMs?: number;
}

function normalizeRemoteBaseUrl(raw: string): string {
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
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

export class RemoteHttpStreamClient implements ReadOnlyStreamClient {
  private readonly baseUrl: string;
  private readonly guestToken: string;
  private readonly timeoutMs: number;

  constructor(
    baseUrl: string,
    guestToken: string,
    options?: RemoteHttpStreamClientOptions,
  ) {
    this.baseUrl = normalizeRemoteBaseUrl(baseUrl);
    this.guestToken = guestToken;
    const rawTimeout = options?.timeoutMs;
    this.timeoutMs =
      typeof rawTimeout === "number" && Number.isFinite(rawTimeout) && rawTimeout > 0
        ? Math.min(MAX_REMOTE_TIMEOUT_MS, Math.max(1, Math.floor(rawTimeout)))
        : DEFAULT_REMOTE_TIMEOUT_MS;
  }

  private scrubToken(text: string): string {
    return this.guestToken ? text.split(this.guestToken).join("[REDACTED]") : text;
  }

  private async fetchJson<T>(path: string): Promise<T> {
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}${path}`, {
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
        const body = (await res.json()) as { error?: unknown };
        if (typeof body?.error === "string" && body.error) {
          detail = body.error;
        }
      } catch {
        // ignore body parse failure
      }
      throw new Error(`peekfeed remote error (${res.status}): ${this.scrubToken(detail)}`);
    }
    try {
      return (await res.json()) as T;
    } catch {
      throw new Error(`Invalid JSON response from peekfeed host (${res.status})`);
    }
  }

  async getStatus(): Promise<StreamStatusSnapshot> {
    const res = await this.fetchJson<unknown>("/api/stream/status");
    return parseStreamStatusSnapshot(res);
  }

  async getRecentEvents(options?: {
    afterSeq?: number;
    limit?: number;
  }): Promise<ProjectedStreamEvent[]> {
    const params = new URLSearchParams();
    if (options?.afterSeq !== undefined && Number.isFinite(options.afterSeq)) {
      params.set("afterSeq", String(Math.max(0, Math.floor(options.afterSeq))));
    }
    if (options?.limit !== undefined && Number.isFinite(options.limit)) {
      params.set("limit", String(Math.max(0, Math.floor(options.limit))));
    }
    const qs = params.toString();
    const res = await this.fetchJson<unknown>(
      `/api/stream/events${qs ? `?${qs}` : ""}`,
    );
    if (!isPlainObject(res) || !Array.isArray(res.events)) {
      invalidRemoteResponse();
    }
    return res.events.map(parseProjectedStreamEvent);
  }

  async getDiffSummary(): Promise<DiffFileSummary[]> {
    const res = await this.fetchJson<unknown>("/api/stream/diff");
    if (!isPlainObject(res) || !Array.isArray(res.files)) {
      invalidRemoteResponse();
    }
    return res.files.map(parseDiffFileSummary);
  }

  async searchEvents(query: string): Promise<ProjectedStreamEvent[]> {
    const params = new URLSearchParams({ q: query });
    const res = await this.fetchJson<unknown>(
      `/api/stream/search?${params.toString()}`,
    );
    if (!isPlainObject(res) || !Array.isArray(res.events)) {
      invalidRemoteResponse();
    }
    return res.events.map(parseProjectedStreamEvent);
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
  const isNotification = request.id === undefined;
  const id = request.id ?? null;

  if (request.jsonrpc !== "2.0" || typeof request.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
    };
  }

  if (request.method === "notifications/initialized" || request.method === "notifications/cancelled") {
    return null;
  }

  if (request.method === "initialize") {
    return {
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
    };
  }

  if (request.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (request.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: READONLY_MCP_TOOLS,
      },
    };
  }

  if (request.method === "tools/call") {
    const rawParams: unknown = request.params;
    if (rawParams !== undefined && !isPlainObject(rawParams)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "Invalid params" },
      };
    }
    const params = rawParams ?? {};
    const rawArgs: unknown = params.arguments;
    if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "Invalid params" },
      };
    }
    const toolName = typeof params.name === "string" ? params.name : "";
    const args = rawArgs ?? {};

    try {
      let data: unknown;
      switch (toolName) {
        case "peek_status": {
          data = await client.getStatus();
          break;
        }
        case "peek_recent_events": {
          const afterSeq =
            typeof args.afterSeq === "number" && Number.isFinite(args.afterSeq)
              ? Math.max(0, Math.floor(args.afterSeq))
              : undefined;
          const limit =
            typeof args.limit === "number" && Number.isFinite(args.limit)
              ? Math.min(200, Math.max(1, Math.floor(args.limit)))
              : 50;
          const events = await client.getRecentEvents(
            afterSeq !== undefined ? { afterSeq, limit } : { limit },
          );
          const lastSeq = events.length > 0 ? events[events.length - 1]!.seq : undefined;
          const nextCursor =
            typeof lastSeq === "number" && Number.isFinite(lastSeq) ? lastSeq : (afterSeq ?? 0);
          data = { events, nextCursor };
          break;
        }
        case "peek_diff_summary": {
          const files = await client.getDiffSummary();
          data = { files };
          break;
        }
        case "peek_search": {
          const query = typeof args.query === "string" ? args.query : "";
          if (!query.trim()) {
            return {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: "query must be a non-empty string" }],
              },
            };
          }
          const events = await client.searchEvents(query);
          data = { query, count: events.length, events };
          break;
        }
        default: {
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32601,
              message: `Unknown tool: ${toolName}`,
            },
          };
        }
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
          isError: false,
        },
      };
    } catch (err) {
      const message =
        err instanceof AccessDeniedError
          ? `Access denied (${err.code}): ${err.message}`
          : err instanceof Error
            ? err.message
            : String(err);

      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: message }],
        },
      };
    }
  }

  if (isNotification) {
    return null;
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${request.method}` },
  };
}

/**
 * Runs a standard read-only MCP server over newline-delimited JSON-RPC on stdin/stdout,
 * compatible with Claude Code, Codex CLI, Cursor, Gemini CLI, OpenCode, and any MCP host.
 */
export function serveMcpOverStdio(
  client: ReadOnlyStreamClient,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
): { close: () => void } {
  const rl = createInterface({ input, crlfDelay: Infinity });

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    try {
      let req: JsonRpcRequest;
      try {
        req = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        const errResp: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        };
        output.write(`${JSON.stringify(errResp)}\n`);
        return;
      }

      const resp = await handleMcpJsonRpcRequest(req, client);
      if (resp) {
        output.write(`${JSON.stringify(resp)}\n`);
      }
    } catch {
      // Never let a malformed or unexpected request become an unhandled rejection.
      try {
        const errResp: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32603, message: "Internal error" },
        };
        output.write(`${JSON.stringify(errResp)}\n`);
      } catch {
        // Output stream is gone; nothing more to do.
      }
    }
  });

  return {
    close: () => {
      rl.close();
    },
  };
}
