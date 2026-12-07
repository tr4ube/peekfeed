export type PublisherKind = "claude" | "codex" | "bot" | "custom";

export interface StreamPublisher {
  kind: PublisherKind;
  sessionId?: string;
  agentVersion?: string;
}

export type StreamScopeKind = "session" | "project" | "topic" | "channel";

export type StreamCutoff =
  | { mode: "from_now"; sinceTs: number }
  | { mode: "all" }
  | { mode: "last_n"; count: number }
  | { mode: "since_event"; eventId: string }
  | { mode: "time_window"; sinceTs: number; untilTs?: number };

export interface StreamScopeFilter {
  repoPath?: string;
  branch?: string;
  topicTag?: string;
  channelId?: string;
  threadId?: string;
  speakers?: string[];
}

export interface StreamScope {
  kind: StreamScopeKind;
  cutoff: StreamCutoff;
  filter?: StreamScopeFilter;
}

export type DisclosureLevel = "activity_only" | "chat_only" | "activity_plus_chat";

export type GuestViewMode = "all" | "chat_only" | "activity_only";

export function allowedGuestViewsForDisclosure(level: DisclosureLevel): GuestViewMode[] {
  switch (level) {
    case "activity_plus_chat":
      return ["all", "chat_only", "activity_only"];
    case "chat_only":
      return ["chat_only"];
    case "activity_only":
      return ["activity_only"];
  }
}

export type AttachmentPolicy = "summary_only" | "per_item_approve" | "auto_share";

export interface DisclosureConfig {
  level: DisclosureLevel;
  includeRawStdout: boolean;
  includeRawFileContent: boolean;
  includeSubagentLogs: boolean;
  attachmentPolicy: AttachmentPolicy;
  redactPii: boolean;
}

export const DEFAULT_TTL_MS = 4 * 60 * 60 * 1000; // 4 hours

/**
 * Maximum magnitude (in ms from the Unix epoch) representable by JavaScript `Date`
 * per ECMA-262 Time Values and Time Range (±8,640,000,000,000,000 ms).
 */
export const MAX_DATE_TIME_MS = 8_640_000_000_000_000;

export function isValidDateTimestamp(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= MAX_DATE_TIME_MS;
}

export const DEFAULT_DISCLOSURE_CONFIG: Readonly<DisclosureConfig> = {
  level: "activity_plus_chat",
  includeRawStdout: false,
  includeRawFileContent: false,
  includeSubagentLogs: false,
  attachmentPolicy: "summary_only",
  redactPii: true,
};

export type StreamLifecycleState = "active" | "expired" | "stopped";

export type AdmissionMode = "manual" | "auto";

export type StreamFreshnessMode =
  | "transcript_live"
  | "workspace_live"
  | "hybrid_live"
  | "snapshot_push"
  | "demo";

export interface StreamFreshness {
  mode: StreamFreshnessMode;
  label: string;
  workspaceLive?: boolean;
  chatLive?: boolean;
  lastChatSyncAt?: number;
}

export interface SharedStream {
  id: string;
  title?: string;
  publisher: StreamPublisher;
  scope: StreamScope;
  disclosure: DisclosureConfig;
  admissionMode: AdmissionMode;
  freshness?: StreamFreshness;
  createdAt: number;
  expiresAt: number;
  stoppedAt?: number;
  state: StreamLifecycleState;
}

export interface EventContext {
  repoPath?: string;
  branch?: string;
  topicTag?: string;
  channelId?: string;
  threadId?: string;
  sourcePath?: string;
  /**
   * Additional observed paths (extra directories or file paths beyond repoPath/sourcePath/filePath).
   * Internal-only metadata for drift and blocklist checks; never projected to viewers.
   */
  extraPaths?: string[];
  /** Additional absolute or workspace-relative file targets. Internal-only. */
  workspacePathTargets?: string[];
  /**
   * Base for relative filePath and touchedFiles values, interpreted from the workspace
   * when relative. Null selects the workspace root. Omission uses repoPath. Internal-only.
   */
  fileTargetBase?: string | null;
  /**
   * Additional observed commands (e.g. withheld pre-cutoff commands or alternate shell-wrapper
   * spellings beyond `command`). Internal-only metadata for blocklist checks; never projected to viewers.
   */
  extraCommands?: string[];
  /**
   * Set when a single tool call named more distinct paths than the adapter retains. The retained
   * list is then incomplete, so drift, scope and blocklist checks must fail closed. Internal-only.
   */
  observedPathsOverflowed?: true;
}

export type SpeakerKind = "human" | "agent" | "bot" | "subagent";

export interface EventSpeaker {
  name: string;
  kind: SpeakerKind;
  id?: string;
}

export interface RawAttachment {
  id: string;
  name: string;
  mimeType: string;
  kind: "image" | "file";
  summary?: string;
  altText?: string;
  /** Optional base64 payload held only in local host memory while stream is active. */
  dataBase64?: string;
  /** Optional local file path (never exposed to guests). */
  sourcePath?: string;
}

export interface ProjectedAttachment {
  id: string;
  name: string;
  mimeType: string;
  kind: "image" | "file";
  summary?: string;
  shared: boolean;
  url?: string;
}

export type SubagentStatus = "running" | "done" | "failed";

export interface RawGoalUpdateEvent {
  id: string;
  ts: number;
  /** Internal-only marker set by local history adapters when `ts` was omitted in the source record. */
  tsOmitted?: true;
  kind: "goal_update";
  goal: string;
  context?: EventContext;
}

export interface RawToolCallEvent {
  id: string;
  ts: number;
  /** Internal-only marker set by local history adapters when `ts` was omitted in the source record. */
  tsOmitted?: true;
  kind: "tool_call";
  toolName: string;
  summary: string;
  filePath?: string;
  command?: string;
  rawStdout?: string;
  rawFileContent?: string;
  diffSummary?: string;
  diffPatch?: string;
  context?: EventContext;
}

export interface RawFileChangeEvent {
  id: string;
  ts: number;
  /** Internal-only marker set by local history adapters when `ts` was omitted in the source record. */
  tsOmitted?: true;
  kind: "file_change";
  filePath: string;
  changeType: "create" | "modify" | "delete" | "rename";
  diffSummary?: string;
  diffPatch?: string;
  rawFileContent?: string;
  context?: EventContext;
}

export type ChatRole = "user" | "assistant" | "system" | "developer";

export interface RawMessageEvent {
  id: string;
  ts: number;
  /** Internal-only marker set by local history adapters when `ts` was omitted in the source record. */
  tsOmitted?: true;
  kind: "message";
  role: ChatRole;
  speaker?: EventSpeaker;
  text: string;
  attachments?: RawAttachment[];
  isMemory?: boolean;
  context?: EventContext;
}

export interface RawSubagentEvent {
  id: string;
  ts: number;
  /** Internal-only marker set by local history adapters when `ts` was omitted in the source record. */
  tsOmitted?: true;
  kind: "subagent_event";
  parentEventId: string;
  parentChildId?: string;
  childId: string;
  title: string;
  status: SubagentStatus;
  touchedFiles?: string[];
  summary?: string;
  rawTranscript?: string;
  rawToolLog?: string;
  context?: EventContext;
}

export type RawAgentEvent =
  | RawGoalUpdateEvent
  | RawToolCallEvent
  | RawFileChangeEvent
  | RawMessageEvent
  | RawSubagentEvent;

export type RedactionCategory =
  | "env_literal"
  | "api_key"
  | "bearer_token"
  | "jwt"
  | "connection_string"
  | "private_key"
  | "secret_field"
  | "high_entropy"
  | "pii_email"
  | "pii_phone"
  | "local_path"
  | "blocked_path";

export interface RedactionReport {
  count: number;
  categories: RedactionCategory[];
}

export interface ProjectedGoalPayload {
  goal: string;
}

export interface ProjectedActivityPayload {
  toolName: string;
  summary: string;
  filePath?: string;
  command?: string;
  diffSummary?: string;
  diffPatch?: string;
  rawStdout?: string;
  rawFileContent?: string;
  suppressedFields: ("rawStdout" | "rawFileContent")[];
}

export interface ProjectedFileChangePayload {
  filePath: string;
  changeType: "create" | "modify" | "delete" | "rename";
  diffSummary?: string;
  diffPatch?: string;
  rawFileContent?: string;
  suppressedFields: ("rawFileContent")[];
}

export interface ProjectedChatPayload {
  role: "user" | "assistant";
  speaker: EventSpeaker;
  text: string;
  attachments?: ProjectedAttachment[];
}

export interface ProjectedSubagentSummaryPayload {
  parentEventId: string;
  parentChildId?: string;
  childId: string;
  title: string;
  status: SubagentStatus;
  touchedFiles: string[];
  summary?: string;
  logsHidden: boolean;
  transcript?: string;
  toolLog?: string;
}

export type ProjectedStreamEvent =
  | {
      seq: number;
      id: string;
      ts: number;
      kind: "goal_update";
      payload: ProjectedGoalPayload;
      redactions: RedactionReport;
    }
  | {
      seq: number;
      id: string;
      ts: number;
      kind: "activity";
      payload: ProjectedActivityPayload;
      redactions: RedactionReport;
    }
  | {
      seq: number;
      id: string;
      ts: number;
      kind: "file_change";
      payload: ProjectedFileChangePayload;
      redactions: RedactionReport;
    }
  | {
      seq: number;
      id: string;
      ts: number;
      kind: "chat";
      payload: ProjectedChatPayload;
      redactions: RedactionReport;
    }
  | {
      seq: number;
      id: string;
      ts: number;
      kind: "subagent_summary";
      payload: ProjectedSubagentSummaryPayload;
      redactions: RedactionReport;
    };

export interface SubagentTrack {
  childId: string;
  parentEventId: string;
  parentChildId?: string;
  title: string;
  status: SubagentStatus;
  touchedFiles: string[];
  finalSummary?: string;
  startedAt: number;
  updatedAt: number;
  children: SubagentTrack[];
}
