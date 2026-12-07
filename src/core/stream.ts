import { randomUUID } from "node:crypto";
import {
  AdmissionController,
  type GuestEvictedListener,
  type GuestRecord,
  type KnockInput,
} from "./admission.ts";
import {
  allowedGuestViewsForDisclosure,
  DEFAULT_DISCLOSURE_CONFIG,
  DEFAULT_TTL_MS,
  type AdmissionMode,
  type AttachmentPolicy,
  type DisclosureConfig,
  type DisclosureLevel,
  type GuestViewMode,
  type ProjectedStreamEvent,
  type RawAgentEvent,
  type ProjectedAttachment,
  type RedactionCategory,
  type RedactionReport,
  type SharedStream,
  type StreamFreshness,
  type StreamLifecycleState,
  type StreamPublisher,
  type StreamScope,
  type SubagentTrack,
} from "./model.ts";
import {
  evaluateScope,
  isOmittedTimestampEvent,
  sliceEventsForScope,
  type EvaluateScopeOptions,
  type ScopeEvaluation,
} from "./scope.ts";
import { SubagentTracker, type SubagentRawIdentifiers } from "./subagent.ts";
import type { BlocklistOptions } from "../security/blocklist.ts";
import {
  RedactionPipeline,
  type DropReason,
  type ProjectedIdentifierKind,
  type ProjectionResult,
} from "../security/projection.ts";
import * as scrubber from "../security/scrubber.ts";

export class AccessDeniedError extends Error {
  readonly code: "GUEST_NOT_APPROVED" | "STREAM_EXPIRED" | "STREAM_STOPPED";

  constructor(
    code: "GUEST_NOT_APPROVED" | "STREAM_EXPIRED" | "STREAM_STOPPED",
    message: string,
  ) {
    super(message);
    this.name = "AccessDeniedError";
    this.code = code;
  }
}

export interface CreateStreamOptions {
  id?: string;
  title?: string;
  publisher: StreamPublisher;
  scope?: StreamScope;
  disclosure?: Partial<DisclosureConfig>;
  admissionMode?: AdmissionMode;
  freshness?: StreamFreshness;
  ttlMs?: number;
  envLiterals?: readonly string[];
  blocklist?: BlocklistOptions;
  redactHighEntropy?: boolean;
  workspaceRoot?: string;
  maxBufferedEvents?: number;
  maxGuests?: number;
  clock?: () => number;
}

export const MAX_JS_DATE_MS = 8_640_000_000_000_000;

export function isValidTimestampMs(ts: unknown): ts is number {
  return (
    typeof ts === "number" &&
    Number.isFinite(ts) &&
    Math.abs(ts) <= MAX_JS_DATE_MS &&
    !Number.isNaN(new Date(ts).getTime())
  );
}

function formatEventTimeUtc(ts: number): string {
  if (!isValidTimestampMs(ts)) {
    return "unknown";
  }
  const iso = new Date(ts).toISOString();
  const tIndex = iso.indexOf("T");
  return tIndex >= 0 ? iso.slice(tIndex + 1, tIndex + 9) : iso;
}

export type IngestResult =
  | { status: "emitted"; event: ProjectedStreamEvent; deliveredTo: string[] }
  | {
      status: "dropped";
      reason:
        | "stream_expired"
        | "stream_stopped"
        | "invalid_timestamp"
        | NonNullable<ScopeEvaluation["reason"]>
        | DropReason;
    };

export interface DiffFileSummary {
  filePath: string;
  lastChangeType: "create" | "modify" | "delete" | "rename" | "tool_touch";
  touchCount: number;
  lastDiffSummary?: string;
  lastUpdatedAt: number;
}

export interface CompactStreamStatusSnapshot {
  streamId: string;
  title?: string;
  publisher: StreamPublisher;
  state: StreamLifecycleState;
  admissionMode: AdmissionMode;
  disclosure: DisclosureConfig;
  disclosureRevision?: number;
  allowedGuestViews: GuestViewMode[];
  freshness?: StreamFreshness;
  createdAt: number;
  expiresAt: number;
  remainingMs: number;
  viewerCount: number;
  pendingKnockCount: number;
  currentGoal?: string;
  activeFileCount: number;
  subagentCount: number;
  latestSeq: number;
}

export interface StreamStatusSnapshot {
  streamId: string;
  title?: string;
  publisher: StreamPublisher;
  state: StreamLifecycleState;
  admissionMode: AdmissionMode;
  disclosure: DisclosureConfig;
  disclosureRevision?: number;
  allowedGuestViews: GuestViewMode[];
  freshness?: StreamFreshness;
  createdAt: number;
  expiresAt: number;
  remainingMs: number;
  viewerCount: number;
  pendingKnockCount: number;
  currentGoal?: string;
  activeFiles: string[];
  subagents: SubagentTrack[];
  latestSeq: number;
}

export type GuestEventListener = (event: ProjectedStreamEvent) => void;

export function isProjectedEventVisibleForDisclosure(
  event: ProjectedStreamEvent,
  level: DisclosureLevel,
): boolean {
  switch (level) {
    case "activity_plus_chat":
      return true;
    case "chat_only":
      return event.kind === "chat" || event.kind === "goal_update";
    case "activity_only":
      return event.kind !== "chat";
  }
}

function applyPiiRedactionToProjectedEvent(event: ProjectedStreamEvent): ProjectedStreamEvent {
  let addedCount = 0;
  const addedCategories = new Set<RedactionCategory>();

  const clean = (value: string): string => {
    const res = scrubber.scrubPii(value);
    if (res.count > 0) {
      addedCount += res.count;
      for (const cat of res.categories) {
        addedCategories.add(cat);
      }
    }
    return res.text;
  };
  const cleanOpt = (value: string | undefined): string | undefined =>
    value === undefined ? undefined : clean(value);

  const id = clean(event.id);
  let nextPayload: ProjectedStreamEvent["payload"];
  switch (event.kind) {
    case "goal_update": {
      const goal = clean(event.payload.goal);
      nextPayload = { ...event.payload, goal };
      break;
    }
    case "chat": {
      const text = clean(event.payload.text);
      const speakerName = clean(event.payload.speaker.name);
      const speakerId = cleanOpt(event.payload.speaker.id);
      const attachments = event.payload.attachments?.map((att) => ({
        ...att,
        name: clean(att.name),
        mimeType: clean(att.mimeType),
        summary: cleanOpt(att.summary),
      }));
      nextPayload = {
        ...event.payload,
        text,
        speaker: {
          ...event.payload.speaker,
          name: speakerName,
          ...(speakerId !== undefined ? { id: speakerId } : {}),
        },
        ...(attachments !== undefined ? { attachments } : {}),
      };
      break;
    }
    case "activity": {
      nextPayload = {
        ...event.payload,
        toolName: clean(event.payload.toolName),
        summary: clean(event.payload.summary),
        filePath: cleanOpt(event.payload.filePath),
        command: cleanOpt(event.payload.command),
        diffSummary: cleanOpt(event.payload.diffSummary),
        diffPatch: cleanOpt(event.payload.diffPatch),
        rawStdout: cleanOpt(event.payload.rawStdout),
        rawFileContent: cleanOpt(event.payload.rawFileContent),
      };
      break;
    }
    case "file_change": {
      nextPayload = {
        ...event.payload,
        filePath: clean(event.payload.filePath),
        diffSummary: cleanOpt(event.payload.diffSummary),
        diffPatch: cleanOpt(event.payload.diffPatch),
        rawFileContent: cleanOpt(event.payload.rawFileContent),
      };
      break;
    }
    case "subagent_summary": {
      nextPayload = {
        ...event.payload,
        parentEventId: clean(event.payload.parentEventId),
        parentChildId: cleanOpt(event.payload.parentChildId),
        childId: clean(event.payload.childId),
        title: clean(event.payload.title),
        touchedFiles: event.payload.touchedFiles.map(clean),
        summary: cleanOpt(event.payload.summary),
        transcript: cleanOpt(event.payload.transcript),
        toolLog: cleanOpt(event.payload.toolLog),
      };
      break;
    }
  }

  if (addedCount === 0) {
    return event;
  }

  const mergedCategories = Array.from(
    new Set([...event.redactions.categories, ...addedCategories]),
  );
  return {
    ...event,
    id,
    payload: nextPayload,
    redactions: {
      count: event.redactions.count + addedCount,
      categories: mergedCategories,
    },
  } as ProjectedStreamEvent;
}

export interface SanitizeProjectedEventOptions {
  /**
   * Set to true when the caller guarantees `event` has already been PII-scrubbed
   * (e.g. retained events in SharedStreamSession projected/rescrubbed under `redactPii: true`).
   */
  alreadyPiiScrubbed?: boolean;
}

export function sanitizeProjectedEventForDisclosure(
  event: ProjectedStreamEvent,
  disclosure: DisclosureConfig | DisclosureLevel,
  expandedSubagentIds?: ReadonlySet<string>,
  options?: SanitizeProjectedEventOptions,
): ProjectedStreamEvent {
  const level = typeof disclosure === "string" ? disclosure : disclosure.level;
  let result: ProjectedStreamEvent = event;
  if (typeof disclosure !== "string" && event.kind === "activity") {
    const payload = { ...event.payload, suppressedFields: [...event.payload.suppressedFields] };
    for (const field of ["rawStdout", "rawFileContent"] as const) {
      const enabled = field === "rawStdout" ? disclosure.includeRawStdout : disclosure.includeRawFileContent;
      if (!enabled) {
        if (payload[field] !== undefined) payload.suppressedFields.push(field);
        delete payload[field];
      }
    }
    result = { ...event, payload };
  } else if (typeof disclosure !== "string" && event.kind === "file_change" && !disclosure.includeRawFileContent) {
    const { rawFileContent, ...payload } = event.payload;
    if (rawFileContent !== undefined) payload.suppressedFields = [...payload.suppressedFields, "rawFileContent"];
    result = { ...event, payload };
  } else if (event.kind === "subagent_summary") {
    const subagentLogsAuthorized =
      typeof disclosure === "string"
        ? !event.payload.logsHidden
        : disclosure.includeSubagentLogs || (expandedSubagentIds?.has(event.payload.childId) ?? false);
    if (!subagentLogsAuthorized) {
      if (
        event.payload.transcript !== undefined ||
        event.payload.toolLog !== undefined ||
        event.payload.logsHidden !== true
      ) {
        const {
          transcript: _omittedTranscript,
          toolLog: _omittedToolLog,
          ...restPayload
        } = event.payload;
        result = {
          ...event,
          payload: {
            ...restPayload,
            logsHidden: true,
          },
        };
      }
    } else if (level === "activity_only" && event.payload.transcript !== undefined) {
      const { transcript: _omitted, ...restPayload } = event.payload;
      result = {
        ...event,
        payload: restPayload,
      };
    }
  }
  if (typeof disclosure !== "string" && disclosure.redactPii && !options?.alreadyPiiScrubbed) {
    return applyPiiRedactionToProjectedEvent(result);
  }
  return result;
}

function cloneProjectedStreamEvent(event: ProjectedStreamEvent): ProjectedStreamEvent {
  const redactions: RedactionReport = {
    count: event.redactions.count,
    categories: [...event.redactions.categories],
  };
  switch (event.kind) {
    case "goal_update":
      return {
        ...event,
        payload: { ...event.payload },
        redactions,
      };
    case "activity":
      return {
        ...event,
        payload: {
          ...event.payload,
          suppressedFields: [...event.payload.suppressedFields],
        },
        redactions,
      };
    case "file_change":
      return {
        ...event,
        payload: {
          ...event.payload,
          suppressedFields: [...event.payload.suppressedFields],
        },
        redactions,
      };
    case "chat":
      return {
        ...event,
        payload: {
          ...event.payload,
          speaker: { ...event.payload.speaker },
          ...(event.payload.attachments !== undefined
            ? { attachments: event.payload.attachments.map((att) => ({ ...att })) }
            : {}),
        },
        redactions,
      };
    case "subagent_summary":
      return {
        ...event,
        payload: {
          ...event.payload,
          touchedFiles: [...event.payload.touchedFiles],
        },
        redactions,
      };
  }
}

export interface StoredAttachment {
  id: string;
  name: string;
  mimeType: string;
  kind: "image" | "file";
  bytes: Buffer;
}

const MAX_STORED_ATTACHMENTS = 64;
const MAX_STORED_ATTACHMENT_BYTES = 16 * 1024 * 1024;

export class SharedStreamSession {
  private readonly stream: SharedStream;
  private readonly clock: () => number;
  private readonly pipeline: RedactionPipeline;
  private readonly scopeOptions?: EvaluateScopeOptions;
  private readonly admission: AdmissionController;
  private readonly subagents = new SubagentTracker();
  private readonly events: ProjectedStreamEvent[] = [];
  private readonly piiScrubbedEvents = new WeakSet<ProjectedStreamEvent>();
  private sanitizedEventCacheRevision = -1;
  private sanitizedEventCache = new WeakMap<ProjectedStreamEvent, ProjectedStreamEvent>();
  private readonly fileSummaries = new Map<string, DiffFileSummary>();
  private readonly guestListeners = new Map<string, Set<GuestEventListener>>();
  private readonly disclosureListeners = new Set<(level: DisclosureLevel, disclosureRevision: number) => void>();
  private readonly expandedSubagentIds = new Set<string>();
  private readonly subagentAliasToRaw = new Map<string, string>();
  private readonly retainedEventSubagentRefCounts = new Map<string, number>();
  private readonly eventIdAliasToRaw = new Map<string, string>();
  private readonly speakerIdAliasToRaw = new Map<string, string>();
  private readonly approvedAttachmentIds = new Set<string>();
  private readonly revokedAttachmentIds = new Set<string>();
  private readonly storedAttachments = new Map<string, { stored: StoredAttachment; projected: ProjectedAttachment }>();
  private storedAttachmentBytes = 0;
  private readonly maxBufferedEvents: number;
  private disclosureRevision = 0;
  private nextSeq = 1;
  private currentGoal?: string;

  constructor(options: CreateStreamOptions) {
    this.clock = options.clock ?? Date.now;
    const now = this.clock();
    const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    if (!Number.isFinite(ttlMs) || ttlMs <= 0 || !isValidTimestampMs(now + ttlMs)) {
      throw new Error("ttlMs must be a positive number");
    }

    const scope: StreamScope = options.scope ?? {
      kind: "session",
      cutoff: { mode: "from_now", sinceTs: now },
    };

    const disclosure: DisclosureConfig = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      ...options.disclosure,
    };

    const admissionMode: AdmissionMode = options.admissionMode ?? "manual";

    this.stream = {
      id: options.id ?? randomUUID(),
      title: options.title,
      publisher: { ...options.publisher },
      scope: {
        kind: scope.kind,
        cutoff: { ...scope.cutoff },
        filter: scope.filter ? { ...scope.filter } : undefined,
      },
      disclosure,
      admissionMode,
      freshness: options.freshness ? { ...options.freshness } : undefined,
      createdAt: now,
      expiresAt: now + ttlMs,
      state: "active",
    };

    this.pipeline = new RedactionPipeline({
      envLiterals: options.envLiterals,
      blocklist: options.blocklist,
      redactHighEntropy: options.redactHighEntropy,
      workspaceRoot: options.workspaceRoot,
    });
    const scopeWorkspaceRoot = options.workspaceRoot ?? options.blocklist?.workspaceRoot;
    this.scopeOptions =
      scopeWorkspaceRoot !== undefined ? { workspaceRoot: scopeWorkspaceRoot } : undefined;
    this.admission = new AdmissionController(this.clock, admissionMode, {
      maxGuests: options.maxGuests,
      onGuestEvicted: (guest) => {
        this.guestListeners.delete(guest.guestId);
      },
    });
    this.maxBufferedEvents = options.maxBufferedEvents ?? 2000;
  }

  get id(): string {
    return this.stream.id;
  }

  checkEventBlocklist(
    rawEvent: RawAgentEvent,
  ): { blocked: boolean; reason?: "blocked_path" | "blocked_source" } {
    return this.pipeline.checkBlocklist(rawEvent);
  }

  getStream(): SharedStream {
    this.syncLifecycle();
    return {
      ...this.stream,
      publisher: { ...this.stream.publisher },
      scope: {
        kind: this.stream.scope.kind,
        cutoff: { ...this.stream.scope.cutoff },
        filter: this.stream.scope.filter ? { ...this.stream.scope.filter } : undefined,
      },
      disclosure: { ...this.stream.disclosure },
    };
  }

  getState(): StreamLifecycleState {
    this.syncLifecycle();
    return this.stream.state;
  }

  setFreshness(next: StreamFreshness): StreamFreshness {
    this.stream.freshness = { ...next };
    return { ...this.stream.freshness };
  }

  getDisclosureRevision(): number {
    return this.disclosureRevision;
  }

  setDisclosure(patch: Partial<DisclosureConfig>): DisclosureConfig {
    const prevRedactPii = this.stream.disclosure.redactPii;
    this.stream.disclosure = {
      ...this.stream.disclosure,
      ...patch,
    };
    if (!prevRedactPii && this.stream.disclosure.redactPii) {
      this.rescrubRetainedState();
    } else if (prevRedactPii && !this.stream.disclosure.redactPii) {
      this.syncSubagentIdsForCurrentDisclosure();
    }
    if (patch.attachmentPolicy !== undefined) {
      this.syncAttachmentFlags();
    }
    this.notifyDisclosureListeners();
    return { ...this.stream.disclosure };
  }

  subscribeDisclosure(
    listener: (level: DisclosureLevel, disclosureRevision: number) => void,
  ): () => void {
    this.disclosureListeners.add(listener);
    return () => {
      this.disclosureListeners.delete(listener);
    };
  }

  setAttachmentPolicy(policy: AttachmentPolicy): AttachmentPolicy {
    this.setDisclosure({ attachmentPolicy: policy });
    return this.stream.disclosure.attachmentPolicy;
  }

  expandSubagent(childId: string): string[] {
    const canonicalRaw = this.getCanonicalRawIdentifier(childId, "subagent");
    const resolvedId = canonicalRaw
      ? this.pipeline.redactIdentifier(canonicalRaw, this.stream.disclosure)
      : canonicalRaw;
    this.registerSubagentId(canonicalRaw, resolvedId, true);
    if (!this.expandedSubagentIds.has(resolvedId)) {
      this.expandedSubagentIds.add(resolvedId);
      this.notifyDisclosureListeners();
    }
    return this.getExpandedSubagentIds();
  }

  collapseSubagent(childId: string): string[] {
    const resolvedId = this.resolveSubagentId(childId);
    const removedResolved = this.expandedSubagentIds.delete(resolvedId);
    const removedRaw = resolvedId !== childId && this.expandedSubagentIds.delete(childId);
    if (removedResolved || removedRaw) {
      if (removedResolved) {
        this.pruneSubagentAliasIfUnreferenced(resolvedId);
      }
      if (removedRaw) {
        this.pruneSubagentAliasIfUnreferenced(childId);
      }
      this.notifyDisclosureListeners();
    }
    return this.getExpandedSubagentIds();
  }

  getExpandedSubagentIds(): string[] {
    return Array.from(this.expandedSubagentIds);
  }

  approveAttachment(attachmentId: string): boolean {
    this.syncLifecycle();
    if (this.stream.state !== "active") {
      return false;
    }
    if (!this.storedAttachments.has(attachmentId)) return false;
    const wasShared = this.isAttachmentShared(attachmentId);
    const wasRevoked = this.revokedAttachmentIds.delete(attachmentId);
    const wasApproved = this.approvedAttachmentIds.has(attachmentId);
    this.approvedAttachmentIds.add(attachmentId);
    if (this.stream.disclosure.attachmentPolicy === "summary_only") {
      this.setAttachmentPolicy("per_item_approve");
    } else {
      this.syncAttachmentFlags();
      if (!wasShared || wasRevoked || !wasApproved) {
        this.notifyDisclosureListeners();
      }
    }
    return true;
  }

  revokeAttachment(attachmentId: string): void {
    this.syncLifecycle();
    const wasShared = this.isAttachmentShared(attachmentId);
    const removedApproval = this.approvedAttachmentIds.delete(attachmentId);
    if (this.storedAttachments.has(attachmentId)) {
      this.revokedAttachmentIds.add(attachmentId);
    }
    this.syncAttachmentFlags();
    if (wasShared || removedApproval) {
      this.notifyDisclosureListeners();
    }
  }

  isAttachmentShared(attachmentId: string): boolean {
    this.syncLifecycle();
    if (this.stream.state !== "active" || this.revokedAttachmentIds.has(attachmentId)) {
      return false;
    }
    if (!this.storedAttachments.has(attachmentId)) {
      return false;
    }
    if (this.stream.disclosure.attachmentPolicy === "auto_share") {
      return true;
    }
    if (this.stream.disclosure.attachmentPolicy === "per_item_approve") {
      return this.approvedAttachmentIds.has(attachmentId);
    }
    return false;
  }

  getAttachmentForGuest(guestId: string, attachmentId: string): StoredAttachment | undefined {
    this.assertGuestAuthorized(guestId);
    if (this.stream.disclosure.level === "activity_only" || !this.isAttachmentShared(attachmentId)) {
      return undefined;
    }
    return this.storedAttachments.get(attachmentId)?.stored;
  }

  getAttachmentForHost(attachmentId: string): StoredAttachment | undefined {
    this.syncLifecycle();
    return this.storedAttachments.get(attachmentId)?.stored;
  }

  listStoredAttachmentIdsForHost(): string[] {
    this.syncLifecycle();
    return Array.from(this.storedAttachments.keys());
  }

  setAdmissionMode(mode: AdmissionMode): AdmissionMode {
    this.syncLifecycle();
    this.stream.admissionMode = this.admission.setMode(mode);
    return this.stream.admissionMode;
  }

  getAdmissionMode(): AdmissionMode {
    return this.stream.admissionMode;
  }

  setTtlFromNow(ttlMs: number): number {
    this.syncLifecycle();
    if (this.stream.state !== "active") {
      throw new Error(`Cannot set TTL when stream is ${this.stream.state}`);
    }
    const now = this.clock();
    if (!Number.isFinite(ttlMs) || ttlMs <= 0 || !isValidTimestampMs(now + ttlMs)) {
      throw new Error("ttlMs must be a positive number");
    }
    this.stream.expiresAt = now + ttlMs;
    return this.stream.expiresAt;
  }

  extendTtl(additionalMs: number): number {
    this.syncLifecycle();
    if (this.stream.state !== "active") {
      throw new Error(`Cannot extend TTL when stream is ${this.stream.state}`);
    }
    if (
      !Number.isFinite(additionalMs) ||
      additionalMs <= 0 ||
      !isValidTimestampMs(this.stream.expiresAt + additionalMs)
    ) {
      throw new Error("additionalMs must be positive");
    }
    this.stream.expiresAt += additionalMs;
    return this.stream.expiresAt;
  }

  stop(): SharedStream {
    if (this.stream.state === "active") {
      this.stream.state = "stopped";
      this.stream.stoppedAt = this.clock();
      this.admission.revokeAll("stream_stopped");
      this.guestListeners.clear();
      for (const id of this.storedAttachments.keys()) this.releaseAttachment(id);
    }
    return this.getStream();
  }

  // --- Knock Admission ---

  knock(input: KnockInput = {}): GuestRecord {
    this.assertActive();
    return this.admission.knock(input, {
      beforeInsert: () => this.assertActive(),
    });
  }

  approveNextPending(): GuestRecord | undefined {
    this.syncLifecycle();
    if (this.stream.state !== "active") {
      throw new Error(`Cannot approve guest when stream is ${this.stream.state}`);
    }
    const next = this.admission.listPending()[0];
    if (!next) {
      return undefined;
    }
    return this.admission.approve(next.guestId);
  }

  denyNextPending(reason?: string): GuestRecord | undefined {
    const next = this.admission.listPending()[0];
    if (!next) {
      return undefined;
    }
    return this.denyGuest(next.guestId, reason);
  }

  approveGuest(guestId: string): GuestRecord {
    this.syncLifecycle();
    if (this.stream.state !== "active") {
      throw new Error(`Cannot approve guest when stream is ${this.stream.state}`);
    }
    return this.admission.approve(guestId);
  }

  denyGuest(guestId: string, reason?: string): GuestRecord {
    this.guestListeners.delete(guestId);
    return this.admission.deny(guestId, reason);
  }

  revokeGuest(guestId: string, reason?: string): GuestRecord {
    this.guestListeners.delete(guestId);
    return this.admission.revoke(guestId, reason);
  }

  listPendingKnocks(): GuestRecord[] {
    this.syncLifecycle();
    return this.admission.listPending();
  }

  listApprovedGuests(): GuestRecord[] {
    this.syncLifecycle();
    return this.admission.listApproved();
  }

  listAllGuests(): GuestRecord[] {
    this.syncLifecycle();
    return this.admission.listAll();
  }

  subscribeGuestEvicted(listener: GuestEvictedListener): () => void {
    return this.admission.onEvict(listener);
  }

  subscribeGuest(guestId: string, listener: GuestEventListener): () => void {
    this.assertGuestAuthorized(guestId);
    let listeners = this.guestListeners.get(guestId);
    if (!listeners) {
      listeners = new Set();
      this.guestListeners.set(guestId, listeners);
    }
    listeners.add(listener);
    return () => {
      listeners?.delete(listener);
      if (listeners && listeners.size === 0) {
        this.guestListeners.delete(guestId);
      }
    };
  }

  // --- Host Live Preview (no side effects) ---

  private resolveEventForScope(
    rawEvent: RawAgentEvent,
  ):
    | { ok: true; event: RawAgentEvent }
    | { ok: false; reason: "invalid_timestamp" | NonNullable<ScopeEvaluation["reason"]> } {
    let effectiveEvent = rawEvent;
    if (!isValidTimestampMs(rawEvent.ts)) {
      if (!isOmittedTimestampEvent(rawEvent)) {
        return { ok: false, reason: "invalid_timestamp" };
      }
      if (this.isTimeBasedCutoff()) {
        const scopeResult = evaluateScope(rawEvent, this.stream.scope, this.scopeOptions);
        return { ok: false, reason: scopeResult.reason ?? "before_cutoff" };
      }
      const fallbackTs = this.clock();
      if (!isValidTimestampMs(fallbackTs)) {
        return { ok: false, reason: "invalid_timestamp" };
      }
      effectiveEvent = { ...rawEvent, ts: fallbackTs };
    }

    const scopeResult = evaluateScope(effectiveEvent, this.stream.scope, this.scopeOptions);
    if (!scopeResult.allowed) {
      return { ok: false, reason: scopeResult.reason! };
    }
    return { ok: true, event: effectiveEvent };
  }

  previewEvent(
    rawEvent: RawAgentEvent,
    overrideDisclosure?: Partial<DisclosureConfig>,
  ):
    | ProjectionResult
    | { status: "dropped"; reason: "invalid_timestamp" | NonNullable<ScopeEvaluation["reason"]> } {
    const resolved = this.resolveEventForScope(rawEvent);
    if (!resolved.ok) {
      return { status: "dropped", reason: resolved.reason };
    }
    const effectiveDisclosure: DisclosureConfig = {
      ...this.stream.disclosure,
      ...overrideDisclosure,
    };
    return this.pipeline.project(resolved.event, 0, effectiveDisclosure, {
      expandedSubagentIds: this.expandedSubagentIds,
    });
  }

  previewAllEvents(
    rawEvents: readonly RawAgentEvent[],
    overrideDisclosure?: Partial<DisclosureConfig>,
  ): ProjectedStreamEvent[] {
    const results: ProjectedStreamEvent[] = [];
    for (const raw of rawEvents) {
      const projected = this.previewEvent(raw, overrideDisclosure);
      if (projected.status === "emitted") {
        results.push(projected.event);
      }
    }
    return results;
  }

  // --- Ingestion & Fan-out ---

  ingest(rawEvent: RawAgentEvent): IngestResult {
    this.syncLifecycle();
    if (this.stream.state === "expired") {
      return { status: "dropped", reason: "stream_expired" };
    }
    if (this.stream.state === "stopped") {
      return { status: "dropped", reason: "stream_stopped" };
    }
    const resolved = this.resolveEventForScope(rawEvent);
    if (!resolved.ok) {
      return { status: "dropped", reason: resolved.reason };
    }
    const effectiveEvent = resolved.event;

    const projectionDisclosure = this.stream.disclosure;
    const projection = this.pipeline.project(
      effectiveEvent,
      this.nextSeq,
      projectionDisclosure,
      {
        expandedSubagentIds: this.expandedSubagentIds,
        onAttachment: (attachment, bytes) => this.storeAttachment(attachment, bytes),
      },
    );
    if (projection.status === "dropped") {
      return { status: "dropped", reason: projection.reason };
    }

    const event = projection.event;
    if (projectionDisclosure.redactPii) {
      this.piiScrubbedEvents.add(event);
    }
    this.registerEventId(rawEvent.id, event.id, true);
    if (
      rawEvent.kind === "message" &&
      rawEvent.speaker?.id &&
      event.kind === "chat" &&
      event.payload.speaker.id
    ) {
      this.registerSpeakerId(rawEvent.speaker.id, event.payload.speaker.id, true);
    }
    const rawSubagentIds: SubagentRawIdentifiers | undefined =
      rawEvent.kind === "subagent_event"
        ? {
            childId: rawEvent.childId,
            parentEventId: rawEvent.parentEventId,
            parentChildId: rawEvent.parentChildId,
          }
        : undefined;
    if (rawEvent.kind === "subagent_event" && event.kind === "subagent_summary") {
      this.registerSubagentId(rawEvent.childId, event.payload.childId, true);
      if (rawEvent.parentChildId && event.payload.parentChildId) {
        this.registerSubagentId(rawEvent.parentChildId, event.payload.parentChildId, true);
      }
      this.registerEventId(rawEvent.parentEventId, event.payload.parentEventId, true);
    }
    this.nextSeq += 1;
    if (this.stream.freshness && (event.kind === "chat" || event.kind === "goal_update")) {
      this.stream.freshness = {
        ...this.stream.freshness,
        lastChatSyncAt: this.clock(),
      };
    }
    this.recordEvent(event, rawSubagentIds);

    const projectedRevision = this.disclosureRevision;
    const deliveredTo: string[] = [];
    for (const [guestId, listeners] of Array.from(this.guestListeners.entries())) {
      let deliveredToGuest = false;
      for (const listener of Array.from(listeners)) {
        this.syncLifecycle();
        if (this.stream.state !== "active") {
          break;
        }
        if (!this.admission.canReceiveEvents(guestId)) {
          break;
        }
        if (!this.guestListeners.get(guestId)?.has(listener)) {
          continue;
        }
        let deliverable: ProjectedStreamEvent | undefined;
        if (this.disclosureRevision !== projectedRevision) {
          const retained = this.findRetainedEventBySeq(event.seq);
          if (
            !retained ||
            !isProjectedEventVisibleForDisclosure(retained, this.stream.disclosure.level)
          ) {
            deliverable = undefined;
          } else {
            deliverable = this.sanitizeRetainedEvent(retained);
          }
        } else {
          deliverable = cloneProjectedStreamEvent(event);
        }
        if (!deliverable) {
          continue;
        }
        listener(deliverable);
        deliveredToGuest = true;
      }
      if (deliveredToGuest) {
        deliveredTo.push(guestId);
      }
      if (this.stream.state !== "active") {
        break;
      }
    }

    return { status: "emitted", event: cloneProjectedStreamEvent(event), deliveredTo };
  }

  /**
   * Backfills a historical batch (e.g. from a persistent bot channel or long-running chat)
   * using `scope.cutoff` (`last_n`, `since_event`, `time_window`, `from_now`, `all`) and `scope.filter`.
   */
  ingestBatch(rawEvents: readonly RawAgentEvent[]): IngestResult[] {
    const selected = sliceEventsForScope(rawEvents, this.stream.scope, this.scopeOptions);
    return selected.map((ev) => this.ingest(ev));
  }

  // --- Read-Only Query Interface (Guest-Authorized & Host Preview) ---

  getStatusForGuest(guestId: string): StreamStatusSnapshot {
    this.assertGuestAuthorized(guestId);
    return this.getHostPreviewStatus();
  }

  getRecentEventsForGuest(
    guestId: string,
    options: { afterSeq?: number; limit?: number; direction?: "forward" | "latest" } = {},
  ): ProjectedStreamEvent[] {
    this.assertGuestAuthorized(guestId);
    return this.getHostPreviewEvents(options);
  }

  getDiffSummaryForGuest(guestId: string): DiffFileSummary[] {
    this.assertGuestAuthorized(guestId);
    return this.getHostPreviewDiffSummary();
  }

  searchEventsForGuest(
    guestId: string,
    query: string,
    options?: { limit?: number },
  ): ProjectedStreamEvent[] {
    this.assertGuestAuthorized(guestId);
    return this.searchHostPreviewEvents(query, options);
  }

  redactForDisplay(text: string): string {
    return this.pipeline.redactText(text, this.stream.disclosure);
  }

  private buildBaseStatusSnapshot() {
    this.syncLifecycle();
    const { level } = this.stream.disclosure;
    const now = this.clock();
    const remainingMs =
      this.stream.state === "active" ? Math.max(0, this.stream.expiresAt - now) : 0;

    const safePublisher: StreamPublisher = {
      kind: this.stream.publisher.kind,
      agentVersion:
        this.stream.publisher.agentVersion !== undefined
          ? this.redactForDisplay(this.stream.publisher.agentVersion)
          : undefined,
      sessionId: this.stream.publisher.sessionId
        ? this.redactForDisplay(this.stream.publisher.sessionId)
        : undefined,
    };
    const safeFreshness: StreamFreshness | undefined = this.stream.freshness
      ? {
          ...this.stream.freshness,
          label: this.redactForDisplay(this.stream.freshness.label),
        }
      : undefined;

    return {
      level,
      base: {
        streamId: this.stream.id,
        title: this.stream.title ? this.redactForDisplay(this.stream.title) : undefined,
        publisher: safePublisher,
        state: this.stream.state,
        admissionMode: this.stream.admissionMode,
        disclosure: { ...this.stream.disclosure },
        disclosureRevision: this.disclosureRevision,
        allowedGuestViews: allowedGuestViewsForDisclosure(level),
        freshness: safeFreshness,
        createdAt: this.stream.createdAt,
        expiresAt: this.stream.expiresAt,
        remainingMs,
        viewerCount: this.admission.listApproved().length,
        pendingKnockCount: this.admission.listPending().length,
        currentGoal: this.currentGoal,
        latestSeq: this.nextSeq - 1,
      },
    };
  }

  getCompactHostStatus(): CompactStreamStatusSnapshot {
    const { level, base } = this.buildBaseStatusSnapshot();
    return {
      ...base,
      activeFileCount: level === "chat_only" ? 0 : this.fileSummaries.size,
      subagentCount: level === "chat_only" ? 0 : this.subagents.getCount(),
    };
  }

  getHostPreviewStatus(): StreamStatusSnapshot {
    const { level, base } = this.buildBaseStatusSnapshot();
    return {
      ...base,
      activeFiles: level === "chat_only" ? [] : Array.from(this.fileSummaries.keys()).sort(),
      subagents: level === "chat_only" ? [] : this.subagents.getTree(),
    };
  }

  /**
   * Renders a clean, agent-friendly Markdown digest of the exact redacted stream state
   * so any agent can read it with a single HTTP fetch (when authorized or auto-admitted).
   */
  renderMarkdownContext(limit = 40): string {
    const status = this.getHostPreviewStatus();
    const events = this.getHostPreviewEvents({ limit });
    const lines: string[] = [
      `# peekfeed Shared Session (Read-Only)`,
      ``,
      `- **Publisher**: ${status.publisher.kind}${status.publisher.sessionId ? ` (${status.publisher.sessionId})` : ""}`,
      `- **State**: ${status.state} | **Disclosure**: ${status.disclosure.level} | **Remaining**: ${Math.ceil(status.remainingMs / 60000)}m`,
      ...(status.freshness ? [`- **Freshness**: ${status.freshness.label}`] : []),
      `- **Current Goal**: ${status.currentGoal ?? "(not set yet)"}`,
    ];
    if (status.disclosure.level !== "chat_only") {
      lines.push(
        `- **Active Files**: ${status.activeFiles.length ? status.activeFiles.join(", ") : "(none yet)"}`,
      );
    }

    if (status.subagents.length > 0) {
      lines.push(``, `## Subagents (Collapsed Summary)`);
      for (const sub of status.subagents) {
        lines.push(
          `- **${sub.title}** [${sub.status}]${sub.finalSummary ? ` — ${sub.finalSummary}` : ""}`,
        );
      }
    }

    lines.push(``, `## Recent Events (Redacted, seq <= ${status.latestSeq})`);
    if (events.length === 0) {
      lines.push(`(no events yet)`);
    } else {
      for (const ev of events) {
        const t = formatEventTimeUtc(ev.ts);
        if (ev.kind === "chat") {
          const speakerLabel = ev.payload.speaker?.name ?? ev.payload.role;
          const attNotes = (ev.payload.attachments ?? [])
            .map((a) =>
              a.shared && a.url
                ? `[attachment: ${a.name}${a.summary ? ` (${a.summary})` : ""} -> ${a.url}]`
                : `[attachment: ${a.name}${a.summary ? ` — ${a.summary}` : " (summary only)"}]`,
            )
            .join(" ");
          lines.push(
            `- [${t}] **${speakerLabel}**: ${ev.payload.text}${attNotes ? ` ${attNotes}` : ""}`,
          );
        } else if (ev.kind === "goal_update") {
          lines.push(`- [${t}] **goal**: ${ev.payload.goal}`);
        } else if (ev.kind === "file_change") {
          lines.push(
            `- [${t}] **${ev.payload.changeType}** \`${ev.payload.filePath}\`${ev.payload.diffSummary ? ` — ${ev.payload.diffSummary}` : ""}`,
          );
        } else if (ev.kind === "activity") {
          lines.push(`- [${t}] **${ev.payload.toolName}**: ${ev.payload.summary}`);
        } else if (ev.kind === "subagent_summary") {
          lines.push(
            `- [${t}] **subagent [${ev.payload.status}]** ${ev.payload.title}${ev.payload.summary ? ` — ${ev.payload.summary}` : ""}`,
          );
        }
      }
    }

    return `${lines.join("\n")}\n`;
  }

  getHostPreviewEvents(
    options: { afterSeq?: number; limit?: number; direction?: "forward" | "latest" } = {},
  ): ProjectedStreamEvent[] {
    const hasExplicitAfterSeq =
      options.afterSeq !== undefined && Number.isFinite(options.afterSeq);
    const afterSeq = hasExplicitAfterSeq ? Math.max(0, Math.floor(options.afterSeq!)) : 0;
    const { level } = this.stream.disclosure;
    const hasLimit =
      options.limit !== undefined && Number.isFinite(options.limit) && options.limit >= 0;
    const limit = hasLimit ? Math.floor(options.limit!) : undefined;
    if (limit === 0) {
      return [];
    }

    // Explicit afterSeq cursor paging (including afterSeq: 0) returns the earliest N matches so
    // callers never skip events. Requests that omit afterSeq (without explicit forward direction)
    // keep latest-N semantics.
    const useForward =
      options.direction === "forward" || (options.direction === undefined && hasExplicitAfterSeq);

    const selected: ProjectedStreamEvent[] = [];
    if (limit !== undefined && !useForward) {
      for (let i = this.events.length - 1; i >= 0 && selected.length < limit; i -= 1) {
        const event = this.events[i]!;
        if (event.seq <= afterSeq) {
          break;
        }
        if (isProjectedEventVisibleForDisclosure(event, level)) {
          selected.push(event);
        }
      }
      selected.reverse();
    } else {
      let left = 0;
      let right = this.events.length;
      while (left < right) {
        const mid = (left + right) >>> 1;
        if (this.events[mid]!.seq <= afterSeq) {
          left = mid + 1;
        } else {
          right = mid;
        }
      }
      for (let i = left; i < this.events.length; i += 1) {
        const event = this.events[i]!;
        if (isProjectedEventVisibleForDisclosure(event, level)) {
          selected.push(event);
          if (limit !== undefined && selected.length >= limit) {
            break;
          }
        }
      }
    }

    return selected.map((event) => this.sanitizeRetainedEvent(event));
  }

  getHostPreviewDiffSummary(): DiffFileSummary[] {
    if (this.stream.disclosure.level === "chat_only") {
      return [];
    }
    return Array.from(this.fileSummaries.values())
      .sort((a, b) => {
        const aTs = Number.isFinite(a.lastUpdatedAt) ? a.lastUpdatedAt : Number.NEGATIVE_INFINITY;
        const bTs = Number.isFinite(b.lastUpdatedAt) ? b.lastUpdatedAt : Number.NEGATIVE_INFINITY;
        return bTs - aTs;
      })
      .map((s) => ({ ...s }));
  }

  searchHostPreviewEvents(
    query: string,
    options?: { limit?: number },
  ): ProjectedStreamEvent[] {
    const needle = query.trim().toLowerCase();
    if (!needle) {
      return [];
    }
    const maxResults =
      options?.limit !== undefined && Number.isFinite(options.limit) && options.limit >= 0
        ? Math.floor(options.limit)
        : undefined;
    if (maxResults === 0) {
      return [];
    }
    const { level } = this.stream.disclosure;
    const matches: ProjectedStreamEvent[] = [];
    for (const event of this.events) {
      if (!isProjectedEventVisibleForDisclosure(event, level)) {
        continue;
      }
      const cached = this.getCachedSanitizedRetainedEvent(event);
      if (JSON.stringify(cached.payload).toLowerCase().includes(needle)) {
        matches.push(cloneProjectedStreamEvent(cached));
        if (maxResults !== undefined && matches.length >= maxResults) {
          break;
        }
      }
    }
    return matches;
  }

  // --- Internal helpers ---

  private getCachedSanitizedRetainedEvent(event: ProjectedStreamEvent): ProjectedStreamEvent {
    if (this.sanitizedEventCacheRevision !== this.disclosureRevision) {
      this.sanitizedEventCache = new WeakMap();
      this.sanitizedEventCacheRevision = this.disclosureRevision;
    }
    const cached = this.sanitizedEventCache.get(event);
    if (cached) {
      return cached;
    }
    const sanitized = sanitizeProjectedEventForDisclosure(
      event,
      this.stream.disclosure,
      this.expandedSubagentIds,
      { alreadyPiiScrubbed: this.piiScrubbedEvents.has(event) },
    );
    this.sanitizedEventCache.set(event, sanitized);
    return sanitized;
  }

  private sanitizeRetainedEvent(event: ProjectedStreamEvent): ProjectedStreamEvent {
    return cloneProjectedStreamEvent(this.getCachedSanitizedRetainedEvent(event));
  }

  private findRetainedEventBySeq(seq: number): ProjectedStreamEvent | undefined {
    for (let i = this.events.length - 1; i >= 0; i -= 1) {
      const ev = this.events[i]!;
      if (ev.seq === seq) {
        return ev;
      }
      if (ev.seq < seq) {
        break;
      }
    }
    return undefined;
  }

  private registerBoundedAlias(
    map: Map<string, string>,
    rawOrAliasId: string,
    projectedId?: string,
    isCanonicalRaw = false,
  ): void {
    if (!rawOrAliasId) {
      return;
    }
    const canonicalRaw = isCanonicalRaw ? rawOrAliasId : (map.get(rawOrAliasId) ?? rawOrAliasId);
    if (projectedId && projectedId !== canonicalRaw) {
      // Refresh LRU insertion order so active/reused aliases stay fresh.
      map.delete(projectedId);
      map.set(projectedId, canonicalRaw);
      const maxEntries = Math.max(1024, this.maxBufferedEvents * 4);
      if (map.size > maxEntries) {
        const oldest = map.keys().next().value;
        if (oldest !== undefined) {
          map.delete(oldest);
        }
      }
    }
  }

  private isTimeBasedCutoff(): boolean {
    const mode = this.stream.scope.cutoff.mode;
    return mode === "from_now" || mode === "time_window";
  }

  private registerEventId(
    rawOrAliasId: string,
    projectedId?: string,
    isCanonicalRaw = false,
  ): void {
    const canonicalRaw = isCanonicalRaw
      ? rawOrAliasId
      : this.getCanonicalRawIdentifier(rawOrAliasId, "event");
    this.registerBoundedAlias(this.eventIdAliasToRaw, canonicalRaw, projectedId, true);
  }

  private registerSpeakerId(
    rawOrAliasId: string,
    projectedId?: string,
    isCanonicalRaw = false,
  ): void {
    this.registerBoundedAlias(this.speakerIdAliasToRaw, rawOrAliasId, projectedId, isCanonicalRaw);
  }

  private getCanonicalRawIdentifier(id: string, kind: ProjectedIdentifierKind): string {
    if (!id) {
      return id;
    }
    if (kind === "subagent") {
      return this.subagentAliasToRaw.get(id) ?? this.subagents.getCanonicalRawChildId(id) ?? id;
    }
    if (kind === "speaker") {
      return this.speakerIdAliasToRaw.get(id) ?? id;
    }
    return this.eventIdAliasToRaw.get(id) ?? this.subagents.getCanonicalRawParentEventId(id) ?? id;
  }

  private registerSubagentId(
    rawId: string,
    projectedId?: string,
    isCanonicalRaw = false,
  ): void {
    if (!rawId) {
      return;
    }
    const canonicalRaw = isCanonicalRaw
      ? rawId
      : this.getCanonicalRawIdentifier(rawId, "subagent");
    if (projectedId && projectedId !== canonicalRaw) {
      this.subagentAliasToRaw.set(projectedId, canonicalRaw);
    }
  }

  private incrementRetainedEventSubagentRef(id: string): void {
    if (!id) {
      return;
    }
    this.retainedEventSubagentRefCounts.set(id, (this.retainedEventSubagentRefCounts.get(id) ?? 0) + 1);
  }

  private decrementRetainedEventSubagentRef(id: string): void {
    if (!id) {
      return;
    }
    const next = (this.retainedEventSubagentRefCounts.get(id) ?? 0) - 1;
    if (next <= 0) {
      this.retainedEventSubagentRefCounts.delete(id);
    } else {
      this.retainedEventSubagentRefCounts.set(id, next);
    }
  }

  private isSubagentAliasReferenced(alias: string): boolean {
    return (
      this.retainedEventSubagentRefCounts.has(alias) ||
      this.expandedSubagentIds.has(alias) ||
      this.subagents.hasProjectedChildId(alias)
    );
  }

  private pruneSubagentAliasIfUnreferenced(alias: string): void {
    if (!alias || this.isSubagentAliasReferenced(alias)) {
      return;
    }
    this.subagentAliasToRaw.delete(alias);
  }

  private rebuildRetainedSubagentTracking(): void {
    this.retainedEventSubagentRefCounts.clear();
    for (const ev of this.events) {
      if (ev.kind !== "subagent_summary") {
        continue;
      }
      this.incrementRetainedEventSubagentRef(ev.payload.childId);
      if (ev.payload.parentChildId) {
        this.incrementRetainedEventSubagentRef(ev.payload.parentChildId);
      }
    }
    for (const alias of Array.from(this.subagentAliasToRaw.keys())) {
      if (!this.isSubagentAliasReferenced(alias)) {
        this.subagentAliasToRaw.delete(alias);
      }
    }
  }

  private resolveSubagentId(childId: string): string {
    if (!childId) {
      return childId;
    }
    const canonicalRaw = this.getCanonicalRawIdentifier(childId, "subagent");
    return this.pipeline.redactIdentifier(canonicalRaw, this.stream.disclosure);
  }

  private syncSubagentIdsForCurrentDisclosure(): void {
    const disclosure = this.stream.disclosure;
    const pendingSubagentAliases: Array<[string, string]> = [];
    for (let i = 0; i < this.events.length; i += 1) {
      const ev = this.events[i]!;
      if (ev.kind !== "subagent_summary") {
        continue;
      }
      const rawChildId = this.getCanonicalRawIdentifier(ev.payload.childId, "subagent");
      const nextChildId = rawChildId
        ? this.pipeline.redactIdentifier(rawChildId, disclosure)
        : rawChildId;
      pendingSubagentAliases.push([rawChildId, nextChildId]);

      let nextParentChildId: string | undefined;
      if (ev.payload.parentChildId !== undefined) {
        const rawParentChildId = this.getCanonicalRawIdentifier(ev.payload.parentChildId, "subagent");
        nextParentChildId = rawParentChildId
          ? this.pipeline.redactIdentifier(rawParentChildId, disclosure)
          : rawParentChildId;
        pendingSubagentAliases.push([rawParentChildId, nextParentChildId]);
      }

      if (nextChildId !== ev.payload.childId || nextParentChildId !== ev.payload.parentChildId) {
        this.events[i] = {
          ...ev,
          payload: {
            ...ev.payload,
            childId: nextChildId,
            parentChildId: nextParentChildId,
          },
        };
      }
    }
    const remappedExpanded = new Set<string>();
    for (const id of this.expandedSubagentIds) {
      const rawId = this.getCanonicalRawIdentifier(id, "subagent");
      const nextId = rawId ? this.pipeline.redactIdentifier(rawId, disclosure) : rawId;
      pendingSubagentAliases.push([rawId, nextId]);
      remappedExpanded.add(nextId);
    }
    this.subagents.remapChildIds((rawId) => {
      const next = rawId ? this.pipeline.redactIdentifier(rawId, disclosure) : rawId;
      pendingSubagentAliases.push([rawId, next]);
      return next;
    });
    for (const [rawId, nextId] of pendingSubagentAliases) {
      this.registerSubagentId(rawId, nextId, true);
    }
    this.expandedSubagentIds.clear();
    for (const id of remappedExpanded) {
      this.expandedSubagentIds.add(id);
    }
    this.rebuildRetainedSubagentTracking();
  }

  private rescrubRetainedState(): void {
    const disclosure = this.stream.disclosure;
    const resolveRawIdentifier = (id: string, kind: ProjectedIdentifierKind): string =>
      this.getCanonicalRawIdentifier(id, kind);
    const pendingEventAliases: Array<[string, string]> = [];
    const pendingSpeakerAliases: Array<[string, string]> = [];
    const pendingSubagentAliases: Array<[string, string]> = [];

    for (let i = 0; i < this.events.length; i += 1) {
      const prev = this.events[i]!;
      const rawEventId = resolveRawIdentifier(prev.id, "event");
      const rawSpeakerId =
        prev.kind === "chat" && prev.payload.speaker.id
          ? resolveRawIdentifier(prev.payload.speaker.id, "speaker")
          : undefined;
      const rawChildId =
        prev.kind === "subagent_summary"
          ? resolveRawIdentifier(prev.payload.childId, "subagent")
          : undefined;
      const rawParentChildId =
        prev.kind === "subagent_summary" && prev.payload.parentChildId
          ? resolveRawIdentifier(prev.payload.parentChildId, "subagent")
          : undefined;
      const rawParentEventId =
        prev.kind === "subagent_summary"
          ? resolveRawIdentifier(prev.payload.parentEventId, "event")
          : undefined;

      const scrubbed = this.pipeline.redactProjectedEvent(prev, disclosure, {
        resolveRawIdentifier,
      });
      if (disclosure.redactPii) {
        this.piiScrubbedEvents.add(scrubbed);
      }
      this.events[i] = scrubbed;
      pendingEventAliases.push([rawEventId, scrubbed.id]);
      if (rawSpeakerId && scrubbed.kind === "chat" && scrubbed.payload.speaker.id) {
        pendingSpeakerAliases.push([rawSpeakerId, scrubbed.payload.speaker.id]);
      }
      if (rawChildId !== undefined && scrubbed.kind === "subagent_summary") {
        pendingSubagentAliases.push([rawChildId, scrubbed.payload.childId]);
        if (rawParentChildId && scrubbed.payload.parentChildId) {
          pendingSubagentAliases.push([rawParentChildId, scrubbed.payload.parentChildId]);
        }
        if (rawParentEventId !== undefined) {
          pendingEventAliases.push([rawParentEventId, scrubbed.payload.parentEventId]);
        }
      }
      if (scrubbed.kind === "chat" && scrubbed.payload.attachments) {
        for (const att of scrubbed.payload.attachments) {
          const entry = this.storedAttachments.get(att.id);
          if (entry) {
            entry.projected = att;
            entry.stored.name = att.name;
            entry.stored.mimeType = att.mimeType;
            entry.stored.kind = att.kind;
          }
        }
      }
    }
    if (this.currentGoal !== undefined) {
      this.currentGoal = this.redactForDisplay(this.currentGoal);
    }
    const remappedExpanded = new Set<string>();
    for (const id of this.expandedSubagentIds) {
      const rawId = this.getCanonicalRawIdentifier(id, "subagent");
      const nextId = rawId ? this.pipeline.redactIdentifier(rawId, disclosure) : rawId;
      pendingSubagentAliases.push([rawId, nextId]);
      remappedExpanded.add(nextId);
    }
    this.subagents.rescrub(
      (text) => this.redactForDisplay(text),
      (rawId) => {
        const next = rawId ? this.pipeline.redactIdentifier(rawId, disclosure) : rawId;
        pendingSubagentAliases.push([rawId, next]);
        return next;
      },
      (rawEventId) => {
        const next = rawEventId ? this.pipeline.redactIdentifier(rawEventId, disclosure) : rawEventId;
        pendingEventAliases.push([rawEventId, next]);
        return next;
      },
    );
    for (const [rawId, nextId] of pendingEventAliases) {
      this.registerEventId(rawId, nextId, true);
    }
    for (const [rawId, nextId] of pendingSpeakerAliases) {
      this.registerSpeakerId(rawId, nextId, true);
    }
    for (const [rawId, nextId] of pendingSubagentAliases) {
      this.registerSubagentId(rawId, nextId, true);
    }
    this.expandedSubagentIds.clear();
    for (const id of remappedExpanded) {
      this.expandedSubagentIds.add(id);
    }
    this.rebuildRetainedSubagentTracking();
    const rebuiltSummaries = new Map<string, DiffFileSummary>();
    for (const summary of this.fileSummaries.values()) {
      const safePath = this.redactForDisplay(summary.filePath);
      const safeDiffSummary =
        summary.lastDiffSummary !== undefined
          ? this.redactForDisplay(summary.lastDiffSummary)
          : undefined;
      const existing = rebuiltSummaries.get(safePath);
      if (!existing) {
        rebuiltSummaries.set(safePath, {
          ...summary,
          filePath: safePath,
          lastDiffSummary: safeDiffSummary,
        });
      } else {
        existing.touchCount += summary.touchCount;
        if (summary.lastUpdatedAt >= existing.lastUpdatedAt) {
          existing.lastChangeType = summary.lastChangeType;
          existing.lastUpdatedAt = summary.lastUpdatedAt;
          if (safeDiffSummary !== undefined) {
            existing.lastDiffSummary = safeDiffSummary;
          }
        }
      }
    }
    this.fileSummaries.clear();
    for (const [k, v] of rebuiltSummaries) {
      this.fileSummaries.set(k, v);
    }
  }

  private notifyDisclosureListeners(): void {
    this.disclosureRevision += 1;
    for (const listener of this.disclosureListeners) {
      listener(this.stream.disclosure.level, this.disclosureRevision);
    }
  }
  private syncLifecycle(): void {
    if (this.stream.state === "active" && this.clock() >= this.stream.expiresAt) {
      this.stream.state = "expired";
      this.admission.revokeAll("stream_expired");
      this.guestListeners.clear();
      for (const id of this.storedAttachments.keys()) this.releaseAttachment(id);
    }
  }

  private storeAttachment(projected: ProjectedAttachment, bytes: Buffer): void {
    if (this.pipeline.isBlockedAttachmentPath(projected.name)) {
      projected.shared = false;
      delete projected.url;
      return;
    }
    const { id, name, mimeType, kind } = projected;
    this.revokedAttachmentIds.delete(id);
    this.storedAttachments.set(id, { projected, stored: { id, name, mimeType, kind, bytes } });
    this.storedAttachmentBytes += bytes.length;
    // Map iteration follows insertion order, including within a single message.
    for (const key of this.storedAttachments.keys()) {
      if (this.storedAttachments.size <= MAX_STORED_ATTACHMENTS &&
          this.storedAttachmentBytes <= MAX_STORED_ATTACHMENT_BYTES) break;
      this.releaseAttachment(key);
    }
  }

  private releaseAttachment(id: string): void {
    const entry = this.storedAttachments.get(id);
    if (!entry) return;
    this.storedAttachmentBytes -= entry.stored.bytes.length;
    this.storedAttachments.delete(id);
    this.approvedAttachmentIds.delete(id);
    this.revokedAttachmentIds.delete(id);
    entry.projected.shared = false;
    delete entry.projected.url;
    this.sanitizedEventCacheRevision = -1;
  }

  private syncAttachmentFlags(): void {
    for (const [id, { projected }] of this.storedAttachments) {
      projected.shared = this.isAttachmentShared(id);
      if (projected.shared) {
        projected.url = `/api/stream/attachments/${id}`;
      } else {
        delete projected.url;
      }
    }
  }

  private assertActive(): void {
    this.syncLifecycle();
    if (this.stream.state === "expired") {
      throw new AccessDeniedError("STREAM_EXPIRED", "Stream has expired");
    }
    if (this.stream.state === "stopped") {
      throw new AccessDeniedError("STREAM_STOPPED", "Stream has been stopped");
    }
  }

  private assertGuestAuthorized(guestId: string): void {
    this.assertActive();
    if (!this.admission.canReceiveEvents(guestId)) {
      throw new AccessDeniedError(
        "GUEST_NOT_APPROVED",
        `Guest ${guestId} is not approved to access this stream`,
      );
    }
  }

  private recordEvent(
    event: ProjectedStreamEvent,
    rawSubagentIds?: SubagentRawIdentifiers,
  ): void {
    this.events.push(event);
    if (event.kind === "subagent_summary") {
      this.incrementRetainedEventSubagentRef(event.payload.childId);
      if (event.payload.parentChildId) {
        this.incrementRetainedEventSubagentRef(event.payload.parentChildId);
      }
    }
    let evicted: ProjectedStreamEvent | undefined;
    if (this.events.length > this.maxBufferedEvents) {
      evicted = this.events.shift();
      if (evicted?.kind === "chat") {
        for (const attachment of evicted.payload.attachments ?? []) this.releaseAttachment(attachment.id);
      } else if (evicted?.kind === "subagent_summary") {
        this.decrementRetainedEventSubagentRef(evicted.payload.childId);
        if (evicted.payload.parentChildId) {
          this.decrementRetainedEventSubagentRef(evicted.payload.parentChildId);
        }
      }
    }

    switch (event.kind) {
      case "goal_update":
        this.currentGoal = event.payload.goal;
        break;
      case "file_change":
        this.upsertFileSummary(
          event.payload.filePath,
          event.payload.changeType,
          event.ts,
          event.payload.diffSummary,
        );
        break;
      case "activity":
        if (event.payload.filePath) {
          this.upsertFileSummary(
            event.payload.filePath,
            "tool_touch",
            event.ts,
            event.payload.diffSummary,
          );
        }
        break;
      case "subagent_summary":
        this.subagents.applyProjectedEvent(event, rawSubagentIds);
        for (const filePath of event.payload.touchedFiles) {
          this.upsertFileSummary(filePath, "tool_touch", event.ts, undefined);
        }
        break;
      case "chat":
        break;
    }

    if (evicted?.kind === "subagent_summary") {
      this.pruneSubagentAliasIfUnreferenced(evicted.payload.childId);
      if (evicted.payload.parentChildId) {
        this.pruneSubagentAliasIfUnreferenced(evicted.payload.parentChildId);
      }
    }
  }

  private upsertFileSummary(
    filePath: string,
    changeType: DiffFileSummary["lastChangeType"],
    ts: number,
    diffSummary?: string,
  ): void {
    const existing = this.fileSummaries.get(filePath);
    if (!existing) {
      this.fileSummaries.set(filePath, {
        filePath,
        lastChangeType: changeType,
        touchCount: 1,
        lastDiffSummary: diffSummary,
        lastUpdatedAt: ts,
      });
      return;
    }
    existing.lastChangeType = changeType;
    existing.touchCount += 1;
    if (Number.isFinite(ts)) {
      existing.lastUpdatedAt = Number.isFinite(existing.lastUpdatedAt)
        ? Math.max(existing.lastUpdatedAt, ts)
        : ts;
    }
    if (diffSummary !== undefined) {
      existing.lastDiffSummary = diffSummary;
    }
  }
}
