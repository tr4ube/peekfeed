import { statSync } from "node:fs";
import { basename } from "node:path";
import type { ChatRole, RawAgentEvent } from "../core/model.ts";
import {
  normalizeAttachmentKind,
  normalizeFileChangeType,
  normalizeSpeakerKind,
  normalizeSubagentStatus,
} from "../security/projection.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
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
  type FileStatLike,
  type StreamJsonlOptions,
} from "./jsonl-tailer.ts";
import { sameStatId } from "./stat-id.ts";

const VALID_KINDS = new Set([
  "goal_update",
  "tool_call",
  "file_change",
  "message",
  "subagent_event",
]);

const VALID_CHAT_ROLES = new Set<ChatRole>([
  "user",
  "assistant",
  "system",
  "developer",
]);

/** Maximum valid ECMAScript Date time value in milliseconds (±8.64e15). */
const MAX_VALID_DATE_MS = 8_640_000_000_000_000;

export interface ParseGenericEventOptions {
  /**
   * When `true` (used during `readHistory()`), an omitted `ts` is NOT assigned `Date.now()`;
   * instead timestamp omission is preserved (`ts: 0, timestampOmitted: true`) so time-based
   * cutoffs (`from_now`, `time_window`) fail closed instead of admitting undated historical rows.
   * Defaults to `false` (live records receive arrival time `fallbackTs ?? Date.now()`).
   */
  preserveOmittedTimestamp?: boolean;
  /** Optional explicit arrival-time fallback when `ts` is omitted in live mode. */
  fallbackTs?: number;
}

/**
 * Parses a harness-independent `RawAgentEvent` JSON line.
 * Any agent (Cursor, OpenCode, Gemini CLI, custom bot, or shell wrapper) can emit
 * standard JSONL lines matching `RawAgentEvent` and plug straight into peekfeed.
 */
export function parseGenericEventLine(
  rawLine: string,
  fallbackSeq = 0,
  options: ParseGenericEventOptions = {},
): RawAgentEvent | null {
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(rawLine) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (
    !obj ||
    typeof obj !== "object" ||
    Array.isArray(obj) ||
    typeof obj.kind !== "string" ||
    !VALID_KINDS.has(obj.kind)
  ) {
    return null;
  }
  // Never allow untrusted JSONL input to spoof or clear the internal omission marker.
  const cleaned: Record<string, unknown> = { ...obj };
  delete cleaned.timestampOmitted;

  if (cleaned.kind === "file_change") {
    cleaned.changeType = normalizeFileChangeType(cleaned.changeType);
  } else if (cleaned.kind === "subagent_event") {
    cleaned.status = normalizeSubagentStatus(cleaned.status);
  } else if (cleaned.kind === "message") {
    const safeRole: ChatRole =
      typeof cleaned.role === "string" && VALID_CHAT_ROLES.has(cleaned.role as ChatRole)
        ? (cleaned.role as ChatRole)
        : "assistant";
    cleaned.role = safeRole;

    if (Object.hasOwn(cleaned, "speaker") && cleaned.speaker !== undefined) {
      if (
        cleaned.speaker !== null &&
        typeof cleaned.speaker === "object" &&
        !Array.isArray(cleaned.speaker)
      ) {
        const rawSpeaker = cleaned.speaker as Record<string, unknown>;
        const defaultName = safeRole === "user" ? "user" : "assistant";
        const defaultKind = safeRole === "user" ? "human" : "agent";
        cleaned.speaker = {
          name: typeof rawSpeaker.name === "string" ? rawSpeaker.name : defaultName,
          kind: normalizeSpeakerKind(rawSpeaker.kind, defaultKind),
          ...(typeof rawSpeaker.id === "string" ? { id: rawSpeaker.id } : {}),
        };
      } else {
        delete cleaned.speaker;
      }
    }

    if (Array.isArray(cleaned.attachments)) {
      cleaned.attachments = cleaned.attachments.map((att) => {
        if (att !== null && typeof att === "object" && !Array.isArray(att)) {
          const rec = att as Record<string, unknown>;
          return {
            ...rec,
            kind: normalizeAttachmentKind(rec.kind),
          };
        }
        return att;
      });
    }
  }

  const id = typeof cleaned.id === "string" && cleaned.id ? cleaned.id : `generic-${fallbackSeq}`;
  let ts: number;
  let timestampOmitted = false;
  if (!Object.hasOwn(obj, "ts") || obj.ts === undefined) {
    if (options.preserveOmittedTimestamp) {
      ts = 0;
      timestampOmitted = true;
    } else {
      ts = options.fallbackTs ?? Date.now();
    }
  } else if (
    typeof obj.ts === "number" &&
    Number.isFinite(obj.ts) &&
    Math.abs(obj.ts) <= MAX_VALID_DATE_MS
  ) {
    ts = obj.ts;
  } else {
    // Reject explicitly present invalid/non-finite/out-of-range timestamps rather than
    // silently rewriting them to Date.now() (which would bypass from_now scope cutoffs).
    return null;
  }
  return {
    ...cleaned,
    id,
    ts,
    ...(timestampOmitted ? { timestampOmitted: true as const } : {}),
  } as unknown as RawAgentEvent;
}

interface GenericHistoryState {
  sourceLocation: string;
  offset: number;
  minObservedSize: number;
  prefixSha256: string;
  dev: bigint;
  ino: bigint;
  seq: number;
}

export class GenericJsonlAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly filePath?: string;
  private readonly pollIntervalMs: number;
  private readonly maxHistoryBytes: number;
  private readonly maxHistoryLines: number;
  private readonly maxHistoryEvents: number;
  private readonly historyReadChunk?: StreamJsonlOptions["readChunk"];
  private readonly historyLstatFn?: (path: string) => FileStatLike;
  private readonly historyFstatFn?: (fd: number) => FileStatLike;
  private readonly historyHandoffs = new WeakMap<
    SessionDescriptor,
    GenericHistoryState & { invalidated?: boolean }
  >();

  constructor(
    options: {
      filePath?: string;
      pollIntervalMs?: number;
      maxHistoryBytes?: number;
      maxHistoryLines?: number;
      maxHistoryEvents?: number;
      historyReadChunk?: StreamJsonlOptions["readChunk"];
      historyLstatSync?: (path: string) => FileStatLike;
      historyFstatSync?: (fd: number) => FileStatLike;
    } = {},
  ) {
    this.filePath = options.filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.maxHistoryBytes = options.maxHistoryBytes ?? DEFAULT_MAX_HISTORY_BYTES;
    this.maxHistoryLines = options.maxHistoryLines ?? DEFAULT_MAX_HISTORY_LINES;
    this.maxHistoryEvents = options.maxHistoryEvents ?? DEFAULT_MAX_HISTORY_EVENTS;
    this.historyReadChunk = options.historyReadChunk;
    this.historyLstatFn = options.historyLstatSync;
    this.historyFstatFn = options.historyFstatSync;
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
      kind: "custom",
      sessionId,
      title: title ?? `Generic Stream (${sessionId})`,
      updatedAt,
      sourceLocation: filePath,
    };
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    if (!this.filePath) {
      return [];
    }
    return [GenericJsonlAdapter.descriptorForFile(this.filePath)];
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
    const events: RawAgentEvent[] = [];
    let seq = 0;
    const { handoffOffset, prefixSha256, minObservedSize, dev, ino } = streamPinnedJsonlPrefixForHandoff(
      session.sourceLocation,
      {
        pinnedDev: session.pinnedDev,
        pinnedIno: session.pinnedIno,
        maxFileBytes: this.maxHistoryBytes,
        maxLines: this.maxHistoryLines,
        readChunk: this.historyReadChunk,
        lstatSync: this.historyLstatFn,
        fstatSync: this.historyFstatFn,
      },
      (trimmed) => {
        seq += 1;
        const ev = parseGenericEventLine(trimmed, seq, { preserveOmittedTimestamp: true });
        if (ev) {
          if (canonicalWorkspaceRoot !== undefined) {
            const check = checkRecordBatchContainment([ev], canonicalWorkspaceRoot);
            if (!check.allowed) {
              throw new WorkspaceDriftError(check.offendingPath);
            }
          }
          if (events.length + 1 > this.maxHistoryEvents) {
            throw new HistoryLimitError(
              `Transcript history exceeds maximum event count of ${this.maxHistoryEvents}; share with --from-now instead`,
            );
          }
          events.push(ev);
        }
      },
    );
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      minObservedSize,
      dev,
      ino,
      prefixSha256,
      seq,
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

    let seq = handoff?.seq ?? 0;
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
      minObservedSize: session.startOffset === undefined ? handoff?.minObservedSize : undefined,
      expectedPrefixSha256: handoff?.prefixSha256,
      verifyPrefixContinuity: true,
      continuityMode: handoff ? "full" : "anchor",
    });
    if (handoff && this.historyHandoffs.get(session) === pendingHandoff) {
      // Consume BEFORE tailer.start() so re-entrant watch() inside synchronous onEvent cannot replay or share state.
      this.historyHandoffs.delete(session);
    }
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
      stop = tailer.start((line) => {
        if (stopped) return;
        parserMutated = true;
        seq += 1;
        const ev = parseGenericEventLine(line, seq);
        if (ev) {
          if (canonicalWorkspaceRoot !== undefined) {
            const check = checkRecordBatchContainment([ev], canonicalWorkspaceRoot);
            if (!check.allowed) {
              fail(new WorkspaceDriftError(check.offendingPath));
              return;
            }
          }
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
