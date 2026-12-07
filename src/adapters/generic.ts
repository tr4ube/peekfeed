import { closeSync, constants, fstatSync, lstatSync, openSync, statSync } from "node:fs";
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
  JsonlFileTailer,
  SourceLostError,
  fileIdentityEqual,
  isUnlinkedStat,
  normalizeFileIdentityId,
  statSizeToSafeNumber,
  streamCompleteJsonlLinesFromFd,
  type FileStatLike,
  type StreamJsonlOptions,
} from "./jsonl-tailer.ts";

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
  private readonly historyReadChunk?: StreamJsonlOptions["readChunk"];
  private readonly historyLstatFn: (path: string) => FileStatLike;
  private readonly historyFstatFn: (fd: number) => FileStatLike;
  private readonly historyStates = new WeakMap<SessionDescriptor, GenericHistoryState>();

  constructor(
    options: {
      filePath?: string;
      pollIntervalMs?: number;
      historyReadChunk?: StreamJsonlOptions["readChunk"];
      historyLstatSync?: (path: string) => FileStatLike;
      historyFstatSync?: (fd: number) => FileStatLike;
    } = {},
  ) {
    this.filePath = options.filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.historyReadChunk = options.historyReadChunk;
    this.historyLstatFn = options.historyLstatSync ?? ((path) => lstatSync(path, { bigint: true }));
    this.historyFstatFn = options.historyFstatSync ?? ((fd) => fstatSync(fd, { bigint: true }));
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
    this.historyStates.delete(session);
    const pathStat = this.historyLstatFn(session.sourceLocation);
    if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
      throw new SourceLostError(`Session source is a symlink or non-file: ${session.sourceLocation}`);
    }
    const pathDev = normalizeFileIdentityId(pathStat.dev);
    const pathIno = normalizeFileIdentityId(pathStat.ino);
    if (pathDev === null || pathIno === null) {
      throw new SourceLostError(`Session source identity is invalid or lossy: ${session.sourceLocation}`);
    }
    const pathSize = statSizeToSafeNumber(pathStat);
    const fd = openSync(
      session.sourceLocation,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    const events: RawAgentEvent[] = [];
    let seq = 0;
    let dev: bigint;
    let ino: bigint;
    let consumedOffset = 0;
    let consumedSha256 = "";
    let minObservedSize = 0;
    try {
      const st = this.historyFstatFn(fd);
      const stDev = normalizeFileIdentityId(st.dev);
      const stIno = normalizeFileIdentityId(st.ino);
      if (!st.isFile() || stDev === null || stIno === null || stDev !== pathDev || stIno !== pathIno) {
        throw new SourceLostError(`Session source identity changed during open: ${session.sourceLocation}`);
      }
      if (isUnlinkedStat(st)) {
        throw new SourceLostError(`Session source has been unlinked: ${session.sourceLocation}`);
      }
      if (session.pinnedDev !== undefined && !fileIdentityEqual(stDev, session.pinnedDev)) {
        throw new SourceLostError("Source file device does not match pin");
      }
      if (session.pinnedIno !== undefined && !fileIdentityEqual(stIno, session.pinnedIno)) {
        throw new SourceLostError("Source file inode does not match pin");
      }
      const targetSize = statSizeToSafeNumber(st);
      if (targetSize < pathSize) {
        throw new SourceLostError(`Session source shrunk during open: ${session.sourceLocation}`);
      }
      dev = stDev;
      ino = stIno;
      const result = streamCompleteJsonlLinesFromFd(
        fd,
        (trimmed) => {
          seq += 1;
          const ev = parseGenericEventLine(trimmed, seq, { preserveOmittedTimestamp: true });
          if (ev) {
            events.push(ev);
          }
        },
        { maxBytes: targetSize, readChunk: this.historyReadChunk, parseCompleteFinalLine: true },
      );
      if (result.eofEarly) {
        throw new SourceLostError(`Session source truncated during read: ${session.sourceLocation}`);
      }
      consumedOffset = result.consumedOffset;
      consumedSha256 = result.consumedSha256;
      minObservedSize = Math.max(targetSize, pathSize, result.bytesRead);
    } finally {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }

    this.historyStates.set(session, {
      sourceLocation: session.sourceLocation,
      offset: consumedOffset,
      minObservedSize,
      prefixSha256: consumedSha256,
      dev,
      ino,
      seq,
    });
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    let handoff: GenericHistoryState | undefined;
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
            throw new SourceLostError("Source file identity does not match history handoff");
          }
          handoff = candidate;
        }
      }
    }
    let seq = handoff?.seq ?? 0;
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
      minObservedSize: session.startOffset === undefined ? handoff?.minObservedSize : undefined,
      expectedPrefixSha256: session.startOffset === undefined ? handoff?.prefixSha256 : undefined,
      expectedPrefixBytes: session.startOffset === undefined ? handoff?.offset : undefined,
    });
    // Consume the handoff only after pinned open/validation succeeds, and strictly before
    // tailer.start() synchronously drains records and invokes onEvent.
    if (handoff) {
      this.historyStates.delete(session);
    }
    let stopped = false;
    const stop = tailer.start(
      (line) => {
        if (stopped) {
          return;
        }
        seq += 1;
        const ev = parseGenericEventLine(line, seq);
        if (ev && !stopped) {
          onEvent(ev);
        }
      },
      onError
        ? (error) => {
            if (stopped) {
              return;
            }
            onError(error);
          }
        : undefined,
    );
    return () => {
      if (stopped) {
        return;
      }
      stopped = true;
      stop();
    };
  }
}
