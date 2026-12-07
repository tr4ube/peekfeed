import { lstatSync, statSync } from "node:fs";
import { basename } from "node:path";
import type { ChatRole, RawAgentEvent } from "../core/model.ts";
import {
  normalizeAttachmentKind,
  normalizeFileChangeType,
  normalizeSpeakerKind,
  normalizeSubagentStatus,
} from "../security/projection.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
  WorkspaceDriftError,
} from "./drift-guard.ts";
import {
  statDevBigInt,
  statInoBigInt,
  statSizeNumber,
  toFsIdentityValue,
} from "./fs-identity.ts";
import {
  computeByteFingerprint,
  computeHistoryObservedFingerprint,
  DEFAULT_MAX_HISTORY_BYTES,
  DEFAULT_MAX_HISTORY_EVENTS,
  DEFAULT_MAX_HISTORY_LINES,
  HistoryLimitError,
  JsonlFileTailer,
  normalizeFsPin,
  readPinnedFile,
  SourceLostError,
  streamPinnedJsonlPrefixForHandoff,
  type FileStatLike,
  type ObservedByteFingerprint,
  type PinnedFsOps,
  type StreamJsonlOptions,
} from "./jsonl-tailer.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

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

interface GenericHistoryHandoff {
  sourceLocation: string;
  offset: number;
  observedByteLength: number;
  prefixSha256?: string;
  observedFingerprint?: ObservedByteFingerprint;
  checkpointInvalidated?: boolean;
  dev: bigint;
  ino: bigint;
  seq: number;
  pendingEvents?: RawAgentEvent[];
  requestedStartOffset?: number;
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
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, GenericHistoryHandoff>();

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
      beforeTailerStart?: () => void;
      fsOps?: PinnedFsOps;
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
    const descriptor = GenericJsonlAdapter.descriptorForFile(this.filePath);
    try {
      const st = (this.fsOps?.lstatSync ?? lstatSync)(this.filePath, { bigint: true });
      if (st.isFile()) {
        descriptor.pinnedDev = toFsIdentityValue(statDevBigInt(st));
        descriptor.pinnedIno = toFsIdentityValue(statInoBigInt(st));
      }
    } catch {
      // Allow descriptor creation before the source file exists.
    }
    return [descriptor];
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
    if (this.fsOps) {
      const { raw, stat } = readPinnedFile(session.sourceLocation, {
        pinnedDev: session.pinnedDev,
        pinnedIno: session.pinnedIno,
        fsOps: this.fsOps,
      });
      if (raw.length > this.maxHistoryBytes) {
        throw new HistoryLimitError(
          `Transcript history exceeds maximum size of ${this.maxHistoryBytes} bytes; share with --from-now instead`,
        );
      }
      let linesSeen = 0;
      let cursor = 0;
      let nlIdx = raw.indexOf(0x0a, cursor);
      while (nlIdx !== -1) {
        linesSeen += 1;
        if (linesSeen > this.maxHistoryLines) {
          throw new HistoryLimitError(
            `Transcript history exceeds maximum line count of ${this.maxHistoryLines}; share with --from-now instead`,
          );
        }
        let lineEnd = nlIdx;
        if (lineEnd > cursor && raw[lineEnd - 1] === 0x0d) {
          lineEnd -= 1;
        }
        const trimmed = raw.subarray(cursor, lineEnd).toString("utf8").trim();
        if (trimmed) {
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
        }
        cursor = nlIdx + 1;
        nlIdx = raw.indexOf(0x0a, cursor);
      }

      let handoffOffset = raw.length;
      if (cursor < raw.length) {
        linesSeen += 1;
        if (linesSeen > this.maxHistoryLines) {
          throw new HistoryLimitError(
            `Transcript history exceeds maximum line count of ${this.maxHistoryLines}; share with --from-now instead`,
          );
        }
        const trimmed = raw.subarray(cursor).toString("utf8").trim();
        if (trimmed) {
          let isValidJson = false;
          try {
            JSON.parse(trimmed);
            isValidJson = true;
          } catch {
            isValidJson = false;
          }
          if (isValidJson) {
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
          } else {
            handoffOffset = cursor;
          }
        }
      }

      const observedByteLength = Math.max(statSizeNumber(stat), raw.length);
      const observedFingerprint = computeHistoryObservedFingerprint(raw, handoffOffset);
      const prefixSha256 =
        handoffOffset > 0 ? computeByteFingerprint(raw, 0, handoffOffset)?.sha256 : undefined;
      const statDev = statDevBigInt(stat);
      const statIno = statInoBigInt(stat);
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
        prefixSha256,
        observedFingerprint,
        dev: statDev,
        ino: statIno,
        seq,
      });
      return events;
    }

    const { handoffOffset, prefixSha256, fullFileSha256, fileSize, minObservedSize, dev, ino } =
      streamPinnedJsonlPrefixForHandoff(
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
    const observedByteLength = Math.max(fileSize, minObservedSize);
    const observedFingerprint =
      fileSize > 0
        ? { offset: 0, length: fileSize, sha256: fullFileSha256 }
        : undefined;
    this.historyPins.set(session, {
      path: session.sourceLocation,
      dev,
      ino,
      observedByteLength,
      observedFingerprint,
    });
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      observedByteLength,
      prefixSha256,
      observedFingerprint,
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

    const requestedPinnedDev = normalizeFsPin(session.pinnedDev, "Source file device pin");
    const requestedPinnedIno = normalizeFsPin(session.pinnedIno, "Source file inode pin");
    const pendingHandoff = this.historyHandoffs.get(session);
    const historyPin = this.historyPins.get(session);
    const matchingHistoryPin = historyPin?.path === session.sourceLocation ? historyPin : undefined;
    const matchingPinHandoff =
      pendingHandoff !== undefined && pendingHandoff.sourceLocation === session.sourceLocation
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
    const handoff = handoffMatches ? samePathAndOffsetHandoff : undefined;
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
        throw new SourceLostError("Generic transcript identity changed before checkpoint resumption");
      }
      this.historyHandoffs.delete(session);
    } else if (pendingHandoff !== undefined && !handoffMatches) {
      this.historyHandoffs.delete(session);
    }
    if (handoff?.checkpointInvalidated) {
      throw new SourceLostError(
        "Generic transcript content changed before retry checkpoint was captured",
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
    const expectedPrefixSha256 =
      handoff?.prefixSha256 !== undefined
        ? handoff.prefixSha256
        : observedFingerprint &&
            observedFingerprint.offset === 0 &&
            observedFingerprint.length === (handoff !== undefined ? handoff.offset : session.startOffset)
          ? observedFingerprint.sha256
          : undefined;

    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: effectivePinnedDev,
      pinnedIno: effectivePinnedIno,
      startOffset: handoff !== undefined ? handoff.offset : session.startOffset,
      expectedPrefixSha256,
      verifyPrefixContinuity: true,
      continuityMode: expectedPrefixSha256 !== undefined ? "full" : "anchor",
      ...(expectedPrefixSha256 === undefined ? { anchorVerifyBytes: 0 } : {}),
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
      throw new SourceLostError("Generic transcript identity changed before checkpoint resumption");
    }
    let seq = handoff?.seq ?? 0;
    let starting = true;
    let stopped = false;
    let startupError: Error | undefined;
    const initialEvents: RawAgentEvent[] = handoff?.pendingEvents ? [...handoff.pendingEvents] : [];
    const fail = (err: Error) => {
      if (stopped) return;
      if (starting && (effectiveStrictPin || err instanceof SourceLostError || err instanceof WorkspaceDriftError)) {
        stopped = true;
        tailer.stop();
        startupError ??= err;
        return;
      }
      if (err instanceof WorkspaceDriftError) {
        stopped = true;
        tailer.stop();
      }
      onError?.(err);
    };
    let stop: () => void;
    try {
      stop = tailer.start(
        (line) => {
          if (stopped) return;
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
            if (starting) {
              initialEvents.push(ev);
            } else {
              onEvent(ev);
            }
          }
        },
        fail,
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
      throw startupError ?? new SourceLostError("Generic transcript failed to open during startup");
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
        seq,
        pendingEvents: initialEvents.slice(fromIndex),
        requestedStartOffset: session.startOffset,
      });
    };

    // Consume the one-shot handoff BEFORE delivering synchronous startup events so a re-entrant
    // watch() inside onEvent cannot replay it; if onEvent throws, saveRetryCheckpoint restores
    // the exact remaining undelivered events and checkpoint fingerprint.
    if (pendingHandoff !== undefined && this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }

    for (let i = 0; i < initialEvents.length; i += 1) {
      if (stopped) {
        try {
          saveRetryCheckpoint(i);
        } finally {
          stop();
        }
        throw startupError ?? new SourceLostError("Generic transcript stopped during startup delivery");
      }
      const ev = initialEvents[i]!;
      if (canonicalWorkspaceRoot !== undefined) {
        const check = checkRecordBatchContainment([ev], canonicalWorkspaceRoot);
        if (!check.allowed) {
          stopped = true;
          stop();
          throw new WorkspaceDriftError(check.offendingPath);
        }
      }
      try {
        onEvent(ev);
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
