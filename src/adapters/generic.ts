import { lstatSync, statSync } from "node:fs";
import { basename } from "node:path";
import { isValidDateTimestamp, type RawAgentEvent } from "../core/model.ts";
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
  type ObservedByteFingerprint,
  type PinnedFsOps,
} from "./jsonl-tailer.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

const VALID_KINDS = new Set([
  "goal_update",
  "tool_call",
  "file_change",
  "message",
  "subagent_event",
]);

/**
 * Parses a harness-independent `RawAgentEvent` JSON line.
 * Any agent (Cursor, OpenCode, Gemini CLI, custom bot, or shell wrapper) can emit
 * standard JSONL lines matching `RawAgentEvent` and plug straight into peekfeed.
 *
 * When `ts` is omitted (`undefined`), `fallbackTs` (default `Date.now()`) is used when it is a
 * valid JavaScript `Date`-representable timestamp (`|ts| <= 8_640_000_000_000_000`).
 * When `fallbackTs` is `NaN` (used by `readHistory` so historical lines never receive a fabricated
 * `Date.now()`), `ts` is `NaN` and `tsOmitted: true` is set so time-based cutoffs (`from_now`,
 * `time_window`) reject the record while non-time-based cutoffs (`all`, `last_n`, `since_event`)
 * can admit it with a fallback display timestamp.
 * When `ts` is explicitly defined but not a finite `Date`-representable number (e.g. `"unknown"`,
 * `null`, `1e20`, or `-1e20`), `NaN` is preserved without `tsOmitted` (and any JSON-supplied
 * `tsOmitted` is stripped) so ingestion fails closed under every cutoff mode.
 */
export function parseGenericEventLine(
  rawLine: string,
  fallbackSeq = 0,
  fallbackTs: number = Date.now(),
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
  const id = typeof obj.id === "string" && obj.id ? obj.id : `generic-${fallbackSeq}`;
  // Strip any untrusted JSON-supplied tsOmitted so invalid-ts lines can never spoof it.
  const { tsOmitted: _ignoredTsOmitted, ...rest } = obj;
  let ts: number;
  let tsOmitted: true | undefined;
  if (obj.ts === undefined) {
    if (isValidDateTimestamp(fallbackTs)) {
      ts = fallbackTs;
    } else {
      ts = Number.NaN;
      if (Number.isNaN(fallbackTs)) {
        tsOmitted = true;
      }
    }
  } else if (isValidDateTimestamp(obj.ts)) {
    ts = obj.ts;
  } else {
    ts = Number.NaN;
  }
  return (
    tsOmitted ? { ...rest, id, ts, tsOmitted } : { ...rest, id, ts }
  ) as unknown as RawAgentEvent;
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
      beforeTailerStart?: () => void;
      fsOps?: PinnedFsOps;
    } = {},
  ) {
    this.filePath = options.filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.maxHistoryBytes = options.maxHistoryBytes ?? DEFAULT_MAX_HISTORY_BYTES;
    this.maxHistoryLines = options.maxHistoryLines ?? DEFAULT_MAX_HISTORY_LINES;
    this.maxHistoryEvents = options.maxHistoryEvents ?? DEFAULT_MAX_HISTORY_EVENTS;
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
          const ev = parseGenericEventLine(trimmed, seq, Number.NaN);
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
            const ev = parseGenericEventLine(trimmed, seq, Number.NaN);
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

    const { handoffOffset, prefixSha256, fullFileSha256, fileSize, dev, ino } = streamPinnedJsonlPrefixForHandoff(
      session.sourceLocation,
      {
        pinnedDev: session.pinnedDev,
        pinnedIno: session.pinnedIno,
        maxFileBytes: this.maxHistoryBytes,
        maxLines: this.maxHistoryLines,
      },
      (trimmed) => {
        seq += 1;
        const ev = parseGenericEventLine(trimmed, seq, Number.NaN);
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
    const observedFingerprint =
      fileSize > 0
        ? { offset: 0, length: fileSize, sha256: fullFileSha256 }
        : undefined;
    this.historyPins.set(session, {
      path: session.sourceLocation,
      dev,
      ino,
      observedByteLength: fileSize,
      observedFingerprint,
    });
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      observedByteLength: fileSize,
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
    // Only consume the one-shot offset/sequence handoff AFTER the pinned tailer has opened,
    // validated the file identity, and delivered all buffered startup events.
    if (pendingHandoff !== undefined && this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }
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
