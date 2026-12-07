import { statSync } from "node:fs";
import { basename } from "node:path";
import { isValidDateTimestamp, type RawAgentEvent } from "../core/model.ts";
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
} from "./jsonl-tailer.ts";
import { sameStatId } from "./stat-id.ts";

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

export class GenericJsonlAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly filePath?: string;
  private readonly pollIntervalMs: number;
  private readonly maxHistoryBytes: number;
  private readonly maxHistoryLines: number;
  private readonly maxHistoryEvents: number;
  private readonly historyHandoffs = new WeakMap<
    SessionDescriptor,
    {
      sourceLocation: string;
      offset: number;
      dev: bigint;
      ino: bigint;
      prefixSha256: string;
      seq: number;
      invalidated?: boolean;
    }
  >();

  constructor(
    options: {
      filePath?: string;
      pollIntervalMs?: number;
      maxHistoryBytes?: number;
      maxHistoryLines?: number;
      maxHistoryEvents?: number;
    } = {},
  ) {
    this.filePath = options.filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
    this.maxHistoryBytes = options.maxHistoryBytes ?? DEFAULT_MAX_HISTORY_BYTES;
    this.maxHistoryLines = options.maxHistoryLines ?? DEFAULT_MAX_HISTORY_LINES;
    this.maxHistoryEvents = options.maxHistoryEvents ?? DEFAULT_MAX_HISTORY_EVENTS;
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
    const { handoffOffset, prefixSha256, dev, ino } = streamPinnedJsonlPrefixForHandoff(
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
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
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
      expectedPrefixSha256: handoff?.prefixSha256,
      verifyPrefixContinuity: true,
      continuityMode: handoff ? "full" : "anchor",
    });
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
      if (handoff && parserMutated) {
        handoff.invalidated = true;
      }
      if (stop) {
        stop();
      } else {
        tailer.stop();
      }
      throw err;
    }
    if (this.historyHandoffs.get(session) === pendingHandoff) {
      this.historyHandoffs.delete(session);
    }
    return () => {
      stopped = true;
      stop?.();
    };
  }
}
