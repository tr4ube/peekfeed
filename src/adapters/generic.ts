import { lstatSync, statSync } from "node:fs";
import { basename } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import { JsonlFileTailer, readPinnedFile, SourceLostError } from "./jsonl-tailer.ts";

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
 */
export function parseGenericEventLine(rawLine: string, fallbackSeq = 0): RawAgentEvent | null {
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(rawLine) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || typeof obj.kind !== "string" || !VALID_KINDS.has(obj.kind)) {
    return null;
  }
  const id = typeof obj.id === "string" && obj.id ? obj.id : `generic-${fallbackSeq}`;
  const ts = typeof obj.ts === "number" && Number.isFinite(obj.ts) ? obj.ts : Date.now();
  return { ...obj, id, ts } as unknown as RawAgentEvent;
}

interface GenericHistoryHandoff {
  sourceLocation: string;
  offset: number;
  dev: number;
  ino: number;
  seq: number;
  pendingEvents?: RawAgentEvent[];
}

export class GenericJsonlAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly filePath?: string;
  private readonly pollIntervalMs: number;
  private readonly historyPins = new WeakMap<
    SessionDescriptor,
    { path: string; dev: number; ino: number }
  >();
  private readonly historyHandoffs = new WeakMap<SessionDescriptor, GenericHistoryHandoff>();

  constructor(options: { filePath?: string; pollIntervalMs?: number } = {}) {
    this.filePath = options.filePath;
    this.pollIntervalMs = options.pollIntervalMs ?? 300;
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
      const st = lstatSync(this.filePath);
      if (st.isFile()) {
        descriptor.pinnedDev = st.dev;
        descriptor.pinnedIno = st.ino;
      }
    } catch {
      // Allow descriptor creation before the source file exists.
    }
    return [descriptor];
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    const { raw, stat } = readPinnedFile(session.sourceLocation, {
      pinnedDev: session.pinnedDev,
      pinnedIno: session.pinnedIno,
    });
    const events: RawAgentEvent[] = [];
    let seq = 0;

    let cursor = 0;
    let nlIdx = raw.indexOf(0x0a, cursor);
    while (nlIdx !== -1) {
      let lineEnd = nlIdx;
      if (lineEnd > cursor && raw[lineEnd - 1] === 0x0d) {
        lineEnd -= 1;
      }
      const trimmed = raw.subarray(cursor, lineEnd).toString("utf8").trim();
      if (trimmed) {
        seq += 1;
        const ev = parseGenericEventLine(trimmed, seq);
        if (ev) {
          events.push(ev);
        }
      }
      cursor = nlIdx + 1;
      nlIdx = raw.indexOf(0x0a, cursor);
    }

    let handoffOffset = raw.length;
    if (cursor < raw.length) {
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
          const ev = parseGenericEventLine(trimmed, seq);
          if (ev) {
            events.push(ev);
          }
        } else {
          // Leave offset at the start of an incomplete trailing line so watch() parses it once finished.
          handoffOffset = cursor;
        }
      }
    }

    this.historyPins.set(session, {
      path: session.sourceLocation,
      dev: stat.dev,
      ino: stat.ino,
    });
    this.historyHandoffs.set(session, {
      sourceLocation: session.sourceLocation,
      offset: handoffOffset,
      dev: stat.dev,
      ino: stat.ino,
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
    const historyPin = this.historyPins.get(session);
    const matchingHistoryPin = historyPin?.path === session.sourceLocation ? historyPin : undefined;
    const matchingPinHandoff =
      pendingHandoff !== undefined && pendingHandoff.sourceLocation === session.sourceLocation
        ? pendingHandoff
        : undefined;
    const pinnedDev =
      session.pinnedDev ?? matchingPinHandoff?.dev ?? matchingHistoryPin?.dev;
    const pinnedIno =
      session.pinnedIno ?? matchingPinHandoff?.ino ?? matchingHistoryPin?.ino;
    const strictPin = pinnedDev !== undefined || pinnedIno !== undefined;

    const handoff =
      session.startOffset === undefined &&
      matchingPinHandoff !== undefined &&
      pinnedDev === matchingPinHandoff.dev &&
      pinnedIno === matchingPinHandoff.ino
        ? matchingPinHandoff
        : undefined;

    let seq = handoff?.seq ?? 0;
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev,
      pinnedIno,
      startOffset: session.startOffset ?? handoff?.offset,
    });
    let starting = true;
    let stopped = false;
    let startupError: Error | undefined;
    const initialEvents: RawAgentEvent[] = handoff?.pendingEvents ? [...handoff.pendingEvents] : [];
    let stop: () => void;
    try {
      stop = tailer.start(
        (line) => {
          if (stopped) return;
          seq += 1;
          const ev = parseGenericEventLine(line, seq);
          if (ev) {
            if (starting) {
              initialEvents.push(ev);
            } else {
              onEvent(ev);
            }
          }
        },
        (err) => {
          if (stopped) return;
          if (starting && strictPin) {
            stopped = true;
            tailer.stop();
            startupError = err;
            return;
          }
          onError?.(err);
        },
      );
    } catch (err) {
      stopped = true;
      tailer.stop();
      throw err;
    }
    if (startupError || stopped || (strictPin && !tailer.isOpen)) {
      stopped = true;
      stop();
      throw startupError ?? new SourceLostError("Generic transcript failed to open during startup");
    }

    const drainedOffset = Math.max(0, tailer.byteOffset - tailer.pendingByteLength);
    const saveRetryCheckpoint = (fromIndex: number) => {
      if (session.startOffset !== undefined || pinnedDev === undefined || pinnedIno === undefined) {
        return;
      }
      this.historyHandoffs.set(session, {
        sourceLocation: session.sourceLocation,
        offset: drainedOffset,
        dev: pinnedDev,
        ino: pinnedIno,
        seq,
        pendingEvents: initialEvents.slice(fromIndex),
      });
    };

    for (let i = 0; i < initialEvents.length; i += 1) {
      if (stopped) {
        stop();
        saveRetryCheckpoint(i);
        throw startupError ?? new SourceLostError("Generic transcript stopped during startup delivery");
      }
      try {
        onEvent(initialEvents[i]!);
      } catch (error) {
        stopped = true;
        stop();
        saveRetryCheckpoint(i);
        throw error instanceof Error ? error : new Error(String(error));
      }
    }

    starting = false;
    // Only consume the one-shot offset/sequence handoff AFTER the pinned tailer has opened,
    // validated the file identity, and delivered all buffered startup events.
    if (pendingHandoff !== undefined) {
      this.historyHandoffs.delete(session);
    }
    return () => {
      stopped = true;
      stop();
    };
  }
}
