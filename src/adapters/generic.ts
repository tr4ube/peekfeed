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

export class GenericJsonlAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly filePath?: string;
  private readonly pollIntervalMs: number;
  private readonly historyPins = new WeakMap<
    SessionDescriptor,
    { path: string; dev: number; ino: number }
  >();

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
    for (const line of raw.toString("utf8").split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      seq += 1;
      const ev = parseGenericEventLine(trimmed, seq);
      if (ev) {
        events.push(ev);
      }
    }
    this.historyPins.set(session, {
      path: session.sourceLocation,
      dev: stat.dev,
      ino: stat.ino,
    });
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const historyPin = this.historyPins.get(session);
    const matchingHistoryPin = historyPin?.path === session.sourceLocation ? historyPin : undefined;
    const hasExplicitPin = session.pinnedDev !== undefined || session.pinnedIno !== undefined;
    const pinnedDev = hasExplicitPin ? session.pinnedDev : matchingHistoryPin?.dev;
    const pinnedIno = hasExplicitPin ? session.pinnedIno : matchingHistoryPin?.ino;
    const strictPin = pinnedDev !== undefined || pinnedIno !== undefined;
    let seq = 0;
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev,
      pinnedIno,
      startOffset: session.startOffset,
    });
    let starting = true;
    let startupError: Error | undefined;
    let stop: () => void;
    try {
      stop = tailer.start(
        (line) => {
          seq += 1;
          const ev = parseGenericEventLine(line, seq);
          if (ev) {
            onEvent(ev);
          }
        },
        (err) => {
          if (starting && strictPin) {
            startupError = err;
            return;
          }
          onError?.(err);
        },
      );
    } catch (err) {
      tailer.stop();
      throw err;
    }
    starting = false;
    if (startupError || (strictPin && !tailer.isOpen)) {
      stop();
      throw startupError ?? new SourceLostError("Generic transcript failed to open during startup");
    }
    return stop;
  }
}
