import { closeSync, constants, fstatSync, openSync, readSync, statSync } from "node:fs";
import { basename } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import { JsonlFileTailer } from "./jsonl-tailer.ts";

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
  private lastHistoryState?: {
    sourceLocation: string;
    offset: number;
    dev: number;
    ino: number;
    seq: number;
  };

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
    return [GenericJsonlAdapter.descriptorForFile(this.filePath)];
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    this.lastHistoryState = undefined;
    const fd = openSync(
      session.sourceLocation,
      constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
    );
    let dev: number;
    let ino: number;
    let bytesRead = 0;
    let raw: string;
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new Error(`Session source is not a regular file: ${session.sourceLocation}`);
      }
      dev = st.dev;
      ino = st.ino;
      const chunks: Buffer[] = [];
      const chunkSize = 64 * 1024;
      while (true) {
        const buf = Buffer.alloc(chunkSize);
        const n = readSync(fd, buf, 0, chunkSize, bytesRead);
        if (n <= 0) break;
        chunks.push(n === chunkSize ? buf : buf.subarray(0, n));
        bytesRead += n;
      }
      raw = Buffer.concat(chunks, bytesRead).toString("utf8");
    } finally {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }

    const events: RawAgentEvent[] = [];
    let seq = 0;
    for (const line of raw.split(/\r?\n/)) {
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
    this.lastHistoryState = {
      sourceLocation: session.sourceLocation,
      offset: bytesRead,
      dev,
      ino,
      seq,
    };
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const handoff =
      session.startOffset === undefined &&
      this.lastHistoryState?.sourceLocation === session.sourceLocation
        ? this.lastHistoryState
        : undefined;
    if (handoff) {
      this.lastHistoryState = undefined;
    }
    let seq = handoff?.seq ?? 0;
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
    });
    return tailer.start((line) => {
      seq += 1;
      const ev = parseGenericEventLine(line, seq);
      if (ev) {
        onEvent(ev);
      }
    }, onError);
  }
}
