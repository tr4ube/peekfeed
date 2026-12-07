import { readFileSync, statSync } from "node:fs";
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
 *
 * When `ts` is omitted (`undefined`), `fallbackTs` (default `Date.now()`) is used.
 * When `ts` is explicitly defined but not a finite number (e.g. `"unknown"` or `null`),
 * `NaN` is preserved so cutoff checks (`from_now`, `time_window`) fail closed instead of
 * fabricating a fresh timestamp.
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
  let ts: number;
  if (obj.ts === undefined) {
    ts = fallbackTs;
  } else if (typeof obj.ts === "number" && Number.isFinite(obj.ts)) {
    ts = obj.ts;
  } else {
    ts = Number.NaN;
  }
  return { ...obj, id, ts } as unknown as RawAgentEvent;
}

export class GenericJsonlAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly filePath?: string;
  private readonly pollIntervalMs: number;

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
    const raw = readFileSync(session.sourceLocation, "utf8");
    const events: RawAgentEvent[] = [];
    let seq = 0;
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      seq += 1;
      const ev = parseGenericEventLine(trimmed, seq, Number.NaN);
      if (ev) {
        events.push(ev);
      }
    }
    return events;
  }

  async watch(
    session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    let seq = 0;
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev,
      pinnedIno: session.pinnedIno,
      startOffset: session.startOffset,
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
