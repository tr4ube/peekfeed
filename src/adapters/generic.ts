import { createHash } from "node:crypto";
import { statSync } from "node:fs";
import { basename } from "node:path";
import type { RawAgentEvent } from "../core/model.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
  WorkspaceDriftError,
} from "./drift-guard.ts";
import {
  JsonlFileTailer,
  parseJsonlBufferForHandoff,
  readPinnedJsonlFile,
  SourceLostError,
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
  private readonly historyHandoffs = new WeakMap<
    SessionDescriptor,
    {
      sourceLocation: string;
      offset: number;
      dev: bigint;
      ino: bigint;
      prefixSha256: string;
      seq: number;
    }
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
    return [GenericJsonlAdapter.descriptorForFile(this.filePath)];
  }

  async readHistory(session: SessionDescriptor): Promise<RawAgentEvent[]> {
    this.historyHandoffs.delete(session);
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
    const { content, dev, ino } = readPinnedJsonlFile(session.sourceLocation, {
      pinnedDev: session.pinnedDev,
      pinnedIno: session.pinnedIno,
    });
    const events: RawAgentEvent[] = [];
    let seq = 0;
    const handoffOffset = parseJsonlBufferForHandoff(content, (trimmed) => {
      seq += 1;
      const ev = parseGenericEventLine(trimmed, seq);
      if (ev) {
        if (canonicalWorkspaceRoot !== undefined) {
          const check = checkRecordBatchContainment([ev], canonicalWorkspaceRoot);
          if (!check.allowed) {
            throw new WorkspaceDriftError(check.offendingPath);
          }
        }
        events.push(ev);
      }
    });
    const prefixSha256 = createHash("sha256")
      .update(content.subarray(0, handoffOffset))
      .digest("hex");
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
    this.historyHandoffs.delete(session);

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

    let seq = handoff?.seq ?? 0;
    const tailer = new JsonlFileTailer(session.sourceLocation, {
      startFrom: "end",
      pollIntervalMs: this.pollIntervalMs,
      pinnedDev: session.pinnedDev ?? handoff?.dev,
      pinnedIno: session.pinnedIno ?? handoff?.ino,
      startOffset: session.startOffset ?? handoff?.offset,
      expectedPrefixSha256: handoff?.prefixSha256,
      verifyPrefixContinuity: true,
    });
    let stopped = false;
    let starting = true;
    let startupError: Error | undefined;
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
    const stop = tailer.start((line) => {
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
        onEvent(ev);
      }
    }, fail);
    starting = false;
    if (startupError) {
      stop();
      throw startupError;
    }
    if (stopped) stop();
    return () => {
      stopped = true;
      stop();
    };
  }
}
