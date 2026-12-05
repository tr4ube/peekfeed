import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { promisify } from "node:util";
import type { RawAgentEvent } from "../core/model.ts";
import { PathSourceBlocklist } from "../security/blocklist.ts";
import { PollingSyncBridge } from "./live-sync.ts";
import type { PublisherAdapter, SessionDescriptor } from "./types.ts";

export interface T3ThreadItem {
  itemId: string;
  position: number;
  type: string;
  status?: string;
  text?: string | null;
  textTruncated?: boolean;
  nextTextOffset?: number | null;
  title?: string | null;
  updatedAt?: string;
  sourceThreadId?: string;
  toolName?: string;
  name?: string;
  summary?: string;
  input?: unknown;
  output?: unknown;
  command?: string;
  aggregatedOutput?: string;
  payload?: unknown;
  [key: string]: unknown;
}

export interface T3ThreadReadResult {
  thread?: {
    threadId?: string;
    title?: string;
    parentThreadId?: string | null;
    [key: string]: unknown;
  };
  items: readonly T3ThreadItem[];
  hasMore: boolean;
  nextPosition: number | null;
  [key: string]: unknown;
}

export interface T3ThreadReadRequest {
  threadId: string;
  environmentId?: string;
  afterPosition?: number;
  itemId?: string;
  textOffset?: number;
}

export type T3ThreadFetcher = (
  request: T3ThreadReadRequest,
  signal?: AbortSignal,
) => Promise<T3ThreadReadResult>;

const SHARED_BLOCKLIST = new PathSourceBlocklist();
const NON_TERMINAL_STATUSES = new Set(["running", "pending", "waiting", "starting", "queued"]);
const MAX_TEXT_CONTINUATION_PAGES = 32;

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
}

function decodeJson(value: unknown): unknown {
  if (typeof value !== "string") return value;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return value;
  }
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" ? value.trim() || undefined : undefined;
}

function serialize(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  return typeof value === "string" ? value : JSON.stringify(value);
}

function isDelegatedChildThreadId(threadId: string): boolean {
  return threadId.startsWith("thread:delegated-task:");
}

function referencesBlockedArtifact(values: readonly unknown[]): boolean {
  for (const value of values) {
    if (typeof value !== "string" || !value.trim()) continue;
    if (SHARED_BLOCKLIST.isBlockedPath(value) || SHARED_BLOCKLIST.containsBlockedPathReference(value)) {
      return true;
    }
  }
  return false;
}

function parseItem(item: T3ThreadItem): RawAgentEvent | undefined {
  const timestamp = Date.parse(item.updatedAt ?? "");
  const base = {
    id: item.itemId,
    ts: Number.isFinite(timestamp) ? timestamp : Date.now(),
    context: item.sourceThreadId ? { threadId: item.sourceThreadId } : undefined,
  };
  switch (item.type) {
    case "user_message":
    case "assistant_message": {
      const text = item.text;
      if (!text?.trim() || (item.type === "assistant_message" && /^workspace ready\.?$/i.test(text.trim()))) {
        return;
      }
      const role = item.type === "user_message" ? "user" : "assistant";
      return {
        ...base,
        kind: "message",
        role,
        speaker: { name: role, kind: role === "user" ? "human" : "agent" },
        text,
      };
    }
    case "dynamic_tool":
    case "command_execution": {
      if (item.type === "command_execution" && /^workspace ready\.?$/i.test((item.title ?? "").trim())) {
        return;
      }
      const payload = asRecord(decodeJson(item.payload)) ?? asRecord(decodeJson(item.text));
      const input = decodeJson(item.input ?? payload?.input);
      const args = asRecord(input);
      let commandFromText: string | undefined;
      let stdoutFromText: string | undefined;
      if (item.type === "command_execution" && typeof item.text === "string") {
        const lines = item.text.split(/\r?\n/);
        if (lines[0]?.startsWith("$ ")) {
          commandFromText = lines[0].slice(2).trim() || undefined;
          stdoutFromText = lines.slice(1).join("\n").trim() || undefined;
        }
      }
      const toolName =
        nonEmptyString(item.toolName ?? item.name ?? payload?.toolName ?? payload?.name ?? args?.toolName) ??
        item.type;
      const summary =
        nonEmptyString(item.summary ?? payload?.summary ?? args?.summary ?? args?.description ?? item.title) ??
        toolName;
      const filePath = nonEmptyString(args?.filePath ?? args?.file_path ?? args?.path ?? args?.Path);
      const command = nonEmptyString(
        item.command ?? payload?.command ?? args?.command ?? args?.CommandLine ?? commandFromText,
      );
      const output =
        item.output ?? payload?.output ?? item.aggregatedOutput ?? payload?.aggregatedOutput ?? stdoutFromText;
      const references = [
        toolName,
        summary,
        item.title,
        filePath,
        command,
        serialize(input),
        item.type === "dynamic_tool" && !payload ? item.text : undefined,
      ];
      if (referencesBlockedArtifact(references)) {
        return;
      }
      return {
        ...base,
        kind: "tool_call",
        toolName,
        summary,
        filePath,
        command,
        rawStdout: serialize(output),
      };
    }
    case "file_change": {
      const text = typeof item.text === "string" ? item.text : "";
      const firstLine = text.split(/\r?\n/, 1)[0]?.trim();
      const filePath = nonEmptyString(item.filePath ?? firstLine);
      if (!filePath || referencesBlockedArtifact([filePath, item.title])) {
        return;
      }
      const changeType = text.includes("--- /dev/null")
        ? "create"
        : text.includes("+++ /dev/null")
          ? "delete"
          : "modify";
      return {
        ...base,
        kind: "file_change",
        filePath,
        changeType,
        diffPatch: text.includes("\n") ? text : undefined,
      };
    }
    case "subagent": {
      const title = nonEmptyString(item.title) ?? "Subagent";
      const text = typeof item.text === "string" ? item.text.trim() : "";
      if (referencesBlockedArtifact([title])) {
        return;
      }
      const firstLine = text.split(/\r?\n/).find((line) => line.trim().length > 0)?.trim();
      const summary = firstLine ? (firstLine.length > 220 ? `${firstLine.slice(0, 217)}...` : firstLine) : title;
      const status =
        item.status === "completed" ? "done" : item.status === "failed" ? "failed" : "running";
      return {
        ...base,
        kind: "subagent_event",
        parentEventId: nonEmptyString(item.runId) ?? item.itemId,
        childId: nonEmptyString(item.subagentId) ?? item.itemId,
        title,
        status,
        summary,
        rawTranscript: text || undefined,
      };
    }
  }
}

export function parseT3ThreadItems(
  items: readonly T3ThreadItem[],
  _options?: { threadTitle?: string },
): RawAgentEvent[] {
  const events: RawAgentEvent[] = [];
  for (const item of items) {
    const event = parseItem(item);
    if (event) events.push(event);
  }
  return events;
}

const execFileAsync = promisify(execFile);

export function createAcpT3ThreadFetcher(
  options: { nodeBin?: string; entrypoint?: string } = {},
): T3ThreadFetcher {
  const nodeBin = options.nodeBin ?? process.env.T3_ACP_MCP_NODE;
  const entrypoint = options.entrypoint ?? process.env.T3_ACP_MCP_ENTRYPOINT;

  return async (request, signal) => {
    if (!nodeBin) throw new Error("Set T3_ACP_MCP_NODE to the T3 ACP runtime executable");
    if (signal?.aborted) throw new Error("T3 thread read aborted");

    let stdout: string;
    try {
      ({ stdout } = await execFileAsync(
        nodeBin,
        [
          ...(entrypoint ? [entrypoint] : []),
          "acp-mcp-call",
          "t3_thread_read",
          JSON.stringify({ ...request, view: "activity" }),
        ],
        {
          env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
          encoding: "utf8",
          timeout: 30_000,
          maxBuffer: 16 * 1024 * 1024,
          signal,
        },
      ));
    } catch (caught) {
      if (signal?.aborted) {
        throw new Error("T3 thread read aborted");
      }
      // Subprocess errors can contain raw thread output and invocation arguments.
      const code = (caught as NodeJS.ErrnoException).code;
      throw new Error(
        code === undefined ? "T3 thread read command failed" : `T3 thread read command failed (${code})`,
      );
    }

    const envelope = asRecord(decodeJson(stdout));
    const result = asRecord(envelope?.result) ?? envelope;
    const textContent = Array.isArray(result?.content)
      ? result.content.find((content: unknown) => asRecord(content)?.type === "text")
      : undefined;
    const payload =
      asRecord(result?.structuredContent) ??
      asRecord(decodeJson(asRecord(textContent)?.text)) ??
      result;
    if (
      result?.isError ||
      !payload ||
      !Array.isArray(payload.items) ||
      typeof payload.hasMore !== "boolean" ||
      !(payload.nextPosition === null || Number.isSafeInteger(payload.nextPosition))
    ) {
      throw new Error("Invalid response from t3_thread_read");
    }
    return payload as unknown as T3ThreadReadResult;
  };
}

interface ThreadCursor {
  afterPosition: number;
  /** Revisions already delivered by history or present when a new watch starts. */
  baseline: ReadonlyMap<string, string>;
}

interface ThreadDelta {
  cursor: ThreadCursor;
  updates: Map<string, { event: RawAgentEvent; revision: string }>;
}

export interface T3ThreadAdapterOptions {
  threadId: string;
  environmentId?: string;
  pollIntervalMs?: number;
  /** Optional cutoff timestamp; when watching fresh without history, events >= sinceTs are emitted. */
  sinceTs?: number;
  /**
   * Reading a delegated child thread via `t3_thread_read` marks its result as delivered.
   * Keep false (default) to avoid orchestration side effects.
   */
  allowChildThread?: boolean;
  fetcher?: T3ThreadFetcher;
}

export class T3ThreadAdapter implements PublisherAdapter {
  readonly kind = "custom" as const;
  private readonly options: T3ThreadAdapterOptions;
  private readonly fetcher: T3ThreadFetcher;
  private historyCursor?: ThreadCursor;

  constructor(options: T3ThreadAdapterOptions) {
    if (!options.allowChildThread && isDelegatedChildThreadId(options.threadId)) {
      throw new Error(
        "Refusing to poll a delegated child thread because t3_thread_read marks child results as delivered; share the parent thread instead.",
      );
    }
    this.options = options;
    this.fetcher = options.fetcher ?? createAcpT3ThreadFetcher();
  }

  async discoverSessions(): Promise<SessionDescriptor[]> {
    return [
      {
        kind: this.kind,
        sessionId: this.options.threadId,
        sourceLocation: `t3://thread/${encodeURIComponent(this.options.threadId)}`,
      },
    ];
  }

  private async hydrateTruncatedText(
    item: T3ThreadItem,
    signal?: AbortSignal,
  ): Promise<T3ThreadItem> {
    if (
      (item.type !== "user_message" && item.type !== "assistant_message") ||
      !item.textTruncated ||
      typeof item.nextTextOffset !== "number"
    ) {
      return item;
    }

    let fullText = item.text ?? "";
    let offset: number | null | undefined = item.nextTextOffset;
    let pages = 0;

    while (typeof offset === "number" && pages < MAX_TEXT_CONTINUATION_PAGES) {
      if (signal?.aborted) throw new Error("T3 thread read aborted");
      pages += 1;
      const cont = await this.fetcher(
        {
          threadId: this.options.threadId,
          environmentId: this.options.environmentId,
          itemId: item.itemId,
          textOffset: offset,
        },
        signal,
      );
      const chunkItem = cont.items.find((it) => it.itemId === item.itemId) ?? cont.items[0];
      if (!chunkItem || typeof chunkItem.text !== "string") {
        break;
      }
      fullText += chunkItem.text;
      if (!chunkItem.textTruncated || typeof chunkItem.nextTextOffset !== "number" || chunkItem.nextTextOffset <= offset) {
        break;
      }
      offset = chunkItem.nextTextOffset;
    }

    return { ...item, text: fullText, textTruncated: false, nextTextOffset: null };
  }

  private async readDelta(
    afterPosition: number,
    baseline?: ReadonlyMap<string, string>,
    signal?: AbortSignal,
  ): Promise<ThreadDelta> {
    const { threadId, environmentId, allowChildThread } = this.options;
    const updates: ThreadDelta["updates"] = new Map();
    const nextBaseline = new Map<string, string>();
    let firstMutablePosition = Infinity;

    while (true) {
      if (signal?.aborted) throw new Error("T3 thread read aborted");
      const page = await this.fetcher({ threadId, environmentId, afterPosition }, signal);
      if (!allowChildThread && page.thread?.parentThreadId) {
        throw new Error(
          "Refusing to poll a delegated child thread because t3_thread_read marks child results as delivered; share the parent thread instead.",
        );
      }

      let lastItemPosition = afterPosition;
      for (const rawItem of page.items) {
        if (!Number.isSafeInteger(rawItem.position) || typeof rawItem.itemId !== "string") {
          throw new Error("Invalid item in t3_thread_read");
        }
        lastItemPosition = Math.max(lastItemPosition, rawItem.position);
        const isMutable = rawItem.status !== undefined && NON_TERMINAL_STATUSES.has(rawItem.status);
        if (isMutable) {
          firstMutablePosition = Math.min(firstMutablePosition, rawItem.position);
        }

        const item = isMutable ? rawItem : await this.hydrateTruncatedText(rawItem, signal);
        const event = parseItem(item);
        if (!event) continue;

        event.context ??= { threadId };
        // Hash guest-visible content only so status-only transitions do not re-emit identical text.
        const { ts: _ts, ...content } = event;
        const revision = createHash("sha256").update(JSON.stringify(content)).digest("hex");
        const previousRevision = baseline?.get(event.id);
        if (baseline === undefined || previousRevision === revision) {
          nextBaseline.set(event.id, revision);
        }
        if (previousRevision !== revision) {
          updates.set(event.id, { event, revision });
          nextBaseline.set(event.id, revision);
        }
      }

      if (!page.hasMore) {
        const highWaterMark = Math.max(lastItemPosition, page.nextPosition ?? -1);
        return {
          cursor: {
            afterPosition: Math.min(highWaterMark, firstMutablePosition - 1),
            baseline: firstMutablePosition === Infinity ? new Map() : nextBaseline,
          },
          updates,
        };
      }
      if (
        page.nextPosition === null ||
        !Number.isSafeInteger(page.nextPosition) ||
        page.nextPosition <= afterPosition
      ) {
        throw new Error("T3 thread pagination cursor did not advance");
      }
      afterPosition = page.nextPosition;
    }
  }

  async readHistory(_session: SessionDescriptor): Promise<RawAgentEvent[]> {
    const { cursor, updates } = await this.readDelta(-1);
    this.historyCursor = cursor;
    return Array.from(updates.values(), ({ event }) => event);
  }

  async watch(
    _session: SessionDescriptor,
    onEvent: (event: RawAgentEvent) => void,
    onError?: (error: Error) => void,
  ): Promise<() => void> {
    const initialCursor = this.historyCursor;
    let resolveReady: (() => void) | undefined;
    let rejectReady: ((err: Error) => void) | undefined;
    const ready = new Promise<void>((resolve, reject) => {
      resolveReady = resolve;
      rejectReady = reject;
    });

    let settledInitial = Boolean(initialCursor);
    if (settledInitial) {
      resolveReady?.();
    }

    const bridge = new PollingSyncBridge<ThreadCursor | undefined>({
      initialCursor,
      pollIntervalMs: this.options.pollIntervalMs,
      fetchDelta: async (cursor, signal) => {
        try {
          const delta = await this.readDelta(cursor?.afterPosition ?? -1, cursor?.baseline, signal);
          let emittedEntries: Array<[string, { event: RawAgentEvent; revision: string }]>;
          if (cursor) {
            emittedEntries = Array.from(delta.updates.entries());
          } else if (this.options.sinceTs !== undefined) {
            emittedEntries = Array.from(delta.updates.entries()).filter(
              ([, { event }]) => event.ts >= this.options.sinceTs!,
            );
          } else {
            emittedEntries = [];
          }

          const events = emittedEntries.map(([, { event }]) => event);
          const revisionKeys =
            emittedEntries.length > 0
              ? Object.fromEntries(emittedEntries.map(([id, { revision }]) => [id, revision]))
              : undefined;

          if (!settledInitial) {
            settledInitial = true;
            resolveReady?.();
          }
          return { events, nextCursor: delta.cursor, revisionKeys };
        } catch (err) {
          const error = err instanceof Error ? err : new Error(String(err));
          if (!settledInitial) {
            settledInitial = true;
            rejectReady?.(error);
          }
          throw error;
        }
      },
      onEvent,
      onError,
    });

    const stop = bridge.start();
    if (!initialCursor) {
      try {
        await ready;
      } catch (err) {
        stop();
        throw err;
      }
    }
    return stop;
  }
}
