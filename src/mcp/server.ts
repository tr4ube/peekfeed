import { createInterface } from "node:readline";
import type { ProjectedStreamEvent } from "../core/model.ts";
import {
  AccessDeniedError,
  SharedStreamSession,
  type DiffFileSummary,
  type StreamStatusSnapshot,
} from "../core/stream.ts";

export interface ReadOnlyStreamClient {
  getStatus(): Promise<StreamStatusSnapshot> | StreamStatusSnapshot;
  getRecentEvents(options?: {
    afterSeq?: number;
    limit?: number;
  }): Promise<ProjectedStreamEvent[]> | ProjectedStreamEvent[];
  getDiffSummary(): Promise<DiffFileSummary[]> | DiffFileSummary[];
  searchEvents(query: string): Promise<ProjectedStreamEvent[]> | ProjectedStreamEvent[];
}

export class LocalGuestStreamClient implements ReadOnlyStreamClient {
  private readonly session: SharedStreamSession;
  private readonly guestId: string;

  constructor(session: SharedStreamSession, guestId: string) {
    this.session = session;
    this.guestId = guestId;
  }

  getStatus(): StreamStatusSnapshot {
    return this.session.getStatusForGuest(this.guestId);
  }

  getRecentEvents(options?: { afterSeq?: number; limit?: number }): ProjectedStreamEvent[] {
    return this.session.getRecentEventsForGuest(this.guestId, options);
  }

  getDiffSummary(): DiffFileSummary[] {
    return this.session.getDiffSummaryForGuest(this.guestId);
  }

  searchEvents(query: string): ProjectedStreamEvent[] {
    return this.session.searchEventsForGuest(this.guestId, query);
  }
}

const DEFAULT_REMOTE_TIMEOUT_MS = 15_000;
const MAX_REMOTE_TIMEOUT_MS = 2_147_483_647;

export interface RemoteHttpStreamClientOptions {
  timeoutMs?: number;
}

function normalizeRemoteBaseUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("peekfeed remote baseUrl is not a valid URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("peekfeed remote baseUrl must use http or https");
  }
  if (parsed.username || parsed.password) {
    throw new Error("peekfeed remote baseUrl must not contain credentials");
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

export class RemoteHttpStreamClient implements ReadOnlyStreamClient {
  private readonly baseUrl: string;
  private readonly guestToken: string;
  private readonly timeoutMs: number;

  constructor(
    baseUrl: string,
    guestToken: string,
    options?: RemoteHttpStreamClientOptions,
  ) {
    this.baseUrl = normalizeRemoteBaseUrl(baseUrl);
    this.guestToken = guestToken;
    const rawTimeout = options?.timeoutMs;
    this.timeoutMs =
      typeof rawTimeout === "number" && Number.isFinite(rawTimeout) && rawTimeout > 0
        ? Math.min(MAX_REMOTE_TIMEOUT_MS, Math.max(1, Math.floor(rawTimeout)))
        : DEFAULT_REMOTE_TIMEOUT_MS;
  }

  private scrubToken(text: string): string {
    return this.guestToken ? text.split(this.guestToken).join("[REDACTED]") : text;
  }

  private async fetchJson<T>(path: string): Promise<T> {
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}${path}`, {
        headers: {
          Authorization: `Bearer ${this.guestToken}`,
          Accept: "application/json",
        },
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      if (err instanceof Error) {
        if (this.guestToken && err.message.includes(this.guestToken)) {
          throw new Error(this.scrubToken(err.message));
        }
        throw err;
      }
      throw new Error(this.scrubToken(String(err)));
    }
    if (!res.ok) {
      let detail = `${res.status} ${res.statusText}`;
      try {
        const body = (await res.json()) as { error?: unknown };
        if (typeof body?.error === "string" && body.error) {
          detail = body.error;
        }
      } catch {
        // ignore body parse failure
      }
      throw new Error(`peekfeed remote error (${res.status}): ${this.scrubToken(detail)}`);
    }
    try {
      return (await res.json()) as T;
    } catch {
      throw new Error(`Invalid JSON response from peekfeed host (${res.status})`);
    }
  }

  async getStatus(): Promise<StreamStatusSnapshot> {
    const res = await this.fetchJson<StreamStatusSnapshot>("/api/stream/status");
    if (!isPlainObject(res)) {
      throw new Error("Invalid JSON response from peekfeed host");
    }
    return res;
  }

  async getRecentEvents(options?: {
    afterSeq?: number;
    limit?: number;
  }): Promise<ProjectedStreamEvent[]> {
    const params = new URLSearchParams();
    if (options?.afterSeq !== undefined && Number.isFinite(options.afterSeq)) {
      params.set("afterSeq", String(Math.max(0, Math.floor(options.afterSeq))));
    }
    if (options?.limit !== undefined && Number.isFinite(options.limit)) {
      params.set("limit", String(Math.max(0, Math.floor(options.limit))));
    }
    const qs = params.toString();
    const res = await this.fetchJson<{ events: ProjectedStreamEvent[] }>(
      `/api/stream/events${qs ? `?${qs}` : ""}`,
    );
    if (!isPlainObject(res) || !Array.isArray(res.events)) {
      throw new Error("Invalid JSON response from peekfeed host");
    }
    return res.events;
  }

  async getDiffSummary(): Promise<DiffFileSummary[]> {
    const res = await this.fetchJson<{ files: DiffFileSummary[] }>("/api/stream/diff");
    if (!isPlainObject(res) || !Array.isArray(res.files)) {
      throw new Error("Invalid JSON response from peekfeed host");
    }
    return res.files;
  }

  async searchEvents(query: string): Promise<ProjectedStreamEvent[]> {
    const params = new URLSearchParams({ q: query });
    const res = await this.fetchJson<{ events: ProjectedStreamEvent[] }>(
      `/api/stream/search?${params.toString()}`,
    );
    if (!isPlainObject(res) || !Array.isArray(res.events)) {
      throw new Error("Invalid JSON response from peekfeed host");
    }
    return res.events;
  }
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export const READONLY_MCP_TOOLS = [
  {
    name: "peek_status",
    description:
      "Read-only: inspect the shared agent stream's current goal, active files, collapsed subagent tree, disclosure level, and latest event sequence cursor.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "peek_recent_events",
    description:
      "Read-only: fetch the latest redacted events from the shared agent session. Pass afterSeq for incremental polling.",
    inputSchema: {
      type: "object",
      properties: {
        afterSeq: {
          type: "integer",
          minimum: 0,
          description:
            "Return only events with seq > afterSeq using forward pagination (e.g. 0 for earliest page). Omit to fetch the latest page.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 200,
          description: "Maximum number of recent events to return (default 50).",
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "peek_diff_summary",
    description:
      "Read-only: list files touched so far in the shared session along with redacted change summaries.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "peek_search",
    description:
      "Read-only: search redacted events in the shared agent session by keyword (e.g. file name, API route, error message).",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          minLength: 1,
          description: "Case-insensitive substring to search across redacted event payloads.",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
] as const;

function isValidJsonRpcId(id: unknown): id is string | number | null | undefined {
  if (id === undefined || id === null || typeof id === "string") {
    return true;
  }
  return typeof id === "number" && Number.isFinite(id);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export async function handleMcpJsonRpcRequest(
  request: JsonRpcRequest,
  client: ReadOnlyStreamClient,
): Promise<JsonRpcResponse | null> {
  // JSON.parse can yield null, arrays, strings, or numbers; none are valid JSON-RPC requests.
  if (!request || typeof request !== "object" || Array.isArray(request)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }
  if (!isValidJsonRpcId((request as { id?: unknown }).id)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request id" },
    };
  }
  const isNotification = request.id === undefined;
  const id = request.id ?? null;

  if (request.jsonrpc !== "2.0" || typeof request.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
    };
  }

  if (request.method === "notifications/initialized" || request.method === "notifications/cancelled") {
    return null;
  }

  if (request.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "peekfeed-readonly-mcp",
          version: "0.0.1",
        },
      },
    };
  }

  if (request.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (request.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: READONLY_MCP_TOOLS,
      },
    };
  }

  if (request.method === "tools/call") {
    const rawParams: unknown = request.params;
    if (rawParams !== undefined && !isPlainObject(rawParams)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "Invalid params" },
      };
    }
    const params = rawParams ?? {};
    const rawArgs: unknown = params.arguments;
    if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "Invalid params" },
      };
    }
    const toolName = typeof params.name === "string" ? params.name : "";
    const args = rawArgs ?? {};

    try {
      let data: unknown;
      switch (toolName) {
        case "peek_status": {
          data = await client.getStatus();
          break;
        }
        case "peek_recent_events": {
          const afterSeq =
            typeof args.afterSeq === "number" && Number.isFinite(args.afterSeq)
              ? Math.max(0, Math.floor(args.afterSeq))
              : undefined;
          const limit =
            typeof args.limit === "number" && Number.isFinite(args.limit)
              ? Math.min(200, Math.max(1, Math.floor(args.limit)))
              : 50;
          const events = await client.getRecentEvents(
            afterSeq !== undefined ? { afterSeq, limit } : { limit },
          );
          const nextCursor =
            events.length > 0 ? events[events.length - 1]!.seq : (afterSeq ?? 0);
          data = { events, nextCursor };
          break;
        }
        case "peek_diff_summary": {
          const files = await client.getDiffSummary();
          data = { files };
          break;
        }
        case "peek_search": {
          const query = typeof args.query === "string" ? args.query : "";
          if (!query.trim()) {
            return {
              jsonrpc: "2.0",
              id,
              result: {
                isError: true,
                content: [{ type: "text", text: "query must be a non-empty string" }],
              },
            };
          }
          const events = await client.searchEvents(query);
          data = { query, count: events.length, events };
          break;
        }
        default: {
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32601,
              message: `Unknown tool: ${toolName}`,
            },
          };
        }
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
          isError: false,
        },
      };
    } catch (err) {
      const message =
        err instanceof AccessDeniedError
          ? `Access denied (${err.code}): ${err.message}`
          : err instanceof Error
            ? err.message
            : String(err);

      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: message }],
        },
      };
    }
  }

  if (isNotification) {
    return null;
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${request.method}` },
  };
}

/**
 * Runs a standard read-only MCP server over newline-delimited JSON-RPC on stdin/stdout,
 * compatible with Claude Code, Codex CLI, Cursor, Gemini CLI, OpenCode, and any MCP host.
 */
export function serveMcpOverStdio(
  client: ReadOnlyStreamClient,
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
): { close: () => void } {
  const rl = createInterface({ input, crlfDelay: Infinity });

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    try {
      let req: JsonRpcRequest;
      try {
        req = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        const errResp: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        };
        output.write(`${JSON.stringify(errResp)}\n`);
        return;
      }

      const resp = await handleMcpJsonRpcRequest(req, client);
      if (resp) {
        output.write(`${JSON.stringify(resp)}\n`);
      }
    } catch {
      // Never let a malformed or unexpected request become an unhandled rejection.
      try {
        const errResp: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32603, message: "Internal error" },
        };
        output.write(`${JSON.stringify(errResp)}\n`);
      } catch {
        // Output stream is gone; nothing more to do.
      }
    }
  });

  return {
    close: () => {
      rl.close();
    },
  };
}
