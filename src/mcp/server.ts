import { createInterface } from "node:readline";
import type { ProjectedStreamEvent } from "../core/model.ts";
import {
  AccessDeniedError,
  SharedStreamSession,
  type DiffFileSummary,
  type StreamStatusSnapshot,
} from "../core/stream.ts";
import { appendUrlPath, normalizeBaseUrl } from "../core/url.ts";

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

const STREAM_EVENTS_OWNED_QUERY_KEYS = ["afterSeq", "limit", "waitMs"] as const;
const STREAM_SEARCH_OWNED_QUERY_KEYS = ["q"] as const;

export class RemoteHttpStreamClient implements ReadOnlyStreamClient {
  private readonly baseUrl: string;
  private readonly guestToken: string;

  constructor(baseUrl: string, guestToken: string) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.guestToken = guestToken;
  }

  private async fetchJson<T>(
    path: string,
    options?: { stripQueryKeys?: readonly string[] },
  ): Promise<T> {
    const res = await fetch(appendUrlPath(this.baseUrl, path, options), {
      headers: {
        Authorization: `Bearer ${this.guestToken}`,
        Accept: "application/json",
      },
      redirect: "error",
    });
    if (!res.ok) {
      let detail = `${res.status} ${res.statusText}`;
      try {
        const body = (await res.json()) as { error?: string };
        if (body.error) {
          detail = body.error;
        }
      } catch {
        // ignore body parse failure
      }
      throw new Error(`peekfeed remote error (${res.status}): ${detail}`);
    }
    return (await res.json()) as T;
  }

  getStatus(): Promise<StreamStatusSnapshot> {
    return this.fetchJson<StreamStatusSnapshot>("/api/stream/status");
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
      { stripQueryKeys: STREAM_EVENTS_OWNED_QUERY_KEYS },
    );
    return res.events;
  }

  async getDiffSummary(): Promise<DiffFileSummary[]> {
    const res = await this.fetchJson<{ files: DiffFileSummary[] }>("/api/stream/diff");
    return res.files;
  }

  async searchEvents(query: string): Promise<ProjectedStreamEvent[]> {
    const params = new URLSearchParams({ q: query });
    const res = await this.fetchJson<{ events: ProjectedStreamEvent[] }>(
      `/api/stream/search?${params.toString()}`,
      { stripQueryKeys: STREAM_SEARCH_OWNED_QUERY_KEYS },
    );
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
    const params = request.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const args =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};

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
