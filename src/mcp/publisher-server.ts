import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import type {
  RawGoalUpdateEvent,
  RawMessageEvent,
  RawSubagentEvent,
  SubagentStatus,
} from "../core/model.ts";
import { DEFAULT_HOST_FILE } from "../server/host-meta.ts";
import {
  attachBoundedStdioLineReader,
  isValidJsonRpcParamsEnvelope,
  MAX_MCP_STDIO_REQUEST_BYTES,
  MAX_MCP_TOOL_OUTPUT_BYTES,
  MAX_REMOTE_RESPONSE_BYTES,
  readBoundedResponseText,
  ResponseTooLargeError,
  serializeBoundedCompactJson,
  validateMcpMethodParams,
  type JsonRpcRequest,
  type JsonRpcResponse,
} from "./server.ts";

/**
 * Host-side publisher MCP server. Lets any MCP-capable host agent narrate goals, milestones
 * and subagent updates into the active local peekfeed share. It only ever talks to the
 * loopback sidecar, and never returns the host token or host UI URL to the calling agent.
 */

export const NO_ACTIVE_SHARE_MESSAGE = "No active peekfeed share found. Start peekfeed first.";

const MAX_GOAL_CHARS = 500;
const MAX_TEXT_CHARS = 4000;
const MAX_SPEAKER_CHARS = 100;
const MAX_TITLE_CHARS = 200;
const MAX_CHILD_ID_CHARS = 128;
const MAX_HOST_META_BYTES = 64 * 1024;
const MAX_PUBLISHER_RESPONSE_BYTES = MAX_REMOTE_RESPONSE_BYTES;
const MAX_PUBLISHER_STDIO_FRAME_BYTES = MAX_MCP_TOOL_OUTPUT_BYTES * 3 + 64 * 1024;
const REQUEST_TIMEOUT_MS = 5000;
const TOP_LEVEL_OS_SYMLINKS = new Set(["/tmp", "/var", "/etc"]);
const STREAM_LIFECYCLE_STATES = new Set<string>(["active", "expired", "stopped"]);
const DISCLOSURE_LEVELS = new Set<string>(["activity_only", "chat_only", "activity_plus_chat"]);
const ADMISSION_MODES = new Set<string>(["auto", "manual"]);

export interface PublisherMcpOptions {
  /** Explicit loopback sidecar URL (takes precedence over env and host.json). */
  localUrl?: string;
  /** Explicit host token (takes precedence over env and host.json). */
  hostToken?: string;
  /** Directory containing `.peekfeed/host.json` (default: process.cwd()). */
  workspaceDir?: string;
  /** Explicit path to a host metadata file (overrides `<workspaceDir>/.peekfeed/host.json`). */
  hostFilePath?: string;
  /** Environment to read PEEKFEED_HOST_URL / PEEKFEED_HOST_TOKEN from (default: process.env). */
  env?: Record<string, string | undefined>;
}

export interface LocalHostConnection {
  localUrl: string;
  hostToken: string;
}

export class PublisherConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PublisherConfigError";
  }
}

const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]"]);

/** Strictly validates a sidecar URL: http(s), loopback host, no credentials. Returns its origin. */
export function validateLoopbackUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new PublisherConfigError("peekfeed host URL is not a valid URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new PublisherConfigError("peekfeed host URL must use http or https");
  }
  if (parsed.username || parsed.password) {
    throw new PublisherConfigError("peekfeed host URL must not contain credentials");
  }
  if (!LOOPBACK_HOSTNAMES.has(parsed.hostname)) {
    throw new PublisherConfigError(
      "peekfeed host URL must be loopback (127.0.0.1, localhost or [::1])",
    );
  }
  return parsed.origin;
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function hasDisallowedSymlinkAlongPath(filePath: string): boolean {
  const parentDir = dirname(filePath);
  const parentStat = lstatSync(parentDir);
  if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
    return true;
  }
  let current = dirname(parentDir);
  while (true) {
    const parent = dirname(current);
    if (parent === current) {
      break;
    }
    const stat = lstatSync(current);
    if (stat.isSymbolicLink() && !TOP_LEVEL_OS_SYMLINKS.has(current)) {
      return true;
    }
    current = parent;
  }
  return false;
}

/**
 * Resolves the local host connection from options, then env, then host.json.
 * Returns `undefined` when no share metadata exists; throws `PublisherConfigError`
 * when metadata exists with unsafe permissions/ownership or a non-loopback URL.
 */
export function resolveLocalHostConnection(
  options: PublisherMcpOptions = {},
): LocalHostConnection | undefined {
  const env = options.env ?? process.env;

  const optUrl = nonEmptyString(options.localUrl);
  const optToken = nonEmptyString(options.hostToken);
  if (optUrl && optToken) {
    return { localUrl: validateLoopbackUrl(optUrl), hostToken: optToken };
  }

  const envUrl = nonEmptyString(env.PEEKFEED_HOST_URL);
  const envToken = nonEmptyString(env.PEEKFEED_HOST_TOKEN);
  if (envUrl && envToken) {
    return { localUrl: validateLoopbackUrl(envUrl), hostToken: envToken };
  }

  const defaultWorkspaceDir = resolve(options.workspaceDir ?? process.cwd());
  const filePath = options.hostFilePath
    ? resolve(options.hostFilePath)
    : resolve(defaultWorkspaceDir, DEFAULT_HOST_FILE);
  const parentDir = dirname(filePath);
  let parsed: unknown;
  let fd: number | undefined;
  try {
    if (hasDisallowedSymlinkAlongPath(filePath)) {
      return undefined;
    }
    const dirStatBeforeOpen = lstatSync(parentDir);
    if (dirStatBeforeOpen.isSymbolicLink() || !dirStatBeforeOpen.isDirectory()) {
      return undefined;
    }
    fd = openSync(filePath, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      return undefined;
    }
    const dirStat = lstatSync(parentDir);
    if (
      dirStat.isSymbolicLink() ||
      !dirStat.isDirectory() ||
      dirStat.ino !== dirStatBeforeOpen.ino ||
      dirStat.dev !== dirStatBeforeOpen.dev
    ) {
      return undefined;
    }
    const pathStat = lstatSync(filePath);
    if (pathStat.isSymbolicLink() || pathStat.ino !== stat.ino || pathStat.dev !== stat.dev) {
      return undefined;
    }
    if (typeof process.getuid === "function") {
      const currentUid = process.getuid();
      if (stat.uid !== currentUid) {
        throw new PublisherConfigError(
          "Refusing to read peekfeed host metadata not owned by current user",
        );
      }
      if ((stat.mode & 0o077) !== 0) {
        const permDesc =
          (stat.mode & 0o022) !== 0
            ? "group- or world-writable"
            : "group- or world-accessible";
        throw new PublisherConfigError(
          `Refusing to read peekfeed host metadata with ${permDesc} permissions (owner-only 0600 required)`,
        );
      }
      const isStickyRootDir = dirStat.uid === 0 && (dirStat.mode & 0o1000) !== 0;
      if (!isStickyRootDir) {
        if (dirStat.uid !== currentUid) {
          throw new PublisherConfigError(
            "Refusing to read peekfeed host metadata from a directory not owned by current user",
          );
        }
        if ((dirStat.mode & 0o022) !== 0) {
          throw new PublisherConfigError(
            "Refusing to read peekfeed host metadata from a group- or world-writable directory",
          );
        }
      }
    }
    if (stat.size > MAX_HOST_META_BYTES) {
      return undefined;
    }
    const buf = Buffer.allocUnsafe(MAX_HOST_META_BYTES + 1);
    let totalRead = 0;
    while (totalRead < buf.length) {
      const bytesRead = readSync(fd, buf, totalRead, buf.length - totalRead, null);
      if (bytesRead === 0) {
        break;
      }
      totalRead += bytesRead;
    }
    if (totalRead > MAX_HOST_META_BYTES) {
      return undefined;
    }
    parsed = JSON.parse(buf.subarray(0, totalRead).toString("utf8"));
  } catch (err) {
    if (err instanceof PublisherConfigError) {
      throw err;
    }
    return undefined;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return undefined;
  }
  const meta = parsed as Record<string, unknown>;
  const fileUrl = nonEmptyString(meta.localUrl);
  const fileToken = nonEmptyString(meta.hostToken);
  if (!fileUrl || !fileToken) {
    return undefined;
  }
  return { localUrl: validateLoopbackUrl(fileUrl), hostToken: fileToken };
}

export const PUBLISHER_MCP_TOOLS = [
  {
    name: "peek_publish_status",
    description:
      "Check whether a local peekfeed share is active and read its sanitized status (share URL, state, current goal, viewer count).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "peek_set_goal",
    description:
      "Set the current goal shown to viewers of the active peekfeed share (one short sentence).",
    inputSchema: {
      type: "object",
      properties: {
        goal: { type: "string", minLength: 1, maxLength: MAX_GOAL_CHARS, description: "Current goal." },
      },
      required: ["goal"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
  },
  {
    name: "peek_post_update",
    description:
      "Post a milestone message to the active peekfeed share. Pass subagentTitle to report a subagent's progress instead of a chat message.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", minLength: 1, maxLength: MAX_TEXT_CHARS, description: "Update text." },
        role: { type: "string", enum: ["assistant", "human"] },
        speakerName: { type: "string", maxLength: MAX_SPEAKER_CHARS },
        subagentTitle: { type: "string", maxLength: MAX_TITLE_CHARS },
        subagentStatus: { type: "string", enum: ["running", "done", "failed"] },
        childId: { type: "string", maxLength: MAX_CHILD_ID_CHARS },
      },
      required: ["text"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
  },
] as const;

class ToolInputError extends Error {}

function readBoundedString(
  args: Record<string, unknown>,
  key: string,
  max: number,
  required: boolean,
): string | undefined {
  const value = args[key];
  if (value === undefined || value === null) {
    if (required) throw new ToolInputError(`${key} is required`);
    return undefined;
  }
  if (typeof value !== "string") {
    throw new ToolInputError(`${key} must be a string`);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    if (required) throw new ToolInputError(`${key} must be a non-empty string`);
    return undefined;
  }
  if (trimmed.length > max) {
    throw new ToolInputError(`${key} must be at most ${max} characters`);
  }
  return trimmed;
}

function newEventId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${randomBytes(4).toString("hex")}`;
}

function slugify(input: string): string {
  const slug = input.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 64);
  return slug || "subagent";
}

function textResult(data: unknown, isError = false) {
  const serializedText = serializeBoundedCompactJson(data, MAX_MCP_TOOL_OUTPUT_BYTES);
  return {
    content: [{ type: "text", text: serializedText }],
    structuredContent: data,
    isError,
  };
}

function errorResult(message: string) {
  return { isError: true, content: [{ type: "text", text: message }] };
}

function isValidJsonRpcId(id: unknown): id is string | number | null | undefined {
  if (id === undefined || id === null || typeof id === "string") {
    return true;
  }
  return typeof id === "number" && Number.isFinite(id);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export class PeekfeedPublisherMcpServer {
  private readonly options: PublisherMcpOptions;

  constructor(options: PublisherMcpOptions = {}) {
    this.options = options;
  }

  async handle(request: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    // JSON.parse can yield null, arrays, strings, or numbers; none are valid JSON-RPC requests.
    if (!request || typeof request !== "object" || Array.isArray(request)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
    }
    if (!isValidJsonRpcId((request as { id?: unknown }).id)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request id" } };
    }
    const isNotification = !("id" in request) || request.id === undefined;
    const id = request.id ?? null;

    if (request.jsonrpc !== "2.0" || typeof request.method !== "string") {
      return { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
    }
    const reply = (response: JsonRpcResponse): JsonRpcResponse | null =>
      isNotification ? null : response;

    if (request.method === "notifications/initialized" || request.method === "notifications/cancelled") {
      return reply({
        jsonrpc: "2.0",
        id,
        error: {
          code: -32600,
          message: `Notification method must not include an id: ${request.method}`,
        },
      });
    }

    const rawParams: unknown = (request as { params?: unknown }).params;
    if (!isValidJsonRpcParamsEnvelope(rawParams)) {
      return reply({ jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params" } });
    }
    const validated = validateMcpMethodParams(request.method, rawParams);
    if (!validated.ok) {
      return reply({ jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params" } });
    }

    if (request.method === "initialize") {
      return reply({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "peekfeed-publisher-mcp", version: "0.0.1" },
        },
      });
    }
    if (request.method === "ping") {
      return reply({ jsonrpc: "2.0", id, result: {} });
    }
    if (request.method === "tools/list") {
      return reply({ jsonrpc: "2.0", id, result: { tools: PUBLISHER_MCP_TOOLS } });
    }
    if (request.method === "tools/call") {
      const params = validated.params;
      const rawArgs: unknown = params.arguments;
      const toolName = params.name as string;
      const args = isPlainObject(rawArgs) ? rawArgs : {};
      if (!PUBLISHER_MCP_TOOLS.some((tool) => tool.name === toolName)) {
        return reply({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } });
      }
      return reply({ jsonrpc: "2.0", id, result: await this.callTool(toolName, args) });
    }
    return reply({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${request.method}` } });
  }

  private async callTool(name: string, args: Record<string, unknown>) {
    let connection: LocalHostConnection | undefined;
    try {
      connection = resolveLocalHostConnection(this.options);
    } catch (err) {
      return errorResult(err instanceof Error ? err.message : "Invalid peekfeed host configuration");
    }
    const scrub = (text: string): string =>
      connection ? text.split(connection.hostToken).join("[REDACTED]") : text;

    try {
      switch (name) {
        case "peek_publish_status":
          return await this.publishStatus(connection, scrub);
        case "peek_set_goal":
          return await this.setGoal(connection, args, scrub);
        default:
          return await this.postUpdate(connection, args, scrub);
      }
    } catch (err) {
      if (err instanceof ToolInputError) {
        return errorResult(err.message);
      }
      if (err instanceof ResponseTooLargeError) {
        return errorResult(`MCP tool output exceeded ${err.maxBytes} byte limit`);
      }
      return errorResult(scrub(err instanceof Error ? err.message : "peekfeed publisher request failed"));
    }
  }

  private async request(
    connection: LocalHostConnection,
    method: "GET" | "POST",
    path: string,
    body?: unknown,
  ): Promise<unknown> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${connection.hostToken}`,
      Accept: "application/json",
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    let res: Response;
    try {
      res = await fetch(`${connection.localUrl}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      throw new ConnectionError();
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`peekfeed host rejected the request (HTTP ${res.status})`);
    }
    let text: string;
    try {
      text = await readBoundedResponseText(res, MAX_PUBLISHER_RESPONSE_BYTES);
    } catch (err) {
      if (err instanceof ResponseTooLargeError) {
        throw new Error(`Response from peekfeed host exceeded size limit (${res.status})`);
      }
      throw new Error(`Invalid JSON response from peekfeed host (${res.status})`);
    }
    try {
      return JSON.parse(text);
    } catch {
      throw new Error(`Invalid JSON response from peekfeed host (${res.status})`);
    }
  }

  private async publishStatus(
    connection: LocalHostConnection | undefined,
    scrub: (text: string) => string,
  ) {
    const inactive = () => textResult({ active: false, message: NO_ACTIVE_SHARE_MESSAGE });
    if (!connection) {
      return inactive();
    }
    let state: unknown;
    try {
      // Request status-only host state (omitting the 100-event preview payload) so
      // populated sessions stay well within the 2 MiB response cap while remaining
      // compatible with older hosts serving /api/host/state.
      state = await this.request(connection, "GET", "/api/host/state?includePreview=0");
    } catch (err) {
      if (err instanceof ConnectionError) return inactive();
      throw err;
    }
    if (!isPlainObject(state)) {
      throw new Error("Invalid status response from peekfeed host");
    }
    const rawStatus = state.status;
    if (rawStatus === undefined) {
      return inactive();
    }
    if (!isPlainObject(rawStatus)) {
      throw new Error("Invalid status response from peekfeed host");
    }
    if (rawStatus.state === undefined) {
      return inactive();
    }
    if (typeof rawStatus.state !== "string" || !STREAM_LIFECYCLE_STATES.has(rawStatus.state)) {
      throw new Error("Invalid status response from peekfeed host");
    }
    if (state.shareUrl !== undefined && typeof state.shareUrl !== "string") {
      throw new Error("Invalid status response from peekfeed host");
    }
    if (rawStatus.title !== undefined && typeof rawStatus.title !== "string") {
      throw new Error("Invalid status response from peekfeed host");
    }
    if (rawStatus.disclosure !== undefined && !isPlainObject(rawStatus.disclosure)) {
      throw new Error("Invalid status response from peekfeed host");
    }
    const rawDisclosureLevel = isPlainObject(rawStatus.disclosure)
      ? rawStatus.disclosure.level
      : undefined;
    if (
      rawDisclosureLevel !== undefined &&
      (typeof rawDisclosureLevel !== "string" || !DISCLOSURE_LEVELS.has(rawDisclosureLevel))
    ) {
      throw new Error("Invalid status response from peekfeed host");
    }
    if (
      rawStatus.admissionMode !== undefined &&
      (typeof rawStatus.admissionMode !== "string" || !ADMISSION_MODES.has(rawStatus.admissionMode))
    ) {
      throw new Error("Invalid status response from peekfeed host");
    }
    const rawCurrentGoal = rawStatus.currentGoal;
    if (
      rawCurrentGoal !== undefined &&
      rawCurrentGoal !== null &&
      typeof rawCurrentGoal !== "string"
    ) {
      throw new Error("Invalid status response from peekfeed host");
    }
    if (
      rawStatus.viewerCount !== undefined &&
      (typeof rawStatus.viewerCount !== "number" ||
        !Number.isSafeInteger(rawStatus.viewerCount) ||
        rawStatus.viewerCount < 0)
    ) {
      throw new Error("Invalid status response from peekfeed host");
    }
    if (
      rawStatus.remainingMs !== undefined &&
      (typeof rawStatus.remainingMs !== "number" ||
        !Number.isFinite(rawStatus.remainingMs) ||
        rawStatus.remainingMs < 0)
    ) {
      throw new Error("Invalid status response from peekfeed host");
    }

    return textResult({
      active: rawStatus.state === "active",
      shareUrl: typeof state.shareUrl === "string" ? scrub(state.shareUrl) : undefined,
      title: typeof rawStatus.title === "string" ? scrub(rawStatus.title) : undefined,
      state: rawStatus.state,
      disclosureLevel: rawDisclosureLevel,
      admissionMode: rawStatus.admissionMode,
      currentGoal: typeof rawCurrentGoal === "string" ? scrub(rawCurrentGoal) : rawCurrentGoal,
      viewerCount: rawStatus.viewerCount,
      remainingMs: rawStatus.remainingMs,
    });
  }

  private async ingest(
    connection: LocalHostConnection | undefined,
    event: unknown,
    scrub: (text: string) => string,
  ) {
    if (!connection) {
      return errorResult(NO_ACTIVE_SHARE_MESSAGE);
    }
    let result: unknown;
    try {
      result = await this.request(connection, "POST", "/api/host/ingest", event);
    } catch (err) {
      if (err instanceof ConnectionError) return errorResult(NO_ACTIVE_SHARE_MESSAGE);
      throw err;
    }
    const rawStatus = isPlainObject(result) ? result.status : undefined;
    const status = typeof rawStatus === "string" ? scrub(rawStatus) : "unknown";
    return textResult({ ok: status === "emitted", status });
  }

  private async setGoal(
    connection: LocalHostConnection | undefined,
    args: Record<string, unknown>,
    scrub: (text: string) => string,
  ) {
    const goal = readBoundedString(args, "goal", MAX_GOAL_CHARS, true)!;
    const event: RawGoalUpdateEvent = { id: newEventId("pub-goal"), ts: Date.now(), kind: "goal_update", goal };
    return this.ingest(connection, event, scrub);
  }

  private async postUpdate(
    connection: LocalHostConnection | undefined,
    args: Record<string, unknown>,
    scrub: (text: string) => string,
  ) {
    const text = readBoundedString(args, "text", MAX_TEXT_CHARS, true)!;
    const role = args.role;
    if (role !== undefined && role !== "assistant" && role !== "human") {
      throw new ToolInputError('role must be "assistant" or "human"');
    }
    const speakerName = readBoundedString(args, "speakerName", MAX_SPEAKER_CHARS, false);
    const subagentTitle = readBoundedString(args, "subagentTitle", MAX_TITLE_CHARS, false);
    const subagentStatus = args.subagentStatus;
    if (
      subagentStatus !== undefined &&
      subagentStatus !== "running" &&
      subagentStatus !== "done" &&
      subagentStatus !== "failed"
    ) {
      throw new ToolInputError('subagentStatus must be "running", "done" or "failed"');
    }
    const childId = readBoundedString(args, "childId", MAX_CHILD_ID_CHARS, false);

    if (subagentTitle) {
      const eventId = newEventId("pub-sub");
      const event: RawSubagentEvent = {
        id: eventId,
        ts: Date.now(),
        kind: "subagent_event",
        parentEventId: eventId,
        childId: childId ?? `pub-child-${slugify(subagentTitle)}`,
        title: subagentTitle,
        status: (subagentStatus ?? "running") as SubagentStatus,
        summary: text,
      };
      return this.ingest(connection, event, scrub);
    }

    const event: RawMessageEvent = {
      id: newEventId("pub-msg"),
      ts: Date.now(),
      kind: "message",
      // Chat protocol roles use "user" for the human side.
      role: role === "human" ? "user" : "assistant",
      text,
      speaker: speakerName
        ? { name: speakerName, kind: role === "human" ? "human" : "agent" }
        : undefined,
    };
    return this.ingest(connection, event, scrub);
  }
}

class ConnectionError extends Error {
  constructor() {
    super("peekfeed sidecar unreachable");
  }
}

/** Runs the publisher MCP server over newline-delimited JSON-RPC on stdin/stdout. */
export function servePublisherMcpOverStdio(
  options: PublisherMcpOptions = {},
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
): { close: () => void } {
  const server = new PeekfeedPublisherMcpServer(options);

  return attachBoundedStdioLineReader(input, {
    maxLineBytes: MAX_MCP_STDIO_REQUEST_BYTES,
    onOversizedLine: (limit) => {
      try {
        output.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: `Request frame exceeded ${limit} byte limit` },
          })}\n`,
        );
      } catch {
        // Output stream is gone; nothing more to do.
      }
    },
    onLine: (line) => {
      void (async () => {
        const trimmed = line.trim();
        if (!trimmed) {
          return;
        }
        let req: JsonRpcRequest | undefined;
        try {
          try {
            req = JSON.parse(trimmed) as JsonRpcRequest;
          } catch {
            output.write(
              `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`,
            );
            return;
          }
          const resp = await server.handle(req);
          if (resp) {
            output.write(`${serializeBoundedCompactJson(resp, MAX_PUBLISHER_STDIO_FRAME_BYTES)}\n`);
          }
        } catch {
          const isValidNotification =
            req !== undefined &&
            isPlainObject(req) &&
            req.jsonrpc === "2.0" &&
            typeof req.method === "string" &&
            (!("id" in req) || req.id === undefined);
          if (isValidNotification) {
            return;
          }
          // Never let a malformed or unexpected request become an unhandled rejection.
          try {
            output.write(
              `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32603, message: "Internal error" } })}\n`,
            );
          } catch {
            // Output stream is gone; nothing more to do.
          }
        }
      })();
    },
  });
}
