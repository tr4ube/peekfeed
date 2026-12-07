import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { T3IngestState } from "../adapters/t3-thread.ts";
import {
  allowedGuestViewsForDisclosure,
  type AdmissionMode,
  type DisclosureConfig,
  type DisclosureLevel,
  type ProjectedStreamEvent,
  type RawAgentEvent,
} from "../core/model.ts";
import { AccessDeniedError, isValidTimestampMs, SharedStreamSession } from "../core/stream.ts";
import {
  handleMcpJsonRpcRequest,
  LocalGuestStreamClient,
  type JsonRpcRequest,
} from "../mcp/server.ts";
import { TunnelTerminationError } from "../transport/types.ts";
import { HostMetadataCleanupError } from "./host-meta.ts";
import {
  canShellQuoteCmd,
  canShellQuotePowerShell,
  deriveDefaultContextUrl,
  formatDiscordShareMessage,
  isCrossShellSafeArg,
  isSafeDiscordHostname,
  renderOpenGraphMetaTags,
  shellQuoteCmd,
  shellQuotePosix,
  shellQuotePowerShell,
} from "../web/discord.ts";
import { renderGuestUiHtml, renderHostUiHtml } from "../web/ui.ts";

export function parseFlexibleDurationMs(input: string): number {
  const trimmed = input.trim().toLowerCase();
  const match = trimmed.match(/^(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|m|min|mins|h|hr|hrs)?$/);
  if (!match) {
    throw new Error(`Invalid duration: "${input}". Examples: 15m, 90m, 2h, 4h`);
  }
  const value = Number(match[1]);
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error("Duration must be greater than zero");
  }
  const unit = match[2] ?? "m";
  let ms: number;
  if (unit === "ms") ms = Math.round(value);
  else if (unit.startsWith("s")) ms = Math.round(value * 1000);
  else if (unit.startsWith("h")) ms = Math.round(value * 60 * 60 * 1000);
  else ms = Math.round(value * 60 * 1000);
  if (!Number.isFinite(ms) || ms <= 0) {
    throw new Error("Duration must be greater than zero");
  }
  return ms;
}

export interface SidecarServerOptions {
  session: SharedStreamSession;
  host?: string;
  port?: number;
  hostToken?: string;
  publicBaseUrl?: string;
  /**
   * When true (default), blocks `/host` and `/api/host/*` if the request came through
   * an external tunnel/proxy (e.g. `cf-connecting-ip`, `x-forwarded-for`, or non-loopback Host).
   */
  restrictHostAdminToLocal?: boolean;
  t3ThreadId?: string;
  /**
   * Physical listener role.
   * - `"combined"` (default): legacy single listener serving guest + host routes.
   * - `"guest_only"` (L2, the ONLY port that may be tunneled): serves exclusively the exact guest
   *   allowlist. `/host`, `/api/host/*`, and `/api/launcher/*` return `404` before any auth check.
   */
  listenerMode?: SidecarListenerMode;
  /**
   * Optional paired L2 (`guest_only`) listener whose SSE & long-poll guest connections
   * are synchronously terminated whenever this L1 host server handles stop, deny, or revoke.
   */
  guestSidecar?: PeekfeedSidecarServer;
}

export type SidecarListenerMode = "combined" | "guest_only";

/** Alias kept for Host UX v3 naming. */
export type PeekfeedSidecarOptions = SidecarServerOptions;

/** Paths that are physically absent from a guest-only (L2) listener, regardless of credentials. */
export function isHostOnlyPath(pathname: string): boolean {
  return (
    pathname === "/host" ||
    pathname.startsWith("/host/") ||
    pathname === "/api/host" ||
    pathname.startsWith("/api/host/") ||
    pathname === "/api/launcher" ||
    pathname.startsWith("/api/launcher/")
  );
}

const GUEST_STREAM_GET_PATHS = new Set([
  "/api/stream/status",
  "/api/stream/events",
  "/api/stream/sse",
  "/api/stream/diff",
  "/api/stream/search",
]);

/** Exact L2 guest allowlist (method + path). `OPTIONS` is handled separately (204). */
export function isGuestAllowlistedRoute(method: string, pathname: string): boolean {
  if (method === "GET") {
    return (
      pathname === "/" ||
      pathname === "/guest" ||
      pathname === "/api/info" ||
      pathname === "/context.md" ||
      pathname === "/llms.txt" ||
      GUEST_STREAM_GET_PATHS.has(pathname) ||
      /^\/api\/knock\/[^/]+\/status$/.test(pathname) ||
      /^\/api\/stream\/attachments\/[^/]+$/.test(pathname)
    );
  }
  if (method === "POST") {
    return pathname === "/api/knock" || pathname === "/mcp";
  }
  return false;
}

interface SseClient {
  guestId: string;
  writeDisclosure: (frame: string) => void;
  close: (finalFrame?: string) => void;
}

const SSE_HEARTBEAT_MS = 15_000;
const SSE_MAX_BUFFERED_BYTES = 256 * 1024;
const SSE_MAX_PENDING_FRAMES = 1024;

function formatDisclosureEvent(level: DisclosureLevel, disclosureRevision: number): string {
  const payload = {
    level,
    disclosureRevision,
    allowedGuestViews: allowedGuestViewsForDisclosure(level),
  };
  return `event: disclosure\ndata: ${JSON.stringify(payload)}\n\n`;
}

function formatStreamEvent(ev: ProjectedStreamEvent): string {
  return `id: ${ev.seq}\nevent: stream_event\ndata: ${JSON.stringify(ev)}\n\n`;
}

function* replaySseBacklog(
  backlog: ProjectedStreamEvent[],
  level: DisclosureLevel,
  disclosureRevision: number,
): Generator<string> {
  yield ": connected\nretry: 3000\n\n";
  yield formatDisclosureEvent(level, disclosureRevision);
  for (const ev of backlog) yield formatStreamEvent(ev);
}

const PASSIVE_IMAGE_CSP = "default-src 'none'; img-src 'self'; sandbox";
const DOWNLOAD_ONLY_CSP = "default-src 'none'; sandbox";

function detectPassiveImageMime(bytes: Buffer): "image/png" | "image/jpeg" | "image/gif" | "image/webp" | null {
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  ) {
    return "image/png";
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "image/jpeg";
  }
  if (
    bytes.length >= 6 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38 &&
    (bytes[4] === 0x37 || bytes[4] === 0x39) &&
    bytes[5] === 0x61
  ) {
    return "image/gif";
  }
  if (
    bytes.length >= 12 &&
    bytes.subarray(0, 4).toString("ascii") === "RIFF" &&
    bytes.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

function sanitizeDownloadFilename(rawName: string): string {
  const base = rawName.split(/[\\/]/).pop() ?? "attachment";
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "");
  return cleaned || "attachment";
}

function buildSafeAttachmentHeaders(
  bytes: Buffer,
  name: string,
  extraHeaders: Record<string, string> = {},
): Record<string, string> {
  const passiveMime = detectPassiveImageMime(bytes);
  if (passiveMime) {
    return {
      "Content-Type": passiveMime,
      "Content-Disposition": "inline",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": PASSIVE_IMAGE_CSP,
      "Cache-Control": "no-store",
      ...extraHeaders,
    };
  }
  return {
    "Content-Type": "application/octet-stream",
    "Content-Disposition": `attachment; filename="${sanitizeDownloadFilename(name)}"`,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": DOWNLOAD_ONLY_CSP,
    "Cache-Control": "no-store",
    ...extraHeaders,
  };
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Peekfeed-Host-Token",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  });
  res.end(payload);
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(html);
}

function sendText(
  res: ServerResponse,
  status: number,
  text: string,
  contentType = "text/markdown; charset=utf-8",
): void {
  res.writeHead(status, {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
  });
  res.end(text);
}

function sendJsonNoCors(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

function parseDisclosurePatch(body: Record<string, unknown>): Partial<DisclosureConfig> {
  const patch: Partial<DisclosureConfig> = {};
  if (
    body.level === "activity_only" ||
    body.level === "chat_only" ||
    body.level === "activity_plus_chat"
  ) {
    patch.level = body.level;
  }
  if (typeof body.includeRawStdout === "boolean") {
    patch.includeRawStdout = body.includeRawStdout;
  }
  if (typeof body.includeRawFileContent === "boolean") {
    patch.includeRawFileContent = body.includeRawFileContent;
  }
  if (typeof body.includeSubagentLogs === "boolean") {
    patch.includeSubagentLogs = body.includeSubagentLogs;
  }
  if (
    body.attachmentPolicy === "summary_only" ||
    body.attachmentPolicy === "per_item_approve" ||
    body.attachmentPolicy === "auto_share"
  ) {
    patch.attachmentPolicy = body.attachmentPolicy;
  }
  if (typeof body.redactPii === "boolean") {
    patch.redactPii = body.redactPii;
  }
  return patch;
}

/** Returns ttlMs, or undefined when the body carries neither a valid `ttlMs` nor `duration`. */
function parseTtlBodyMs(body: Record<string, unknown>): number | undefined {
  if (typeof body.ttlMs === "number" && Number.isFinite(body.ttlMs) && body.ttlMs > 0) {
    return body.ttlMs;
  }
  if (typeof body.duration === "string" && body.duration.trim()) {
    return parseFlexibleDurationMs(body.duration);
  }
  return undefined;
}

function parseExtendMinutes(body: Record<string, unknown>): number {
  return typeof body.minutes === "number" &&
    Number.isFinite(body.minutes) &&
    body.minutes > 0 &&
    Number.isFinite(body.minutes * 60 * 1000)
    ? body.minutes
    : 60;
}

const MAX_STREAM_EVENTS_LIMIT = 500;
const VALID_CHAT_ROLES = new Set(["user", "assistant", "system", "developer"]);
const VALID_SPEAKER_KINDS = new Set(["human", "agent", "bot", "subagent"]);
const VALID_FILE_CHANGE_TYPES = new Set(["create", "modify", "delete", "rename"]);
const VALID_SUBAGENT_STATUSES = new Set(["running", "done", "failed"]);
const VALID_ATTACHMENT_KINDS = new Set(["image", "file"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isOptionalString(value: unknown): value is string | undefined {
  return value === undefined || typeof value === "string";
}

function isOptionalBoolean(value: unknown): value is boolean | undefined {
  return value === undefined || typeof value === "boolean";
}

function isOptionalStringArray(value: unknown): value is string[] | undefined {
  return (
    value === undefined ||
    (Array.isArray(value) && value.every((item) => typeof item === "string"))
  );
}

function isValidEventContext(value: unknown): boolean {
  if (value === undefined) return true;
  if (!isPlainObject(value)) return false;
  return (
    isOptionalString(value.repoPath) &&
    isOptionalString(value.branch) &&
    isOptionalString(value.topicTag) &&
    isOptionalString(value.channelId) &&
    isOptionalString(value.threadId) &&
    isOptionalString(value.sourcePath) &&
    isOptionalStringArray(value.extraPaths) &&
    isOptionalStringArray(value.workspacePathTargets) &&
    (value.fileTargetBase === null || isOptionalString(value.fileTargetBase)) &&
    isOptionalStringArray(value.extraCommands) &&
    (value.observedPathsOverflowed === undefined || value.observedPathsOverflowed === true)
  );
}

function isValidSpeaker(value: unknown): boolean {
  if (value === undefined) return true;
  if (!isPlainObject(value)) return false;
  return (
    isNonEmptyString(value.name) &&
    typeof value.kind === "string" &&
    VALID_SPEAKER_KINDS.has(value.kind) &&
    isOptionalString(value.id)
  );
}

function isValidAttachment(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  return (
    isNonEmptyString(value.id) &&
    isNonEmptyString(value.name) &&
    isNonEmptyString(value.mimeType) &&
    typeof value.kind === "string" &&
    VALID_ATTACHMENT_KINDS.has(value.kind) &&
    isOptionalString(value.summary) &&
    isOptionalString(value.altText) &&
    isOptionalString(value.dataBase64) &&
    isOptionalString(value.sourcePath)
  );
}

function isValidAttachments(value: unknown): boolean {
  if (value === undefined) return true;
  return Array.isArray(value) && value.every(isValidAttachment);
}

export function isValidRawEvent(candidate: unknown): candidate is RawAgentEvent {
  if (!isPlainObject(candidate)) {
    return false;
  }
  if (
    !isNonEmptyString(candidate.id) ||
    !isValidTimestampMs(candidate.ts) ||
    candidate.tsOmitted !== undefined ||
    typeof candidate.kind !== "string" ||
    !isValidEventContext(candidate.context)
  ) {
    return false;
  }

  switch (candidate.kind) {
    case "goal_update":
      return isNonEmptyString(candidate.goal);
    case "message":
      return (
        typeof candidate.role === "string" &&
        VALID_CHAT_ROLES.has(candidate.role) &&
        typeof candidate.text === "string" &&
        isValidSpeaker(candidate.speaker) &&
        isValidAttachments(candidate.attachments) &&
        isOptionalBoolean(candidate.isMemory)
      );
    case "tool_call":
      return (
        isNonEmptyString(candidate.toolName) &&
        typeof candidate.summary === "string" &&
        isOptionalString(candidate.filePath) &&
        isOptionalString(candidate.command) &&
        isOptionalString(candidate.diffSummary) &&
        isOptionalString(candidate.diffPatch) &&
        isOptionalString(candidate.rawStdout) &&
        isOptionalString(candidate.rawFileContent)
      );
    case "file_change":
      return (
        isNonEmptyString(candidate.filePath) &&
        typeof candidate.changeType === "string" &&
        VALID_FILE_CHANGE_TYPES.has(candidate.changeType) &&
        isOptionalString(candidate.diffSummary) &&
        isOptionalString(candidate.diffPatch) &&
        isOptionalString(candidate.rawFileContent)
      );
    case "subagent_event":
      return (
        isNonEmptyString(candidate.parentEventId) &&
        isOptionalString(candidate.parentChildId) &&
        isNonEmptyString(candidate.childId) &&
        isNonEmptyString(candidate.title) &&
        typeof candidate.status === "string" &&
        VALID_SUBAGENT_STATUSES.has(candidate.status) &&
        isOptionalStringArray(candidate.touchedFiles) &&
        isOptionalString(candidate.summary) &&
        isOptionalString(candidate.rawTranscript) &&
        isOptionalString(candidate.rawToolLog)
      );
    default:
      return false;
  }
}

export function isValidRawEventBatch(candidate: unknown): candidate is RawAgentEvent[] {
  if (!Array.isArray(candidate)) {
    return false;
  }
  for (let i = 0; i < candidate.length; i += 1) {
    if (!isValidRawEvent(candidate[i])) {
      return false;
    }
  }
  return true;
}

function hasProxyHeaders(req: IncomingMessage): boolean {
  for (const key of Object.keys(req.headers)) {
    if (req.headers[key] === undefined) {
      continue;
    }
    const lower = key.toLowerCase();
    if (
      lower === "forwarded" ||
      lower === "via" ||
      lower === "x-real-ip" ||
      lower.startsWith("x-forwarded-") ||
      lower.startsWith("cf-")
    ) {
      return true;
    }
  }
  return false;
}

class RequestBodyTooLargeError extends Error {
  constructor() {
    super("Request body too large");
  }
}

async function readJsonBody(req: IncomingMessage, maxBytes = 512 * 1024): Promise<Record<string, unknown>> {
  // Keep the request stream open long enough to send a 413 when a chunk exceeds the limit.
  const text = await new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.once("error", reject);
    req.once("aborted", () => reject(new Error("Request body aborted")));
    req.once("end", () => resolve(Buffer.concat(chunks).toString("utf8").trim()));
    req.on("data", (chunk: Buffer) => {
      if (total > maxBytes) return;
      total += chunk.length;
      if (total > maxBytes) {
        chunks.length = 0;
        reject(new RequestBodyTooLargeError());
        return;
      }
      chunks.push(chunk);
    });
  });
  if (!text) {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Invalid JSON body");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Expected JSON object body");
  }
  return parsed as Record<string, unknown>;
}

function extractHostToken(req: IncomingMessage): string | undefined {
  const auth = req.headers.authorization;
  if (typeof auth === "string" && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const headerToken = req.headers["x-peekfeed-host-token"];
  if (typeof headerToken === "string" && headerToken.trim()) {
    return headerToken.trim();
  }
  return undefined;
}

function extractBearerToken(req: IncomingMessage, url: URL): string | undefined {
  const header = extractHostToken(req);
  if (header) return header;
  const queryToken = url.searchParams.get("token");
  return queryToken?.trim() || undefined;
}

function normalizePublicBaseUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Public base URL must be a valid http(s) URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Public base URL must use http or https");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Public base URL must not contain credentials");
  }
  if (parsed.hash || rawUrl.includes("#")) {
    throw new Error("Public base URL must not contain a fragment");
  }
  if (!isSafeDiscordHostname(parsed.hostname)) {
    throw new Error("Public base URL must have a valid hostname");
  }
  // Preserve the published pathname (including signed trailing slashes like `/room/` and `//`),
  // only omitting the implicit single `/` on a bare root origin with no query string.
  const isBareRoot = !parsed.search && parsed.pathname === "/";
  const pathPart = isBareRoot ? "" : parsed.pathname;
  return `${parsed.origin}${pathPart}${parsed.search}`;
}

export class PeekfeedSidecarServer {
  readonly session: SharedStreamSession;
  readonly hostToken: string;
  private readonly host: string;
  private readonly requestedPort: number;
  private readonly restrictHostAdminToLocal: boolean;
  private readonly t3IngestState = new T3IngestState();
  private readonly t3ThreadId?: string;
  private publicBaseUrl?: string;
  private server?: Server;
  private starting?: Promise<{ port: number; localUrl: string; hostUiUrl: string }>;
  private cancelStarting?: (err: Error) => void;
  private boundPort = 0;
  private readonly tokenToGuestId = new Map<string, string>();
  private readonly guestIdToToken = new Map<string, string>();
  private readonly sseClients = new Set<SseClient>();
  /** Wakes an in-flight long-poll. With a `reason`, the long-poll is ended synchronously with `410`. */
  private readonly longPollClosers = new Set<(terminationReason?: string) => void>();
  readonly listenerMode: SidecarListenerMode;
  private readonly guestSidecar?: PeekfeedSidecarServer;
  private unsubscribeDisclosure?: () => void;
  private unsubscribeGuestEvicted?: () => void;

  constructor(options: SidecarServerOptions) {
    this.session = options.session;
    this.host = options.host ?? "127.0.0.1";
    this.requestedPort = options.port ?? 0;
    this.restrictHostAdminToLocal = options.restrictHostAdminToLocal ?? true;
    this.t3ThreadId = options.t3ThreadId;
    this.hostToken = options.hostToken ?? randomBytes(24).toString("hex");
    this.publicBaseUrl =
      options.publicBaseUrl !== undefined
        ? normalizePublicBaseUrl(options.publicBaseUrl)
        : undefined;
    this.listenerMode = options.listenerMode ?? "combined";
    this.guestSidecar = options.guestSidecar;
  }

  get localUrl(): string {
    const hostname = this.host.includes(":") ? `[${this.host}]` : this.host;
    return `http://${hostname}:${this.boundPort}`;
  }

  get shareUrl(): string {
    return this.publicBaseUrl ?? this.localUrl;
  }

  get hasPublicBaseUrl(): boolean {
    return this.publicBaseUrl !== undefined;
  }

  get hostUiUrl(): string {
    return `${this.localUrl}/host#token=${this.hostToken}`;
  }

  setPublicBaseUrl(url: string): void {
    this.publicBaseUrl = normalizePublicBaseUrl(url);
  }

  async start(): Promise<{ port: number; localUrl: string; hostUiUrl: string }> {
    if (this.starting) {
      return this.starting;
    }
    if (this.server) {
      return { port: this.boundPort, localUrl: this.localUrl, hostUiUrl: this.hostUiUrl };
    }

    const server = createServer((req, res) => {
      void this.handleRequest(req, res).catch(() => res.destroy());
    });
    this.server = server;

    let cancelStart: ((err: Error) => void) | undefined;
    const startPromise = new Promise<{ port: number; localUrl: string; hostUiUrl: string }>(
      (resolve, reject) => {
        let settled = false;
        const cleanupStartListeners = () => {
          server.off("error", onError);
          server.off("listening", onListening);
          if (this.cancelStarting === cancelStart) {
            this.cancelStarting = undefined;
          }
        };
        const settleReject = (err: Error) => {
          if (settled) {
            return;
          }
          settled = true;
          cleanupStartListeners();
          reject(err);
        };
        const settleResolve = (value: { port: number; localUrl: string; hostUiUrl: string }) => {
          if (settled) {
            return;
          }
          settled = true;
          cleanupStartListeners();
          resolve(value);
        };
        const onError = (err: Error) => {
          settleReject(err);
        };
        const onListening = () => {
          if (this.server !== server) {
            try {
              server.close();
            } catch {}
            settleReject(new Error("Server closed while starting"));
            return;
          }
          const addr = server.address();
          if (addr && typeof addr === "object") {
            this.boundPort = addr.port;
          }
          this.unsubscribeDisclosure = this.session.subscribeDisclosure((level, disclosureRevision) => {
            if (this.sseClients.size === 0) {
              return;
            }
            const approvedGuestIds = new Set(this.session.listApprovedGuests().map((g) => g.guestId));
            const event = formatDisclosureEvent(level, disclosureRevision);
            for (const client of this.sseClients) {
              if (approvedGuestIds.has(client.guestId)) {
                client.writeDisclosure(event);
              }
            }
          });
          this.unsubscribeGuestEvicted = this.session.subscribeGuestEvicted((guest) => {
            const token = this.guestIdToToken.get(guest.guestId);
            if (token !== undefined) {
              this.guestIdToToken.delete(guest.guestId);
              this.tokenToGuestId.delete(token);
            }
          });
          this.reconcileGuestTokens();
          settleResolve({ port: this.boundPort, localUrl: this.localUrl, hostUiUrl: this.hostUiUrl });
        };
        cancelStart = (err: Error) => {
          // Swallow any late bind error after cancelling start() so it never becomes uncaught.
          server.on("error", () => {});
          settleReject(err);
        };

        this.cancelStarting = cancelStart;
        server.once("error", onError);
        server.once("listening", onListening);
        server.listen(this.requestedPort, this.host);
      },
    )
      .then((result) => {
        if (this.starting === startPromise) {
          this.starting = undefined;
        }
        return result;
      })
      .catch((err) => {
        if (this.server === server) {
          this.server = undefined;
          this.boundPort = 0;
        }
        if (this.starting === startPromise) {
          this.starting = undefined;
        }
        throw err;
      });

    this.starting = startPromise;
    return startPromise;
  }

  private reconcileGuestTokens(): void {
    if (this.guestIdToToken.size === 0 && this.tokenToGuestId.size === 0) {
      return;
    }
    const activeGuestIds = new Set(this.session.listAllGuests().map((g) => g.guestId));
    for (const [guestId, token] of Array.from(this.guestIdToToken.entries())) {
      if (!activeGuestIds.has(guestId)) {
        this.guestIdToToken.delete(guestId);
        this.tokenToGuestId.delete(token);
      }
    }
    for (const [token, guestId] of Array.from(this.tokenToGuestId.entries())) {
      if (!activeGuestIds.has(guestId)) {
        this.tokenToGuestId.delete(token);
        this.guestIdToToken.delete(guestId);
      }
    }
  }

  async close(): Promise<void> {
    const cancelStarting = this.cancelStarting;
    this.cancelStarting = undefined;
    this.starting = undefined;
    this.unsubscribeDisclosure?.();
    this.unsubscribeDisclosure = undefined;
    this.unsubscribeGuestEvicted?.();
    this.unsubscribeGuestEvicted = undefined;
    this.closeAllSseClients();
    const srv = this.server;
    this.server = undefined;
    this.boundPort = 0;
    cancelStarting?.(new Error("Server closed while starting"));
    if (!srv) {
      return;
    }
    await new Promise<void>((resolve) => {
      try {
        srv.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  /**
   * Synchronously ends every open guest SSE stream (with `event: closed` + `{ reason }`) and every
   * in-flight long-poll (with `410 { error: reason, reason }`) before returning.
   * Used e.g. with `"share_replaced"` when the launcher swaps the active share.
   */
  terminateConnections(reason = "closed"): void {
    for (const terminate of Array.from(this.longPollClosers)) {
      terminate(reason);
    }
    this.closeAllSseClients(reason);
  }

  /** Stops the underlying session (revoking all guests) and terminates all live connections. */
  stopAndTerminate(reason = "stream_stopped"): ReturnType<SharedStreamSession["stop"]> {
    const stopped = this.session.stop();
    this.terminateConnections(reason);
    return stopped;
  }

  /** Ends SSE streams and wakes long-polls belonging to a denied/revoked guest. */
  closeGuestConnections(guestId: string): void {
    this.closeSseClientsForGuest(guestId);
  }

  private closeSseClientsForGuest(guestId: string): void {
    for (const wake of Array.from(this.longPollClosers)) {
      wake();
    }
    for (const client of this.sseClients) {
      if (client.guestId === guestId) {
        client.close(`event: revoked\ndata: {"reason":"revoked"}\n\n`);
      }
    }
  }

  private closeAllSseClients(reason = "closed"): void {
    for (const wake of Array.from(this.longPollClosers)) {
      wake();
    }
    for (const client of this.sseClients) {
      client.close(`event: closed\ndata: ${JSON.stringify({ reason })}\n\n`);
    }
  }

  private openSseClient(
    guestId: string,
    res: ServerResponse,
    backlog: ProjectedStreamEvent[],
    level: DisclosureLevel,
    disclosureRevision: number,
  ): void {
    // Keep a cursor over the session's bounded snapshot and serialize each event as it is sent.
    let replay: Generator<string> | undefined = replaySseBacklog(backlog, level, disclosureRevision);
    // Bound the live queue and the response buffer independently.
    const pending: Array<{ frame: string; bytes: number }> = [];
    let pendingBytes = 0;
    let stallTimer: ReturnType<typeof setTimeout> | undefined;

    const disconnect = (destroy: boolean, finalFrame?: string) => {
      if (!this.sseClients.delete(client)) return;
      clearInterval(heartbeatTimer);
      clearTimeout(stallTimer);
      unsubscribe();
      res.off("drain", onDrain);
      replay = undefined;
      pending.length = 0;
      if (res.destroyed) return;
      if (destroy || stallTimer !== undefined || res.writableLength > 0) res.destroy();
      else if (!res.writableEnded) res.end(finalFrame);
    };

    const writeFrame = (frame: string): boolean => {
      if (
        res.destroyed || res.writableEnded ||
        res.writableLength + Buffer.byteLength(frame) > SSE_MAX_BUFFERED_BYTES
      ) {
        disconnect(true);
        return false;
      }
      try {
        const ready = res.write(frame);
        if (res.writableLength <= SSE_MAX_BUFFERED_BYTES) {
          if (!ready && this.sseClients.has(client)) {
            stallTimer = setTimeout(() => disconnect(true), SSE_HEARTBEAT_MS);
            stallTimer.unref?.();
          }
          return ready;
        }
      } catch {
        // A socket can fail during a write.
      }
      disconnect(true);
      return false;
    };

    const pump = () => {
      while (replay) {
        const next = replay.next();
        if (next.done) replay = undefined;
        else if (!writeFrame(next.value)) return;
      }
      while (pending.length > 0) {
        const { frame, bytes } = pending.shift()!;
        pendingBytes -= bytes;
        if (!writeFrame(frame)) return;
      }
    };

    const onDrain = () => {
      if (stallTimer === undefined) return;
      if (!this.session.listApprovedGuests().some((guest) => guest.guestId === guestId)) {
        disconnect(true);
        return;
      }
      clearTimeout(stallTimer);
      stallTimer = undefined;
      pump();
    };

    const write = (frame: string) => {
      if (stallTimer === undefined) {
        writeFrame(frame);
        return;
      }
      const bytes = Buffer.byteLength(frame);
      if (pending.length >= SSE_MAX_PENDING_FRAMES || pendingBytes + bytes > SSE_MAX_BUFFERED_BYTES) {
        disconnect(true);
        return;
      }
      pending.push({ frame, bytes });
      pendingBytes += bytes;
    };

    const client: SseClient = {
      guestId,
      writeDisclosure: (frame) => {
        // A reconnect takes a fresh snapshot under the new policy.
        if (replay || pending.length > 0) disconnect(true);
        else write(frame);
      },
      close: (finalFrame) => disconnect(false, finalFrame),
    };
    const unsubscribe = this.session.subscribeGuest(guestId, (ev) => write(formatStreamEvent(ev)));
    const heartbeatTimer = setInterval(() => {
      const { expiresAt, remainingMs, state } = this.session.getHostPreviewStatus();
      const frame = `event: ping\ndata: ${JSON.stringify({ expiresAt, remainingMs, state })}\n\n`;
      if (state === "active") write(frame);
      else client.close(frame);
    }, SSE_HEARTBEAT_MS);
    heartbeatTimer.unref?.();
    this.sseClients.add(client);
    res.on("drain", onDrain);
    res.once("close", () => disconnect(true));
    res.once("error", () => disconnect(true));

    try {
      // Avoid HTTP/2-forbidden Connection header and disable proxy buffering for Cloudflare/nginx.
      res.socket?.setNoDelay(true);
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        "X-Accel-Buffering": "no",
        "Access-Control-Allow-Origin": "*",
      });
      res.flushHeaders?.();

      pump();
    } catch {
      disconnect(true);
    }
  }

  private isLocalDirectRequest(req: IncomingMessage, requireLocal = this.restrictHostAdminToLocal): boolean {
    if (!requireLocal) {
      return true;
    }
    if (hasProxyHeaders(req)) {
      return false;
    }
    const rawHost = req.headers.host;
    if (typeof rawHost !== "string") {
      return false;
    }
    const hostHeader = rawHost.trim().toLowerCase();
    const hostname = hostHeader.replace(/:\d+$/, "");
    if (hostname !== "127.0.0.1" && hostname !== "localhost" && hostname !== "[::1]") {
      return false;
    }
    const remote = req.socket?.remoteAddress ?? "";
    if (
      remote &&
      remote !== "127.0.0.1" &&
      remote !== "::1" &&
      remote !== "::ffff:127.0.0.1"
    ) {
      return false;
    }
    return true;
  }

  private isHostAuthorized(req: IncomingMessage, url: URL, requireLocal?: boolean): boolean {
    if (!this.isLocalDirectRequest(req, requireLocal)) {
      return false;
    }
    if (url.searchParams.has("token")) {
      return false;
    }
    const token = extractHostToken(req);
    if (!token) return false;
    const actual = Buffer.from(token, "utf8");
    const expected = Buffer.from(this.hostToken, "utf8");
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  }

  private resolveGuestId(req: IncomingMessage, url: URL): string | undefined {
    const token = extractBearerToken(req, url);
    if (!token) {
      return undefined;
    }
    return this.tokenToGuestId.get(token);
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let url: URL;
    try {
      url = new URL(req.url ?? "/", this.localUrl);
    } catch {
      sendJson(res, 400, { error: "Invalid request target" });
      return;
    }
    const method = req.method ?? "GET";
    const pathname = url.pathname;

    if (this.listenerMode === "guest_only") {
      // L2: host-control routes are physically absent. Answer 404 before any auth/token inspection.
      if (isHostOnlyPath(pathname)) {
        sendJsonNoCors(res, 404, { error: "Not found" });
        return;
      }
      if (method !== "OPTIONS" && !isGuestAllowlistedRoute(method, pathname)) {
        sendJson(res, 404, { error: "Not found" });
        return;
      }
    }

    if (method === "OPTIONS") {
      if (isHostOnlyPath(pathname)) {
        res.writeHead(204, { "Cache-Control": "no-store" });
        res.end();
        return;
      }
      sendJson(res, 204, {});
      return;
    }

    try {
      // --- Public Metadata (never leaks stream payload) ---
      if (method === "GET" && pathname === "/api/info") {
        const st = this.session.getHostPreviewStatus();
        sendJson(res, 200, {
          streamId: st.streamId,
          state: st.state,
          admissionMode: st.admissionMode,
          publisher: st.publisher.kind,
          remainingMs: st.remainingMs,
        });
        return;
      }

      // --- Agent-friendly Markdown Context (/context.md, /llms.txt, or Accept: text/markdown) ---
      const acceptHeader = String(req.headers.accept ?? "").toLowerCase();
      const wantsMarkdownRoot =
        method === "GET" &&
        pathname === "/" &&
        (acceptHeader.includes("text/markdown") || acceptHeader.includes("text/plain")) &&
        !acceptHeader.includes("text/html");

      if (
        (method === "GET" && (pathname === "/context.md" || pathname === "/llms.txt")) ||
        wantsMarkdownRoot
      ) {
        const guestId = this.resolveGuestId(req, url);
        if (guestId) {
          this.session.getStatusForGuest(guestId);
          sendText(res, 200, this.session.renderMarkdownContext());
          return;
        }
        const state = this.session.getState();
        if (state !== "active") {
          sendText(res, 403, `peekfeed stream is ${state}.\n`, "text/plain; charset=utf-8");
          return;
        }
        if (this.session.getAdmissionMode() === "auto") {
          sendText(res, 200, this.session.renderMarkdownContext());
          return;
        }
        const manualHints = [
          "This peekfeed session requires host knock approval.",
          `Open ${this.shareUrl} or connect via: peekfeed mcp ${shellQuotePosix(this.shareUrl)}`,
        ];
        if (!isCrossShellSafeArg(this.shareUrl)) {
          if (canShellQuotePowerShell(this.shareUrl)) {
            manualHints.push(`Windows (PowerShell): peekfeed mcp ${shellQuotePowerShell(this.shareUrl)}`);
          }
          if (canShellQuoteCmd(this.shareUrl)) {
            manualHints.push(`Windows (cmd.exe): peekfeed mcp ${shellQuoteCmd(this.shareUrl)}`);
          }
        }
        sendText(
          res,
          403,
          `${manualHints.join("\n")}\n`,
          "text/plain; charset=utf-8",
        );
        return;
      }

      // --- Web UI pages ---
      if (method === "GET" && (pathname === "/" || pathname === "/guest")) {
        const st = this.session.getHostPreviewStatus();
        const ogMetaTags = renderOpenGraphMetaTags({
          shareUrl: this.shareUrl,
          title: st.title,
          goal: st.currentGoal,
          admissionMode: st.admissionMode,
          state: st.state,
        });
        sendHtml(res, 200, renderGuestUiHtml({ shareUrl: this.shareUrl, ogMetaTags, pagePath: pathname }));
        return;
      }

      if (method === "GET" && pathname === "/host") {
        if (!this.isLocalDirectRequest(req) || url.searchParams.has("token")) {
          sendJsonNoCors(res, 403, { error: "Direct loopback request required without query token" });
          return;
        }
        sendHtml(
          res,
          200,
          renderHostUiHtml({
            hostToken: "",
            shareUrl: this.shareUrl,
          }),
        );
        return;
      }

      // --- Public Guest Knock Endpoints ---
      if (method === "POST" && pathname === "/api/knock") {
        const body = await readJsonBody(req);
        const guestName = typeof body.guestName === "string" ? body.guestName : "";
        const agentName = typeof body.agentName === "string" ? body.agentName : undefined;
        const note = typeof body.note === "string" ? body.note : undefined;

        const record = this.session.knock({ guestName, agentName, note });
        const guestToken = randomBytes(24).toString("hex");
        this.tokenToGuestId.set(guestToken, record.guestId);
        this.guestIdToToken.set(record.guestId, guestToken);

        sendJson(res, 201, {
          guestId: record.guestId,
          guestToken,
          state: record.state,
          requestedAt: record.requestedAt,
        });
        return;
      }

      const knockStatusMatch = pathname.match(/^\/api\/knock\/([^/]+)\/status$/);
      if (method === "GET" && knockStatusMatch) {
        const guestId = decodeURIComponent(knockStatusMatch[1]!);
        const authedGuestId = this.resolveGuestId(req, url);
        if (!authedGuestId || authedGuestId !== guestId) {
          sendJson(res, 403, { error: "Invalid guest token" });
          return;
        }
        const guest = this.session.listAllGuests().find((g) => g.guestId === guestId);
        if (!guest) {
          sendJson(res, 404, { error: "Guest not found" });
          return;
        }
        sendJson(res, 200, {
          guestId: guest.guestId,
          state: guest.state,
          streamState: this.session.getState(),
          reason: guest.reason,
        });
        return;
      }

      // --- Host Management Endpoints ---
      if (pathname.startsWith("/api/host/")) {
        const isT3Ingest = method === "POST" && pathname === "/api/host/ingest/t3";
        const isGenericIngest = method === "POST" && pathname === "/api/host/ingest";
        const isBatchIngest = method === "POST" && pathname === "/api/host/ingest-batch";
        if (
          !this.isHostAuthorized(
            req,
            url,
            isT3Ingest || isGenericIngest || isBatchIngest || this.restrictHostAdminToLocal,
          )
        ) {
          sendJsonNoCors(res, 403, { error: "Host authorization required" });
          return;
        }

        if (method === "GET" && pathname === "/api/host/state") {
          const includePreviewParam = url.searchParams.get("includePreview");
          const summaryOnlyParam = url.searchParams.get("summaryOnly");
          const statusOnly =
            includePreviewParam === "0" ||
            includePreviewParam === "false" ||
            summaryOnlyParam === "1" ||
            summaryOnlyParam === "true";
          if (statusOnly) {
            sendJsonNoCors(res, 200, {
              shareUrl: this.shareUrl,
              status: this.session.getCompactHostStatus(),
            });
            return;
          }
          const status = this.session.getHostPreviewStatus();
          sendJsonNoCors(res, 200, {
            shareUrl: this.shareUrl,
            discordShareText: formatDiscordShareMessage({
              shareUrl: this.shareUrl,
              goal: status.currentGoal,
              admissionMode: status.admissionMode,
              state: status.state,
            }),
            stream: this.session.getStream(),
            status,
            events: this.session.getHostPreviewEvents({ limit: 100 }),
            diffs: this.session.getHostPreviewDiffSummary(),
            guests: this.session.listAllGuests(),
            pendingKnocks: this.session.listPendingKnocks(),
          });
          return;
        }

        if (method === "POST" && pathname === "/api/host/disclosure") {
          const body = await readJsonBody(req);
          const updated = this.session.setDisclosure(parseDisclosurePatch(body));
          sendJsonNoCors(res, 200, { disclosure: updated });
          return;
        }

        if (isBatchIngest) {
          const body = await readJsonBody(req);
          if (!isValidRawEventBatch(body.events)) {
            sendJsonNoCors(res, 400, { error: "events must be an array of valid RawAgentEvent objects" });
            return;
          }
          const results = this.session.ingestBatch(body.events);
          sendJsonNoCors(res, 200, { count: results.length, results });
          return;
        }

        const subActionMatch = pathname.match(/^\/api\/host\/subagents\/([^/]+)\/(expand|collapse)$/);
        if (method === "POST" && subActionMatch) {
          const childId = decodeURIComponent(subActionMatch[1]!);
          const action = subActionMatch[2]!;
          const expanded =
            action === "expand"
              ? this.session.expandSubagent(childId)
              : this.session.collapseSubagent(childId);
          sendJsonNoCors(res, 200, { expandedSubagentIds: expanded });
          return;
        }

        const attActionMatch = pathname.match(/^\/api\/host\/attachments\/([^/]+)\/(approve|revoke)$/);
        if (method === "POST" && attActionMatch) {
          const attId = decodeURIComponent(attActionMatch[1]!);
          const action = attActionMatch[2]!;
          if (action === "approve") {
            if (!this.session.approveAttachment(attId)) {
              sendJsonNoCors(res, 404, { error: "Attachment unavailable" });
              return;
            }
            sendJsonNoCors(res, 200, { attachmentId: attId, shared: true });
            return;
          }
          this.session.revokeAttachment(attId);
          sendJsonNoCors(res, 200, { attachmentId: attId, shared: false });
          return;
        }

        const hostAttPreviewMatch = pathname.match(/^\/api\/host\/attachments\/([^/]+)$/);
        if (method === "GET" && hostAttPreviewMatch) {
          const attId = decodeURIComponent(hostAttPreviewMatch[1]!);
          const stored = this.session.getAttachmentForHost(attId);
          if (!stored) {
            sendJsonNoCors(res, 404, { error: "Attachment not found" });
            return;
          }
          res.writeHead(200, buildSafeAttachmentHeaders(stored.bytes, stored.name));
          res.end(stored.bytes);
          return;
        }

        if (method === "POST" && pathname === "/api/host/admission") {
          const body = await readJsonBody(req);
          if (body.mode !== "auto" && body.mode !== "manual") {
            sendJsonNoCors(res, 400, { error: 'mode must be "auto" or "manual"' });
            return;
          }
          const mode: AdmissionMode = this.session.setAdmissionMode(body.mode);
          sendJsonNoCors(res, 200, { admissionMode: mode });
          return;
        }

        if (method === "POST" && pathname === "/api/host/ttl") {
          const body = await readJsonBody(req);
          const ttlMs = parseTtlBodyMs(body);
          if (ttlMs === undefined) {
            sendJsonNoCors(res, 400, { error: "Provide duration (e.g. '30m', '2h') or ttlMs" });
            return;
          }
          const expiresAt = this.session.setTtlFromNow(ttlMs);
          sendJsonNoCors(res, 200, { expiresAt, remainingMs: Math.max(0, expiresAt - Date.now()) });
          return;
        }

        if (method === "POST" && pathname === "/api/host/extend") {
          const body = await readJsonBody(req);
          const minutes = parseExtendMinutes(body);
          const expiresAt = this.session.extendTtl(minutes * 60 * 1000);
          sendJsonNoCors(res, 200, { expiresAt });
          return;
        }

        if (method === "POST" && pathname === "/api/host/stop") {
          const stopped = this.stopAndTerminate("stream_stopped");
          this.guestSidecar?.terminateConnections("stream_stopped");
          sendJsonNoCors(res, 200, { stream: stopped });
          return;
        }

        if (isT3Ingest) {
          const body = await readJsonBody(req, 4 * 1024 * 1024);
          const { updates, ...delta } = this.t3IngestState.ingestPage(
            Object.hasOwn(body, "payload") ? body.payload : body,
            { threadId: this.t3ThreadId },
          );
          let accepted = 0;
          for (const event of updates) {
            if (this.session.ingest(event).status === "emitted") accepted += 1;
          }
          sendJsonNoCors(res, 200, { ...delta, accepted, dropped: updates.length - accepted });
          return;
        }

        if (isGenericIngest) {
          const body = await readJsonBody(req);
          if (Object.hasOwn(body, "events")) {
            if (!isValidRawEventBatch(body.events)) {
              sendJsonNoCors(res, 400, { error: "events must be an array of valid RawAgentEvent objects" });
              return;
            }
            const results = body.events.map((event) => this.session.ingest(event));
            const accepted = results.filter((result) => result.status === "emitted").length;
            sendJsonNoCors(res, 200, { accepted, dropped: results.length - accepted, results });
            return;
          }
          if (!isValidRawEvent(body)) {
            sendJsonNoCors(res, 400, { error: "Invalid RawAgentEvent payload" });
            return;
          }
          const result = this.session.ingest(body);
          sendJsonNoCors(res, 200, result);
          return;
        }

        const guestActionMatch = pathname.match(
          /^\/api\/host\/guests\/([^/]+)\/(approve|deny|revoke)$/,
        );
        if (method === "POST" && guestActionMatch) {
          const guestId = decodeURIComponent(guestActionMatch[1]!);
          const action = guestActionMatch[2]!;
          const body = await readJsonBody(req);
          const reason = typeof body.reason === "string" ? body.reason : undefined;

          if (action === "approve") {
            const guest = this.session.approveGuest(guestId);
            sendJsonNoCors(res, 200, { guest });
            return;
          }
          if (action === "deny") {
            const guest = this.session.denyGuest(guestId, reason);
            this.closeGuestConnections(guestId);
            this.guestSidecar?.closeGuestConnections(guestId);
            sendJsonNoCors(res, 200, { guest });
            return;
          }
          if (action === "revoke") {
            const guest = this.session.revokeGuest(guestId, reason);
            this.closeGuestConnections(guestId);
            this.guestSidecar?.closeGuestConnections(guestId);
            sendJsonNoCors(res, 200, { guest });
            return;
          }
        }
      }

      // --- Approved Guest Read-Only Stream & HTTP MCP Endpoints ---
      if (pathname.startsWith("/api/stream/") || pathname === "/mcp") {
        const guestId = this.resolveGuestId(req, url);
        if (!guestId) {
          sendJson(res, 403, { error: "Approved guest token required" });
          return;
        }

        if (method === "POST" && pathname === "/mcp") {
          // Verify guest is currently approved before running MCP request
          this.session.getStatusForGuest(guestId);
          const body = (await readJsonBody(req)) as unknown as JsonRpcRequest;
          const client = new LocalGuestStreamClient(this.session, guestId);
          const rpcResp = await handleMcpJsonRpcRequest(body, client);
          if (!rpcResp) {
            res.writeHead(202, { "Access-Control-Allow-Origin": "*" });
            res.end();
            return;
          }
          sendJson(res, 200, rpcResp);
          return;
        }

        if (method === "GET" && pathname === "/api/stream/status") {
          const status = this.session.getStatusForGuest(guestId);
          sendJson(res, 200, status);
          return;
        }

        if (method === "GET" && pathname === "/api/stream/events") {
          const afterSeqParam = url.searchParams.get("afterSeq");
          const parsedAfterSeq =
            afterSeqParam !== null && afterSeqParam.trim() !== ""
              ? Number(afterSeqParam)
              : Number.NaN;
          const hasExplicitAfterSeq = Number.isFinite(parsedAfterSeq);
          const afterSeq = hasExplicitAfterSeq ? Math.max(0, Math.floor(parsedAfterSeq)) : 0;
          const limitParam = url.searchParams.get("limit");
          const rawLimit =
            limitParam !== null && limitParam.trim() !== "" ? Number(limitParam) : Number.NaN;
          const limit = Number.isFinite(rawLimit)
            ? Math.max(0, Math.min(MAX_STREAM_EVENTS_LIMIT, Math.floor(rawLimit)))
            : 50;
          const rawWaitMs = Number(url.searchParams.get("waitMs") ?? "0");
          const waitMs = Number.isFinite(rawWaitMs)
            ? Math.max(0, Math.min(25_000, Math.floor(rawWaitMs)))
            : 0;
          const direction = hasExplicitAfterSeq ? "forward" : "latest";
          const queryOptions = {
            ...(hasExplicitAfterSeq ? { afterSeq } : {}),
            limit,
            direction,
          } as const;

          let events = this.session.getRecentEventsForGuest(guestId, queryOptions);

          if (events.length === 0 && waitMs > 0 && limit > 0) {
            await new Promise<void>((resolveWait) => {
              let settled = false;
              let timer: ReturnType<typeof setTimeout> | undefined;
              let unsubGuest: (() => void) | undefined;
              let unsubDisc: (() => void) | undefined;

              const finish = (terminationReason?: string) => {
                if (settled) return;
                settled = true;
                if (timer) clearTimeout(timer);
                unsubGuest?.();
                unsubDisc?.();
                req.off("close", onClose);
                this.longPollClosers.delete(finish);
                if (terminationReason !== undefined && !res.destroyed && !res.writableEnded) {
                  // End the long-poll synchronously so callers can rely on it being closed on return.
                  sendJson(res, 410, { error: terminationReason, reason: terminationReason });
                }
                resolveWait();
              };
              const onClose = () => finish();

              this.longPollClosers.add(finish);
              try {
                unsubGuest = this.session.subscribeGuest(guestId, () => finish());
                unsubDisc = this.session.subscribeDisclosure(() => finish());
              } catch {
                finish();
                return;
              }
              req.once("close", onClose);
              timer = setTimeout(() => finish(), waitMs);
              timer.unref?.();
            });

            if (req.destroyed || res.destroyed || res.writableEnded) {
              return;
            }
            events = this.session.getRecentEventsForGuest(guestId, queryOptions);
          }

          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          const disclosure = this.session.getStream().disclosure;
          const { level } = disclosure;
          sendJson(res, 200, {
            events,
            nextCursor,
            disclosureLevel: level,
            disclosure,
            disclosureRevision: this.session.getDisclosureRevision(),
            allowedGuestViews: allowedGuestViewsForDisclosure(level),
          });
          return;
        }

        if (method === "GET" && pathname === "/api/stream/diff") {
          const files = this.session.getDiffSummaryForGuest(guestId);
          sendJson(res, 200, { files });
          return;
        }

        if (method === "GET" && pathname === "/api/stream/search") {
          const query = url.searchParams.get("q") ?? "";
          const limitParam = url.searchParams.get("limit");
          const rawLimit =
            limitParam !== null && limitParam.trim() !== "" ? Number(limitParam) : Number.NaN;
          const limit =
            limitParam === null
              ? undefined
              : Number.isFinite(rawLimit)
                ? Math.max(0, Math.min(MAX_STREAM_EVENTS_LIMIT, Math.floor(rawLimit)))
                : 50;
          const events = this.session.searchEventsForGuest(
            guestId,
            query,
            limit !== undefined ? { limit } : undefined,
          );
          sendJson(res, 200, { query, events });
          return;
        }

        const guestAttMatch = pathname.match(/^\/api\/stream\/attachments\/([^/]+)$/);
        if (method === "GET" && guestAttMatch) {
          const attId = decodeURIComponent(guestAttMatch[1]!);
          const stored = this.session.getAttachmentForGuest(guestId, attId);
          if (!stored) {
            sendJson(res, 403, { error: "Attachment is not shared or unavailable" });
            return;
          }
          res.writeHead(
            200,
            buildSafeAttachmentHeaders(stored.bytes, stored.name, {
              "Access-Control-Allow-Origin": "*",
            }),
          );
          res.end(stored.bytes);
          return;
        }

        if (method === "GET" && pathname === "/api/stream/sse") {
          const afterSeq = Number(url.searchParams.get("afterSeq") ?? "0") || 0;
          // Authorize & fetch backlog first
          const backlog = this.session.getRecentEventsForGuest(guestId, { afterSeq });
          const { level } = this.session.getStream().disclosure;
          const disclosureRevision = this.session.getDisclosureRevision();

          this.openSseClient(guestId, res, backlog, level, disclosureRevision);
          return;
        }
      }

      const respondJson = isHostOnlyPath(pathname) ? sendJsonNoCors : sendJson;
      respondJson(res, 404, { error: "Not found" });
    } catch (err) {
      const respondJson = isHostOnlyPath(pathname) ? sendJsonNoCors : sendJson;
      if (err instanceof RequestBodyTooLargeError) {
        respondJson(res, 413, { error: err.message });
        return;
      }
      if (err instanceof AccessDeniedError) {
        respondJson(res, 403, { error: err.message, code: err.code });
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      respondJson(res, 400, { error: message });
    }
  }
}

export interface HostControlRouteOptions {
  /** Share currently committed as active by the L1 launcher (`undefined` when none). */
  activeShareId: string | undefined;
  /** Session of the active share. Defaults to `sidecar.session`. */
  session?: SharedStreamSession;
  /** L2 sidecar of the active share; used to terminate guest SSE/long-poll connections. */
  sidecar?: PeekfeedSidecarServer;
  /** Called after a successful share-scoped stop (e.g. to dispose the tunnel / L2 listener). */
  onStop?: (shareId: string) => void | Promise<void>;
}

const SHARE_ROUTE_RE = /^\/api\/host\/shares\/([^/]+)(\/.*)?$/;

/**
 * Share-scoped host-control routes for the L1 (never-tunneled) listener:
 * `/api/host/shares/:shareId/{state,stop,disclosure,ttl,extend,admission,
 *  knock/:guestId/{approve,deny},guests/:guestId/revoke,attachments/:id/{approve,revoke},
 *  subagents/:id/{expand,collapse}}`.
 *
 * The caller MUST have authenticated the request (L1 loopback/Host/Origin/bearer gate) before
 * calling. Responses carry no `Access-Control-*` headers. A `:shareId` that differs from
 * `activeShareId` yields `409 { error: "share_mismatch" }`.
 *
 * @returns `true` when a share route or invalid request target received a response,
 *          `false` otherwise (caller continues routing).
 */
export async function handleHostControlRoute(
  req: IncomingMessage,
  res: ServerResponse,
  options: HostControlRouteOptions,
): Promise<boolean> {
  const method = req.method ?? "GET";
  let pathname: string;
  try {
    pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
  } catch {
    sendJsonNoCors(res, 400, { error: "Invalid request target" });
    return true;
  }
  const shareMatch = pathname.match(SHARE_ROUTE_RE);
  if (!shareMatch) {
    return false;
  }

  let shareId: string;
  try {
    shareId = decodeURIComponent(shareMatch[1]!);
  } catch {
    sendJsonNoCors(res, 400, { error: "Invalid shareId" });
    return true;
  }
  const action = shareMatch[2] ?? "";

  if (options.activeShareId === undefined || shareId !== options.activeShareId) {
    sendJsonNoCors(res, 409, { error: "share_mismatch" });
    return true;
  }

  const session = options.session ?? options.sidecar?.session;
  if (!session) {
    sendJsonNoCors(res, 500, { error: "No session bound to active share" });
    return true;
  }
  const sidecar = options.sidecar;

  try {
    if (action === "/state") {
      if (method !== "GET") {
        sendJsonNoCors(res, 405, { error: "Method not allowed" });
        return true;
      }
      const status = session.getHostPreviewStatus();
      const redactionCount = session
        .getHostPreviewEvents()
        .reduce((sum, event) => sum + (event.redactions?.count ?? 0), 0);
      const shareUrl = sidecar?.shareUrl;
      const isOnline = Boolean(sidecar?.hasPublicBaseUrl && shareUrl);
      sendJsonNoCors(res, 200, {
        shareId,
        status,
        pendingKnocks: session.listPendingKnocks(),
        guests: session.listAllGuests(),
        redactionCount,
        events: session.getHostPreviewEvents({ limit: 100 }),
        diffs: session.getHostPreviewDiffSummary(),
        shareUrl,
        discordShareText: isOnline && shareUrl
          ? formatDiscordShareMessage({
              shareUrl,
              contextUrl: deriveDefaultContextUrl(shareUrl),
              goal: status.currentGoal,
              admissionMode: status.admissionMode,
              state: status.state,
            })
          : null,
      });
      return true;
    }

    if (method !== "POST") {
      sendJsonNoCors(res, action ? 405 : 404, { error: action ? "Method not allowed" : "Not found" });
      return true;
    }

    if (action === "/stop") {
      const stream = sidecar ? sidecar.stopAndTerminate("stream_stopped") : session.stop();
      try {
        await options.onStop?.(shareId);
      } catch (err) {
        if (err instanceof TunnelTerminationError) {
          sendJsonNoCors(res, 500, { error: err.message, code: "tunnel_teardown_failed" });
          return true;
        }
        if (err instanceof HostMetadataCleanupError) {
          sendJsonNoCors(res, 500, { error: err.message, code: "host_metadata_cleanup_failed" });
          return true;
        }
        const message = err instanceof Error ? err.message : String(err);
        sendJsonNoCors(res, 500, { error: message });
        return true;
      }
      sendJsonNoCors(res, 200, { shareId, stream });
      return true;
    }

    if (action === "/disclosure") {
      const body = await readJsonBody(req);
      const disclosure = session.setDisclosure(parseDisclosurePatch(body));
      sendJsonNoCors(res, 200, { shareId, disclosure });
      return true;
    }

    if (action === "/ttl") {
      const body = await readJsonBody(req);
      const ttlMs = parseTtlBodyMs(body);
      if (ttlMs === undefined) {
        sendJsonNoCors(res, 400, { error: "Provide duration (e.g. '30m', '2h') or ttlMs" });
        return true;
      }
      const expiresAt = session.setTtlFromNow(ttlMs);
      sendJsonNoCors(res, 200, {
        shareId,
        expiresAt,
        remainingMs: Math.max(0, expiresAt - Date.now()),
      });
      return true;
    }

    if (action === "/extend") {
      const body = await readJsonBody(req);
      const expiresAt = session.extendTtl(parseExtendMinutes(body) * 60 * 1000);
      sendJsonNoCors(res, 200, { shareId, expiresAt });
      return true;
    }

    if (action === "/admission") {
      const body = await readJsonBody(req);
      if (body.mode !== "auto" && body.mode !== "manual") {
        sendJsonNoCors(res, 400, { error: 'mode must be "auto" or "manual"' });
        return true;
      }
      const admissionMode: AdmissionMode = session.setAdmissionMode(body.mode);
      sendJsonNoCors(res, 200, { shareId, admissionMode });
      return true;
    }

    const knockMatch = action.match(/^\/knock\/([^/]+)\/(approve|deny)$/);
    if (knockMatch) {
      const guestId = decodeURIComponent(knockMatch[1]!);
      if (knockMatch[2] === "approve") {
        const guest = session.approveGuest(guestId);
        sendJsonNoCors(res, 200, { shareId, guest });
        return true;
      }
      const body = await readJsonBody(req);
      const reason = typeof body.reason === "string" ? body.reason : undefined;
      const guest = session.denyGuest(guestId, reason);
      sidecar?.closeGuestConnections(guestId);
      sendJsonNoCors(res, 200, { shareId, guest });
      return true;
    }

    const revokeMatch = action.match(/^\/guests\/([^/]+)\/revoke$/);
    if (revokeMatch) {
      const guestId = decodeURIComponent(revokeMatch[1]!);
      const body = await readJsonBody(req);
      const reason = typeof body.reason === "string" ? body.reason : undefined;
      const guest = session.revokeGuest(guestId, reason);
      sidecar?.closeGuestConnections(guestId);
      sendJsonNoCors(res, 200, { shareId, guest });
      return true;
    }

    const attMatch = action.match(/^\/attachments\/([^/]+)\/(approve|revoke)$/);
    if (attMatch) {
      const attachmentId = decodeURIComponent(attMatch[1]!);
      if (attMatch[2] === "approve") {
        if (!session.approveAttachment(attachmentId)) {
          sendJsonNoCors(res, 404, { error: "Attachment unavailable" });
          return true;
        }
        sendJsonNoCors(res, 200, { shareId, attachmentId, shared: true });
        return true;
      }
      session.revokeAttachment(attachmentId);
      sendJsonNoCors(res, 200, { shareId, attachmentId, shared: false });
      return true;
    }

    const subMatch = action.match(/^\/subagents\/([^/]+)\/(expand|collapse)$/);
    if (subMatch) {
      const childId = decodeURIComponent(subMatch[1]!);
      const expandedSubagentIds =
        subMatch[2] === "expand" ? session.expandSubagent(childId) : session.collapseSubagent(childId);
      sendJsonNoCors(res, 200, { shareId, expandedSubagentIds });
      return true;
    }

    sendJsonNoCors(res, 404, { error: "Not found" });
    return true;
  } catch (err) {
    if (res.headersSent) {
      return true;
    }
    if (err instanceof RequestBodyTooLargeError) {
      sendJsonNoCors(res, 413, { error: err.message });
      return true;
    }
    if (err instanceof AccessDeniedError) {
      sendJsonNoCors(res, 403, { error: err.message, code: err.code });
      return true;
    }
    if (err instanceof TunnelTerminationError) {
      sendJsonNoCors(res, 500, { error: err.message, code: "tunnel_teardown_failed" });
      return true;
    }
    if (err instanceof HostMetadataCleanupError) {
      sendJsonNoCors(res, 500, { error: err.message, code: "host_metadata_cleanup_failed" });
      return true;
    }
    const message = err instanceof Error ? err.message : String(err);
    sendJsonNoCors(res, 400, { error: message });
    return true;
  }
}
