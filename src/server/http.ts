import { randomBytes } from "node:crypto";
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
import { AccessDeniedError, SharedStreamSession } from "../core/stream.ts";
import {
  handleMcpJsonRpcRequest,
  LocalGuestStreamClient,
  type JsonRpcRequest,
} from "../mcp/server.ts";
import {
  formatDiscordShareMessage,
  renderOpenGraphMetaTags,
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
  if (unit === "ms") return Math.round(value);
  if (unit.startsWith("s")) return Math.round(value * 1000);
  if (unit.startsWith("h")) return Math.round(value * 60 * 60 * 1000);
  return Math.round(value * 60 * 1000);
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
}

interface SseClient {
  guestId: string;
  res: ServerResponse;
  unsubscribe: () => void;
  heartbeatTimer: ReturnType<typeof setInterval>;
}

function formatDisclosureEvent(level: DisclosureLevel): string {
  const payload = { level, allowedGuestViews: allowedGuestViewsForDisclosure(level) };
  return `event: disclosure\ndata: ${JSON.stringify(payload)}\n\n`;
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

function extractBearerToken(req: IncomingMessage, url: URL): string | undefined {
  const auth = req.headers.authorization;
  if (typeof auth === "string" && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const headerToken = req.headers["x-peekfeed-host-token"];
  if (typeof headerToken === "string" && headerToken.trim()) {
    return headerToken.trim();
  }
  const queryToken = url.searchParams.get("token");
  return queryToken?.trim() || undefined;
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
  private boundPort = 0;
  private readonly tokenToGuestId = new Map<string, string>();
  private readonly sseClients = new Set<SseClient>();
  private readonly longPollClosers = new Set<() => void>();
  private unsubscribeDisclosure?: () => void;

  constructor(options: SidecarServerOptions) {
    this.session = options.session;
    this.host = options.host ?? "127.0.0.1";
    this.requestedPort = options.port ?? 0;
    this.restrictHostAdminToLocal = options.restrictHostAdminToLocal ?? true;
    this.t3ThreadId = options.t3ThreadId;
    this.hostToken = options.hostToken ?? randomBytes(24).toString("hex");
    this.publicBaseUrl = options.publicBaseUrl;
  }

  get localUrl(): string {
    const hostname = this.host.includes(":") ? `[${this.host}]` : this.host;
    return `http://${hostname}:${this.boundPort}`;
  }

  get shareUrl(): string {
    return this.publicBaseUrl ?? this.localUrl;
  }

  get hostUiUrl(): string {
    return `${this.localUrl}/host?token=${this.hostToken}`;
  }

  setPublicBaseUrl(url: string): void {
    this.publicBaseUrl = url.replace(/\/+$/, "");
  }

  async start(): Promise<{ port: number; localUrl: string; hostUiUrl: string }> {
    if (this.server) {
      return { port: this.boundPort, localUrl: this.localUrl, hostUiUrl: this.hostUiUrl };
    }

    this.server = createServer((req, res) => {
      void this.handleRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once("error", reject);
      this.server!.listen(this.requestedPort, this.host, () => {
        const addr = this.server!.address();
        if (addr && typeof addr === "object") {
          this.boundPort = addr.port;
        }
        resolve();
      });
    });

    this.unsubscribeDisclosure = this.session.subscribeDisclosure((level) => {
      if (this.sseClients.size === 0) {
        return;
      }
      const approvedGuestIds = new Set(this.session.listApprovedGuests().map((g) => g.guestId));
      const event = formatDisclosureEvent(level);
      for (const client of this.sseClients) {
        if (
          approvedGuestIds.has(client.guestId) &&
          !client.res.destroyed &&
          !client.res.writableEnded
        ) {
          client.res.write(event);
        }
      }
    });

    return { port: this.boundPort, localUrl: this.localUrl, hostUiUrl: this.hostUiUrl };
  }

  async close(): Promise<void> {
    this.unsubscribeDisclosure?.();
    this.unsubscribeDisclosure = undefined;
    this.closeAllSseClients();
    if (!this.server) {
      return;
    }
    const srv = this.server;
    this.server = undefined;
    await new Promise<void>((resolve) => {
      srv.close(() => resolve());
    });
  }

  private closeSseClientsForGuest(guestId: string): void {
    for (const wake of Array.from(this.longPollClosers)) {
      wake();
    }
    for (const client of this.sseClients) {
      if (client.guestId === guestId) {
        clearInterval(client.heartbeatTimer);
        client.unsubscribe();
        try {
          client.res.write(`event: revoked\ndata: {"reason":"revoked"}\n\n`);
          client.res.end();
        } catch {
          // ignore closed socket
        }
        this.sseClients.delete(client);
      }
    }
  }

  private closeAllSseClients(reason = "closed"): void {
    for (const wake of Array.from(this.longPollClosers)) {
      wake();
    }
    for (const client of this.sseClients) {
      clearInterval(client.heartbeatTimer);
      client.unsubscribe();
      try {
        client.res.write(`event: closed\ndata: ${JSON.stringify({ reason })}\n\n`);
        client.res.end();
      } catch {
        // ignore closed socket
      }
      this.sseClients.delete(client);
    }
  }

  private isLocalDirectRequest(req: IncomingMessage, requireLocal = this.restrictHostAdminToLocal): boolean {
    if (!requireLocal) {
      return true;
    }
    if (
      req.headers["cf-connecting-ip"] !== undefined ||
      req.headers["cf-ray"] !== undefined ||
      req.headers["x-forwarded-for"] !== undefined
    ) {
      return false;
    }
    const hostHeader = String(req.headers.host ?? "").toLowerCase();
    const hostname = hostHeader.replace(/:\d+$/, "");
    if (hostname && hostname !== "127.0.0.1" && hostname !== "localhost" && hostname !== "[::1]") {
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
    const token = extractBearerToken(req, url);
    return token !== undefined && token === this.hostToken;
  }

  private resolveGuestId(req: IncomingMessage, url: URL): string | undefined {
    const token = extractBearerToken(req, url);
    if (!token) {
      return undefined;
    }
    return this.tokenToGuestId.get(token);
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = req.method ?? "GET";
    const url = new URL(req.url ?? "/", this.localUrl);
    const pathname = url.pathname;

    if (method === "OPTIONS") {
      sendJson(res, 204, {});
      return;
    }

    try {
      // --- Public Metadata (never leaks stream payload) ---
      if (method === "GET" && pathname === "/api/info") {
        const st = this.session.getHostPreviewStatus();
        sendJson(res, 200, {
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
        sendText(
          res,
          403,
          `This peekfeed session requires host knock approval.\nOpen ${this.shareUrl} or connect via: peekfeed mcp ${this.shareUrl}\n`,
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
        sendHtml(res, 200, renderGuestUiHtml({ shareUrl: this.shareUrl, ogMetaTags }));
        return;
      }

      if (method === "GET" && pathname === "/host") {
        if (!this.isHostAuthorized(req, url)) {
          sendJson(res, 403, { error: "Host token required" });
          return;
        }
        sendHtml(
          res,
          200,
          renderHostUiHtml({
            hostToken: this.hostToken,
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
        if (!this.isHostAuthorized(req, url, isT3Ingest || isGenericIngest || this.restrictHostAdminToLocal)) {
          sendJson(res, 403, { error: "Host authorization required" });
          return;
        }

        if (method === "GET" && pathname === "/api/host/state") {
          const status = this.session.getHostPreviewStatus();
          sendJson(res, 200, {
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
          const updated = this.session.setDisclosure(patch);
          sendJson(res, 200, { disclosure: updated });
          return;
        }

        if (method === "POST" && pathname === "/api/host/ingest-batch") {
          const body = await readJsonBody(req);
          const rawEvents = Array.isArray(body.events) ? (body.events as RawAgentEvent[]) : [];
          const results = this.session.ingestBatch(rawEvents);
          sendJson(res, 200, { count: results.length, results });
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
          sendJson(res, 200, { expandedSubagentIds: expanded });
          return;
        }

        const attActionMatch = pathname.match(/^\/api\/host\/attachments\/([^/]+)\/(approve|revoke)$/);
        if (method === "POST" && attActionMatch) {
          const attId = decodeURIComponent(attActionMatch[1]!);
          const action = attActionMatch[2]!;
          if (action === "approve") {
            if (this.session.getStream().disclosure.attachmentPolicy === "summary_only") {
              this.session.setAttachmentPolicy("per_item_approve");
            }
            this.session.approveAttachment(attId);
            sendJson(res, 200, { attachmentId: attId, shared: true });
            return;
          }
          this.session.revokeAttachment(attId);
          sendJson(res, 200, { attachmentId: attId, shared: false });
          return;
        }

        const hostAttPreviewMatch = pathname.match(/^\/api\/host\/attachments\/([^/]+)$/);
        if (method === "GET" && hostAttPreviewMatch) {
          const attId = decodeURIComponent(hostAttPreviewMatch[1]!);
          const stored = this.session.getAttachmentForHost(attId);
          if (!stored) {
            sendJson(res, 404, { error: "Attachment not found" });
            return;
          }
          res.writeHead(200, buildSafeAttachmentHeaders(stored.bytes, stored.name));
          res.end(stored.bytes);
          return;
        }

        if (method === "POST" && pathname === "/api/host/admission") {
          const body = await readJsonBody(req);
          if (body.mode !== "auto" && body.mode !== "manual") {
            sendJson(res, 400, { error: 'mode must be "auto" or "manual"' });
            return;
          }
          const mode: AdmissionMode = this.session.setAdmissionMode(body.mode);
          sendJson(res, 200, { admissionMode: mode });
          return;
        }

        if (method === "POST" && pathname === "/api/host/ttl") {
          const body = await readJsonBody(req);
          let ttlMs: number;
          if (typeof body.ttlMs === "number" && body.ttlMs > 0) {
            ttlMs = body.ttlMs;
          } else if (typeof body.duration === "string" && body.duration.trim()) {
            ttlMs = parseFlexibleDurationMs(body.duration);
          } else {
            sendJson(res, 400, { error: "Provide duration (e.g. '30m', '2h') or ttlMs" });
            return;
          }
          const expiresAt = this.session.setTtlFromNow(ttlMs);
          sendJson(res, 200, { expiresAt, remainingMs: Math.max(0, expiresAt - Date.now()) });
          return;
        }

        if (method === "POST" && pathname === "/api/host/extend") {
          const body = await readJsonBody(req);
          const minutes =
            typeof body.minutes === "number" && body.minutes > 0 ? body.minutes : 60;
          const expiresAt = this.session.extendTtl(minutes * 60 * 1000);
          sendJson(res, 200, { expiresAt });
          return;
        }

        if (method === "POST" && pathname === "/api/host/stop") {
          const stopped = this.session.stop();
          this.closeAllSseClients("stream_stopped");
          sendJson(res, 200, { stream: stopped });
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
          sendJson(res, 200, { ...delta, accepted, dropped: updates.length - accepted });
          return;
        }

        if (isGenericIngest) {
          const body = await readJsonBody(req);
          const validKinds = new Set([
            "goal_update",
            "tool_call",
            "file_change",
            "message",
            "subagent_event",
          ]);
          const isValidRawEvent = (candidate: unknown): candidate is RawAgentEvent => {
            if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
              return false;
            }
            const ev = candidate as Record<string, unknown>;
            return (
              typeof ev.id === "string" &&
              ev.id.length > 0 &&
              typeof ev.ts === "number" &&
              Number.isFinite(ev.ts) &&
              typeof ev.kind === "string" &&
              validKinds.has(ev.kind)
            );
          };
          if (Object.hasOwn(body, "events")) {
            if (!Array.isArray(body.events) || !body.events.every(isValidRawEvent)) {
              sendJson(res, 400, { error: "events must be an array of valid RawAgentEvent objects" });
              return;
            }
            const results = body.events.map((event) => this.session.ingest(event));
            const accepted = results.filter((result) => result.status === "emitted").length;
            sendJson(res, 200, { accepted, dropped: results.length - accepted, results });
            return;
          }
          if (!isValidRawEvent(body)) {
            sendJson(res, 400, { error: "Invalid RawAgentEvent payload" });
            return;
          }
          const result = this.session.ingest(body);
          sendJson(res, 200, result);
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
            sendJson(res, 200, { guest });
            return;
          }
          if (action === "deny") {
            const guest = this.session.denyGuest(guestId, reason);
            this.closeSseClientsForGuest(guestId);
            sendJson(res, 200, { guest });
            return;
          }
          if (action === "revoke") {
            const guest = this.session.revokeGuest(guestId, reason);
            this.closeSseClientsForGuest(guestId);
            sendJson(res, 200, { guest });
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
          const hasExplicitAfterSeq = url.searchParams.has("afterSeq");
          const afterSeq = Number(url.searchParams.get("afterSeq") ?? "0") || 0;
          const limitParam = url.searchParams.get("limit");
          const limit = limitParam ? Number(limitParam) : 50;
          const rawWaitMs = Number(url.searchParams.get("waitMs") ?? "0");
          const waitMs = Number.isFinite(rawWaitMs)
            ? Math.max(0, Math.min(25_000, Math.floor(rawWaitMs)))
            : 0;
          const direction = hasExplicitAfterSeq ? "forward" : "latest";

          let events = this.session.getRecentEventsForGuest(guestId, {
            afterSeq,
            limit,
            direction,
          });

          if (events.length === 0 && waitMs > 0) {
            await new Promise<void>((resolveWait) => {
              let settled = false;
              let timer: ReturnType<typeof setTimeout> | undefined;
              let unsubGuest: (() => void) | undefined;
              let unsubDisc: (() => void) | undefined;

              const finish = () => {
                if (settled) return;
                settled = true;
                if (timer) clearTimeout(timer);
                unsubGuest?.();
                unsubDisc?.();
                req.off("close", finish);
                this.longPollClosers.delete(finish);
                resolveWait();
              };

              this.longPollClosers.add(finish);
              try {
                unsubGuest = this.session.subscribeGuest(guestId, () => finish());
                unsubDisc = this.session.subscribeDisclosure(() => finish());
              } catch {
                finish();
                return;
              }
              req.once("close", finish);
              timer = setTimeout(finish, waitMs);
              timer.unref?.();
            });

            if (req.destroyed || res.destroyed || res.writableEnded) {
              return;
            }
            events = this.session.getRecentEventsForGuest(guestId, {
              afterSeq,
              limit,
              direction,
            });
          }

          const nextCursor = events.length > 0 ? events[events.length - 1]!.seq : afterSeq;
          const { level } = this.session.getStream().disclosure;
          sendJson(res, 200, {
            events,
            nextCursor,
            disclosureLevel: level,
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
          const events = this.session.searchEventsForGuest(guestId, query);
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

          const writeEvent = (ev: ProjectedStreamEvent) => {
            res.write(`id: ${ev.seq}\nevent: stream_event\ndata: ${JSON.stringify(ev)}\n\n`);
          };
          const unsubscribe = this.session.subscribeGuest(guestId, writeEvent);

          // Avoid HTTP/2-forbidden Connection header and disable proxy buffering for Cloudflare/nginx.
          res.socket?.setNoDelay(true);
          res.writeHead(200, {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
            "Access-Control-Allow-Origin": "*",
          });
          res.flushHeaders?.();
          res.write(": connected\nretry: 3000\n\n");

          res.write(formatDisclosureEvent(level));
          for (const ev of backlog) {
            writeEvent(ev);
          }

          const heartbeatTimer = setInterval(() => {
            try {
              res.write("event: ping\ndata: {}\n\n");
            } catch {
              clearInterval(heartbeatTimer);
            }
          }, 15_000);
          heartbeatTimer.unref?.();

          const clientRecord: SseClient = { guestId, res, unsubscribe, heartbeatTimer };
          this.sseClients.add(clientRecord);

          res.on("close", () => {
            clearInterval(heartbeatTimer);
            unsubscribe();
            this.sseClients.delete(clientRecord);
          });
          return;
        }
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      if (err instanceof RequestBodyTooLargeError) {
        sendJson(res, 413, { error: err.message });
        return;
      }
      if (err instanceof AccessDeniedError) {
        sendJson(res, 403, { error: err.message, code: err.code });
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: message });
    }
  }
}
