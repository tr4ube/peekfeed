import { randomBytes, timingSafeEqual } from "node:crypto";
import { realpathSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { AntigravityTranscriptAdapter } from "../adapters/antigravity.ts";
import { ClaudeCodeAdapter } from "../adapters/claude.ts";
import { CodexCliAdapter } from "../adapters/codex.ts";
import {
  discoverSessions,
  type DiscoveredSession,
  type DiscoverSessionsOptions,
} from "../adapters/discover.ts";
import { GenericJsonlAdapter } from "../adapters/generic.ts";
import type { PublisherAdapter } from "../adapters/types.ts";
import { WorkspaceSensorAdapter } from "../adapters/workspace-sensor.ts";
import type { AdmissionMode, DisclosureLevel, StreamFreshness } from "../core/model.ts";
import { SharedStreamSession } from "../core/stream.ts";
import { loadEnvLiteralsFromDirectory } from "../security/env-masker.ts";
import { scrubSecretsAndPii } from "../security/scrubber.ts";
import { CloudflareTunnelAdapter, resolveCloudflaredBinary } from "../transport/cloudflare.ts";
import type { TransportHandle } from "../transport/types.ts";
import { formatDiscordShareMessage } from "../web/discord.ts";
import { DEFAULT_HOST_FILE, publishHostMetadata } from "./host-meta.ts";
import { parseFlexibleDurationMs, PeekfeedSidecarServer } from "./http.ts";

const TRUSTED_PEEKFEED_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

export interface LauncherServerOptions {
  workspaceDir: string;
  port?: number;
  host?: string;
  launcherToken?: string;
  discoverOptions?: DiscoverSessionsOptions;
  renderHtml: (opts: { launcherToken: string; workspaceName: string; tunnelAvailable: boolean }) => string;
  tunnelBinaryPath?: string;
  onShareStarted?: (info: ActiveShareSummary) => void;
  onShareStopped?: () => void;
}

export interface ActiveShareSummary {
  shareUrl: string;
  localUrl: string;
  hostUiUrl: string;
  contextUrl: string;
  discordShareText: string;
  admissionMode: AdmissionMode;
  disclosureLevel: DisclosureLevel;
  tunnelActive: boolean;
  title: string;
  agent: string;
  expiresAt: number;
  t3IngestUrl: string;
  ingestUrl: string;
  hostMetaPath?: string;
  freshness?: StreamFreshness;
}

type LaunchTarget =
  | { kind: "discovered"; id: string }
  | { kind: "workspace_live"; title?: string; includePaths?: boolean }
  | { kind: "t3_ingest"; title?: string }
  | { kind: "demo" };

interface StartRequest {
  target: LaunchTarget;
  level: DisclosureLevel;
  admissionMode: AdmissionMode;
  ttlMs: number;
  online: boolean;
  shareAll: boolean;
}

interface RunningShare {
  sidecar: PeekfeedSidecarServer;
  agent: string;
  transport?: TransportHandle;
  stopAdapter?: () => void | Promise<void>;
  removeHostMetadata?: () => void;
  hostMetaPath?: string;
}

interface LauncherAddress {
  port: number;
  localUrl: string;
  launcherUrl: string;
}

class BadRequest extends Error {}

const HOST = "127.0.0.1";
const MAX_BODY_BYTES = 16 * 1024;
const PROXY_HEADERS = ["cf-connecting-ip", "cf-ray", "x-forwarded-for"];

function isLocalRequest(req: IncomingMessage): boolean {
  return req.socket.remoteAddress === HOST &&
    /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i.test(req.headers.host ?? "") &&
    PROXY_HEADERS.every((header) => req.headers[header] === undefined);
}

function sendJson(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(value));
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
}

async function readStartRequest(req: IncomingMessage): Promise<StartRequest> {
  const text = await new Promise<string>((resolveBody, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        chunks.length = 0;
        reject(new BadRequest("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.once("end", () => resolveBody(Buffer.concat(chunks).toString("utf8")));
    req.once("aborted", () => reject(new BadRequest("Request body aborted")));
    req.once("error", reject);
  });

  let body: Record<string, unknown> | undefined;
  try {
    body = asRecord(JSON.parse(text));
  } catch {
    throw new BadRequest("Invalid JSON body");
  }
  const target = asRecord(body?.target);
  let validatedTarget: LaunchTarget;
  if (target?.kind === "discovered" && typeof target.id === "string" && target.id) {
    validatedTarget = { kind: "discovered", id: target.id };
  } else if (
    target?.kind === "workspace_live" &&
    (target.title === undefined || typeof target.title === "string") &&
    (target.includePaths === undefined || typeof target.includePaths === "boolean")
  ) {
    validatedTarget = {
      kind: "workspace_live",
      title: target.title,
      includePaths: target.includePaths,
    };
  } else if (target?.kind === "t3_ingest" && (target.title === undefined || typeof target.title === "string")) {
    validatedTarget = { kind: "t3_ingest", title: target.title };
  } else if (target?.kind === "demo") {
    validatedTarget = { kind: "demo" };
  } else {
    throw new BadRequest("Invalid share target");
  }

  const { level = "activity_plus_chat", admissionMode = "auto", ttl = "4h", online = false, shareAll = true } = body!;
  if (level !== "activity_plus_chat" && level !== "chat_only" && level !== "activity_only") {
    throw new BadRequest("Invalid disclosure level");
  }
  if (admissionMode !== "auto" && admissionMode !== "manual") {
    throw new BadRequest("Invalid admission mode");
  }
  if (typeof online !== "boolean" || typeof shareAll !== "boolean") {
    throw new BadRequest("online and shareAll must be booleans");
  }

  let ttlMs: number;
  try {
    ttlMs = typeof ttl === "string" ? parseFlexibleDurationMs(ttl) : 0;
  } catch {
    throw new BadRequest("Invalid TTL duration");
  }
  if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) {
    throw new BadRequest("Invalid TTL duration");
  }

  return { target: validatedTarget, level, admissionMode, ttlMs, online, shareAll };
}

function summarize({ sidecar, agent, transport, hostMetaPath }: RunningShare): ActiveShareSummary {
  const status = sidecar.session.getHostPreviewStatus();
  const { shareUrl, localUrl, hostUiUrl } = sidecar;
  const contextUrl = `${shareUrl}/context.md`;
  const ingestUrl = `${localUrl}/api/host/ingest`;
  return {
    shareUrl,
    localUrl,
    hostUiUrl,
    contextUrl,
    discordShareText: formatDiscordShareMessage({
      shareUrl,
      contextUrl,
      goal: status.currentGoal,
      admissionMode: status.admissionMode,
      state: status.state,
    }),
    admissionMode: status.admissionMode,
    disclosureLevel: status.disclosure.level,
    tunnelActive: transport !== undefined,
    title: status.title ?? "",
    agent,
    expiresAt: status.expiresAt,
    t3IngestUrl: `${ingestUrl}/t3`,
    ingestUrl,
    hostMetaPath,
    freshness: status.freshness,
  };
}

async function disposeShare({ sidecar, transport, stopAdapter, removeHostMetadata }: RunningShare): Promise<void> {
  removeHostMetadata?.();
  sidecar.session.stop();
  await Promise.allSettled([
    Promise.resolve().then(() => stopAdapter?.()),
    Promise.resolve().then(() => transport?.close()),
    sidecar.close(),
  ]);
}

export class PeekfeedLauncherServer {
  readonly launcherToken: string;
  private readonly workspaceDir: string;
  private readonly options: LauncherServerOptions;
  private server?: Server;
  private boundPort = 0;
  private listening?: Promise<LauncherAddress>;
  private closing?: Promise<void>;
  private operation: Promise<unknown> = Promise.resolve();
  private lifecycleTimer?: ReturnType<typeof setInterval>;
  private discovered = new Map<string, DiscoveredSession>();
  private active?: RunningShare;

  constructor(options: LauncherServerOptions) {
    if (options.host !== undefined && options.host !== HOST) {
      throw new Error("Launcher host must be 127.0.0.1");
    }
    this.options = options;
    this.workspaceDir = resolve(options.workspaceDir);
    this.launcherToken = options.launcherToken ?? randomBytes(24).toString("hex");
    if (!this.launcherToken.trim()) throw new Error("Launcher token must be nonempty");
  }

  get localUrl(): string {
    return `http://${HOST}:${this.boundPort}`;
  }

  get launcherUrl(): string {
    return `${this.localUrl}/?token=${encodeURIComponent(this.launcherToken)}`;
  }

  start(): Promise<LauncherAddress> {
    if (this.closing) return Promise.reject(new Error("Launcher is closed"));
    if (this.listening) return this.listening;

    const server = createServer((req, res) => {
      void this.handleRequest(req, res);
    });
    this.server = server;
    this.listening = new Promise<LauncherAddress>((resolveAddress, reject) => {
      const onError = (error: Error) => reject(error);
      server.once("error", onError);
      server.listen(this.options.port ?? 0, HOST, () => {
        server.off("error", onError);
        const address = server.address();
        if (!address || typeof address === "string") {
          reject(new Error("Launcher did not bind to a TCP port"));
          return;
        }
        this.boundPort = address.port;
        this.lifecycleTimer = setInterval(() => {
          if (this.active && this.active.sidecar.session.getState() !== "active") {
            void this.runExclusive(() => this.stopInactiveShare());
          }
        }, 1000);
        this.lifecycleTimer.unref?.();
        resolveAddress({ port: this.boundPort, localUrl: this.localUrl, launcherUrl: this.launcherUrl });
      });
    }).catch((error) => {
      this.listening = undefined;
      this.server = undefined;
      throw error;
    });
    return this.listening;
  }

  close(): Promise<void> {
    this.closing ??= this.shutdown();
    return this.closing;
  }

  private async shutdown(): Promise<void> {
    await this.listening?.catch(() => undefined);
    clearInterval(this.lifecycleTimer);
    const closingServer = new Promise<void>((done) => {
      if (!this.server) {
        done();
        return;
      }
      this.server.close(() => done());
      this.server.closeAllConnections();
      this.server = undefined;
    });
    await Promise.all([closingServer, this.runExclusive(() => this.stopActiveShare())]);
  }

  private runExclusive<T>(operation: () => Promise<T>): Promise<T> {
    const pending = this.operation.then(operation);
    this.operation = pending.catch(() => undefined);
    return pending;
  }

  private tunnelBinary(): string | undefined {
    // Never auto-execute a cloudflared binary supplied by an untrusted target workspace;
    // only check an explicit override, peekfeed's own installation root, or PATH.
    return resolveCloudflaredBinary({
      binaryPath: this.options.tunnelBinaryPath,
      workspaceDir: TRUSTED_PEEKFEED_ROOT,
    });
  }

  private async refreshSessions(): Promise<DiscoveredSession[]> {
    const sessions = await discoverSessions({ ...this.options.discoverOptions, workspaceDir: this.workspaceDir });
    this.discovered = new Map(sessions.map((session) => [session.id, session]));
    return sessions;
  }

  private async stopActiveShare(): Promise<void> {
    const share = this.active;
    if (!share) return;
    this.active = undefined;
    await disposeShare(share);
    try {
      this.options.onShareStopped?.();
    } catch {
      // Listener failures cannot interrupt resource cleanup.
    }
  }

  private async stopInactiveShare(): Promise<void> {
    if (this.active && this.active.sidecar.session.getState() !== "active") {
      await this.stopActiveShare();
    }
  }

  private async launch(request: StartRequest): Promise<ActiveShareSummary> {
    const { target, level, admissionMode, ttlMs, online, shareAll } = request;
    let discovered: DiscoveredSession | undefined;
    if (target.kind === "discovered") {
      if (!this.discovered.has(target.id)) await this.refreshSessions();
      discovered = this.discovered.get(target.id);
      if (!discovered) throw new BadRequest("Unknown session ID");
      if (!discovered.matchesWorkspace && !discovered.resolvedWorkspaceDir) {
        throw new BadRequest(
          "Cannot verify workspace .env boundary for this foreign session; launch peekfeed from its workspace instead",
        );
      }
      try {
        const source = discovered.sourceLocation;
        if (realpathSync(source) !== source || !statSync(source).isFile()) {
          throw new Error("Session source changed");
        }
      } catch {
        throw new BadRequest("Session source is no longer available");
      }
    }

    const binaryPath = online ? this.tunnelBinary() : undefined;
    if (online && !binaryPath) throw new BadRequest("Cloudflare tunnel is unavailable");
    await this.stopActiveShare();

    const now = Date.now();
    const agent =
      discovered?.agent ??
      (target.kind === "workspace_live"
        ? "workspace"
        : target.kind === "t3_ingest"
          ? "t3"
          : "demo");
    const title =
      discovered?.title ??
      (target.kind === "workspace_live"
        ? target.title?.trim() || `${basename(this.workspaceDir)} (Workspace Live)`
        : target.kind === "t3_ingest"
          ? target.title?.trim() || "T3 live session"
          : "Peekfeed demo");
    const kind = agent === "claude" || agent === "codex" ? agent : "custom";
    const hostToken = randomBytes(24).toString("hex");
    const redactionWorkspace = discovered?.resolvedWorkspaceDir ?? this.workspaceDir;
    const freshness: StreamFreshness =
      target.kind === "discovered"
        ? {
            mode: "transcript_live",
            label: "ライブ · トランスクリプト",
            workspaceLive: false,
            chatLive: true,
          }
        : target.kind === "workspace_live"
          ? {
              mode: "workspace_live",
              label:
                target.includePaths === false
                  ? "Workspace ライブ (件数のみ) · 会話は手動同期"
                  : "Workspace ライブ · 会話は手動同期",
              workspaceLive: true,
              chatLive: false,
            }
          : target.kind === "t3_ingest"
            ? {
                mode: "snapshot_push",
                label: "Push / スナップショット同期",
                workspaceLive: false,
                chatLive: false,
              }
            : {
                mode: "demo",
                label: "安全デモ",
                workspaceLive: false,
                chatLive: false,
              };
    const envLiteralSet = new Set<string>([
      ...loadEnvLiteralsFromDirectory(redactionWorkspace),
      ...loadEnvLiteralsFromDirectory(this.workspaceDir),
      this.launcherToken,
      hostToken,
    ]);
    const session = new SharedStreamSession({
      title,
      publisher: { kind, sessionId: discovered?.sessionId },
      scope: {
        kind: target.kind === "workspace_live" ? "project" : "session",
        cutoff: shareAll ? { mode: "all" } : { mode: "from_now", sinceTs: now },
      },
      disclosure: { level },
      admissionMode,
      freshness,
      ttlMs,
      envLiterals: Array.from(envLiteralSet),
      workspaceRoot: redactionWorkspace,
    });
    const sidecar = new PeekfeedSidecarServer({ session, hostToken });
    const share: RunningShare = { sidecar, agent };

    try {
      if (discovered) {
        const adapters = {
          claude: ClaudeCodeAdapter,
          codex: CodexCliAdapter,
          antigravity: AntigravityTranscriptAdapter,
          generic: GenericJsonlAdapter,
        };
        const Adapter = adapters[discovered.agent];
        const adapter: PublisherAdapter = new Adapter();
        const descriptor = Adapter.descriptorForFile(discovered.sourceLocation, discovered.title);
        if (shareAll) session.ingestBatch(await adapter.readHistory(descriptor));
        share.stopAdapter = await adapter.watch(descriptor, (event) => { session.ingest(event); });
      } else if (target.kind === "workspace_live") {
        const sensor = new WorkspaceSensorAdapter({
          workspaceDir: this.workspaceDir,
          includePaths: target.includePaths,
        });
        const descriptor = WorkspaceSensorAdapter.descriptorForWorkspace(this.workspaceDir, title);
        if (shareAll) session.ingestBatch(await sensor.readHistory(descriptor));
        share.stopAdapter = await sensor.watch(descriptor, (event) => {
          session.ingest(event);
        });
      } else if (target.kind === "demo") {
        session.ingestBatch([
          { id: "demo-goal", ts: now, kind: "goal_update", goal: "Preview live session sharing" },
          { id: "demo-chat", ts: now, kind: "message", role: "assistant", text: "This is a synthetic peekfeed session." },
        ]);
      }

      const { port } = await sidecar.start();
      if (binaryPath) {
        const tunnel = new CloudflareTunnelAdapter({ binaryPath, workspaceDir: TRUSTED_PEEKFEED_ROOT });
        share.transport = await tunnel.start({ localPort: port, streamId: session.id });
        sidecar.setPublicBaseUrl(share.transport.publicUrl);
      }
      const ingestUrl = `${sidecar.localUrl}/api/host/ingest`;
      share.removeHostMetadata = publishHostMetadata(
        {
          localUrl: sidecar.localUrl,
          hostToken,
          ingestUrl,
          t3IngestUrl: `${ingestUrl}/t3`,
          shareUrl: sidecar.shareUrl,
          startedAt: now,
        },
        this.workspaceDir,
      );
      share.hostMetaPath = DEFAULT_HOST_FILE;
      const summary = summarize(share);
      this.active = share;
      try {
        this.options.onShareStarted?.(summary);
      } catch {
        // A listener cannot invalidate a successfully started share.
      }
      return summary;
    } catch (error) {
      await disposeShare(share);
      throw error;
    }
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    try {
      if (!isLocalRequest(req)) {
        sendJson(res, 403, { error: "Direct loopback request required" });
        return;
      }
      const url = new URL(req.url ?? "/", this.localUrl);
      const route = `${req.method} ${url.pathname}`;
      const token = /^Bearer +(.+)$/i.exec(req.headers.authorization ?? "")?.[1] ??
        (route === "GET /" ? url.searchParams.get("token") : null);
      const actual = Buffer.from(token ?? "");
      const expected = Buffer.from(this.launcherToken);
      if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
        sendJson(res, 403, { error: "Launcher token required" });
        return;
      }
      if (this.closing) {
        sendJson(res, 503, { error: "Launcher is closing" });
        return;
      }

      if (route === "GET /") {
        const html = this.options.renderHtml({
          launcherToken: this.launcherToken,
          workspaceName: basename(this.workspaceDir),
          tunnelAvailable: this.tunnelBinary() !== undefined,
        });
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
      } else if (route === "GET /api/launcher/sessions") {
        const sessions = (await this.refreshSessions()).map(({
          id, agent, title, updatedAt, matchesWorkspace, branch, workspaceHint, sourceLocation,
        }) => {
          const scrub = (value: string) => scrubSecretsAndPii(
            value.replaceAll(sourceLocation, "[REDACTED:PATH]"),
            { workspaceRoot: this.workspaceDir },
          ).text;
          return {
            id, agent, title: scrub(title), updatedAt, matchesWorkspace,
            branch: branch === undefined ? undefined : scrub(branch),
            workspaceHint: workspaceHint === undefined ? undefined : scrub(workspaceHint),
          };
        });
        sendJson(res, 200, { sessions });
      } else if (route === "POST /api/launcher/start") {
        const request = await readStartRequest(req);
        const share = await this.runExclusive(async () => {
          if (this.closing) throw new Error("Launcher is closing");
          return this.launch(request);
        });
        sendJson(res, 200, share);
      } else if (route === "GET /api/launcher/active") {
        const result = await this.runExclusive(async () => {
          await this.stopInactiveShare();
          return this.active ? { active: true, share: summarize(this.active) } : { active: false };
        });
        sendJson(res, 200, result);
      } else if (route === "POST /api/launcher/stop") {
        await this.runExclusive(() => this.stopActiveShare());
        sendJson(res, 200, { stopped: true });
      } else {
        sendJson(res, 404, { error: "Not found" });
      }
    } catch (error) {
      if (res.destroyed || res.writableEnded) return;
      if (error instanceof BadRequest) {
        sendJson(res, 400, { error: error.message });
      } else {
        sendJson(res, 500, { error: "Launcher request failed" });
      }
    }
  }
}
