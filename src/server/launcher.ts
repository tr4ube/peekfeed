import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { AntigravitySessionParser } from "../adapters/antigravity.ts";
import {
  AmbiguousBindNonceError,
  IncompleteBindScanError,
  formatBindCommand,
  generateBindNonce,
  scanCandidatesForBindNonceReport,
  type BindScanFsOps,
} from "../adapters/bind.ts";
import { ClaudeSessionParser } from "../adapters/claude.ts";
import { CodexSessionParser } from "../adapters/codex.ts";
import { DirectoryConsentStore } from "../adapters/consents.ts";
import {
  analyzeDiscoveredSessions,
  discoverSessions,
  resolveExplicitSourcePath,
  type DiscoveredAgentKind,
  type DiscoveredSession,
  type DiscoverSessionsOptions,
} from "../adapters/discover.ts";
import { isWithin, verifyEventWorkspaceContainment } from "../adapters/drift-guard.ts";
import { parseGenericEventLine } from "../adapters/generic.ts";
import { JsonlFileTailer, SourceLostError } from "../adapters/jsonl-tailer.ts";
import { T3IngestState } from "../adapters/t3-thread.ts";
import { WorkspaceSensorAdapter } from "../adapters/workspace-sensor.ts";
import type { AdmissionMode, DisclosureLevel, RawAgentEvent, StreamFreshness } from "../core/model.ts";
import { SharedStreamSession } from "../core/stream.ts";
import { loadEnvLiteralsFromDirectory } from "../security/env-masker.ts";
import { scrubSecretsAndPii } from "../security/scrubber.ts";
import { CloudflareTunnelAdapter, resolveCloudflaredBinary } from "../transport/cloudflare.ts";
import { TunnelTerminationError, type TransportHandle } from "../transport/types.ts";
import { formatDiscordShareMessage } from "../web/discord.ts";
import type { LauncherPickerUiOptions } from "../web/picker-ui.ts";
import {
  defaultLauncherControlFilePath,
  writeLauncherControlFile,
} from "./control-file.ts";
import {
  DEFAULT_HOST_FILE,
  HostMetadataCleanupError,
  publishHostMetadataAsync,
  type PublishHostMetadataOptions,
} from "./host-meta.ts";
import {
  handleHostControlRoute,
  isValidRawEvent,
  isValidRawEventBatch,
  parseFlexibleDurationMs,
  PeekfeedSidecarServer,
} from "./http.ts";

const TRUSTED_PEEKFEED_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

const HOST = "127.0.0.1";
const MAX_BODY_BYTES = 64 * 1024;
const MAX_T3_INGEST_BYTES = 4 * 1024 * 1024;
const BOOTSTRAP_TTL_MS = 60_000;
const BOOTSTRAP_MAX_FAILURES = 5;
const SESSION_BEARER_TTL_MS = 15 * 60_000;
const PIN_TTL_MS = 10 * 60_000;
const MAX_PIN_GENERATIONS = 3;
const PREVIEW_TTL_MS = 5 * 60_000;
const MAX_PREVIEW_BYTES = 8 * 1024 * 1024;
const BIND_TTL_MS = 60_000;
const COMPLETED_START_TTL_MS = 5 * 60_000;
const MAX_COMPLETED_STARTS = 32;
const VERIFY_PUBLIC_ATTEMPTS = 3;
const DEFAULT_VERIFY_RETRY_DELAY_MS = 2_000;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface LauncherTunnelFactoryOptions {
  localPort: number;
  streamId: string;
  expectedLocalPort: number;
  signal?: AbortSignal;
}

export interface LauncherServerOptions {
  workspaceDir: string;
  port?: number;
  host?: string;
  discoverOptions?: DiscoverSessionsOptions;
  renderHtml: (opts: LauncherPickerUiOptions) => string;
  tunnelBinaryPath?: string;
  /** @internal Optional trusted root directory used to locate `.peekfeed/bin/cloudflared` (defaults to peekfeed's own root). */
  tunnelWorkspaceDir?: string;
  /** Optional consent store override (tests pass a temp configDir). */
  consentStore?: DirectoryConsentStore;
  consentConfigDir?: string;
  /** Optional daemon control file path override (tests pass a temp path). */
  controlFilePath?: string;
  /** Disable writing the daemon control file (default: false — always written). */
  disableControlFile?: boolean;
  /** Optional tunnel factory override for deterministic synthetic tests. */
  tunnelFactory?: (opts: LauncherTunnelFactoryOptions) => Promise<TransportHandle>;
  /** Optional fetch override for verifying `GET <publicUrl>/api/info` in tests. */
  publicInfoFetcher?: (url: string, init?: RequestInit) => Promise<Response>;
  /** Optional delay between public `/api/info` verification retries (default 2000ms). */
  verifyRetryDelayMs?: number;
  /** Optional override for bootstrap token TTL in ms (default 60_000). */
  bootstrapTtlMs?: number;
  /** Optional override for selection snapshot / pin TTL in ms (default 600_000). */
  pinTtlMs?: number;
  /** Optional override for nonce bind TTL in ms (default 60_000). */
  bindTtlMs?: number;
  /** Optional filesystem ops override for bind tail scans in deterministic synthetic tests. */
  bindScanFsOps?: BindScanFsOps;
  /** Optional session discovery override for deterministic synthetic tests. */
  discoverSessionsFn?: (opts: DiscoverSessionsOptions) => Promise<DiscoveredSession[]>;
  /** Optional clock override for deterministic synthetic tests (default Date.now). */
  now?: () => number;
  /** Optional override for max history preview byte limit (default 8 MiB). */
  maxPreviewBytes?: number;
  /** @internal Optional host metadata publication options (e.g., synthetic Darwin ACL test hooks). */
  hostMetaOptions?: PublishHostMetadataOptions;
  onShareStarted?: (info: ActiveShareSummary) => void;
  onShareStopped?: () => void;
}

export interface PendingKnockSummary {
  id: string;
  guestId: string;
  name: string;
  displayName: string;
  agentName?: string;
  knockedAt: number;
}

export interface ActiveShareSummary {
  shareId: string;
  shareUrl: string;
  localUrl: string;
  hostUiUrl: string;
  contextUrl: string;
  scope: "online" | "local";
  discordShareText: string | null;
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
  pendingKnocks: PendingKnockSummary[];
  redactionCount: number;
  paused: boolean;
  pauseReason: "workspace_drift" | "source_lost" | null;
}

export type LaunchTarget =
  | { kind: "discovered"; pin: string; id?: string }
  | { kind: "workspace_live"; title?: string; includePaths?: boolean }
  | { kind: "t3_ingest"; title?: string }
  | { kind: "demo" };

interface StartRequest {
  clientRequestId: string;
  target: LaunchTarget;
  level: DisclosureLevel;
  admissionMode: AdmissionMode;
  ttlMs: number;
  online: boolean;
  shareAll: boolean;
  previewId?: string;
  fingerprint: string;
}

interface PinnedCandidate {
  pin: string;
  identityHash: string;
  snapshotId: string;
  createdAt: number;
  session: DiscoveredSession;
}

interface SnapshotGeneration {
  snapshotId: string;
  signature: string;
  createdAt: number;
  entries: Map<string, PinnedCandidate>;
  ambiguousPins: string[];
}

interface StoredPreview {
  previewId: string;
  pin: string;
  disclosure: DisclosureLevel;
  expiresAt: number;
  maxByteOffset: number;
  maxEventCount: number;
  /** Hex SHA-256 of the exact raw bytes [0..maxByteOffset] that were previewed. */
  contentSha256: string;
}

interface ActiveBindRecord {
  nonce: string;
  command: string;
  candidates: PinnedCandidate[];
  expiresAt: number;
  matched?: PinnedCandidate;
}

interface RunningShare {
  shareId: string;
  sidecar: PeekfeedSidecarServer;
  hostToken: string;
  t3IngestState: T3IngestState;
  agent: string;
  sourceLocation?: string;
  canonicalWorkspaceRoot: string;
  transport?: TransportHandle;
  stopAdapter?: () => void | Promise<void>;
  removeHostMetadata?: () => Promise<void> | void;
  hostMetaPath?: string;
  paused: boolean;
  pauseReason: "workspace_drift" | "source_lost" | null;
}

export interface LauncherAddress {
  port: number;
  localUrl: string;
  launcherUrl: string;
  bootstrapToken: string;
  controlFilePath?: string;
}

class HttpError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function sha256Buf(input: string): Buffer {
  return createHash("sha256").update(input, "utf8").digest();
}

function safeHashEqual(candidate: string | undefined, expectedHash: Buffer | undefined): boolean {
  if (!candidate || !expectedHash) return false;
  const candidateHash = sha256Buf(candidate);
  return candidateHash.length === expectedHash.length && timingSafeEqual(candidateHash, expectedHash);
}

function hasProxyHeaders(req: IncomingMessage): boolean {
  for (const key of Object.keys(req.headers)) {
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

function isJsonContentType(req: IncomingMessage): boolean {
  const ct = req.headers["content-type"];
  if (typeof ct !== "string") return false;
  const mediaType = ct.split(";")[0]?.trim().toLowerCase();
  return mediaType === "application/json";
}

function checkSecFetchSite(req: IncomingMessage): boolean {
  const header = req.headers["sec-fetch-site"];
  if (header === undefined) return true;
  if (typeof header !== "string") return false;
  return header.trim().toLowerCase() === "same-origin";
}

function extractBearer(req: IncomingMessage): string | undefined {
  const auth = req.headers.authorization;
  if (typeof auth !== "string") return undefined;
  const match = /^Bearer +(\S+)$/i.exec(auth.trim());
  return match?.[1];
}

function sendJson(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(value));
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

async function readJsonBody(req: IncomingMessage, maxBytes = MAX_BODY_BYTES): Promise<Record<string, unknown>> {
  const text = await new Promise<string>((resolveBody, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxBytes) {
        chunks.length = 0;
        reject(new HttpError(413, "Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.once("end", () => resolveBody(Buffer.concat(chunks).toString("utf8")));
    req.once("aborted", () => reject(new HttpError(400, "Request body aborted")));
    req.once("error", reject);
  });

  if (!text.trim()) return {};
  try {
    const parsed = asRecord(JSON.parse(text));
    if (!parsed) throw new Error("Expected JSON object");
    return parsed;
  } catch {
    throw new HttpError(400, "Invalid JSON body");
  }
}

function parseStartBody(body: Record<string, unknown>): StartRequest {
  const rawReqId = body.clientRequestId;
  if (typeof rawReqId !== "string" || !UUID_RE.test(rawReqId.trim())) {
    throw new HttpError(400, "clientRequestId must be a valid UUID");
  }
  const clientRequestId = rawReqId.trim().toLowerCase();

  const target = asRecord(body.target);
  let validatedTarget: LaunchTarget;
  if (target?.kind === "discovered") {
    if (typeof target.pin !== "string" || !target.pin.trim()) {
      throw new HttpError(400, "Discovered target requires a valid pin");
    }
    validatedTarget = {
      kind: "discovered",
      pin: target.pin.trim(),
      ...(typeof target.id === "string" && target.id.trim() ? { id: target.id.trim() } : {}),
    };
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
    throw new HttpError(400, "Invalid share target");
  }

  // Mandatory API-boundary safe defaults (Host UX v3 §2):
  // level = "activity_plus_chat", admissionMode = "manual", ttl = "4h",
  // online = false, shareAll = false (from_now).
  const {
    level = "activity_plus_chat",
    admissionMode = "manual",
    ttl = "4h",
    online = false,
    shareAll = false,
    previewId,
  } = body;

  if (level !== "activity_plus_chat" && level !== "chat_only" && level !== "activity_only") {
    throw new HttpError(400, "Invalid disclosure level");
  }
  if (admissionMode !== "auto" && admissionMode !== "manual") {
    throw new HttpError(400, "Invalid admission mode");
  }
  if (typeof online !== "boolean" || typeof shareAll !== "boolean") {
    throw new HttpError(400, "online and shareAll must be booleans");
  }
  if (shareAll && validatedTarget.kind !== "discovered") {
    throw new HttpError(400, "History opt-in (shareAll) is only supported for previewed discovered transcripts");
  }
  if (previewId !== undefined && (typeof previewId !== "string" || !previewId.trim())) {
    throw new HttpError(400, "previewId must be a non-empty string when provided");
  }

  let ttlMs: number;
  try {
    ttlMs = typeof ttl === "string" ? parseFlexibleDurationMs(ttl) : 0;
  } catch {
    throw new HttpError(400, "Invalid TTL duration");
  }
  if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) {
    throw new HttpError(400, "Invalid TTL duration");
  }

  const normalizedPreviewId = typeof previewId === "string" ? previewId.trim() : undefined;
  const fingerprint = JSON.stringify({
    target: validatedTarget,
    level,
    admissionMode,
    ttlMs,
    online,
    shareAll,
    previewId: normalizedPreviewId ?? null,
  });

  return {
    clientRequestId,
    target: validatedTarget,
    level,
    admissionMode,
    ttlMs,
    online,
    shareAll,
    previewId: normalizedPreviewId,
    fingerprint,
  };
}

function createRecordParser(agent: DiscoveredAgentKind): (line: string) => RawAgentEvent[] {
  if (agent === "claude") {
    const parser = new ClaudeSessionParser();
    return (line: string) => parser.parseLine(line);
  }
  if (agent === "codex") {
    const parser = new CodexSessionParser();
    return (line: string) => parser.parseLine(line);
  }
  if (agent === "antigravity") {
    const parser = new AntigravitySessionParser();
    return (line: string) => parser.parseLine(line);
  }
  let seq = 0;
  return (line: string) => {
    seq += 1;
    const ev = parseGenericEventLine(line, seq);
    return ev ? [ev] : [];
  };
}

function checkRecordBatchContainment(
  events: readonly RawAgentEvent[],
  canonicalWorkspaceRoot: string,
): { allowed: true } | { allowed: false; offendingPath: string } {
  for (const ev of events) {
    const check = verifyEventWorkspaceContainment(ev, canonicalWorkspaceRoot);
    if (!check.allowed) {
      return { allowed: false, offendingPath: check.offendingPath };
    }
  }
  return { allowed: true };
}

function readBoundedFromOpenFd(
  fd: number,
  maxBytes: number,
): { raw: string; bytesRead: number; sha256: string } {
  if (maxBytes <= 0) {
    return { raw: "", bytesRead: 0, sha256: createHash("sha256").update(Buffer.alloc(0)).digest("hex") };
  }
  const chunks: Buffer[] = [];
  let total = 0;
  const chunkSize = Math.min(64 * 1024, maxBytes);
  while (total < maxBytes) {
    const toRead = Math.min(chunkSize, maxBytes - total);
    const buf = Buffer.alloc(toRead);
    const n = readSync(fd, buf, 0, toRead, total);
    if (n <= 0) break;
    chunks.push(n === toRead ? buf : buf.subarray(0, n));
    total += n;
  }
  const all = Buffer.concat(chunks, total);
  return {
    raw: all.toString("utf8"),
    bytesRead: total,
    sha256: createHash("sha256").update(all).digest("hex"),
  };
}

function sha256HexEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  return ba.length === 32 && bb.length === 32 && timingSafeEqual(ba, bb);
}

function summarizeShare(share: RunningShare, launcherLocalUrl: string): ActiveShareSummary {
  const { sidecar, agent, transport, hostMetaPath, shareId, paused, pauseReason } = share;
  const status = sidecar.session.getHostPreviewStatus();
  const tunnelActive = transport !== undefined;
  const shareUrl = sidecar.shareUrl;
  const localUrl = sidecar.localUrl;
  const contextUrl = `${shareUrl}/context.md`;
  const ingestUrl = `${launcherLocalUrl}/api/host/ingest`;
  const pendingKnocks: PendingKnockSummary[] = sidecar.session.listPendingKnocks().map((guest) => ({
    id: guest.guestId,
    guestId: guest.guestId,
    name: guest.guestName,
    displayName: guest.guestName,
    agentName: guest.agentName,
    knockedAt: guest.requestedAt,
  }));
  const redactionCount = sidecar.session
    .getHostPreviewEvents()
    .reduce((sum, event) => sum + (event.redactions?.count ?? 0), 0);

  return {
    shareId,
    shareUrl,
    localUrl,
    hostUiUrl: launcherLocalUrl,
    contextUrl,
    scope: tunnelActive ? "online" : "local",
    discordShareText: tunnelActive
      ? formatDiscordShareMessage({
          shareUrl,
          contextUrl,
          goal: status.currentGoal,
          admissionMode: status.admissionMode,
          state: status.state,
        })
      : null,
    admissionMode: status.admissionMode,
    disclosureLevel: status.disclosure.level,
    tunnelActive,
    title: status.title ?? "",
    agent,
    expiresAt: status.expiresAt,
    t3IngestUrl: `${ingestUrl}/t3`,
    ingestUrl,
    hostMetaPath,
    freshness: status.freshness,
    pendingKnocks,
    redactionCount,
    paused,
    pauseReason,
  };
}

interface DisposeShareResult {
  failedTransport?: TransportHandle;
  transportError?: TunnelTerminationError;
  failedHostMetaRemover?: () => Promise<void> | void;
  hostMetaError?: HostMetadataCleanupError;
}

interface PendingTransportTeardown {
  shareId: string;
  handle: Pick<TransportHandle, "close">;
  notifyOnSuccess: boolean;
  lastError: TunnelTerminationError;
}

interface PendingHostMetadataCleanup {
  shareId: string;
  remove: () => Promise<void> | void;
  notifyOnSuccess: boolean;
  lastError: HostMetadataCleanupError;
}

interface ActiveStartPreparation {
  abortController: AbortController;
  settled: Promise<void>;
  getTeardownError: () => TunnelTerminationError | HostMetadataCleanupError | undefined;
}

function extractRetryClose(reason: unknown): (() => Promise<void>) | undefined {
  let current: unknown = reason;
  for (let depth = 0; depth < 4 && current != null; depth += 1) {
    if (current instanceof TunnelTerminationError && typeof current.retryClose === "function") {
      return current.retryClose;
    }
    current = current instanceof Error ? current.cause : undefined;
  }
  return undefined;
}

function toTunnelTerminationError(reason: unknown): TunnelTerminationError {
  if (reason instanceof TunnelTerminationError) {
    return reason;
  }
  return new TunnelTerminationError(
    `Failed to close share tunnel transport: ${
      reason instanceof Error ? reason.message : String(reason)
    }`,
    { cause: reason },
  );
}

function toHostMetadataCleanupError(reason: unknown): HostMetadataCleanupError {
  if (reason instanceof HostMetadataCleanupError) {
    return reason;
  }
  return new HostMetadataCleanupError(
    `Failed to remove share host metadata: ${
      reason instanceof Error ? reason.message : String(reason)
    }`,
    { cause: reason },
  );
}

async function disposeShare(
  share: RunningShare,
  opts: { removeHostMeta?: boolean; terminateReason?: string } = {},
): Promise<DisposeShareResult> {
  share.sidecar.stopAndTerminate(opts.terminateReason ?? "stream_stopped");
  const shouldRemoveHostMeta =
    opts.removeHostMeta !== false && share.removeHostMetadata !== undefined;
  const results = await Promise.allSettled([
    shouldRemoveHostMeta
      ? Promise.resolve().then(() => share.removeHostMetadata!())
      : Promise.resolve(),
    Promise.resolve().then(() => share.stopAdapter?.()),
    Promise.resolve().then(() => share.transport?.close()),
    share.sidecar.close(),
  ]);
  const out: DisposeShareResult = {};
  const hostMetaResult = results[0];
  if (shouldRemoveHostMeta && hostMetaResult?.status === "rejected") {
    out.failedHostMetaRemover = share.removeHostMetadata;
    out.hostMetaError = toHostMetadataCleanupError(hostMetaResult.reason);
  }
  const transportResult = results[2];
  if (share.transport && transportResult?.status === "rejected") {
    out.failedTransport = share.transport;
    out.transportError = toTunnelTerminationError(transportResult.reason);
  }
  return out;
}

function canonicalDir(dirPath: string): string {
  try {
    return realpathSync.native(resolve(dirPath));
  } catch {
    return resolve(dirPath);
  }
}

export class PeekfeedLauncherServer {
  readonly controlSecret: string;
  private readonly workspaceDir: string;
  private readonly canonicalWorkspaceDir: string;
  private readonly options: LauncherServerOptions;
  private readonly consentStore: DirectoryConsentStore;
  private readonly pinSecret: Buffer;
  private readonly bootstrapTtlMs: number;
  private readonly pinTtlMs: number;
  private readonly bindTtlMs: number;
  private readonly verifyRetryDelayMs: number;
  private readonly maxPreviewBytes: number;
  private readonly now: () => number;

  private server?: Server;
  private boundPort = 0;
  private listening?: Promise<LauncherAddress>;
  private isClosing = false;
  private closing?: Promise<void>;
  private operation: Promise<unknown> = Promise.resolve();
  private lifecycleTimer?: ReturnType<typeof setInterval>;
  private removeControlFile?: () => void;
  private controlFilePath?: string;
  private pendingTransportClosures = new Set<PendingTransportTeardown>();
  private pendingHostMetadataCleanups = new Set<PendingHostMetadataCleanup>();
  private activeStartPreparations = new Set<ActiveStartPreparation>();

  // Bootstrap & sliding session bearer state (never embedded in HTML or cookies)
  private activeBootstrapHash?: Buffer;
  private activeBootstrapExpiresAt = 0;
  private activeBootstrapUsed = false;
  private bootstrapFailures = 0;
  private initialBootstrapToken = "";

  private activeSessionBearerHash?: Buffer;
  private activeSessionBearerExpiresAt = 0;

  // Source pinning (last 3 generations, 10m TTL) + explicit pasted paths
  private snapshotGenerations: SnapshotGeneration[] = [];
  private explicitPins = new Map<string, PinnedCandidate>();

  // History previews (5m TTL) & Nonce binds (60s TTL)
  private previews = new Map<string, StoredPreview>();
  private activeBinds = new Map<string, ActiveBindRecord>();

  // Prepare-then-swap idempotency & revocation cancellation tracking
  private inFlightStart?: {
    clientRequestId: string;
    fingerprint: string;
    sourceLocation?: string;
    agent?: string;
    cancelledByRevoke: boolean;
    promise: Promise<ActiveShareSummary>;
  };
  private completedStarts = new Map<string, { fingerprint: string; summary: ActiveShareSummary; at: number }>();

  // Committed active share
  private active?: RunningShare;

  constructor(options: LauncherServerOptions) {
    if (options.host !== undefined && options.host !== HOST) {
      throw new Error("Launcher host must be 127.0.0.1");
    }
    this.options = options;
    this.workspaceDir = resolve(options.workspaceDir);
    this.canonicalWorkspaceDir = canonicalDir(this.workspaceDir);
    this.consentStore =
      options.consentStore ?? new DirectoryConsentStore({ configDir: options.consentConfigDir });
    this.controlSecret = randomBytes(32).toString("hex");
    this.pinSecret = randomBytes(32);
    this.bootstrapTtlMs = options.bootstrapTtlMs ?? BOOTSTRAP_TTL_MS;
    this.pinTtlMs = options.pinTtlMs ?? PIN_TTL_MS;
    this.bindTtlMs = options.bindTtlMs ?? BIND_TTL_MS;
    this.verifyRetryDelayMs = options.verifyRetryDelayMs ?? DEFAULT_VERIFY_RETRY_DELAY_MS;
    this.maxPreviewBytes = options.maxPreviewBytes ?? MAX_PREVIEW_BYTES;
    this.now = options.now ?? Date.now;
    this.initialBootstrapToken = this.mintBootstrapToken().token;
  }

  get localUrl(): string {
    return `http://${HOST}:${this.boundPort}`;
  }

  get launcherUrl(): string {
    return `${this.localUrl}/#bootstrap=${encodeURIComponent(this.initialBootstrapToken)}`;
  }

  private mintBootstrapToken(): { token: string; expiresAt: number } {
    const token = randomBytes(32).toString("hex");
    const expiresAt = this.now() + this.bootstrapTtlMs;
    this.activeBootstrapHash = sha256Buf(token);
    this.activeBootstrapExpiresAt = expiresAt;
    this.activeBootstrapUsed = false;
    this.bootstrapFailures = 0;
    return { token, expiresAt };
  }

  private mintSessionBearer(): { sessionBearer: string; expiresAt: number } {
    const sessionBearer = randomBytes(32).toString("hex");
    const expiresAt = this.now() + SESSION_BEARER_TTL_MS;
    this.activeSessionBearerHash = sha256Buf(sessionBearer);
    this.activeSessionBearerExpiresAt = expiresAt;
    return { sessionBearer, expiresAt };
  }

  private isValidSessionBearer(token: string | undefined): boolean {
    if (!token || !this.activeSessionBearerHash) return false;
    if (this.now() > this.activeSessionBearerExpiresAt) {
      this.activeSessionBearerHash = undefined;
      this.activeSessionBearerExpiresAt = 0;
      return false;
    }
    return safeHashEqual(token, this.activeSessionBearerHash);
  }

  start(): Promise<LauncherAddress> {
    if (this.isClosing) return Promise.reject(new Error("Launcher is closed"));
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
        this.activeBootstrapExpiresAt = this.now() + this.bootstrapTtlMs;

        if (!this.options.disableControlFile) {
          try {
            const path = this.options.controlFilePath ?? defaultLauncherControlFilePath(this.workspaceDir);
            this.removeControlFile = writeLauncherControlFile(path, {
              pid: process.pid,
              port: this.boundPort,
              localUrl: this.localUrl,
              controlSecret: this.controlSecret,
              workspaceDir: this.canonicalWorkspaceDir,
              startedAt: this.now(),
            });
            this.controlFilePath = path;
          } catch (err) {
            server.close();
            reject(err instanceof Error ? err : new Error(String(err)));
            return;
          }
        }

        this.lifecycleTimer = setInterval(() => {
          if (this.active && this.active.sidecar.session.getState() !== "active") {
            void this.runExclusive(() => this.stopInactiveShare()).catch(() => undefined);
          }
        }, 1000);
        this.lifecycleTimer.unref?.();

        resolveAddress({
          port: this.boundPort,
          localUrl: this.localUrl,
          launcherUrl: this.launcherUrl,
          bootstrapToken: this.initialBootstrapToken,
          controlFilePath: this.controlFilePath,
        });
      });
    }).catch((error) => {
      this.listening = undefined;
      this.server = undefined;
      throw error;
    });
    return this.listening;
  }

  getPendingTransportTeardownCount(): number {
    return this.pendingTransportClosures.size;
  }

  getPendingHostMetadataCleanupCount(): number {
    return this.pendingHostMetadataCleanups.size;
  }

  retryPendingTransportTeardowns(): Promise<void> {
    return this.runExclusive(async () => {
      const err = await this.flushPendingTransportClosures(Array.from(this.pendingTransportClosures));
      if (err) {
        throw err;
      }
    });
  }

  retryPendingHostMetadataCleanups(): Promise<void> {
    return this.runExclusive(async () => {
      const err = await this.flushPendingHostMetadataCleanups(
        Array.from(this.pendingHostMetadataCleanups),
      );
      if (err) {
        throw err;
      }
    });
  }

  close(): Promise<void> {
    if (this.closing) return this.closing;
    this.isClosing = true;
    const pending = this.shutdown().catch((err) => {
      if (this.closing === pending) {
        this.closing = undefined;
      }
      throw err;
    });
    this.closing = pending;
    return pending;
  }

  private async shutdown(): Promise<void> {
    await this.listening?.catch(() => undefined);
    clearInterval(this.lifecycleTimer);
    this.lifecycleTimer = undefined;
    this.removeControlFile?.();
    this.removeControlFile = undefined;
    const previouslyPending = Array.from(this.pendingTransportClosures);
    const previouslyPendingHostMeta = Array.from(this.pendingHostMetadataCleanups);
    const srv = this.server;
    this.server = undefined;
    const closeHttpServer = async (): Promise<void> => {
      if (!srv) {
        return;
      }
      await new Promise<void>((done) => {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          done();
        };
        try {
          srv.close(finish);
          srv.closeAllConnections();
        } catch {
          finish();
        }
      });
    };

    const drainAndStop = async (): Promise<void> => {
      // Cancel and await all in-flight start preparations OUTSIDE runExclusive() so a
      // candidate waiting to commit inside runExclusive() can never deadlock shutdown,
      // and so any detached tunnel started during prepareAndCommitStart() is fully
      // cancelled and disposed (or tracked as a retryable pending teardown) before close() settles.
      let inFlightTeardownError: TunnelTerminationError | HostMetadataCleanupError | undefined;
      while (this.activeStartPreparations.size > 0) {
        const batch = Array.from(this.activeStartPreparations);
        for (const prep of batch) {
          prep.abortController.abort();
        }
        await Promise.allSettled(batch.map((prep) => prep.settled));
        for (const prep of batch) {
          inFlightTeardownError ??= prep.getTeardownError();
        }
      }

      let stopError: unknown;
      try {
        await this.runExclusive(() =>
          this.stopActiveShare(previouslyPending, previouslyPendingHostMeta),
        );
      } catch (err) {
        stopError = err;
      }

      if (stopError !== undefined) {
        throw stopError;
      }
      if (inFlightTeardownError !== undefined) {
        throw inFlightTeardownError;
      }
      const remainingPending = this.pendingTransportClosures.values().next().value;
      if (remainingPending) {
        throw remainingPending.lastError;
      }
      const remainingHostMeta = this.pendingHostMetadataCleanups.values().next().value;
      if (remainingHostMeta) {
        throw remainingHostMeta.lastError;
      }
    };

    try {
      await drainAndStop();
    } finally {
      await closeHttpServer();
    }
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
      workspaceDir: this.options.tunnelWorkspaceDir ?? TRUSTED_PEEKFEED_ROOT,
      untrustedWorkspaceDirs: [this.options.workspaceDir],
    });
  }

  private computeIdentityHash(session: DiscoveredSession): string {
    const payload = [
      session.agent,
      session.sourceLocation,
      String(session.dev ?? ""),
      String(session.ino ?? ""),
      session.resolvedWorkspaceDir ?? "",
      String(session.wsDev ?? ""),
      String(session.wsIno ?? ""),
    ].join("|");
    return createHmac("sha256", this.pinSecret).update(payload).digest("hex").slice(0, 24);
  }

  private computePin(snapshotId: string, session: DiscoveredSession): string {
    const payload = [
      snapshotId,
      session.agent,
      session.sourceLocation,
      String(session.dev ?? ""),
      String(session.ino ?? ""),
      session.resolvedWorkspaceDir ?? "",
      String(session.wsDev ?? ""),
      String(session.wsIno ?? ""),
    ].join("|");
    return createHmac("sha256", this.pinSecret).update(payload).digest("hex").slice(0, 32);
  }

  private pruneExpiredState(now = this.now()): void {
    this.snapshotGenerations = this.snapshotGenerations
      .filter((gen) => now - gen.createdAt <= this.pinTtlMs)
      .slice(-MAX_PIN_GENERATIONS);

    for (const [pin, entry] of this.explicitPins) {
      if (now - entry.createdAt > this.pinTtlMs) {
        this.explicitPins.delete(pin);
      }
    }
    for (const [id, preview] of this.previews) {
      if (preview.expiresAt <= now) {
        this.previews.delete(id);
      }
    }
    for (const [nonce, bind] of this.activeBinds) {
      if (bind.expiresAt <= now) {
        this.activeBinds.delete(nonce);
      }
    }
    for (const [reqId, completed] of this.completedStarts) {
      if (now - completed.at > COMPLETED_START_TTL_MS) {
        this.completedStarts.delete(reqId);
      }
    }
  }

  private sanitizeSessionForClient(session: DiscoveredSession, pin: string, identityHash: string) {
    const scrub = (value: string) =>
      scrubSecretsAndPii(value.replaceAll(session.sourceLocation, "[REDACTED:PATH]"), {
        workspaceRoot: this.workspaceDir,
      }).text;
    return {
      id: session.id,
      pin,
      identityHash,
      shortId: `sess_${session.id.slice(0, 6)}`,
      agent: session.agent,
      title: scrub(session.title),
      updatedAt: session.updatedAt,
      matchesWorkspace: session.matchesWorkspace,
      resolvable: session.resolvable ?? Boolean(session.resolvedWorkspaceDir),
      branch: session.branch === undefined ? undefined : scrub(session.branch),
      workspaceHint: session.workspaceHint === undefined ? undefined : scrub(session.workspaceHint),
    };
  }

  private async refreshSessionsSnapshot() {
    this.pruneExpiredState();
    const rawSessions = await (this.options.discoverSessionsFn ?? discoverSessions)({
      ...this.options.discoverOptions,
      workspaceDir: this.workspaceDir,
      consentStore: this.consentStore,
    });
    const analyzed = analyzeDiscoveredSessions(rawSessions);
    const now = this.now();

    const identities = analyzed.sessions.map((s) => this.computeIdentityHash(s));
    const signature = JSON.stringify({
      identities: [...identities].sort(),
      ambiguous: analyzed.ambiguous,
      ambiguousIds: [...analyzed.ambiguousIds].sort(),
      focusId: analyzed.focusId,
    });

    const latest = this.snapshotGenerations[this.snapshotGenerations.length - 1];
    const reuseLatest =
      latest !== undefined &&
      latest.signature === signature &&
      now - latest.createdAt <= this.pinTtlMs;

    const snapshotId = reuseLatest ? latest.snapshotId : randomBytes(8).toString("hex");
    const entries = new Map<string, PinnedCandidate>();
    const idToPin = new Map<string, string>();

    const clientSessions = analyzed.sessions.map((session, idx) => {
      const identityHash = identities[idx]!;
      const pin = this.computePin(snapshotId, session);
      entries.set(pin, { pin, identityHash, snapshotId, createdAt: now, session });
      idToPin.set(session.id, pin);
      return this.sanitizeSessionForClient(session, pin, identityHash);
    });

    const ambiguousPins = analyzed.ambiguousIds
      .map((id) => idToPin.get(id))
      .filter((pin): pin is string => Boolean(pin));
    const focus = analyzed.focusId ? (idToPin.get(analyzed.focusId) ?? null) : null;

    if (reuseLatest) {
      latest.entries = entries;
      latest.ambiguousPins = ambiguousPins;
    } else {
      this.snapshotGenerations.push({
        snapshotId,
        signature,
        createdAt: now,
        entries,
        ambiguousPins,
      });
      if (this.snapshotGenerations.length > MAX_PIN_GENERATIONS) {
        this.snapshotGenerations = this.snapshotGenerations.slice(-MAX_PIN_GENERATIONS);
      }
    }

    return {
      snapshotId,
      sessions: clientSessions,
      ambiguous: analyzed.ambiguous,
      ambiguousPins,
      focus,
    };
  }

  private isSnapshotPinActive(pin: string, now = this.now()): boolean {
    this.pruneExpiredState(now);
    for (let i = this.snapshotGenerations.length - 1; i >= 0; i -= 1) {
      if (this.snapshotGenerations[i]!.entries.has(pin)) {
        return true;
      }
    }
    return false;
  }

  private findActiveBindCandidate(
    target: PinnedCandidate,
    now = this.now(),
  ): { candidate: PinnedCandidate; pinRefreshed: boolean } | undefined {
    this.pruneExpiredState(now);
    for (let i = this.snapshotGenerations.length - 1; i >= 0; i -= 1) {
      const exact = this.snapshotGenerations[i]!.entries.get(target.pin);
      if (exact) {
        return { candidate: exact, pinRefreshed: false };
      }
    }
    for (let i = this.snapshotGenerations.length - 1; i >= 0; i -= 1) {
      for (const entry of this.snapshotGenerations[i]!.entries.values()) {
        if (
          entry.identityHash === target.identityHash &&
          entry.session.agent === target.session.agent &&
          entry.session.sourceLocation === target.session.sourceLocation
        ) {
          if (
            entry.session.resolvable === false ||
            !entry.session.resolvedWorkspaceDir ||
            !this.verifyBindCandidateIdentity(entry)
          ) {
            continue;
          }
          return { candidate: entry, pinRefreshed: true };
        }
      }
    }
    return undefined;
  }

  private async resolveUsableBindCandidate(
    nonce: string,
    record: ActiveBindRecord,
    target: PinnedCandidate,
  ): Promise<
    | { status: "ok"; candidate: PinnedCandidate; pinRefreshed: boolean }
    | { status: "consent_revoked" }
    | { status: "ambiguous" }
    | { status: "incomplete_scan" }
    | { status: "expired" }
    | { status: "stale" }
  > {
    const evictRecord = () => {
      if (this.activeBinds.get(nonce) === record) {
        this.activeBinds.delete(nonce);
      }
    };
    const checkNonceValid = (now: number): "ok" | "expired" | "stale" => {
      if (record.expiresAt <= now) {
        evictRecord();
        this.pruneExpiredState(now);
        return "expired";
      }
      if (this.activeBinds.get(nonce) !== record) {
        return "stale";
      }
      return "ok";
    };

    // Recheck both nonce and pin expiration with a fresh timestamp AFTER the candidate scan
    // so the fast path can never return an already-expired pin or nonce.
    const postScanNow = this.now();
    const preFastStatus = checkNonceValid(postScanNow);
    if (preFastStatus !== "ok") {
      return { status: preFastStatus };
    }

    const existing = this.findActiveBindCandidate(target, postScanNow);
    if (existing) {
      const afterExistingNow = this.now();
      const postFastStatus = checkNonceValid(afterExistingNow);
      if (postFastStatus !== "ok") {
        return { status: postFastStatus };
      }
      if (this.isSnapshotPinActive(existing.candidate.pin, afterExistingNow)) {
        return { status: "ok", ...existing };
      }
    }

    try {
      await this.refreshSessionsSnapshot();
    } catch {
      const errNow = this.now();
      if (checkNonceValid(errNow) === "expired") {
        return { status: "expired" };
      }
      evictRecord();
      return { status: "stale" };
    }

    for (const c of record.candidates) {
      if (c.session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(c.session.sourceLocation)) {
        evictRecord();
        return { status: "consent_revoked" };
      }
    }
    const postRefreshNow = this.now();
    const postRefreshNonceStatus = checkNonceValid(postRefreshNow);
    if (postRefreshNonceStatus !== "ok") {
      return { status: postRefreshNonceStatus };
    }
    if (record.matched && record.matched !== target) {
      evictRecord();
      return { status: "ambiguous" };
    }

    // Re-scan the original candidate set after the discovery await so transcript changes
    // during discovery (e.g. a second candidate acquiring the nonce or any candidate
    // becoming unreadable/changed) cannot produce a stale unique-match decision.
    let postRefreshScan: ReturnType<
      typeof scanCandidatesForBindNonceReport<{
        sourceLocation: string;
        agent: DiscoveredAgentKind;
        dev?: number;
        ino?: number;
        candidate: PinnedCandidate;
      }>
    >;
    try {
      postRefreshScan = scanCandidatesForBindNonceReport(
        nonce,
        record.candidates.map((c) => ({
          sourceLocation: c.session.sourceLocation,
          agent: c.session.agent,
          dev: c.session.dev,
          ino: c.session.ino,
          candidate: c,
        })),
        undefined,
        this.options.bindScanFsOps,
      );
    } catch (err) {
      if (err instanceof AmbiguousBindNonceError) {
        evictRecord();
        return { status: "ambiguous" };
      }
      if (err instanceof IncompleteBindScanError) {
        evictRecord();
        return { status: "incomplete_scan" };
      }
      throw err;
    }

    const postRescanNow = this.now();
    const postRescanNonceStatus = checkNonceValid(postRescanNow);
    if (postRescanNonceStatus !== "ok") {
      return { status: postRescanNonceStatus };
    }
    if (postRefreshScan.match && postRefreshScan.match.candidate !== target) {
      evictRecord();
      return { status: "ambiguous" };
    }
    if (postRefreshScan.unreadableCandidates > 0) {
      evictRecord();
      return { status: "incomplete_scan" };
    }
    if (!postRefreshScan.match && record.matched !== target) {
      evictRecord();
      return { status: "incomplete_scan" };
    }
    if (!record.candidates.every((c) => this.verifyBindCandidateIdentity(c))) {
      evictRecord();
      return { status: "incomplete_scan" };
    }

    const refreshed = this.findActiveBindCandidate(target, postRescanNow);
    if (!refreshed) {
      evictRecord();
      return { status: "stale" };
    }
    if (
      refreshed.candidate.session.agent === "antigravity" &&
      !this.isAntigravitySourceAuthorized(refreshed.candidate.session.sourceLocation)
    ) {
      evictRecord();
      return { status: "consent_revoked" };
    }

    const finalNow = this.now();
    const finalNonceStatus = checkNonceValid(finalNow);
    if (finalNonceStatus !== "ok") {
      return { status: finalNonceStatus };
    }
    if (!this.isSnapshotPinActive(refreshed.candidate.pin, finalNow)) {
      evictRecord();
      return { status: "stale" };
    }
    return { status: "ok", ...refreshed };
  }

  private lookupPin(pin: string): PinnedCandidate {
    this.pruneExpiredState();
    for (let i = this.snapshotGenerations.length - 1; i >= 0; i -= 1) {
      const found = this.snapshotGenerations[i]!.entries.get(pin);
      if (found) return found;
    }
    const explicit = this.explicitPins.get(pin);
    if (explicit) return explicit;
    throw new HttpError(409, "stale_selection", "stale_selection");
  }

  private isAntigravitySourceAuthorized(sourceLocation: string): boolean {
    const explicitBrainDir = this.options.discoverOptions?.antigravityBrainDir;
    if (explicitBrainDir) {
      const canonicalBrain = canonicalDir(explicitBrainDir);
      if (isWithin(canonicalBrain, sourceLocation)) return true;
    }
    const grants = this.consentStore.list();
    return grants.some(
      (grant) =>
        grant.agent === "antigravity" &&
        isWithin(grant.realpath, sourceLocation) &&
        this.consentStore.hasValidConsent("antigravity", grant.realpath),
    );
  }

  /**
   * Revalidates a pinned candidate on disk using `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat`
   * and returns the verified open file descriptor (caller owns and MUST close it once).
   */
  private openVerifiedPinnedCandidate(candidate: PinnedCandidate): {
    fd: number;
    size: number;
    dev: number;
    ino: number;
    canonicalWorkspaceRoot: string;
  } {
    const { session } = candidate;
    if (session.resolvable === false || !session.resolvedWorkspaceDir) {
      throw new HttpError(
        422,
        "Cannot verify workspace boundary for this session; launch peekfeed from its workspace or resolve a verified session",
        "unresolvable_workspace",
      );
    }
    if (session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(session.sourceLocation)) {
      throw new HttpError(409, "stale_selection", "consent_revoked");
    }

    let realPath: string;
    try {
      realPath = realpathSync.native(session.sourceLocation);
    } catch {
      throw new HttpError(409, "stale_selection", "source_missing");
    }
    if (realPath !== session.sourceLocation) {
      throw new HttpError(409, "stale_selection", "source_changed");
    }

    let fd: number;
    try {
      fd = openSync(
        session.sourceLocation,
        constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
      );
    } catch {
      throw new HttpError(409, "stale_selection", "source_unreadable");
    }

    try {
      const st = fstatSync(fd);
      if (!st.isFile() || st.nlink === 0) {
        throw new HttpError(409, "stale_selection", "source_invalid");
      }
      if (session.dev !== undefined && st.dev !== session.dev) {
        throw new HttpError(409, "stale_selection", "source_changed");
      }
      if (session.ino !== undefined && st.ino !== session.ino) {
        throw new HttpError(409, "stale_selection", "source_changed");
      }

      const wsReal = realpathSync.native(session.resolvedWorkspaceDir);
      const wsStat = statSync(wsReal);
      if (!wsStat.isDirectory()) {
        throw new HttpError(409, "stale_selection", "workspace_changed");
      }
      if (session.wsDev !== undefined && wsStat.dev !== session.wsDev) {
        throw new HttpError(409, "stale_selection", "workspace_changed");
      }
      if (session.wsIno !== undefined && wsStat.ino !== session.wsIno) {
        throw new HttpError(409, "stale_selection", "workspace_changed");
      }

      return {
        fd,
        size: st.size,
        dev: st.dev,
        ino: st.ino,
        canonicalWorkspaceRoot: wsReal,
      };
    } catch (err) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
      throw err;
    }
  }

  /**
   * Revalidates a bind candidate's file and workspace identity on disk without leaking an open fd.
   * Used to fail closed when retrieving a cached bind match on poll retry.
   */
  private verifyBindCandidateIdentity(candidate: PinnedCandidate): boolean {
    const { session } = candidate;
    if (session.resolvable === false) {
      return false;
    }
    let fd: number | undefined;
    try {
      if (realpathSync.native(session.sourceLocation) !== session.sourceLocation) {
        return false;
      }
      fd = openSync(
        session.sourceLocation,
        constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0),
      );
      const st = fstatSync(fd);
      if (!st.isFile() || st.nlink === 0) {
        return false;
      }
      if (session.dev !== undefined && st.dev !== session.dev) {
        return false;
      }
      if (session.ino !== undefined && st.ino !== session.ino) {
        return false;
      }
      const pathStat = lstatSync(session.sourceLocation);
      if (pathStat.isSymbolicLink() || !pathStat.isFile() || pathStat.nlink === 0) {
        return false;
      }
      if (pathStat.dev !== st.dev || pathStat.ino !== st.ino) {
        return false;
      }
      if (realpathSync.native(session.sourceLocation) !== session.sourceLocation) {
        return false;
      }
      if (session.resolvedWorkspaceDir) {
        const wsReal = realpathSync.native(session.resolvedWorkspaceDir);
        const wsStat = statSync(wsReal);
        if (!wsStat.isDirectory()) {
          return false;
        }
        if (session.wsDev !== undefined && wsStat.dev !== session.wsDev) {
          return false;
        }
        if (session.wsIno !== undefined && wsStat.ino !== session.wsIno) {
          return false;
        }
      }
      return true;
    } catch {
      return false;
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // ignore
        }
      }
    }
  }

  private notifyShareStoppedSafe(): void {
    try {
      this.options.onShareStopped?.();
    } catch {
      // Listener failures cannot interrupt resource cleanup.
    }
  }

  private hasPendingCleanupForShare(shareId: string): boolean {
    for (const entry of this.pendingTransportClosures) {
      if (entry.shareId === shareId) return true;
    }
    for (const entry of this.pendingHostMetadataCleanups) {
      if (entry.shareId === shareId) return true;
    }
    return false;
  }

  private async disposeAndTrackTransport(
    share: RunningShare,
    opts: { removeHostMeta?: boolean; terminateReason?: string; notifyOnStop?: boolean },
  ): Promise<TunnelTerminationError | HostMetadataCleanupError | undefined> {
    const result = await disposeShare(share, {
      removeHostMeta: opts.removeHostMeta,
      terminateReason: opts.terminateReason,
    });
    const notifyOnSuccess = opts.notifyOnStop !== false;
    let transportError: TunnelTerminationError | undefined;
    let hostMetaError: HostMetadataCleanupError | undefined;
    if (result.failedTransport) {
      transportError =
        result.transportError ??
        toTunnelTerminationError(new Error("Failed to close share tunnel transport"));
      this.pendingTransportClosures.add({
        shareId: share.shareId,
        handle: result.failedTransport,
        notifyOnSuccess,
        lastError: transportError,
      });
    }
    if (result.failedHostMetaRemover) {
      hostMetaError =
        result.hostMetaError ??
        toHostMetadataCleanupError(new Error("Failed to remove share host metadata"));
      this.pendingHostMetadataCleanups.add({
        shareId: share.shareId,
        remove: result.failedHostMetaRemover,
        notifyOnSuccess,
        lastError: hostMetaError,
      });
    }
    if (transportError || hostMetaError) {
      return transportError ?? hostMetaError;
    }
    if (notifyOnSuccess) {
      this.notifyShareStoppedSafe();
    }
    return undefined;
  }

  private async flushPendingTransportClosures(
    entries: readonly PendingTransportTeardown[],
  ): Promise<TunnelTerminationError | undefined> {
    let firstError: TunnelTerminationError | undefined;
    for (const entry of entries) {
      if (!this.pendingTransportClosures.has(entry)) {
        continue;
      }
      try {
        await entry.handle.close();
        this.pendingTransportClosures.delete(entry);
        if (entry.notifyOnSuccess && !this.hasPendingCleanupForShare(entry.shareId)) {
          this.notifyShareStoppedSafe();
        }
      } catch (err) {
        const teardownErr = toTunnelTerminationError(err);
        entry.lastError = teardownErr;
        firstError ??= teardownErr;
      }
    }
    return firstError;
  }

  private async flushPendingHostMetadataCleanups(
    entries: readonly PendingHostMetadataCleanup[],
  ): Promise<HostMetadataCleanupError | undefined> {
    let firstError: HostMetadataCleanupError | undefined;
    for (const entry of entries) {
      if (!this.pendingHostMetadataCleanups.has(entry)) {
        continue;
      }
      try {
        await entry.remove();
        this.pendingHostMetadataCleanups.delete(entry);
        if (entry.notifyOnSuccess && !this.hasPendingCleanupForShare(entry.shareId)) {
          this.notifyShareStoppedSafe();
        }
      } catch (err) {
        const cleanupErr = toHostMetadataCleanupError(err);
        entry.lastError = cleanupErr;
        firstError ??= cleanupErr;
      }
    }
    return firstError;
  }

  private async stopActiveShare(
    previouslyPending: readonly PendingTransportTeardown[] = Array.from(
      this.pendingTransportClosures,
    ),
    previouslyPendingHostMeta: readonly PendingHostMetadataCleanup[] = Array.from(
      this.pendingHostMetadataCleanups,
    ),
  ): Promise<void> {
    const share = this.active;
    let teardownError: TunnelTerminationError | HostMetadataCleanupError | undefined;
    if (share) {
      this.active = undefined;
      teardownError = await this.disposeAndTrackTransport(share, {
        removeHostMeta: true,
        terminateReason: "stream_stopped",
        notifyOnStop: true,
      });
    }
    const pendingTransportError = await this.flushPendingTransportClosures(previouslyPending);
    const pendingHostMetaError = await this.flushPendingHostMetadataCleanups(
      previouslyPendingHostMeta,
    );
    const finalError = teardownError ?? pendingTransportError ?? pendingHostMetaError;
    if (finalError) {
      throw finalError;
    }
  }

  private async stopInactiveShare(): Promise<void> {
    if (this.active && this.active.sidecar.session.getState() !== "active") {
      await this.stopActiveShare();
    }
  }

  private raceWithAbort<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
    if (!signal) {
      return promise;
    }
    if (signal.aborted) {
      return Promise.reject(new HttpError(503, "Launcher is closing"));
    }
    return new Promise<T>((resolveRace, rejectRace) => {
      const onAbort = () => {
        rejectRace(new HttpError(503, "Launcher is closing"));
      };
      signal.addEventListener("abort", onAbort, { once: true });
      promise.then(
        (value) => {
          signal.removeEventListener("abort", onAbort);
          resolveRace(value);
        },
        (err) => {
          signal.removeEventListener("abort", onAbort);
          rejectRace(err);
        },
      );
    });
  }

  private async verifyPublicInfo(
    publicUrl: string,
    expectedStreamId: string,
    signal?: AbortSignal,
  ): Promise<boolean> {
    const fetcher = this.options.publicInfoFetcher ?? fetch;
    const targetUrl = `${publicUrl.replace(/\/+$/, "")}/api/info`;
    for (let attempt = 0; attempt < VERIFY_PUBLIC_ATTEMPTS; attempt += 1) {
      if (signal?.aborted || this.isClosing) {
        return false;
      }
      const timeoutSignal = AbortSignal.timeout(4000);
      const attemptSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;
      try {
        const fetchPromise = Promise.resolve().then(() =>
          fetcher(targetUrl, {
            method: "GET",
            signal: attemptSignal,
          }),
        );
        // Prevent unhandled rejections if abort wins the race while a custom fetcher ignores `signal`.
        void fetchPromise.catch(() => undefined);

        const res = await this.raceWithAbort(fetchPromise, signal);
        if (signal?.aborted || this.isClosing) {
          return false;
        }
        if (res.ok) {
          const jsonPromise = res.json() as Promise<{ streamId?: unknown }>;
          void jsonPromise.catch(() => undefined);
          const data = await this.raceWithAbort(jsonPromise, signal);
          if (data && data.streamId === expectedStreamId) {
            return true;
          }
        }
      } catch {
        if (signal?.aborted || this.isClosing) {
          return false;
        }
        // Retry until attempts exhausted.
      }
      if (attempt < VERIFY_PUBLIC_ATTEMPTS - 1 && this.verifyRetryDelayMs > 0) {
        if (signal?.aborted || this.isClosing) {
          return false;
        }
        await new Promise<void>((resolveDelay) => {
          const onAbort = () => {
            clearTimeout(timer);
            resolveDelay();
          };
          const timer = setTimeout(() => {
            signal?.removeEventListener("abort", onAbort);
            resolveDelay();
          }, this.verifyRetryDelayMs);
          signal?.addEventListener("abort", onAbort, { once: true });
        });
      }
    }
    return false;
  }

  /**
   * Prepare-then-swap launch (Spec §6):
   * Builds and verifies candidate B completely WITHOUT disturbing active share A,
   * then commits inside `runExclusive` (revalidating consent & publishing host.json
   * BEFORE synchronously stopping A's SSE/long-polls).
   */
  private async prepareAndCommitStart(
    request: StartRequest,
    inFlightMeta: { cancelledByRevoke: boolean; sourceLocation?: string; agent?: string },
    signal?: AbortSignal,
  ): Promise<ActiveShareSummary> {
    if (this.isClosing || signal?.aborted) {
      throw new HttpError(503, "Launcher is closing");
    }
    if (this.pendingTransportClosures.size > 0 || this.pendingHostMetadataCleanups.size > 0) {
      await this.runExclusive(async () => {
        const pendingTransportErr = await this.flushPendingTransportClosures(
          Array.from(this.pendingTransportClosures),
        );
        const pendingHostMetaErr = await this.flushPendingHostMetadataCleanups(
          Array.from(this.pendingHostMetadataCleanups),
        );
        const pendingErr = pendingTransportErr ?? pendingHostMetaErr;
        if (pendingErr) {
          throw pendingErr;
        }
      });
      if (this.isClosing || signal?.aborted) {
        throw new HttpError(503, "Launcher is closing");
      }
    }
    const { target, level, admissionMode, ttlMs, online, shareAll, previewId } = request;

    let pinnedCandidate: PinnedCandidate | undefined;
    let verifiedInfo:
      | { size: number; dev: number; ino: number; canonicalWorkspaceRoot: string }
      | undefined;
    let openFd: number | undefined;
    const closeOpenFd = () => {
      if (openFd !== undefined) {
        const fd = openFd;
        openFd = undefined;
        try {
          closeSync(fd);
        } catch {
          // ignore
        }
      }
    };
    let boundPreview: StoredPreview | undefined;

    if (target.kind === "discovered") {
      pinnedCandidate = this.lookupPin(target.pin);
      inFlightMeta.sourceLocation = pinnedCandidate.session.sourceLocation;
      inFlightMeta.agent = pinnedCandidate.session.agent;

      if (shareAll) {
        this.pruneExpiredState();
        const preview = previewId ? this.previews.get(previewId) : undefined;
        if (
          !preview ||
          preview.expiresAt <= this.now() ||
          preview.pin !== pinnedCandidate.pin ||
          preview.disclosure !== level
        ) {
          throw new HttpError(409, "preview_mismatch", "preview_mismatch");
        }
        boundPreview = preview;
      }
      const opened = this.openVerifiedPinnedCandidate(pinnedCandidate);
      openFd = opened.fd;
      verifiedInfo = {
        size: opened.size,
        dev: opened.dev,
        ino: opened.ino,
        canonicalWorkspaceRoot: opened.canonicalWorkspaceRoot,
      };
    }

    const useCustomTunnelFactory = typeof this.options.tunnelFactory === "function";
    const binaryPath = online && !useCustomTunnelFactory ? this.tunnelBinary() : undefined;
    if (online && !useCustomTunnelFactory && !binaryPath) {
      closeOpenFd();
      throw new HttpError(400, "Cloudflare tunnel is unavailable");
    }

    const now = this.now();
    const discovered = pinnedCandidate?.session;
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
    const redactionWorkspace = verifiedInfo?.canonicalWorkspaceRoot ?? this.canonicalWorkspaceDir;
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
      this.controlSecret,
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

    // Physical L2 guest-only listener: /host, /api/host/*, /api/launcher/* return 404 before auth.
    const sidecar = new PeekfeedSidecarServer({
      session,
      hostToken,
      listenerMode: "guest_only",
    });

    const prepared: RunningShare = {
      shareId: session.id,
      sidecar,
      hostToken,
      t3IngestState: new T3IngestState(),
      agent,
      sourceLocation: discovered?.sourceLocation,
      canonicalWorkspaceRoot: redactionWorkspace,
      paused: false,
      pauseReason: null,
    };

    try {
      if (discovered && verifiedInfo && openFd !== undefined) {
        let initialOffset = verifiedInfo.size;
        try {
          if (shareAll && boundPreview) {
            if (verifiedInfo.size < boundPreview.maxByteOffset) {
              throw new HttpError(409, "stale_selection", "source_shrunk");
            }
            const { raw, bytesRead, sha256 } = readBoundedFromOpenFd(openFd, boundPreview.maxByteOffset);
            // Bind to previewed CONTENT, not just offset/inode: same-length in-place rewrites must fail
            // BEFORE any event is ingested.
            if (bytesRead !== boundPreview.maxByteOffset || !sha256HexEqual(sha256, boundPreview.contentSha256)) {
              throw new HttpError(409, "preview_mismatch", "preview_mismatch");
            }
            initialOffset = bytesRead;
            const parseLine = createRecordParser(discovered.agent);
            let ingested = 0;
            for (const rawLine of raw.split(/\r?\n/)) {
              const trimmed = rawLine.trim();
              if (!trimmed) continue;
              const recordEvents = parseLine(trimmed);
              if (recordEvents.length === 0) continue;
              // Record-level drift guard BEFORE emitting any event from this record (H3).
              const batchCheck = checkRecordBatchContainment(recordEvents, redactionWorkspace);
              if (!batchCheck.allowed) {
                prepared.paused = true;
                prepared.pauseReason = "workspace_drift";
                break;
              }
              for (const ev of recordEvents) {
                if (ingested >= boundPreview.maxEventCount) break;
                session.ingest(ev);
                ingested += 1;
              }
              // Continue scanning all remaining records in the bounded history buffer
              // so a drift record after maxEventCount can NEVER be skipped into live tailing (H3).
            }
          }
        } finally {
          // Single-owner fd release: clears openFd immediately so outer catch can never double-close (H5).
          closeOpenFd();
        }

        if (!prepared.paused) {
          const liveParser = createRecordParser(discovered.agent);
          const tailer = new JsonlFileTailer(discovered.sourceLocation, {
            startFrom: "end",
            pollIntervalMs: 100,
            pinnedDev: verifiedInfo.dev,
            pinnedIno: verifiedInfo.ino,
            startOffset: initialOffset,
          });
          const stopTailer = tailer.start(
            (line) => {
              if (prepared.paused) return;
              const recordEvents = liveParser(line);
              if (recordEvents.length === 0) return;
              // Validate ALL events from the complete record BEFORE emitting its first event (H3).
              const batchCheck = checkRecordBatchContainment(recordEvents, redactionWorkspace);
              if (!batchCheck.allowed) {
                prepared.paused = true;
                prepared.pauseReason = "workspace_drift";
                tailer.stop();
                return;
              }
              for (const ev of recordEvents) {
                if (prepared.paused) break;
                session.ingest(ev);
              }
            },
            (err) => {
              if (prepared.paused) return;
              prepared.paused = true;
              prepared.pauseReason = err instanceof SourceLostError ? "source_lost" : "source_lost";
              tailer.stop();
            },
          );
          prepared.stopAdapter = stopTailer;
        }
      } else if (target.kind === "workspace_live") {
        const sensor = new WorkspaceSensorAdapter({
          workspaceDir: this.workspaceDir,
          includePaths: target.includePaths,
        });
        const descriptor = WorkspaceSensorAdapter.descriptorForWorkspace(this.workspaceDir, title);
        prepared.stopAdapter = await sensor.watch(descriptor, (event) => {
          if (prepared.paused) return;
          const check = verifyEventWorkspaceContainment(event, redactionWorkspace);
          if (!check.allowed) {
            prepared.paused = true;
            prepared.pauseReason = "workspace_drift";
            void Promise.resolve().then(() => prepared.stopAdapter?.());
            return;
          }
          session.ingest(event);
        });
      } else if (target.kind === "demo") {
        session.ingestBatch([
          { id: "demo-goal", ts: now, kind: "goal_update", goal: "Preview live session sharing" },
          { id: "demo-chat", ts: now, kind: "message", role: "assistant", text: "This is a synthetic peekfeed session." },
        ]);
      }

      const { port } = await sidecar.start();
      if (this.isClosing || signal?.aborted) {
        throw new HttpError(503, "Launcher is closing");
      }
      if (online) {
        if (useCustomTunnelFactory) {
          prepared.transport = await this.options.tunnelFactory!({
            localPort: port,
            streamId: session.id,
            expectedLocalPort: port,
            signal,
          });
        } else {
          const tunnel = new CloudflareTunnelAdapter({
            ...(this.options.tunnelBinaryPath ? { binaryPath: this.options.tunnelBinaryPath } : {}),
            workspaceDir: this.options.tunnelWorkspaceDir ?? TRUSTED_PEEKFEED_ROOT,
            untrustedWorkspaceDirs: [this.options.workspaceDir],
            expectedLocalPort: port,
          });
          prepared.transport = await tunnel.start({
            localPort: port,
            streamId: session.id,
            expectedLocalPort: port,
            signal,
          });
        }

        if (this.isClosing || signal?.aborted) {
          throw new HttpError(503, "Launcher is closing");
        }
        const verified = await this.verifyPublicInfo(
          prepared.transport.publicUrl,
          session.id,
          signal,
        );
        if (this.isClosing || signal?.aborted) {
          throw new HttpError(503, "Launcher is closing");
        }
        if (!verified) {
          throw new HttpError(502, "tunnel_unverified", "tunnel_unverified");
        }
        sidecar.setPublicBaseUrl(prepared.transport.publicUrl);
      }

      // Synchronous atomic commit inside runExclusive (Spec §6 step 3 + H4 + H7).
      return await this.runExclusive(async () => {
        if (this.isClosing) {
          throw new HttpError(503, "Launcher is closing");
        }
        // H4: Revalidate Antigravity consent inside runExclusive before touching active share A.
        if (
          inFlightMeta.cancelledByRevoke ||
          (discovered?.agent === "antigravity" && !this.isAntigravitySourceAuthorized(discovered.sourceLocation))
        ) {
          throw new HttpError(409, "consent_revoked", "consent_revoked");
        }

        // H7: Complete fallible metadata publication BEFORE stopping active share A.
        // Use async lock acquisition & Darwin ACL inspection so waits stay off the serving event
        // loop, and re-check closing/revocation synchronously right before atomic rename.
        const ingestUrl = `${this.localUrl}/api/host/ingest`;
        const assertCanPublish = () => {
          if (this.isClosing) {
            throw new HttpError(503, "Launcher is closing");
          }
          if (
            inFlightMeta.cancelledByRevoke ||
            (discovered?.agent === "antigravity" &&
              !this.isAntigravitySourceAuthorized(discovered.sourceLocation))
          ) {
            throw new HttpError(409, "consent_revoked", "consent_revoked");
          }
        };
        let committed = false;
        let previous: RunningShare | undefined;
        let disposedPrevious = false;
        let summary: ActiveShareSummary | undefined;
        const commitActiveShare = () => {
          if (committed) return;
          committed = true;
          prepared.hostMetaPath = DEFAULT_HOST_FILE;
          previous = this.active;
          if (previous) {
            previous.sidecar.stopAndTerminate("share_replaced");
          }
          this.active = prepared;
          this.activeBinds.clear();
          summary = summarizeShare(prepared, this.localUrl);
        };
        const disposePreviousShare = async () => {
          if (!previous || disposedPrevious) return;
          disposedPrevious = true;
          const replaced = previous;
          await this.disposeAndTrackTransport(replaced, {
            removeHostMeta: false,
            terminateReason: "share_replaced",
            notifyOnStop: true,
          }).catch(() => undefined);
        };

        const extraHostMetaOptions = this.options.hostMetaOptions;
        const publishSignal =
          extraHostMetaOptions?.signal && signal
            ? AbortSignal.any([extraHostMetaOptions.signal, signal])
            : (signal ?? extraHostMetaOptions?.signal);
        try {
          prepared.removeHostMetadata = await publishHostMetadataAsync(
            {
              localUrl: this.localUrl,
              hostToken,
              ingestUrl,
              t3IngestUrl: `${ingestUrl}/t3`,
              shareUrl: sidecar.shareUrl,
              startedAt: now,
            },
            this.workspaceDir,
            {
              ...extraHostMetaOptions,
              signal: publishSignal,
              onBeforeMetadataPublish: (publication) => {
                extraHostMetaOptions?.onBeforeMetadataPublish?.(publication);
                assertCanPublish();
              },
              assertCanPublishMetadata: assertCanPublish,
              onPublished: (publication) => {
                // Switch this.active synchronously in the exact same turn as renameSync so
                // publishers reading the newly visible host.json token never hit 403 while
                // post-rename lock release or staging cleanup awaits async Darwin ACL checks.
                prepared.removeHostMetadata = publication.removeHostMetadata;
                commitActiveShare();
                extraHostMetaOptions?.onPublished?.(publication);
              },
            },
          );
          commitActiveShare();
        } catch (err) {
          await disposePreviousShare();
          if (this.active === prepared) {
            this.active = undefined;
          }
          throw err;
        }

        await disposePreviousShare();

        try {
          this.options.onShareStarted?.(summary!);
        } catch {
          // Listener cannot invalidate a committed share.
        }
        return summary!;
      });
    } catch (error) {
      closeOpenFd();
      if (this.active === prepared) {
        this.active = undefined;
      }
      const teardownError = await this.disposeAndTrackTransport(prepared, {
        removeHostMeta: prepared.removeHostMetadata !== undefined,
        notifyOnStop: false,
      });
      if (teardownError) {
        throw teardownError;
      }
      if (!prepared.transport) {
        const retryClose = extractRetryClose(error);
        if (retryClose) {
          const startTeardownError = toTunnelTerminationError(error);
          this.pendingTransportClosures.add({
            shareId: prepared.shareId,
            handle: { close: retryClose },
            notifyOnSuccess: false,
            lastError: startTeardownError,
          });
          throw startTeardownError;
        }
      }
      throw error;
    }
  }

  private async handlePreview(body: Record<string, unknown>) {
    const pin = typeof body.pin === "string" ? body.pin.trim() : "";
    const disclosure = body.disclosure ?? "activity_plus_chat";
    if (!pin) {
      throw new HttpError(400, "pin is required for history preview");
    }
    if (disclosure !== "activity_plus_chat" && disclosure !== "chat_only" && disclosure !== "activity_only") {
      throw new HttpError(400, "Invalid disclosure level");
    }

    const candidate = this.lookupPin(pin);
    const opened = this.openVerifiedPinnedCandidate(candidate);
    let raw: string;
    let bytesRead: number;
    let contentSha256: string;
    try {
      // H2: Never silently truncate preview below EOF (which would allow live tail to drain unpreviewed bytes).
      if (opened.size > this.maxPreviewBytes) {
        throw new HttpError(
          413,
          "Transcript exceeds history preview size limit; share from_now instead",
          "preview_too_large",
        );
      }
      ({ raw, bytesRead, sha256: contentSha256 } = readBoundedFromOpenFd(opened.fd, opened.size));
    } finally {
      try {
        closeSync(opened.fd);
      } catch {
        // ignore
      }
    }

    const envLiterals = Array.from(
      new Set([
        ...loadEnvLiteralsFromDirectory(opened.canonicalWorkspaceRoot),
        ...loadEnvLiteralsFromDirectory(this.workspaceDir),
        this.controlSecret,
      ]),
    );
    const tempSession = new SharedStreamSession({
      title: candidate.session.title,
      publisher: {
        kind:
          candidate.session.agent === "claude" || candidate.session.agent === "codex"
            ? candidate.session.agent
            : "custom",
      },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: disclosure },
      admissionMode: "manual",
      ttlMs: 60_000,
      envLiterals,
      workspaceRoot: opened.canonicalWorkspaceRoot,
    });

    const parseLine = createRecordParser(candidate.session.agent);
    let safeEventCount = 0;
    for (const rawLine of raw.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (!trimmed) continue;
      const recordEvents = parseLine(trimmed);
      if (recordEvents.length === 0) continue;
      const batchCheck = checkRecordBatchContainment(recordEvents, opened.canonicalWorkspaceRoot);
      if (!batchCheck.allowed) {
        throw new HttpError(
          422,
          "Transcript contains paths outside the verified workspace; history opt-in rejected",
          "workspace_drift",
        );
      }
      for (const ev of recordEvents) {
        tempSession.ingest(ev);
        safeEventCount += 1;
      }
    }

    const redactedEvents = tempSession.getHostPreviewEvents({ limit: 500 });
    const sampleLines = redactedEvents.slice(-5).map((ev) => {
      const payloadText =
        typeof ev.payload.text === "string"
          ? ev.payload.text
          : typeof ev.payload.goal === "string"
            ? ev.payload.goal
            : typeof ev.payload.summary === "string"
              ? ev.payload.summary
              : typeof ev.payload.filePath === "string"
                ? `${ev.kind}: ${ev.payload.filePath}`
                : ev.kind;
      const singleLine = payloadText.replace(/\s+/g, " ").trim().slice(0, 180);
      return `[${ev.kind}] ${singleLine}`;
    });
    const redactedSample = sampleLines.join("\n").slice(0, 1200);

    const previewId = `prev_${randomBytes(12).toString("hex")}`;
    const expiresAt = this.now() + PREVIEW_TTL_MS;
    this.previews.set(previewId, {
      previewId,
      pin,
      disclosure,
      expiresAt,
      maxByteOffset: bytesRead,
      maxEventCount: safeEventCount,
      contentSha256,
    });

    return {
      previewId,
      pin,
      disclosure,
      expiresAt,
      maxByteOffset: bytesRead,
      maxEventCount: safeEventCount,
      redactedSample,
    };
  }

  private async handleRevokeConsent(id: string): Promise<{ revoked: boolean; id: string }> {
    const revoked = this.consentStore.revoke(id);
    if (!revoked) {
      throw new HttpError(404, "Consent not found");
    }

    // Cancel any in-flight prepare referencing the revoked directory (H4).
    if (
      this.inFlightStart &&
      this.inFlightStart.agent === "antigravity" &&
      this.inFlightStart.sourceLocation &&
      isWithin(revoked.realpath, this.inFlightStart.sourceLocation)
    ) {
      this.inFlightStart.cancelledByRevoke = true;
    }

    // Drop cached pins & snapshot ambiguous entries under the revoked directory.
    for (const gen of this.snapshotGenerations) {
      for (const [pin, entry] of gen.entries) {
        if (entry.session.agent === "antigravity" && isWithin(revoked.realpath, entry.session.sourceLocation)) {
          gen.entries.delete(pin);
          gen.ambiguousPins = gen.ambiguousPins.filter((p) => p !== pin);
        }
      }
    }
    for (const [pin, entry] of this.explicitPins) {
      if (entry.session.agent === "antigravity" && isWithin(revoked.realpath, entry.session.sourceLocation)) {
        this.explicitPins.delete(pin);
      }
    }

    // M8: Invalidate any outstanding Nonce Binds referencing candidates under the revoked directory.
    for (const [nonce, bind] of this.activeBinds) {
      if (
        bind.candidates.some(
          (c) => c.session.agent === "antigravity" && isWithin(revoked.realpath, c.session.sourceLocation),
        )
      ) {
        this.activeBinds.delete(nonce);
      }
    }

    // Immediately stop any active share whose source lives under the revoked directory.
    await this.runExclusive(async () => {
      if (
        this.active &&
        this.active.agent === "antigravity" &&
        this.active.sourceLocation &&
        isWithin(revoked.realpath, this.active.sourceLocation)
      ) {
        const share = this.active;
        this.active = undefined;
        const teardownError = await this.disposeAndTrackTransport(share, {
          removeHostMeta: true,
          terminateReason: "consent_revoked",
          notifyOnStop: true,
        });
        if (teardownError) {
          throw teardownError;
        }
      }
    });

    return { revoked: true, id };
  }

  private ingestEventsWithDriftGate(share: RunningShare, events: readonly RawAgentEvent[]) {
    if (share.paused) {
      throw new HttpError(409, "share_paused", share.pauseReason ?? "source_lost");
    }
    const batchCheck = checkRecordBatchContainment(events, share.canonicalWorkspaceRoot);
    if (!batchCheck.allowed) {
      share.paused = true;
      share.pauseReason = "workspace_drift";
      void Promise.resolve().then(() => share.stopAdapter?.());
      throw new HttpError(409, "workspace_drift", "workspace_drift");
    }
    return events.map((event) => share.sidecar.session.ingest(event));
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // L1 NEVER sends Access-Control-* headers.
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");

    try {
      // Common L1 gate (Spec §4): loopback remoteAddress, exact Host: 127.0.0.1:Pc, zero proxy headers.
      const expectedHost = `${HOST}:${this.boundPort}`;
      const expectedOrigin = `http://${expectedHost}`;
      if (
        req.socket.remoteAddress !== HOST ||
        req.headers.host !== expectedHost ||
        hasProxyHeaders(req)
      ) {
        sendJson(res, 403, { error: "Direct loopback request required" });
        return;
      }

      const url = new URL(req.url ?? "/", this.localUrl);
      // Query-string tokens are banned everywhere on L1.
      if (url.searchParams.has("token")) {
        sendJson(res, 403, { error: "Query-string tokens are forbidden" });
        return;
      }

      const method = req.method ?? "GET";
      const pathname = url.pathname;

      if (this.isClosing) {
        sendJson(res, 503, { error: "Launcher is closing" });
        return;
      }

      // 0. Static secret-free Shutter HTML on GET /
      if (method === "GET" && pathname === "/") {
        const html = this.options.renderHtml({
          workspaceName: basename(this.workspaceDir),
          workspacePathHint: basename(this.workspaceDir),
          tunnelAvailable:
            typeof this.options.tunnelFactory === "function" || this.tunnelBinary() !== undefined,
          bootstrapMode: true,
        });
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }

      // Class (a): POST /api/launcher/bootstrap
      if (method === "POST" && pathname === "/api/launcher/bootstrap") {
        if (
          req.headers.origin !== expectedOrigin ||
          !isJsonContentType(req) ||
          !checkSecFetchSite(req)
        ) {
          sendJson(res, 403, { error: "Invalid bootstrap request headers" });
          return;
        }
        const body = await readJsonBody(req);
        const rawBootstrap = typeof body.bootstrap === "string" ? body.bootstrap.trim() : "";
        const now = this.now();
        const valid =
          !this.activeBootstrapUsed &&
          this.activeBootstrapHash !== undefined &&
          now <= this.activeBootstrapExpiresAt &&
          safeHashEqual(rawBootstrap, this.activeBootstrapHash);

        if (!valid) {
          this.bootstrapFailures += 1;
          if (this.bootstrapFailures >= BOOTSTRAP_MAX_FAILURES) {
            this.activeBootstrapHash = undefined;
            this.activeBootstrapExpiresAt = 0;
            this.activeBootstrapUsed = true;
          }
          sendJson(res, 403, { error: "Invalid or expired bootstrap token" });
          return;
        }

        this.activeBootstrapUsed = true;
        this.activeBootstrapHash = undefined;
        const { sessionBearer, expiresAt } = this.mintSessionBearer();
        sendJson(res, 200, { sessionBearer, expiresAt });
        return;
      }

      // Class (d): Local CLI / MCP routes — Bearer required, Origin MUST be absent!
      if (method === "POST" && pathname === "/api/launcher/reentry") {
        if (req.headers.origin !== undefined) {
          sendJson(res, 403, { error: "Origin header forbidden on CLI reentry" });
          return;
        }
        const bearer = extractBearer(req);
        if (!safeHashEqual(bearer, sha256Buf(this.controlSecret))) {
          sendJson(res, 403, { error: "Control secret required" });
          return;
        }
        const { token, expiresAt } = this.mintBootstrapToken();
        sendJson(res, 200, {
          bootstrapToken: token,
          launcherUrl: `${this.localUrl}/#bootstrap=${encodeURIComponent(token)}`,
          expiresAt,
          activeShareId: this.active?.shareId ?? null,
        });
        return;
      }

      if (method === "POST" && (pathname === "/api/host/ingest" || pathname === "/api/host/ingest/t3")) {
        if (req.headers.origin !== undefined) {
          sendJson(res, 403, { error: "Origin header forbidden on local ingest" });
          return;
        }
        const active = this.active;
        if (!active || active.sidecar.session.getState() !== "active") {
          sendJson(res, 409, { error: "No active share" });
          return;
        }
        const bearer = extractBearer(req);
        if (!safeHashEqual(bearer, sha256Buf(active.hostToken))) {
          sendJson(res, 403, { error: "Host token required" });
          return;
        }
        if (pathname === "/api/host/ingest/t3") {
          const body = await readJsonBody(req, MAX_T3_INGEST_BYTES);
          const { updates, ...delta } = active.t3IngestState.ingestPage(
            Object.hasOwn(body, "payload") ? body.payload : body,
          );
          const results = this.ingestEventsWithDriftGate(active, updates);
          const accepted = results.filter((r) => r.status === "emitted").length;
          sendJson(res, 200, { ...delta, accepted, dropped: updates.length - accepted });
          return;
        }
        const body = await readJsonBody(req);
        if (Object.hasOwn(body, "events")) {
          if (!isValidRawEventBatch(body.events)) {
            sendJson(res, 400, { error: "events must be an array of valid RawAgentEvent objects" });
            return;
          }
          const results = this.ingestEventsWithDriftGate(active, body.events);
          const accepted = results.filter((result) => result.status === "emitted").length;
          sendJson(res, 200, { accepted, dropped: results.length - accepted, results });
          return;
        }
        if (!isValidRawEvent(body)) {
          sendJson(res, 400, { error: "Invalid RawAgentEvent payload" });
          return;
        }
        const [result] = this.ingestEventsWithDriftGate(active, [body]);
        sendJson(res, 200, result);
        return;
      }

      // Determine whether this is Class (b) Browser GET or Class (c) Browser mutation.
      // Note (M10): Unscoped POST /api/launcher/stop is intentionally removed; use /api/host/shares/:shareId/stop.
      const isBrowserGet =
        method === "GET" &&
        (pathname === "/api/launcher/sessions" ||
          pathname === "/api/launcher/active" ||
          pathname === "/api/launcher/consents" ||
          /^\/api\/launcher\/bind\/[^/]+$/.test(pathname) ||
          /^\/api\/host\/shares\/[^/]+\/state$/.test(pathname));

      const isBrowserMutation =
        (method === "POST" &&
          (pathname === "/api/launcher/start" ||
            pathname === "/api/launcher/refresh" ||
            pathname === "/api/launcher/preview" ||
            pathname === "/api/launcher/bind" ||
            pathname === "/api/launcher/resolve-path" ||
            pathname === "/api/launcher/consents" ||
            pathname.startsWith("/api/host/shares/"))) ||
        (method === "DELETE" && /^\/api\/launcher\/consents\/[^/]+$/.test(pathname));

      if (!isBrowserGet && !isBrowserMutation) {
        sendJson(res, 404, { error: "Not found" });
        return;
      }

      if (!checkSecFetchSite(req)) {
        sendJson(res, 403, { error: "Cross-site request rejected" });
        return;
      }

      if (isBrowserGet) {
        if (req.headers.origin !== undefined && req.headers.origin !== expectedOrigin) {
          sendJson(res, 403, { error: "Origin mismatch" });
          return;
        }
      } else {
        if (req.headers.origin !== expectedOrigin) {
          sendJson(res, 403, { error: "Exact Origin header required" });
          return;
        }
        if (!isJsonContentType(req)) {
          sendJson(res, 403, { error: "application/json Content-Type required" });
          return;
        }
      }

      const bearer = extractBearer(req);
      if (!this.isValidSessionBearer(bearer)) {
        sendJson(res, 401, { error: "Session bearer required" });
        return;
      }

      this.activeSessionBearerExpiresAt = this.now() + SESSION_BEARER_TTL_MS;

      // --- Share-scoped host controls (/api/host/shares/:shareId/*) ---
      if (pathname.startsWith("/api/host/shares/")) {
        await this.runExclusive(() => this.stopInactiveShare());
        const current = this.active;
        const retryStopMatch =
          method === "POST" ? pathname.match(/^\/api\/host\/shares\/([^/]+)\/stop$/) : null;
        if (retryStopMatch) {
          let targetShareId: string;
          try {
            targetShareId = decodeURIComponent(retryStopMatch[1]!);
          } catch {
            sendJson(res, 400, { error: "Invalid shareId" });
            return;
          }
          if (current?.shareId !== targetShareId) {
            const matchingPending = Array.from(this.pendingTransportClosures).filter(
              (entry) => entry.shareId === targetShareId,
            );
            const matchingPendingHostMeta = Array.from(this.pendingHostMetadataCleanups).filter(
              (entry) => entry.shareId === targetShareId,
            );
            if (matchingPending.length > 0 || matchingPendingHostMeta.length > 0) {
              await this.runExclusive(async () => {
                const retryTransportErr = await this.flushPendingTransportClosures(matchingPending);
                const retryHostMetaErr = await this.flushPendingHostMetadataCleanups(
                  matchingPendingHostMeta,
                );
                const retryErr = retryTransportErr ?? retryHostMetaErr;
                if (retryErr) {
                  throw retryErr;
                }
              });
              sendJson(res, 200, { shareId: targetShareId, stopped: true, retried: true });
              return;
            }
          }
        }
        const handled = await handleHostControlRoute(req, res, {
          activeShareId: current?.shareId,
          session: current?.sidecar.session,
          sidecar: current?.sidecar,
          onStop: async () => {
            await this.runExclusive(async () => {
              if (this.active && current && this.active.shareId === current.shareId) {
                this.active = undefined;
                const teardownError = await this.disposeAndTrackTransport(current, {
                  removeHostMeta: true,
                  terminateReason: "stream_stopped",
                  notifyOnStop: true,
                });
                if (teardownError) {
                  throw teardownError;
                }
              }
            });
          },
        });
        if (handled) return;
        sendJson(res, 404, { error: "Not found" });
        return;
      }

      if (method === "POST" && pathname === "/api/launcher/refresh") {
        await readJsonBody(req);
        const refreshed = this.mintSessionBearer();
        sendJson(res, 200, refreshed);
        return;
      }

      if (method === "GET" && pathname === "/api/launcher/sessions") {
        const snapshot = await this.refreshSessionsSnapshot();
        sendJson(res, 200, snapshot);
        return;
      }

      if (method === "GET" && pathname === "/api/launcher/active") {
        const result = await this.runExclusive(async () => {
          await this.stopInactiveShare();
          const pendingTeardownShareIds = Array.from(
            new Set([
              ...Array.from(this.pendingTransportClosures, (entry) => entry.shareId),
              ...Array.from(this.pendingHostMetadataCleanups, (entry) => entry.shareId),
            ]),
          );
          if (!this.active) {
            return {
              active: false,
              ...(pendingTeardownShareIds.length > 0 ? { pendingTeardownShareIds } : {}),
            };
          }
          const share = summarizeShare(this.active, this.localUrl);
          return {
            active: true,
            share,
            pendingKnocks: share.pendingKnocks,
            ...(pendingTeardownShareIds.length > 0 ? { pendingTeardownShareIds } : {}),
          };
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/api/launcher/preview") {
        const body = await readJsonBody(req);
        const preview = await this.handlePreview(body);
        sendJson(res, 200, preview);
        return;
      }

      if (method === "POST" && pathname === "/api/launcher/resolve-path") {
        const body = await readJsonBody(req);
        const rawPath = typeof body.path === "string" ? body.path.trim() : "";
        if (!rawPath) {
          throw new HttpError(400, "path is required");
        }
        let resolved: DiscoveredSession;
        try {
          resolved = await resolveExplicitSourcePath(rawPath, {
            workspaceDir: this.workspaceDir,
            consentStore: this.consentStore,
          });
        } catch (err) {
          throw new HttpError(422, err instanceof Error ? err.message : "Unable to resolve path");
        }
        if (resolved.resolvable === false || !resolved.resolvedWorkspaceDir) {
          throw new HttpError(422, "Cannot verify workspace boundary for this path");
        }
        const snapshotId = `explicit-${randomBytes(6).toString("hex")}`;
        const identityHash = this.computeIdentityHash(resolved);
        const pin = this.computePin(snapshotId, resolved);
        this.explicitPins.set(pin, {
          pin,
          identityHash,
          snapshotId,
          createdAt: this.now(),
          session: resolved,
        });
        sendJson(res, 200, { session: this.sanitizeSessionForClient(resolved, pin, identityHash) });
        return;
      }

      if (method === "GET" && pathname === "/api/launcher/consents") {
        const grants = this.consentStore.list();
        sendJson(res, 200, {
          consents: grants.map((g) => ({
            id: g.id,
            agent: g.agent,
            path: g.realpath,
            grantedAt: g.grantedAt,
          })),
          suggestions: [],
        });
        return;
      }

      if (method === "POST" && pathname === "/api/launcher/consents") {
        const body = await readJsonBody(req);
        const rawPath = typeof body.path === "string" ? body.path.trim() : "";
        if (!rawPath) {
          throw new HttpError(400, "path is required");
        }
        let grant;
        try {
          grant = this.consentStore.grant("antigravity", rawPath);
        } catch (err) {
          throw new HttpError(422, err instanceof Error ? err.message : "Unable to grant directory consent");
        }
        sendJson(res, 201, {
          consent: {
            id: grant.id,
            agent: grant.agent,
            path: grant.realpath,
            grantedAt: grant.grantedAt,
          },
        });
        return;
      }

      const consentDeleteMatch = pathname.match(/^\/api\/launcher\/consents\/([^/]+)$/);
      if (method === "DELETE" && consentDeleteMatch) {
        await readJsonBody(req);
        const consentId = decodeURIComponent(consentDeleteMatch[1]!);
        const result = await this.handleRevokeConsent(consentId);
        sendJson(res, 200, result);
        return;
      }

      // M8: Derive the complete ambiguous candidate set strictly from ONE server snapshot.
      if (method === "POST" && pathname === "/api/launcher/bind") {
        this.pruneExpiredState();
        const body = await readJsonBody(req);
        const requestedSnapshotId =
          typeof body.snapshotId === "string" && body.snapshotId.trim()
            ? body.snapshotId.trim()
            : undefined;
        const generation = requestedSnapshotId
          ? this.snapshotGenerations.find((g) => g.snapshotId === requestedSnapshotId)
          : this.snapshotGenerations[this.snapshotGenerations.length - 1];
        if (!generation) {
          throw new HttpError(409, "stale_selection", "stale_selection");
        }
        if (generation.ambiguousPins.length < 2) {
          throw new HttpError(409, "not_ambiguous", "not_ambiguous");
        }
        // If caller passed pins, verify it matches the COMPLETE server-derived ambiguous set (reject subsets / pasted pins).
        if (body.pins !== undefined) {
          if (!Array.isArray(body.pins) || !body.pins.every((p) => typeof p === "string")) {
            throw new HttpError(400, "pins must be an array of strings");
          }
          const suppliedSet = new Set(body.pins);
          const expectedSet = new Set(generation.ambiguousPins);
          if (
            suppliedSet.size !== expectedSet.size ||
            [...expectedSet].some((pin) => !suppliedSet.has(pin))
          ) {
            throw new HttpError(409, "stale_selection", "ambiguous_set_mismatch");
          }
        }
        const candidates = generation.ambiguousPins
          .map((pin) => generation.entries.get(pin))
          .filter((c): c is PinnedCandidate => Boolean(c));
        if (candidates.length < 2) {
          throw new HttpError(409, "stale_selection", "stale_selection");
        }
        const nonce = generateBindNonce();
        const command = formatBindCommand(nonce);
        const expiresAt = this.now() + this.bindTtlMs;
        this.activeBinds.set(nonce, { nonce, command, candidates, expiresAt });
        sendJson(res, 200, { nonce, command, expiresAt, candidateCount: candidates.length });
        return;
      }

      const bindGetMatch = pathname.match(/^\/api\/launcher\/bind\/([^/]+)$/);
      if (method === "GET" && bindGetMatch) {
        const nonce = decodeURIComponent(bindGetMatch[1]!);
        const now = this.now();
        const record = this.activeBinds.get(nonce);
        if (!record) {
          this.pruneExpiredState();
          sendJson(res, 404, { error: "Bind nonce not found" });
          return;
        }
        if (record.expiresAt <= now) {
          this.activeBinds.delete(nonce);
          this.pruneExpiredState();
          sendJson(res, 410, { error: "Bind nonce expired" });
          return;
        }
        // M8: Revalidate Antigravity consent & pinned dev/ino before every scan or cached match retrieval.
        for (const c of record.candidates) {
          if (c.session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(c.session.sourceLocation)) {
            this.activeBinds.delete(nonce);
            sendJson(res, 409, { error: "consent_revoked" });
            return;
          }
        }
        if (record.matched) {
          if (!record.candidates.every((c) => this.verifyBindCandidateIdentity(c))) {
            this.activeBinds.delete(nonce);
            sendJson(res, 409, { error: "incomplete_bind_scan" });
            return;
          }
        }
        try {
          const scanReport = scanCandidatesForBindNonceReport(
            nonce,
            record.candidates.map((c) => ({
              sourceLocation: c.session.sourceLocation,
              agent: c.session.agent,
              dev: c.session.dev,
              ino: c.session.ino,
              candidate: c,
            })),
            undefined,
            this.options.bindScanFsOps,
          );
          const matched = scanReport.match;
          const postScanNow = this.now();
          if (record.expiresAt <= postScanNow) {
            if (this.activeBinds.get(nonce) === record) {
              this.activeBinds.delete(nonce);
            }
            this.pruneExpiredState(postScanNow);
            sendJson(res, 410, { error: "Bind nonce expired" });
            return;
          }
          if (record.matched) {
            if (matched && matched.candidate !== record.matched) {
              this.activeBinds.delete(nonce);
              sendJson(res, 409, { error: "ambiguous_bind_nonce" });
              return;
            }
            if (scanReport.unreadableCandidates > 0) {
              this.activeBinds.delete(nonce);
              sendJson(res, 409, { error: "incomplete_bind_scan" });
              return;
            }
            const resolved = await this.resolveUsableBindCandidate(nonce, record, record.matched);
            if (resolved.status === "consent_revoked") {
              sendJson(res, 409, { error: "consent_revoked" });
              return;
            }
            if (resolved.status === "ambiguous") {
              sendJson(res, 409, { error: "ambiguous_bind_nonce" });
              return;
            }
            if (resolved.status === "incomplete_scan") {
              sendJson(res, 409, { error: "incomplete_bind_scan" });
              return;
            }
            if (resolved.status === "expired") {
              sendJson(res, 410, { error: "Bind nonce expired" });
              return;
            }
            if (resolved.status === "stale") {
              sendJson(res, 409, { error: "stale_selection", code: "stale_selection" });
              return;
            }
            sendJson(res, 200, {
              status: "matched",
              matched: true,
              pin: resolved.candidate.pin,
              id: resolved.candidate.session.id,
              identityHash: resolved.candidate.identityHash,
              snapshotId: resolved.candidate.snapshotId,
              ...(resolved.pinRefreshed ? { pinRefreshed: true } : {}),
            });
            return;
          }
          if (matched && scanReport.unreadableCandidates > 0) {
            this.activeBinds.delete(nonce);
            sendJson(res, 409, { error: "incomplete_bind_scan" });
            return;
          }
          if (!matched) {
            sendJson(res, 200, { status: "pending", matched: false });
            return;
          }
          if (!record.candidates.every((c) => this.verifyBindCandidateIdentity(c))) {
            this.activeBinds.delete(nonce);
            sendJson(res, 409, { error: "incomplete_bind_scan" });
            return;
          }
          const resolved = await this.resolveUsableBindCandidate(nonce, record, matched.candidate);
          if (resolved.status === "consent_revoked") {
            sendJson(res, 409, { error: "consent_revoked" });
            return;
          }
          if (resolved.status === "ambiguous") {
            sendJson(res, 409, { error: "ambiguous_bind_nonce" });
            return;
          }
          if (resolved.status === "incomplete_scan") {
            sendJson(res, 409, { error: "incomplete_bind_scan" });
            return;
          }
          if (resolved.status === "expired") {
            sendJson(res, 410, { error: "Bind nonce expired" });
            return;
          }
          if (resolved.status === "stale") {
            sendJson(res, 409, { error: "stale_selection", code: "stale_selection" });
            return;
          }
          // Retain the matched result until original nonce expiry (or revocation/consumption)
          // so a timed-out client poll retry retrieves the match instead of 404.
          record.matched = matched.candidate;
          sendJson(res, 200, {
            status: "matched",
            matched: true,
            pin: resolved.candidate.pin,
            id: resolved.candidate.session.id,
            identityHash: resolved.candidate.identityHash,
            snapshotId: resolved.candidate.snapshotId,
            ...(resolved.pinRefreshed ? { pinRefreshed: true } : {}),
          });
          return;
        } catch (err) {
          if (err instanceof AmbiguousBindNonceError) {
            this.activeBinds.delete(nonce);
            sendJson(res, 409, { error: "ambiguous_bind_nonce" });
            return;
          }
          if (err instanceof IncompleteBindScanError) {
            this.activeBinds.delete(nonce);
            sendJson(res, 409, { error: "incomplete_bind_scan" });
            return;
          }
          throw err;
        }
      }

      if (method === "POST" && pathname === "/api/launcher/start") {
        this.pruneExpiredState();
        const body = await readJsonBody(req);
        const request = parseStartBody(body);

        if (this.inFlightStart) {
          if (this.inFlightStart.clientRequestId === request.clientRequestId) {
            if (this.inFlightStart.fingerprint !== request.fingerprint) {
              throw new HttpError(409, "client_request_id_mismatch", "client_request_id_mismatch");
            }
            const summary = await this.inFlightStart.promise;
            sendJson(res, 200, summary);
            return;
          }
          throw new HttpError(409, "start_in_progress", "start_in_progress");
        }

        const cached = this.completedStarts.get(request.clientRequestId);
        if (cached) {
          if (cached.fingerprint !== request.fingerprint) {
            throw new HttpError(409, "client_request_id_mismatch", "client_request_id_mismatch");
          }
          sendJson(res, 200, cached.summary);
          return;
        }

        if (this.isClosing) {
          throw new HttpError(503, "Launcher is closing");
        }

        const inFlightMeta: {
          cancelledByRevoke: boolean;
          sourceLocation?: string;
          agent?: string;
        } = { cancelledByRevoke: false };
        const abortController = new AbortController();
        let inFlightTeardownError: TunnelTerminationError | HostMetadataCleanupError | undefined;
        const promise = this.prepareAndCommitStart(request, inFlightMeta, abortController.signal);
        const settled = promise.then(
          () => undefined,
          (err) => {
            if (err instanceof TunnelTerminationError || err instanceof HostMetadataCleanupError) {
              inFlightTeardownError = err;
            }
          },
        );
        const prepEntry: ActiveStartPreparation = {
          abortController,
          settled,
          getTeardownError: () => inFlightTeardownError,
        };
        this.activeStartPreparations.add(prepEntry);
        void settled.finally(() => {
          this.activeStartPreparations.delete(prepEntry);
        });
        this.inFlightStart = {
          clientRequestId: request.clientRequestId,
          fingerprint: request.fingerprint,
          get sourceLocation() {
            return inFlightMeta.sourceLocation;
          },
          get agent() {
            return inFlightMeta.agent;
          },
          get cancelledByRevoke() {
            return inFlightMeta.cancelledByRevoke;
          },
          set cancelledByRevoke(v: boolean) {
            inFlightMeta.cancelledByRevoke = v;
          },
          promise,
        };
        try {
          const summary = await promise;
          this.completedStarts.set(request.clientRequestId, {
            fingerprint: request.fingerprint,
            summary,
            at: this.now(),
          });
          if (this.completedStarts.size > MAX_COMPLETED_STARTS) {
            const oldestKey = this.completedStarts.keys().next().value;
            if (oldestKey) this.completedStarts.delete(oldestKey);
          }
          sendJson(res, 200, summary);
        } finally {
          if (this.inFlightStart?.clientRequestId === request.clientRequestId) {
            this.inFlightStart = undefined;
          }
        }
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (error) {
      if (res.destroyed || res.writableEnded) return;
      if (error instanceof HttpError) {
        sendJson(res, error.status, {
          error: error.message,
          ...(error.code ? { code: error.code } : {}),
        });
      } else if (error instanceof TunnelTerminationError) {
        sendJson(res, 500, {
          error: error.message,
          code: "tunnel_teardown_failed",
        });
      } else if (error instanceof HostMetadataCleanupError) {
        sendJson(res, 500, {
          error: error.message,
          code: "host_metadata_cleanup_failed",
        });
      } else {
        sendJson(res, 500, { error: "Launcher request failed" });
      }
    }
  }
}
