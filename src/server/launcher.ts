import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  read as fsRead,
  readSync,
  realpathSync,
  statSync,
  type BigIntStats,
} from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { basename, dirname, isAbsolute, parse, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AntigravitySessionParser,
  extractAntigravityRawLinePathEvidence,
} from "../adapters/antigravity.ts";
import {
  AmbiguousBindNonceError,
  BindConsentRevokedError,
  captureCandidateBaseline,
  formatBindCommand,
  generateBindNonce,
  IncompleteBindScanError,
  scanCandidatesForBindNonceReport,
  type BindCandidateBaseline,
  type BindScanFsOps,
} from "../adapters/bind.ts";
import {
  ClaudeSessionParser,
  extractClaudeRawLineWorkspacePaths,
} from "../adapters/claude.ts";
import {
  CodexSessionParser,
  extractCodexRawLinePathEvidence,
} from "../adapters/codex.ts";
import { DirectoryConsentStore } from "../adapters/consents.ts";
import {
  analyzeDiscoveredSessions,
  discoverSessionsWithMeta,
  resolveExplicitSourcePath,
  type DiscoveredAgentKind,
  type DiscoveredSession,
  type DiscoverSessionsOptions,
} from "../adapters/discover.ts";
import {
  canonicalizeWorkspaceRoot,
  createWorkspaceDriftGuard,
  isWithin,
  OVERFLOW_OFFENDING_PATH,
  verifyContextWorkspaceContainment,
  verifyPathsWorkspaceContainment,
  type DriftCheckResult,
  type DriftGuardOptions,
  type PosixWorkspaceIdentity,
  type WorkspaceDriftGuard,
} from "../adapters/drift-guard.ts";
import {
  parseOptionalFsIdentity,
  statDevBigInt,
  statInoBigInt,
  statNlinkBigInt,
  statSizeNumber,
  type FsIdentityValue,
} from "../adapters/fs-identity.ts";
import { parseGenericEventLine } from "../adapters/generic.ts";
import {
  DEFAULT_MAX_PREFIX_VERIFY_BYTES,
  JsonlFileTailer,
  JsonlLineTooLongError,
  SourceLostError,
  fileIdentityEqual,
  isUnlinkedStat,
  streamCompleteJsonlLinesFromFd,
  streamCompleteJsonlLinesFromFdAsync,
  type FileIdentityId,
  type ObservedByteFingerprint,
  type StreamJsonlOptions,
  type StreamJsonlResult,
} from "../adapters/jsonl-tailer.ts";
import { parseExactStatSize, sameStatId, type FileStatId } from "../adapters/stat-id.ts";
import { T3IngestState } from "../adapters/t3-thread.ts";
import { WorkspaceSensorAdapter } from "../adapters/workspace-sensor.ts";
import type {
  AdmissionMode,
  DisclosureLevel,
  RawAgentEvent,
  RawSubagentEvent,
  RawToolCallEvent,
  StreamFreshness,
} from "../core/model.ts";
import { joinPreservingSegments } from "../core/scope.ts";
import { isValidTimestampMs, SharedStreamSession } from "../core/stream.ts";
import { buildEndpointUrl, readBoundedResponseText } from "../mcp/server.ts";
import { PathSourceBlocklist } from "../security/blocklist.ts";
import { EnvLiteralMasker, loadEnvLiteralsFromDirectory } from "../security/env-masker.ts";
import { scrubSecretsAndPii } from "../security/scrubber.ts";
import { CloudflareTunnelAdapter, resolveCloudflaredBinary } from "../transport/cloudflare.ts";
import {
  TunnelTerminationError,
  type PendingTransportHandle,
  type TransportErrorWithPendingHandle,
  type TransportHandle,
} from "../transport/types.ts";
import { deriveDefaultContextUrl, formatDiscordShareMessage } from "../web/discord.ts";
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
const MAX_PRIME_BYTES = 128 * 1024 * 1024;
const MAX_PRIME_LINE_BYTES = 16 * 1024 * 1024;
const MAX_PRE_CUTOFF_TRACKER_IDS = 16_384;
const MAX_PARSER_PENDING_ENTRIES = 4_096;
const BIND_TTL_MS = 60_000;
const COMPLETED_START_TTL_MS = 5 * 60_000;
const MAX_COMPLETED_STARTS = 32;
const VERIFY_PUBLIC_ATTEMPTS = 3;
const DEFAULT_VERIFY_RETRY_DELAY_MS = 2_000;
const MAX_PUBLIC_INFO_BYTES = 64 * 1024;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface LauncherTunnelFactoryOptions {
  onSpawnedCleanup?: (cleanup: () => Promise<void>) => void | Promise<void>;
  localPort: number;
  streamId: string;
  expectedLocalPort: number;
  signal?: AbortSignal;
  onPendingHandle?: (handle: PendingTransportHandle) => void | Promise<void>;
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
  maxCodexPrimeBytes?: number;
  maxCodexPrimeLineBytes?: number;
  codexPrimeChunkBytes?: number;
  /** Optional override for max from_now priming byte cap (default 128 MiB). */
  maxPrimeBytes?: number;
  /** Optional override for max from_now priming single-line byte cap (default 16 MiB). */
  maxPrimeLineBytes?: number;
  /** Optional override for max bounded pre-cutoff tracker ID/alias entries (default 16384). */
  maxPreCutoffTrackerIds?: number;
  /** Optional override for max bounded parser pending tool/subagent entries (default 4096). */
  maxParserPendingEntries?: number;
  /** Optional custom fd chunk reader for from_now priming (defaults to `fs.readSync`). */
  primeReadChunk?: StreamJsonlOptions["readChunk"];
  /** Optional custom fd chunk reader for shareAll preview-verified reads (defaults to `fs.readSync`). */
  previewReadChunk?: StreamJsonlOptions["readChunk"];
  /** @internal Optional host metadata publication options (e.g., synthetic Darwin ACL test hooks). */
  hostMetaOptions?: PublishHostMetadataOptions;
  /** Optional test hook invoked immediately before creating the live transcript tailer. */
  beforeLiveTailerStart?: () => void;
  /** Optional test hook invoked during preview immediately before reading the opened fd. */
  beforePreviewRead?: () => void;
  /** Optional test hook invoked during preview after reading the fd and before post-read fstat. */
  beforePreviewPostReadCheck?: () => void;
  /** Optional test hook invoked during preview immediately before final Antigravity disk verification. */
  beforePreviewAntigravityVerify?: () => void;
  /** Optional override for workspace_live sensor debounce interval in ms. */
  workspaceSensorDebounceMs?: number;
  /** Optional override for workspace_live sensor reconciliation interval in ms. */
  workspaceSensorReconcileIntervalMs?: number;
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
  pauseReason: "workspace_drift" | "source_lost" | "line_too_long" | null;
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
  truncated: boolean;
}

interface StoredPreview {
  previewId: string;
  pin: string;
  disclosure: DisclosureLevel;
  expiresAt: number;
  maxByteOffset: number;
  /** Highest verified byte length observed for this transcript during preview. */
  observedByteLength: number;
  maxEventCount: number;
  verifiedPrefixBytes: number;
  /** Hex SHA-256 of the exact verified prefix including any partial record. */
  contentSha256: string;
}

interface ActiveBindRecord {
  nonce: string;
  command: string;
  candidates: PinnedCandidate[];
  baselines: Map<string, BindCandidateBaseline>;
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
  authorizedRoot?: string;
  authorizedRootDev?: FileStatId;
  authorizedRootIno?: FileStatId;
  canonicalWorkspaceRoot: string;
  workspaceAliases: string[];
  driftGuard: WorkspaceDriftGuard;
  configuredWorkspacePath?: string;
  wsDev?: bigint;
  wsIno?: bigint;
  transport?: TransportHandle;
  pendingTransport?: PendingTransportHandle;
  stopAdapter?: () => void | Promise<void>;
  removeHostMetadata?: () => Promise<void> | void;
  hostMetaPath?: string;
  preCutoffTracker?: PreCutoffPendingTracker;
  getParserStats?: () => RecordParserStats;
  hostMetaRemoved?: boolean;
  adapterStopped?: boolean;
  transportClosed?: boolean;
  sidecarTerminated?: boolean;
  sidecarClosed?: boolean;
  paused: boolean;
  pauseReason: "workspace_drift" | "source_lost" | "line_too_long" | null;
}

interface PendingShareDisposal {
  shareId: string;
  share: RunningShare;
  removeHostMeta: boolean;
  terminateReason: string;
  notifyStopped: boolean;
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

function safeDecodeParam(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new HttpError(400, "Invalid URL encoding");
  }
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

function pickNonEmptyString(...values: unknown[]): string | undefined {
  for (const value of values) {
    if (typeof value === "string" && value.trim() !== "") return value;
  }
  return undefined;
}

function isRawRecordTimestampExcluded(rawLine: string, sinceTs: number): boolean {
  let record: Record<string, unknown> | undefined;
  try {
    record = asRecord(JSON.parse(rawLine));
  } catch {
    return false;
  }
  if (!record || !Object.prototype.hasOwnProperty.call(record, "timestamp") || record.timestamp === undefined) {
    return false;
  }
  let ts: number;
  if (typeof record.timestamp === "number" && Number.isFinite(record.timestamp)) {
    ts = record.timestamp;
  } else if (typeof record.timestamp === "string") {
    const parsed = Date.parse(record.timestamp);
    if (!Number.isFinite(parsed)) return true;
    ts = parsed;
  } else {
    return true;
  }
  return !isValidTimestampMs(ts) || ts < sinceTs;
}

function parseClaudeBlockSuffix(id: string, marker: string): number | undefined {
  const idx = id.lastIndexOf(marker);
  if (idx === -1) return undefined;
  const start = idx + marker.length;
  if (start >= id.length) return undefined;
  let value = 0;
  for (let i = start; i < id.length; i += 1) {
    const code = id.charCodeAt(i);
    if (code < 48 || code > 57) return undefined;
    value = value * 10 + (code - 48);
    if (!Number.isSafeInteger(value)) return undefined;
  }
  return value;
}

function indexClaudeResultBlocks(events: readonly RawAgentEvent[]): {
  subdoneBlocks: Set<number>;
  toolResBlocks: Set<number>;
} {
  const subdoneBlocks = new Set<number>();
  const toolResBlocks = new Set<number>();
  for (const ev of events) {
    if (ev.kind === "subagent_event") {
      const blockIdx = parseClaudeBlockSuffix(ev.id, ":subdone:");
      if (blockIdx !== undefined) subdoneBlocks.add(blockIdx);
    } else if (ev.kind === "tool_call") {
      const blockIdx = parseClaudeBlockSuffix(ev.id, ":res:");
      if (blockIdx !== undefined) toolResBlocks.add(blockIdx);
    }
  }
  return { subdoneBlocks, toolResBlocks };
}

const SAFE_PRE_CUTOFF_CLAUDE_TOOL_NAMES = new Set([
  "Bash",
  "Read",
  "Write",
  "Edit",
  "MultiEdit",
  "NotebookEdit",
  "Glob",
  "Grep",
  "LS",
  "WebFetch",
  "WebSearch",
  "TodoWrite",
  "TodoRead",
  "AskUserQuestion",
  "EnterPlanMode",
  "ExitPlanMode",
  "BashOutput",
  "KillShell",
  "bash",
  "read",
  "write",
  "edit",
]);

const SAFE_PRE_CUTOFF_CODEX_TOOL_NAMES = new Set([
  "shell",
  "shell_command",
  "exec_command",
  "write_stdin",
  "local_shell",
  "read_file",
  "write_file",
  "apply_patch",
  "list_dir",
  "grep_files",
  "search_files",
  "view_image",
  "update_plan",
]);

const LIVE_RESERVED_PRE_CUTOFF_RE = /^(?:live:)*pre-cutoff-/;

/**
 * Bijectively escapes live publisher-supplied identifiers that match the reserved
 * `pre-cutoff-` namespace (or already-escaped `live:...pre-cutoff-`), guaranteeing strict
 * disjointness from generated `pre-cutoff-child-<N>` / `pre-cutoff-parent-<N>` aliases
 * without colliding any two distinct live identifiers.
 */
function escapeLiveReservedId(id: string): string {
  return LIVE_RESERVED_PRE_CUTOFF_RE.test(id) ? `live:${id}` : id;
}

export interface PreCutoffTrackerOptions {
  maxPreCutoffClaudeRecordIds?: number;
  maxPreCutoffPendingIds?: number;
  maxPreCutoffAliasEntries?: number;
  maxLiveSubagentIds?: number;
  workspaceRoot?: string;
  blocklist?: PathSourceBlocklist;
  checkBlocklist?: (event: RawAgentEvent) => { blocked: boolean; reason?: "blocked_path" | "blocked_source" };
  isCodexCallHistorical?: (callId: string) => boolean;
}

export interface PreCutoffTrackerStats {
  preCutoffClaudeRecordIdsSize: number;
  preCutoffClaudeRecordIdsOverflowed: boolean;
  pendingToolIdsSize: number;
  pendingToolIdsOverflowed: boolean;
  pendingSubagentIdsSize: number;
  pendingSubagentIdsOverflowed: boolean;
  liveSubagentIdsSize: number;
  parentAliasSize: number;
  childAliasSize: number;
}

export interface RecordParserStats {
  pendingToolsSize: number;
  pendingSubagentsSize: number;
  startedCallsSize?: number;
}

function normalizeBoundedCap(value: number | undefined, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.max(0, Math.floor(value));
}

/**
 * Tracks tool calls and subagents that were started BEFORE a `from_now` cutoff so that when they
 * complete live after sharing starts:
 * 1. Drift containment runs first on the raw parser output (preserving all pre-cutoff paths), and
 * 2. Historical pre-cutoff command arguments, summaries, file paths, custom tool names, subagent
 *    titles, and historical parent identifiers are stripped or replaced with opaque share-local
 *    IDs before guest ingestion (while preserving path/command blocklist enforcement).
 *
 * All ID sets and alias maps are strictly bounded with deterministic FIFO/LRU eviction and latch
 * fail-closed overflow flags so delayed pre-cutoff records cannot exhaust memory or bypass cutoff
 * sanitization by evicting earlier pre-cutoff IDs.
 */
export class PreCutoffPendingTracker {
  private readonly agent: DiscoveredAgentKind;
  private readonly maxPreCutoffClaudeRecordIds: number;
  private readonly maxPreCutoffPendingIds: number;
  private readonly maxPreCutoffAliasEntries: number;
  private readonly maxLiveSubagentIds: number;
  private readonly pendingToolIds = new Set<string>();
  private readonly completedCodexToolIds = new Set<string>();
  private readonly pendingSubagentIds = new Set<string>();
  private readonly liveSubagentIds = new Set<string>();
  private readonly preCutoffClaudeRecordIds = new Set<string>();
  private readonly preCutoffParentIdAliases = new Map<string, string>();
  private readonly preCutoffChildIdAliases = new Map<string, string>();
  private preCutoffClaudeRecordIdsOverflowed = false;
  private pendingToolIdsOverflowed = false;
  private completedCodexToolIdsOverflowed = false;
  private pendingSubagentIdsOverflowed = false;
  private nextPreCutoffParentSeq = 0;
  private nextPreCutoffChildSeq = 0;
  private hasMalformedPreCutoffClaudeId = false;
  private readonly workspaceRoot?: string;
  private readonly blocklist: PathSourceBlocklist;
  private readonly checkBlocklistFn?: (
    event: RawAgentEvent,
  ) => { blocked: boolean; reason?: "blocked_path" | "blocked_source" };
  private readonly isCodexCallHistoricalFn?: (callId: string) => boolean;

  constructor(agent: DiscoveredAgentKind, options: PreCutoffTrackerOptions = {}) {
    this.agent = agent;
    this.workspaceRoot = options.workspaceRoot;
    this.blocklist = options.blocklist ?? new PathSourceBlocklist();
    this.checkBlocklistFn = options.checkBlocklist;
    this.isCodexCallHistoricalFn = options.isCodexCallHistorical;
    this.maxPreCutoffClaudeRecordIds = normalizeBoundedCap(
      options.maxPreCutoffClaudeRecordIds,
      MAX_PRE_CUTOFF_TRACKER_IDS,
    );
    this.maxPreCutoffPendingIds = normalizeBoundedCap(
      options.maxPreCutoffPendingIds,
      MAX_PRE_CUTOFF_TRACKER_IDS,
    );
    this.maxPreCutoffAliasEntries = normalizeBoundedCap(
      options.maxPreCutoffAliasEntries,
      MAX_PRE_CUTOFF_TRACKER_IDS,
    );
    this.maxLiveSubagentIds = normalizeBoundedCap(
      options.maxLiveSubagentIds ?? options.maxPreCutoffPendingIds,
      MAX_PRE_CUTOFF_TRACKER_IDS,
    );
  }

  getStats(): PreCutoffTrackerStats {
    return {
      preCutoffClaudeRecordIdsSize: this.preCutoffClaudeRecordIds.size,
      preCutoffClaudeRecordIdsOverflowed: this.preCutoffClaudeRecordIdsOverflowed,
      pendingToolIdsSize: this.pendingToolIds.size,
      pendingToolIdsOverflowed: this.pendingToolIdsOverflowed,
      pendingSubagentIdsSize: this.pendingSubagentIds.size,
      pendingSubagentIdsOverflowed: this.pendingSubagentIdsOverflowed,
      liveSubagentIdsSize: this.liveSubagentIds.size,
      parentAliasSize: this.preCutoffParentIdAliases.size,
      childAliasSize: this.preCutoffChildIdAliases.size,
    };
  }

  private recordPreCutoffClaudeId(id: string): void {
    if (this.preCutoffClaudeRecordIds.has(id)) {
      this.preCutoffClaudeRecordIds.delete(id);
      this.preCutoffClaudeRecordIds.add(id);
      return;
    }
    if (this.maxPreCutoffClaudeRecordIds === 0) {
      this.preCutoffClaudeRecordIdsOverflowed = true;
      return;
    }
    if (this.preCutoffClaudeRecordIds.size >= this.maxPreCutoffClaudeRecordIds) {
      const oldest = this.preCutoffClaudeRecordIds.values().next().value;
      if (oldest !== undefined) {
        this.preCutoffClaudeRecordIds.delete(oldest);
      }
      this.preCutoffClaudeRecordIdsOverflowed = true;
    }
    this.preCutoffClaudeRecordIds.add(id);
  }

  private recordPendingToolId(id: string): void {
    if (this.pendingToolIds.has(id)) {
      this.pendingToolIds.delete(id);
      this.pendingToolIds.add(id);
      return;
    }
    if (this.maxPreCutoffPendingIds === 0) {
      this.pendingToolIdsOverflowed = true;
      return;
    }
    if (this.pendingToolIds.size >= this.maxPreCutoffPendingIds) {
      const oldest = this.pendingToolIds.values().next().value;
      if (oldest !== undefined) {
        this.pendingToolIds.delete(oldest);
      }
      this.pendingToolIdsOverflowed = true;
    }
    this.pendingToolIds.add(id);
  }

  private recordCompletedCodexToolId(id: string): void {
    if (this.completedCodexToolIds.has(id)) {
      this.completedCodexToolIds.delete(id);
      this.completedCodexToolIds.add(id);
      return;
    }
    if (this.maxPreCutoffPendingIds === 0) {
      this.completedCodexToolIdsOverflowed = true;
      return;
    }
    if (this.completedCodexToolIds.size >= this.maxPreCutoffPendingIds) {
      const oldest = this.completedCodexToolIds.values().next().value;
      if (oldest !== undefined) {
        this.completedCodexToolIds.delete(oldest);
      }
      this.completedCodexToolIdsOverflowed = true;
    }
    this.completedCodexToolIds.add(id);
  }

  private recordLiveSubagentId(id: string): void {
    if (this.liveSubagentIds.has(id)) {
      this.liveSubagentIds.delete(id);
      this.liveSubagentIds.add(id);
      return;
    }
    if (this.maxLiveSubagentIds === 0) {
      return;
    }
    if (this.liveSubagentIds.size >= this.maxLiveSubagentIds) {
      const oldest = this.liveSubagentIds.values().next().value;
      if (oldest !== undefined) {
        this.liveSubagentIds.delete(oldest);
      }
    }
    this.liveSubagentIds.add(id);
  }

  private recordPendingSubagentId(id: string): void {
    // If a delayed pre-cutoff subagent start overwrote a same-ID live parser entry, retire the
    // live claim so subsequent completion fails closed as pre-cutoff.
    this.liveSubagentIds.delete(id);
    if (this.pendingSubagentIds.has(id)) {
      this.pendingSubagentIds.delete(id);
      this.pendingSubagentIds.add(id);
      return;
    }
    if (this.maxPreCutoffPendingIds === 0) {
      this.pendingSubagentIdsOverflowed = true;
      return;
    }
    if (this.pendingSubagentIds.size >= this.maxPreCutoffPendingIds) {
      const oldest = this.pendingSubagentIds.values().next().value;
      if (oldest !== undefined) {
        this.pendingSubagentIds.delete(oldest);
      }
      this.pendingSubagentIdsOverflowed = true;
    }
    this.pendingSubagentIds.add(id);
  }

  observePreCutoffRecord(
    rawLine: string,
    events: readonly RawAgentEvent[],
    options?: { effectiveCallId?: string },
  ): void {
    if (this.agent !== "codex" && this.agent !== "claude") return;

    // Observe the actual RawAgentEvent objects emitted by the Codex parser so parser-generated
    // fallback subagent IDs (e.g. `codex-<seq>`) are tracked identically to the parser's map.
    // Claude subagent IDs are validated strictly from raw `tool_use.id` strings below.
    if (this.agent === "codex") {
      for (const ev of events) {
        if (ev.kind === "subagent_event") {
          if (ev.status === "running") {
            if (!ev.id.endsWith(":sidechain")) {
              this.recordPendingSubagentId(ev.childId);
            }
          } else if (ev.status === "done" || ev.status === "failed") {
            this.pendingSubagentIds.delete(ev.childId);
            this.liveSubagentIds.delete(ev.childId);
          }
        }
      }
    }

    let record: Record<string, unknown> | undefined;
    try {
      record = asRecord(JSON.parse(rawLine));
    } catch {
      return;
    }
    if (!record) return;

    if (this.agent === "codex") {
      const payload = asRecord(record.payload);
      if (!payload) return;
      const payloadType = typeof payload.type === "string" ? payload.type : "";
      const fallbackCallId =
        options?.effectiveCallId ??
        events
          .find((ev): ev is RawToolCallEvent => ev.kind === "tool_call" && ev.id.endsWith(":call"))
          ?.id.slice(0, -":call".length);

      if (record.type === "response_item") {
        if (payloadType === "function_call" || payloadType === "custom_tool_call") {
          const name =
            typeof payload.name === "string" && payload.name.trim() ? payload.name.trim() : "tool";
          if (name !== "spawn_agent" && name !== "subagent" && name !== "apply_patch") {
            const callId =
              options?.effectiveCallId ??
              (typeof payload.call_id === "string" ? payload.call_id : fallbackCallId);
            if (callId !== undefined) {
              if (this.completedCodexToolIds.has(callId)) {
                this.recordCompletedCodexToolId(callId);
              } else {
                this.recordPendingToolId(callId);
              }
            }
          }
        } else if (payloadType === "local_shell_call") {
          const callId =
            options?.effectiveCallId ??
            pickNonEmptyString(payload.call_id, payload.id) ??
            fallbackCallId;
          if (callId !== undefined) {
            if (this.completedCodexToolIds.has(callId)) {
              this.recordCompletedCodexToolId(callId);
            } else {
              this.recordPendingToolId(callId);
            }
          }
        } else if (payloadType === "function_call_output" || payloadType === "custom_tool_call_output") {
          const callId =
            options?.effectiveCallId ??
            (typeof payload.call_id === "string" ? payload.call_id : "");
          if (events.some((ev) => ev.kind === "tool_call")) {
            this.pendingToolIds.delete(callId);
            this.recordCompletedCodexToolId(callId);
          }
        }
      } else if (record.type === "event_msg") {
        if (payloadType === "exec_command_begin") {
          const callId =
            options?.effectiveCallId ??
            (typeof payload.call_id === "string" ? payload.call_id : fallbackCallId);
          if (callId !== undefined) {
            if (this.completedCodexToolIds.has(callId)) {
              this.recordCompletedCodexToolId(callId);
            } else {
              this.recordPendingToolId(callId);
            }
          }
        } else if (payloadType === "exec_command_end") {
          const callId =
            options?.effectiveCallId ??
            (typeof payload.call_id === "string" ? payload.call_id : undefined);
          if (callId !== undefined && events.some((ev) => ev.kind === "tool_call")) {
            this.pendingToolIds.delete(callId);
            this.recordCompletedCodexToolId(callId);
          }
        }
      }
      return;
    }

    // Claude
    if (typeof record.uuid === "string" && record.uuid.length > 0) {
      this.recordPreCutoffClaudeId(record.uuid);
    }
    if (typeof record.parentUuid === "string" && record.parentUuid.length > 0) {
      this.recordPreCutoffClaudeId(record.parentUuid);
    }
    if (typeof record.agentId === "string" && record.agentId.length > 0) {
      this.recordPreCutoffClaudeId(record.agentId);
    }
    for (const ev of events) {
      if (ev.kind === "subagent_event") {
        if (typeof ev.parentEventId === "string" && ev.parentEventId.length > 0) {
          this.recordPreCutoffClaudeId(ev.parentEventId);
        }
        if (typeof ev.childId === "string" && ev.childId.length > 0) {
          this.recordPreCutoffClaudeId(ev.childId);
        }
        if (typeof ev.parentChildId === "string" && ev.parentChildId.length > 0) {
          this.recordPreCutoffClaudeId(ev.parentChildId);
        }
      }
    }
    if (record.isSidechain) return;
    const message = asRecord(record.message);
    if (!Array.isArray(message?.content)) return;

    if (record.type === "assistant") {
      for (const block of message.content) {
        const rec = asRecord(block);
        if (rec?.type === "tool_use") {
          const toolUseId = pickNonEmptyString(rec.id);
          if (toolUseId !== undefined) {
            this.recordPreCutoffClaudeId(toolUseId);
          }
        }
      }
      for (const ev of events) {
        if (ev.kind === "tool_call") {
          const blockIdx = parseClaudeBlockSuffix(ev.id, ":tool:");
          if (blockIdx === undefined) continue;
          const rec = asRecord(message.content[blockIdx - 1]);
          const toolUseId = pickNonEmptyString(rec?.id);
          if (toolUseId !== undefined) {
            this.recordPendingToolId(toolUseId);
          } else {
            this.hasMalformedPreCutoffClaudeId = true;
          }
        } else if (ev.kind === "subagent_event" && ev.status === "running" && !ev.id.endsWith(":sidechain")) {
          const blockIdx = parseClaudeBlockSuffix(ev.id, ":substart:");
          if (blockIdx === undefined) continue;
          const rec = asRecord(message.content[blockIdx - 1]);
          const toolUseId = pickNonEmptyString(rec?.id);
          if (toolUseId !== undefined) {
            this.recordPendingSubagentId(toolUseId);
          } else {
            this.hasMalformedPreCutoffClaudeId = true;
          }
        }
      }
    } else if (record.type === "user") {
      const { subdoneBlocks, toolResBlocks } = indexClaudeResultBlocks(events);
      let blockIdx = 0;
      for (const block of message.content) {
        blockIdx += 1;
        const rec = asRecord(block);
        if (rec?.type === "tool_result") {
          const toolUseId = pickNonEmptyString(rec.tool_use_id);
          if (toolUseId !== undefined) {
            this.recordPreCutoffClaudeId(toolUseId);
            // Retire only the tracker entry matching the completion kind the parser actually emitted.
            if (subdoneBlocks.has(blockIdx)) {
              this.pendingSubagentIds.delete(toolUseId);
              this.liveSubagentIds.delete(toolUseId);
            } else if (toolResBlocks.has(blockIdx)) {
              this.pendingToolIds.delete(toolUseId);
            }
          }
        }
      }
    }
  }

  private sanitizePreCutoffToolName(toolName: string): string {
    if (this.agent === "claude" && SAFE_PRE_CUTOFF_CLAUDE_TOOL_NAMES.has(toolName)) {
      return toolName;
    }
    if (this.agent === "codex" && SAFE_PRE_CUTOFF_CODEX_TOOL_NAMES.has(toolName)) {
      return toolName;
    }
    return "tool";
  }

  private sanitizePreCutoffToolEvent(
    ev: RawToolCallEvent,
    kind: "completed" | "error" | "call",
  ): RawToolCallEvent | null {
    // Enforce the session's full path/command blocklist on the original pre-cutoff event
    // (including its workspace root, repo/working directory, and extraPaths) before stripping display fields.
    const blockCheck = this.checkBlocklistFn
      ? this.checkBlocklistFn(ev)
      : this.blocklist.checkEvent(ev, { workspaceRoot: this.workspaceRoot });
    if (blockCheck.blocked) {
      return null;
    }
    // Keep internal path evidence, including the working directory for a withheld filePath.
    const nextContext = ev.context
      ? {
          ...ev.context,
          ...(Array.isArray(ev.context.extraPaths) ? { extraPaths: [...ev.context.extraPaths] } : {}),
        }
      : {};
    delete nextContext.extraCommands;
    if (ev.filePath !== undefined) {
      const base = nextContext.fileTargetBase;
      if (base !== undefined) {
        const path = base === null || isAbsolute(ev.filePath)
          ? ev.filePath
          : joinPreservingSegments(base, ev.filePath);
        nextContext.workspacePathTargets = [...new Set([...(nextContext.workspacePathTargets ?? []), path])];
      } else {
        const extraPaths = nextContext.extraPaths ?? [];
        if (!extraPaths.includes(ev.filePath)) {
          extraPaths.push(ev.filePath);
        }
        nextContext.extraPaths = extraPaths;
      }
    }
    const safeToolName = this.sanitizePreCutoffToolName(ev.toolName);
    const { command: _omitCommand, filePath: _omitFilePath, ...rest } = ev;
    return {
      ...rest,
      toolName: safeToolName,
      summary: kind === "call" ? `${safeToolName} call` : `${safeToolName} (${kind})`,
      context: nextContext,
    };
  }

  private isHistoricalClaudeId(rawId: unknown): rawId is string {
    if (typeof rawId !== "string" || rawId.length === 0) {
      return false;
    }
    if (this.preCutoffClaudeRecordIds.has(rawId) || this.pendingSubagentIds.has(rawId)) {
      return true;
    }
    if (this.liveSubagentIds.has(rawId)) {
      return false;
    }
    return this.preCutoffClaudeRecordIdsOverflowed || this.pendingSubagentIdsOverflowed;
  }

  private anonymizePreCutoffParentId(rawId: string): string {
    const existing = this.preCutoffParentIdAliases.get(rawId);
    if (existing !== undefined) {
      this.preCutoffParentIdAliases.delete(rawId);
      this.preCutoffParentIdAliases.set(rawId, existing);
      return existing;
    }
    this.nextPreCutoffParentSeq += 1;
    const alias = `pre-cutoff-parent-${this.nextPreCutoffParentSeq}`;
    if (this.maxPreCutoffAliasEntries > 0) {
      if (this.preCutoffParentIdAliases.size >= this.maxPreCutoffAliasEntries) {
        const oldest = this.preCutoffParentIdAliases.keys().next().value;
        if (oldest !== undefined) {
          this.preCutoffParentIdAliases.delete(oldest);
        }
      }
      this.preCutoffParentIdAliases.set(rawId, alias);
    }
    return alias;
  }

  private anonymizePreCutoffChildId(rawId: string): string {
    const existing = this.preCutoffChildIdAliases.get(rawId);
    if (existing !== undefined) {
      this.preCutoffChildIdAliases.delete(rawId);
      this.preCutoffChildIdAliases.set(rawId, existing);
      return existing;
    }
    this.nextPreCutoffChildSeq += 1;
    const alias = `pre-cutoff-child-${this.nextPreCutoffChildSeq}`;
    if (this.maxPreCutoffAliasEntries > 0) {
      if (this.preCutoffChildIdAliases.size >= this.maxPreCutoffAliasEntries) {
        const oldest = this.preCutoffChildIdAliases.keys().next().value;
        if (oldest !== undefined) {
          this.preCutoffChildIdAliases.delete(oldest);
        }
      }
      this.preCutoffChildIdAliases.set(rawId, alias);
    }
    return alias;
  }

  private sanitizePreCutoffSubagentEvent(ev: RawSubagentEvent): RawSubagentEvent {
    const nextContext = ev.context
      ? {
          ...ev.context,
          ...(Array.isArray(ev.context.extraPaths) ? { extraPaths: [...ev.context.extraPaths] } : {}),
        }
      : undefined;
    return {
      ...ev,
      id: escapeLiveReservedId(ev.id),
      parentEventId: this.anonymizePreCutoffParentId(ev.parentEventId),
      childId: this.anonymizePreCutoffChildId(ev.childId),
      ...(ev.parentChildId !== undefined
        ? { parentChildId: this.anonymizePreCutoffChildId(ev.parentChildId) }
        : {}),
      title: "Subagent",
      ...(nextContext ? { context: nextContext } : {}),
    };
  }

  private escapeLiveSubagentEvent(ev: RawSubagentEvent): RawSubagentEvent {
    const nextId = escapeLiveReservedId(ev.id);
    const nextParentEventId = escapeLiveReservedId(ev.parentEventId);
    const nextChildId = escapeLiveReservedId(ev.childId);
    const nextParentChildId =
      ev.parentChildId !== undefined ? escapeLiveReservedId(ev.parentChildId) : undefined;
    let nextTitle = ev.title;
    if (nextChildId !== ev.childId) {
      if (nextTitle === `Subagent ${ev.childId}`) {
        nextTitle = `Subagent ${nextChildId}`;
      } else if (nextTitle === ev.childId) {
        nextTitle = nextChildId;
      }
    }
    if (
      nextId === ev.id &&
      nextParentEventId === ev.parentEventId &&
      nextChildId === ev.childId &&
      nextParentChildId === ev.parentChildId &&
      nextTitle === ev.title
    ) {
      return ev;
    }
    const nextContext = ev.context
      ? {
          ...ev.context,
          ...(Array.isArray(ev.context.extraPaths) ? { extraPaths: [...ev.context.extraPaths] } : {}),
        }
      : undefined;
    return {
      ...ev,
      id: nextId,
      parentEventId: nextParentEventId,
      childId: nextChildId,
      title: nextTitle,
      ...(nextParentChildId !== undefined ? { parentChildId: nextParentChildId } : {}),
      ...(nextContext ? { context: nextContext } : {}),
    };
  }

  escapeLiveSubagentEvents(events: readonly RawAgentEvent[]): RawAgentEvent[] {
    let changed = false;
    const out = events.map((ev) => {
      if (ev.kind !== "subagent_event") return ev;
      const escaped = this.escapeLiveSubagentEvent(ev);
      if (escaped !== ev) {
        changed = true;
      }
      return escaped;
    });
    return changed ? out : [...events];
  }

  sanitizeLiveEvents(
    rawLine: string,
    events: readonly RawAgentEvent[],
    options?: { effectiveCallId?: string },
  ): RawAgentEvent[] {
    if (events.length === 0) {
      return [];
    }
    const hasSubagentEvent = events.some((ev) => ev.kind === "subagent_event");
    const checkCodexParserHistorical =
      this.agent === "codex" &&
      this.isCodexCallHistoricalFn !== undefined &&
      events.some((ev) => ev.kind === "tool_call");
    if (
      !hasSubagentEvent &&
      !checkCodexParserHistorical &&
      this.pendingToolIds.size === 0 &&
      this.completedCodexToolIds.size === 0 &&
      this.pendingSubagentIds.size === 0 &&
      this.preCutoffClaudeRecordIds.size === 0 &&
      !this.preCutoffClaudeRecordIdsOverflowed &&
      !this.pendingToolIdsOverflowed &&
      !this.completedCodexToolIdsOverflowed &&
      !this.pendingSubagentIdsOverflowed &&
      !this.hasMalformedPreCutoffClaudeId
    ) {
      return this.escapeLiveSubagentEvents(events);
    }
    let record: Record<string, unknown> | undefined;
    try {
      record = asRecord(JSON.parse(rawLine));
    } catch {
      return this.escapeLiveSubagentEvents(events);
    }
    if (!record) return this.escapeLiveSubagentEvents(events);

    if (this.agent === "codex") {
      const payload = asRecord(record.payload);
      if (!payload) return this.escapeLiveSubagentEvents(events);
      const payloadType = typeof payload.type === "string" ? payload.type : "";

      if (
        record.type === "response_item" &&
        (payloadType === "function_call_output" || payloadType === "custom_tool_call_output")
      ) {
        const callId =
          options?.effectiveCallId ??
          (typeof payload.call_id === "string" ? payload.call_id : "");
        // Retire only the tracker entry matching the completion event kind the parser actually
        // emitted: a live subagent reusing a pre-cutoff tool's call_id completes as a
        // subagent_event while leaving the historical tool pending in the parser.
        if (events.some((ev) => ev.kind === "subagent_event")) {
          if (this.pendingSubagentIds.has(callId)) {
            this.pendingSubagentIds.delete(callId);
            this.liveSubagentIds.delete(callId);
            return events.map((ev) =>
              ev.kind === "subagent_event" ? this.sanitizePreCutoffSubagentEvent(ev) : ev,
            );
          }
          if (this.liveSubagentIds.has(callId)) {
            this.liveSubagentIds.delete(callId);
            return this.escapeLiveSubagentEvents(events);
          }
          if (this.pendingSubagentIdsOverflowed) {
            return events.map((ev) =>
              ev.kind === "subagent_event" ? this.sanitizePreCutoffSubagentEvent(ev) : ev,
            );
          }
          return this.escapeLiveSubagentEvents(events);
        }
        if (
          events.some((ev) => ev.kind === "tool_call") &&
          (this.pendingToolIds.has(callId) ||
            this.pendingToolIdsOverflowed ||
            this.isCodexCallHistoricalFn?.(callId) === true)
        ) {
          this.pendingToolIds.delete(callId);
          this.recordCompletedCodexToolId(callId);
          const out: RawAgentEvent[] = [];
          for (const ev of events) {
            if (ev.kind === "tool_call") {
              const clean = this.sanitizePreCutoffToolEvent(ev, "completed");
              if (clean) out.push(clean);
            } else if (ev.kind === "subagent_event") {
              out.push(this.escapeLiveSubagentEvent(ev));
            } else {
              out.push(ev);
            }
          }
          return out;
        }
        return this.escapeLiveSubagentEvents(events);
      }

      if (record.type === "event_msg" && payloadType === "exec_command_end") {
        const callId =
          options?.effectiveCallId ??
          (typeof payload.call_id === "string" ? payload.call_id : undefined);
        if (
          callId !== undefined &&
          events.some((ev) => ev.kind === "tool_call") &&
          (this.pendingToolIds.has(callId) ||
            this.pendingToolIdsOverflowed ||
            this.isCodexCallHistoricalFn?.(callId) === true)
        ) {
          this.pendingToolIds.delete(callId);
          this.recordCompletedCodexToolId(callId);
          const out: RawAgentEvent[] = [];
          for (const ev of events) {
            if (ev.kind === "tool_call") {
              const clean = this.sanitizePreCutoffToolEvent(ev, "completed");
              if (clean) out.push(clean);
            } else if (ev.kind === "subagent_event") {
              out.push(this.escapeLiveSubagentEvent(ev));
            } else {
              out.push(ev);
            }
          }
          return out;
        }
        return this.escapeLiveSubagentEvents(events);
      }

      // When a live Codex subagent start reuses a pre-cutoff subagent's call_id,
      // CodexSessionParser overwrites its pendingSubagents entry; clear ONLY
      // pendingSubagentIds so the live completion preserves its title while any
      // same-ID pre-cutoff tool in pendingToolIds stays protected.
      // Live Codex tool starts merge mirrored starts into the existing pendingCalls
      // entry instead of overwriting it, so pendingToolIds must remain intact below.
      if (
        record.type === "response_item" &&
        (payloadType === "function_call" || payloadType === "custom_tool_call")
      ) {
        let sawSubagentStart = false;
        for (const ev of events) {
          if (ev.kind === "subagent_event" && ev.status === "running" && ev.id.endsWith(":substart")) {
            this.pendingSubagentIds.delete(ev.childId);
            this.recordLiveSubagentId(ev.childId);
            sawSubagentStart = true;
          }
        }
        if (sawSubagentStart) {
          return this.escapeLiveSubagentEvents(events);
        }
      }

      // Mirrored start for an already-pending or completed pre-cutoff call_id must not republish
      // pre-cutoff command text or custom tool names.
      const fallbackCallId =
        options?.effectiveCallId ??
        events
          .find((ev): ev is RawToolCallEvent => ev.kind === "tool_call" && ev.id.endsWith(":call"))
          ?.id.slice(0, -":call".length);
      let mirroredCallId: string | undefined;
      if (
        record.type === "response_item" &&
        (payloadType === "function_call" || payloadType === "custom_tool_call")
      ) {
        mirroredCallId =
          options?.effectiveCallId ??
          (typeof payload.call_id === "string" ? payload.call_id : fallbackCallId);
      } else if (record.type === "response_item" && payloadType === "local_shell_call") {
        mirroredCallId =
          options?.effectiveCallId ??
          pickNonEmptyString(payload.call_id, payload.id) ??
          fallbackCallId;
      } else if (record.type === "event_msg" && payloadType === "exec_command_begin") {
        mirroredCallId =
          options?.effectiveCallId ??
          (typeof payload.call_id === "string" ? payload.call_id : fallbackCallId);
      }
      const isParserHistorical =
        mirroredCallId !== undefined && this.isCodexCallHistoricalFn?.(mirroredCallId) === true;
      const isTrackedCompletedHistorical =
        mirroredCallId !== undefined && this.completedCodexToolIds.has(mirroredCallId);
      if (isTrackedCompletedHistorical) {
        this.recordCompletedCodexToolId(mirroredCallId!);
      }
      const failClosedCompletedOverflow =
        this.completedCodexToolIdsOverflowed && this.isCodexCallHistoricalFn === undefined;
      if (
        mirroredCallId !== undefined &&
        (this.pendingToolIds.has(mirroredCallId) ||
          isTrackedCompletedHistorical ||
          isParserHistorical ||
          this.pendingToolIdsOverflowed ||
          failClosedCompletedOverflow)
      ) {
        const out: RawAgentEvent[] = [];
        for (const ev of events) {
          if (ev.kind === "tool_call") {
            const clean = this.sanitizePreCutoffToolEvent(ev, "call");
            if (clean) out.push(clean);
          } else if (ev.kind === "subagent_event") {
            out.push(this.escapeLiveSubagentEvent(ev));
          } else {
            out.push(ev);
          }
        }
        return out;
      }

      return this.escapeLiveSubagentEvents(events);
    }

    if (this.agent === "claude" && record.isSidechain) {
      const rawParentUuid =
        typeof record.parentUuid === "string" && record.parentUuid.length > 0
          ? record.parentUuid
          : undefined;
      const childDerivedFromParent = record.agentId == null;
      let changedAny = false;
      const sanitized = events.map((ev) => {
        if (ev.kind !== "subagent_event") return ev;

        const rawParentEventId = ev.parentEventId;
        const parentIsHistorical = this.isHistoricalClaudeId(rawParentEventId);
        const nextParentEventId = parentIsHistorical
          ? this.anonymizePreCutoffParentId(rawParentEventId)
          : escapeLiveReservedId(rawParentEventId);

        const rawChildId = ev.childId;
        const childIsHistorical = this.isHistoricalClaudeId(rawChildId);
        const nextChildId = childIsHistorical
          ? childDerivedFromParent &&
            rawParentUuid !== undefined &&
            rawChildId === rawParentUuid &&
            parentIsHistorical
            ? nextParentEventId
            : this.anonymizePreCutoffChildId(rawChildId)
          : escapeLiveReservedId(rawChildId);

        const rawParentChildId = ev.parentChildId;
        const nextParentChildId =
          rawParentChildId === undefined
            ? undefined
            : this.isHistoricalClaudeId(rawParentChildId)
              ? this.anonymizePreCutoffChildId(rawParentChildId)
              : escapeLiveReservedId(rawParentChildId);

        let nextTitle = ev.title;
        if (nextChildId !== rawChildId) {
          if (nextTitle === `Subagent ${rawChildId}`) {
            nextTitle = `Subagent ${nextChildId}`;
          } else if (nextTitle === rawChildId) {
            nextTitle = nextChildId;
          }
        }
        if (nextParentEventId !== rawParentEventId) {
          if (nextTitle === `Subagent ${rawParentEventId}`) {
            nextTitle = `Subagent ${nextParentEventId}`;
          } else if (nextTitle === rawParentEventId) {
            nextTitle = nextParentEventId;
          }
        }

        let nextId = ev.id;
        if (nextId.endsWith(":sidechain")) {
          const baseId = nextId.slice(0, -":sidechain".length);
          if (this.isHistoricalClaudeId(baseId)) {
            const safeBaseId =
              baseId === rawChildId && childIsHistorical
                ? nextChildId
                : baseId === rawParentEventId && parentIsHistorical
                  ? nextParentEventId
                  : this.anonymizePreCutoffParentId(baseId);
            nextId = `${safeBaseId}:sidechain`;
          } else {
            nextId = `${escapeLiveReservedId(baseId)}:sidechain`;
          }
        } else {
          if (nextChildId !== rawChildId && typeof rawChildId === "string" && rawChildId.length > 0) {
            if (nextId === rawChildId) {
              nextId = nextChildId;
            } else if (nextId.startsWith(`${rawChildId}:`)) {
              nextId = `${nextChildId}${nextId.slice(rawChildId.length)}`;
            }
          }
          if (
            nextId === ev.id &&
            nextParentEventId !== rawParentEventId &&
            typeof rawParentEventId === "string" &&
            rawParentEventId.length > 0
          ) {
            if (nextId === rawParentEventId) {
              nextId = nextParentEventId;
            } else if (nextId.startsWith(`${rawParentEventId}:`)) {
              nextId = `${nextParentEventId}${nextId.slice(rawParentEventId.length)}`;
            }
          }
          if (nextId === ev.id) {
            nextId = escapeLiveReservedId(nextId);
          }
        }

        if (
          nextId === ev.id &&
          nextParentEventId === rawParentEventId &&
          nextChildId === rawChildId &&
          nextParentChildId === rawParentChildId &&
          nextTitle === ev.title
        ) {
          return ev;
        }

        changedAny = true;
        const nextContext = ev.context
          ? {
              ...ev.context,
              ...(Array.isArray(ev.context.extraPaths) ? { extraPaths: [...ev.context.extraPaths] } : {}),
            }
          : undefined;
        return {
          ...ev,
          id: nextId,
          parentEventId: nextParentEventId,
          childId: nextChildId,
          title: nextTitle,
          ...(nextParentChildId !== undefined ? { parentChildId: nextParentChildId } : {}),
          ...(nextContext ? { context: nextContext } : {}),
        };
      });
      return changedAny ? sanitized : [...events];
    }

    if (this.agent === "claude" && !record.isSidechain) {
      const message = asRecord(record.message);
      if (!Array.isArray(message?.content)) return this.escapeLiveSubagentEvents(events);

      if (record.type === "assistant") {
        // When a live Claude start reuses an ID of the same kind, ClaudeSessionParser overwrites
        // that kind's pending entry; clear ONLY the matching tracker set so the live completion
        // keeps its legitimate metadata while any cross-kind pre-cutoff entry stays protected.
        for (const ev of events) {
          if (ev.kind === "tool_call") {
            const blockIdx = parseClaudeBlockSuffix(ev.id, ":tool:");
            if (blockIdx === undefined) continue;
            const rec = asRecord(message.content[blockIdx - 1]);
            const toolUseId = pickNonEmptyString(rec?.id);
            if (toolUseId !== undefined) {
              this.pendingToolIds.delete(toolUseId);
            }
          } else if (ev.kind === "subagent_event" && ev.status === "running" && !ev.id.endsWith(":sidechain")) {
            const blockIdx = parseClaudeBlockSuffix(ev.id, ":substart:");
            if (blockIdx === undefined) continue;
            const rec = asRecord(message.content[blockIdx - 1]);
            const toolUseId = pickNonEmptyString(rec?.id);
            if (toolUseId !== undefined) {
              this.pendingSubagentIds.delete(toolUseId);
              this.recordLiveSubagentId(toolUseId);
            }
          }
        }
        return this.escapeLiveSubagentEvents(events);
      }

      if (record.type === "user") {
        const { subdoneBlocks, toolResBlocks } = indexClaudeResultBlocks(events);
        const toolBlocks = new Map<number, "completed" | "error">();
        const subagentBlocks = new Set<number>();
        let blockIdx = 0;
        for (const block of message.content) {
          blockIdx += 1;
          const rec = asRecord(block);
          if (rec?.type === "tool_result") {
            const toolUseId = pickNonEmptyString(rec.tool_use_id);
            if (toolUseId === undefined) {
              // Defense in depth: never expose unvalidated command/path/title metadata for
              // malformed non-string or empty tool_use_id completions.
              subagentBlocks.add(blockIdx);
              toolBlocks.set(blockIdx, rec.is_error ? "error" : "completed");
            } else if (subdoneBlocks.has(blockIdx)) {
              if (this.pendingSubagentIds.has(toolUseId)) {
                this.pendingSubagentIds.delete(toolUseId);
                this.liveSubagentIds.delete(toolUseId);
                subagentBlocks.add(blockIdx);
              } else if (this.liveSubagentIds.has(toolUseId)) {
                this.liveSubagentIds.delete(toolUseId);
              } else if (this.pendingSubagentIdsOverflowed) {
                subagentBlocks.add(blockIdx);
              }
            } else if (toolResBlocks.has(blockIdx)) {
              if (this.pendingToolIds.has(toolUseId) || this.pendingToolIdsOverflowed) {
                this.pendingToolIds.delete(toolUseId);
                toolBlocks.set(blockIdx, rec.is_error ? "error" : "completed");
              }
            }
          }
        }
        if (toolBlocks.size === 0 && subagentBlocks.size === 0) {
          return this.escapeLiveSubagentEvents(events);
        }
        const out: RawAgentEvent[] = [];
        for (const ev of events) {
          if (ev.kind === "tool_call") {
            const resIdx = parseClaudeBlockSuffix(ev.id, ":res:");
            const matchedStatus = resIdx !== undefined ? toolBlocks.get(resIdx) : undefined;
            if (matchedStatus) {
              const clean = this.sanitizePreCutoffToolEvent(ev, matchedStatus);
              if (clean) out.push(clean);
              continue;
            }
          } else if (ev.kind === "subagent_event") {
            const subIdx = parseClaudeBlockSuffix(ev.id, ":subdone:");
            if (subIdx !== undefined && subagentBlocks.has(subIdx)) {
              out.push(this.sanitizePreCutoffSubagentEvent(ev));
              continue;
            }
            out.push(this.escapeLiveSubagentEvent(ev));
            continue;
          }
          out.push(ev);
        }
        return out;
      }
    }

    return this.escapeLiveSubagentEvents(events);
  }
}

const MAX_CODEX_PRIME_LINE_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_CODEX_PRIME_SCAN_BYTES = 32 * 1024 * 1024;
const CODEX_PRIME_CHUNK_BYTES = 64 * 1024;
const CODEX_PRIME_LINES_PER_YIELD = 256;

const CODEX_PROVENANCE_MARKERS = [
  Buffer.from("session_meta"),
  Buffer.from("turn_context"),
  Buffer.from("exec_command_"),
  Buffer.from("local_shell_call"),
  Buffer.from("function_call"),
  Buffer.from("custom_tool_call"),
  Buffer.from("\\u"),
] as const;

function lineMayAffectCodexProvenance(lineBuf: Buffer): boolean {
  for (let i = 0; i < CODEX_PROVENANCE_MARKERS.length; i += 1) {
    if (lineBuf.includes(CODEX_PROVENANCE_MARKERS[i]!)) {
      return true;
    }
  }
  return false;
}

export interface PrimeCodexOptions {
  signal?: AbortSignal;
  maxScanBytes?: number;
  maxLineBytes?: number;
  chunkSize?: number;
  onChunkProcessed?: (bytesScanned: number) => void;
}

export class CodexPrimeAbortedError extends Error {
  readonly code = "codex_prime_aborted" as const;

  constructor(message = "Codex context priming aborted") {
    super(message);
    this.name = "CodexPrimeAbortedError";
  }
}

function readFdChunkAsync(
  fd: number,
  buffer: Buffer,
  length: number,
  position: number,
): Promise<number> {
  return new Promise((resolve, reject) => {
    fsRead(fd, buffer, 0, length, position, (err, bytesRead) => {
      if (err) {
        reject(err);
      } else {
        resolve(bytesRead);
      }
    });
  });
}

function yieldToEventLoop(): Promise<void> {
  return new Promise((resolve) => {
    if (typeof setImmediate === "function") {
      setImmediate(resolve);
    } else {
      setTimeout(resolve, 0);
    }
  });
}

export interface RecordParserHandle {
  setTimestampPolicy?: (policy: "history" | "live") => void;
  markContextUnknown?: () => void;
  parseLine: (line: string, options?: { suppressedByCutoff?: boolean }) => RawAgentEvent[];
  checkRecordContainment: (
    rawLine: string,
    recordEvents: readonly RawAgentEvent[],
    driftGuard: WorkspaceDriftGuard,
    driftOptions?: DriftGuardOptions,
  ) => DriftCheckResult;
  checkActiveContext: (
    canonicalWorkspaceRoot: string,
    driftOptions?: DriftGuardOptions,
  ) => DriftCheckResult;
  getStats: () => RecordParserStats;
  getLastTouchedCallId?: () => string | undefined;
  markCallHistorical?: (callId: string) => void;
  isCallHistorical?: (callId: string) => boolean;
  markPreShareCutoff?: () => void;
}

function createRecordParser(
  agent: DiscoveredAgentKind,
  options: { maxPendingEntries?: number; sinceTs?: number; history?: boolean; requireKnownCwd?: boolean } = {},
): RecordParserHandle {
  const maxPendingEntries = options.maxPendingEntries;
  let history = options.history === true;
  if (agent === "claude") {
    const parser = new ClaudeSessionParser({
      maxPendingTools: maxPendingEntries,
      maxPendingSubagents: maxPendingEntries,
    });
    return {
      parseLine: (line: string) =>
        history ? parser.parseLine(line, { timestampPolicy: "history" }) : parser.parseLine(line),
      setTimestampPolicy: (policy) => {
        history = policy === "history";
      },
      checkRecordContainment: (rawLine, recordEvents, driftGuard, driftOptions) => {
        const rawPaths = extractClaudeRawLineWorkspacePaths(rawLine);
        if (rawPaths.length > 0) {
          const rawCheck = verifyPathsWorkspaceContainment(
            rawPaths,
            driftGuard.canonicalWorkspaceRoot,
            driftOptions,
          );
          if (!rawCheck.allowed) return rawCheck;
        }
        return driftGuard.verifyBatch(recordEvents);
      },
      checkActiveContext: () => ({ allowed: true }),
      getStats: () => parser.getStats(),
    };
  }
  if (agent === "codex") {
    const parser = new CodexSessionParser({
      maxPendingCalls: maxPendingEntries,
      maxPendingSubagents: maxPendingEntries,
      maxTrackedCallIds: maxPendingEntries,
      sinceTs: options.sinceTs,
      timestampPolicy: history ? "history" : "live",
      requireKnownCwd: options.requireKnownCwd,
    });
    return {
      parseLine: (line: string, parseOptions?: { suppressedByCutoff?: boolean }) =>
        parser.parseLine(line, parseOptions),
      setTimestampPolicy: (policy) => parser.setTimestampPolicy(policy),
      markContextUnknown: () => parser.markContextUnknown(),
      checkRecordContainment: (rawLine, recordEvents, driftGuard, driftOptions) => {
        const ctxCheck = verifyContextWorkspaceContainment(
          parser.currentContext,
          driftGuard.canonicalWorkspaceRoot,
          driftOptions,
        );
        if (!ctxCheck.allowed) return ctxCheck;
        const rawEvidence = extractCodexRawLinePathEvidence(
          rawLine,
          parser.activeSessionDirs,
        );
        if (rawEvidence.overflowed) {
          return {
            allowed: false,
            reason: "workspace_drift",
            offendingPath: OVERFLOW_OFFENDING_PATH,
          };
        }
        if (rawEvidence.paths.length > 0) {
          const rawCheck = verifyPathsWorkspaceContainment(
            rawEvidence.paths,
            driftGuard.canonicalWorkspaceRoot,
            driftOptions,
          );
          if (!rawCheck.allowed) return rawCheck;
        }
        return driftGuard.verifyBatch(recordEvents);
      },
      checkActiveContext: (canonicalWorkspaceRoot, driftOptions) =>
        verifyContextWorkspaceContainment(parser.currentContext, canonicalWorkspaceRoot, driftOptions),
      getStats: () => {
        const stats = parser.getStats();
        return {
          pendingToolsSize: stats.pendingCallsSize,
          pendingSubagentsSize: stats.pendingSubagentsSize,
          startedCallsSize: stats.startedCallsSize,
        };
      },
      getLastTouchedCallId: () => parser.getLastTouchedCallId(),
      markCallHistorical: (callId: string) => parser.markCallHistorical(callId),
      isCallHistorical: (callId: string) => parser.isCallHistorical(callId),
      markPreShareCutoff: () => parser.markPreShareCutoff(),
    };
  }
  if (agent === "antigravity") {
    const parser = new AntigravitySessionParser();
    return {
      parseLine: (line: string) =>
        history ? parser.parseLine(line, { timestampPolicy: "history" }) : parser.parseLine(line),
      setTimestampPolicy: (policy) => {
        history = policy === "history";
      },
      checkRecordContainment: (rawLine, recordEvents, driftGuard, driftOptions) => {
        if (parser.lastRecordOverflowed) {
          return {
            allowed: false,
            reason: "workspace_drift",
            offendingPath: OVERFLOW_OFFENDING_PATH,
          };
        }
        const rawEvidence = extractAntigravityRawLinePathEvidence(rawLine);
        if (rawEvidence.overflowed) {
          return {
            allowed: false,
            reason: "workspace_drift",
            offendingPath: OVERFLOW_OFFENDING_PATH,
          };
        }
        if (rawEvidence.paths.length > 0) {
          const rawCheck = verifyPathsWorkspaceContainment(
            rawEvidence.paths,
            driftGuard.canonicalWorkspaceRoot,
            driftOptions,
          );
          if (!rawCheck.allowed) return rawCheck;
        }
        return driftGuard.verifyBatch(recordEvents);
      },
      checkActiveContext: () => ({ allowed: true }),
      getStats: () => ({ pendingToolsSize: 0, pendingSubagentsSize: 0 }),
    };
  }
  let seq = 0;
  return {
    parseLine: (line: string) => {
      seq += 1;
      const ev = history
        ? parseGenericEventLine(line, seq, Number.NaN)
        : parseGenericEventLine(line, seq);
      return ev ? [ev] : [];
    },
    setTimestampPolicy: (policy) => {
      history = policy === "history";
    },
    checkRecordContainment: (_rawLine, recordEvents, driftGuard) =>
      driftGuard.verifyBatch(recordEvents),
    checkActiveContext: () => ({ allowed: true }),
    getStats: () => ({ pendingToolsSize: 0, pendingSubagentsSize: 0 }),
  };
}

async function primeCodexParserFromOpenFdWithDigest(
  fd: number,
  maxBytes: number,
  parser: RecordParserHandle,
  options: PrimeCodexOptions = {},
): Promise<{ handoffOffset: number; prefixSha256?: string }> {
  if (options.signal?.aborted) {
    throw new CodexPrimeAbortedError();
  }
  const hasher = createHash("sha256");
  if (maxBytes <= 0) {
    return { handoffOffset: 0, prefixSha256: hasher.digest("hex") };
  }
  const maxScanBytes = Math.max(0, options.maxScanBytes ?? DEFAULT_MAX_CODEX_PRIME_SCAN_BYTES);
  if (maxScanBytes === 0) {
    parser.markContextUnknown?.();
    return { handoffOffset: maxBytes };
  }
  const maxLineBytes =
    options.maxLineBytes !== undefined && Number.isFinite(options.maxLineBytes) && options.maxLineBytes > 0
      ? Math.floor(options.maxLineBytes)
      : MAX_CODEX_PRIME_LINE_BYTES;

  const tailStartOffset = maxBytes > maxScanBytes ? maxBytes - maxScanBytes : 0;
  const requestedChunkSize =
    options.chunkSize !== undefined && Number.isFinite(options.chunkSize) && options.chunkSize > 0
      ? Math.floor(options.chunkSize)
      : CODEX_PRIME_CHUNK_BYTES;
  const chunkSize = Math.max(1, Math.min(requestedChunkSize, maxBytes));
  const readBuf = Buffer.allocUnsafe(chunkSize);
  let total = 0;
  let lineStartOffset = 0;
  let pendingChunks: Buffer[] = [];
  let pendingBytes = 0;
  let lineOversized = false;
  let linesSinceYield = 0;

  const flushCompleteLine = (
    segmentWithNewline: Buffer,
    segment: Buffer,
    currentLineStartOffset: number,
  ) => {
    if (lineOversized) {
      hasher.update(segmentWithNewline);
      parser.markContextUnknown?.();
      pendingChunks = [];
      pendingBytes = 0;
      lineOversized = false;
      return;
    }
    for (let i = 0; i < pendingChunks.length; i += 1) {
      hasher.update(pendingChunks[i]!);
    }
    hasher.update(segmentWithNewline);
    let lineBuf: Buffer;
    if (pendingChunks.length > 0) {
      if (pendingBytes + segment.length > maxLineBytes) {
        parser.markContextUnknown?.();
        pendingChunks = [];
        pendingBytes = 0;
        return;
      }
      if (segment.length > 0) {
        pendingChunks.push(segment);
        pendingBytes += segment.length;
      }
      lineBuf =
        pendingChunks.length === 1
          ? pendingChunks[0]!
          : Buffer.concat(pendingChunks, pendingBytes);
      pendingChunks = [];
      pendingBytes = 0;
    } else {
      if (segment.length > maxLineBytes) {
        parser.markContextUnknown?.();
        return;
      }
      lineBuf = segment;
    }

    // Before the full-parse tail window, only parse lines that can affect cwd or tool/subagent provenance.
    if (currentLineStartOffset < tailStartOffset && !lineMayAffectCodexProvenance(lineBuf)) {
      return;
    }

    let lineEnd = lineBuf.length;
    if (lineEnd > 0 && lineBuf[lineEnd - 1] === 0x0d) {
      lineEnd -= 1;
    }
    const trimmed = lineBuf.subarray(0, lineEnd).toString("utf8").trim();
    if (trimmed) {
      parser.parseLine(trimmed);
    }
  };

  while (total < maxBytes) {
    if (options.signal?.aborted) {
      throw new CodexPrimeAbortedError();
    }
    const toRead = Math.min(chunkSize, maxBytes - total);
    let n: number;
    try {
      n = await readFdChunkAsync(fd, readBuf, toRead, total);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
        continue;
      }
      throw err;
    }
    if (options.signal?.aborted) {
      throw new CodexPrimeAbortedError();
    }
    if (n <= 0) {
      throw new HttpError(409, "stale_selection", "source_shrunk");
    }
    const chunkStart = total;
    total += n;
    const incoming = readBuf.subarray(0, n);
    let cursor = 0;

    let nlIdx = incoming.indexOf(0x0a, cursor);
    while (nlIdx !== -1) {
      flushCompleteLine(
        incoming.subarray(cursor, nlIdx + 1),
        incoming.subarray(cursor, nlIdx),
        lineStartOffset,
      );
      cursor = nlIdx + 1;
      lineStartOffset = chunkStart + cursor;
      linesSinceYield += 1;
      if (linesSinceYield >= CODEX_PRIME_LINES_PER_YIELD) {
        linesSinceYield = 0;
        await yieldToEventLoop();
        if (options.signal?.aborted) {
          throw new CodexPrimeAbortedError();
        }
      }
      nlIdx = incoming.indexOf(0x0a, cursor);
    }
    if (cursor < incoming.length) {
      const tail = incoming.subarray(cursor);
      if (lineOversized) {
        hasher.update(tail);
      } else if (pendingBytes + tail.length > maxLineBytes) {
        for (let i = 0; i < pendingChunks.length; i += 1) {
          hasher.update(pendingChunks[i]!);
        }
        hasher.update(tail);
        lineOversized = true;
        pendingChunks = [];
        pendingBytes = 0;
      } else {
        pendingChunks.push(Buffer.from(tail));
        pendingBytes += tail.length;
      }
    }
    options.onChunkProcessed?.(total);
    if (total < maxBytes) {
      await yieldToEventLoop();
    }
  }

  if (options.signal?.aborted) {
    throw new CodexPrimeAbortedError();
  }
  if (lineOversized) {
    parser.markContextUnknown?.();
    return { handoffOffset: total, prefixSha256: hasher.digest("hex") };
  }
  if (pendingBytes > 0) {
    const lineBuf =
      pendingChunks.length === 1
        ? pendingChunks[0]!
        : Buffer.concat(pendingChunks, pendingBytes);
    let lineEnd = lineBuf.length;
    if (lineEnd > 0 && lineBuf[lineEnd - 1] === 0x0d) {
      lineEnd -= 1;
    }
    const trimmed = lineBuf.subarray(0, lineEnd).toString("utf8").trim();
    if (trimmed) {
      let isValidJsonObject = false;
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        isValidJsonObject = Boolean(parsed && typeof parsed === "object" && !Array.isArray(parsed));
      } catch {
        isValidJsonObject = false;
      }
      if (isValidJsonObject) {
        hasher.update(lineBuf);
        parser.parseLine(trimmed);
      } else {
        // Rewind to the start of an incomplete trailing write so live tail parses it once complete.
        return { handoffOffset: lineStartOffset, prefixSha256: hasher.digest("hex") };
      }
    } else {
      // Rewind over trailing whitespace without newline so live tailing stays aligned on complete lines.
      return { handoffOffset: lineStartOffset, prefixSha256: hasher.digest("hex") };
    }
  }

  return { handoffOffset: total, prefixSha256: hasher.digest("hex") };
}

/**
 * Asynchronously streams an already-opened, identity-verified Codex rollout fd up to `maxBytes`
 * to prime `parser`'s session/turn working directory and pending call state before `from_now`
 * live tailing begins. Uses a bounded chunk buffer (never loading the file into memory), yields
 * between chunks/line batches, and checks `signal` so concurrent launcher requests (such as
 * stopping the active share) are never starved.
 *
 * When the file exceeds `maxScanBytes`, the prefix before the last `maxScanBytes` tail window is
 * still stream-scanned asynchronously for cwd and tool-call provenance records so pending calls
 * whose starts straddle the scan boundary never lose their security provenance. When priming is
 * explicitly disabled (`maxScanBytes === 0`) or an oversized line (> `maxLineBytes`) must be
 * skipped, calls `markContextUnknown` so both context-dependent events and unverifiable tool
 * calls fail closed. Never emits historical events; returns the safe byte offset for live tailing.
 */
export async function primeCodexParserFromOpenFd(
  fd: number,
  maxBytes: number,
  parser: RecordParserHandle,
  options: PrimeCodexOptions = {},
): Promise<number> {
  const { handoffOffset } = await primeCodexParserFromOpenFdWithDigest(fd, maxBytes, parser, options);
  return handoffOffset;
}

function workspaceMatchesPin(
  canonicalWorkspaceRoot: string,
  expectedDev: bigint,
  expectedIno: bigint,
): boolean {
  try {
    const real = realpathSync.native(canonicalWorkspaceRoot);
    if (real !== canonicalWorkspaceRoot) return false;
    const lstat = lstatSync(canonicalWorkspaceRoot, { bigint: true });
    if (lstat.isSymbolicLink() || !lstat.isDirectory()) return false;
    const st = statSync(real, { bigint: true });
    return (
      st.isDirectory() &&
      lstat.dev === st.dev &&
      lstat.ino === st.ino &&
      st.dev === expectedDev &&
      st.ino === expectedIno
    );
  } catch {
    return false;
  }
}

function configuredWorkspaceMatchesPin(
  configuredWorkspacePath: string,
  canonicalWorkspaceRoot: string,
  expectedDev: bigint,
  expectedIno: bigint,
): boolean {
  try {
    const resolvedConfigured = realpathSync.native(configuredWorkspacePath);
    if (resolvedConfigured !== canonicalWorkspaceRoot) return false;
    if (!workspaceMatchesPin(canonicalWorkspaceRoot, expectedDev, expectedIno)) return false;
    return realpathSync.native(configuredWorkspacePath) === canonicalWorkspaceRoot;
  } catch {
    return false;
  }
}

export function readBoundedFromOpenFd(
  fd: number,
  maxBytes: number,
  optionsOrReadChunk?:
    | { exactBytes?: boolean; readChunk?: StreamJsonlOptions["readChunk"] }
    | StreamJsonlOptions["readChunk"],
): { buffer: Buffer; bytesRead: number; sha256: string } {
  const options =
    typeof optionsOrReadChunk === "function"
      ? { readChunk: optionsOrReadChunk }
      : optionsOrReadChunk;
  const readChunkFn = options?.readChunk ?? readSync;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new SourceLostError("Source file read length is invalid");
  }
  const preStat = fstatSync(fd, { bigint: true });
  const preSize = parseExactStatSize(preStat.size);
  if (!preStat.isFile() || preStat.nlink === 0n || preSize === undefined) {
    throw new SourceLostError("Source file is no longer accessible");
  }
  if (options?.exactBytes && preSize < maxBytes) {
    throw new SourceLostError("Source file shrunk before read completed");
  }
  const expectedBytes = Math.min(preSize, maxBytes);
  if (expectedBytes <= 0) {
    const empty = Buffer.alloc(0);
    return { buffer: empty, bytesRead: 0, sha256: createHash("sha256").update(empty).digest("hex") };
  }
  const chunks: Buffer[] = [];
  let total = 0;
  const chunkSize = Math.min(64 * 1024, expectedBytes);
  while (total < expectedBytes) {
    const toRead = Math.min(chunkSize, expectedBytes - total);
    const buf = Buffer.allocUnsafe(toRead);
    let n: number;
    try {
      n = readChunkFn(fd, buf, 0, toRead, total);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EINTR") {
        continue;
      }
      throw err;
    }
    if (n <= 0) {
      throw new SourceLostError("Source file shrunk or reached premature EOF during read");
    }
    chunks.push(n === toRead ? buf : buf.subarray(0, n));
    total += n;
  }
  const postStat = fstatSync(fd, { bigint: true });
  const postSize = parseExactStatSize(postStat.size);
  if (
    !postStat.isFile() ||
    postStat.nlink === 0n ||
    postStat.dev !== preStat.dev ||
    postStat.ino !== preStat.ino ||
    postSize === undefined ||
    postSize < preSize ||
    (options?.exactBytes && postSize < maxBytes)
  ) {
    throw new SourceLostError("Source file shrunk or changed during read");
  }
  const all = Buffer.concat(chunks, total);
  return {
    buffer: all,
    bytesRead: total,
    sha256: createHash("sha256").update(all).digest("hex"),
  };
}

/**
 * Extracts complete `0x0a`-delimited JSONL lines from a bounded raw buffer and tracks the exact
 * byte offset (`consumedOffset`) immediately after the last consumed record.
 * Any trailing non-newline-terminated bytes are consumed ONLY when they decode strictly as UTF-8
 * and parse as a complete JSON object; incomplete trailing records remain unconsumed so live
 * tailing starting at `consumedOffset` reassembles, parses, and containment-checks them once.
 */
function extractCompleteJsonlLinesFromBuffer(buffer: Buffer): {
  lines: string[];
  consumedOffset: number;
  hasTrailingIncomplete: boolean;
} {
  const lines: string[] = [];
  let cursor = 0;
  let consumedOffset = 0;
  let nlIdx = buffer.indexOf(0x0a, cursor);
  while (nlIdx !== -1) {
    let lineEnd = nlIdx;
    if (lineEnd > cursor && buffer[lineEnd - 1] === 0x0d) {
      lineEnd -= 1;
    }
    const trimmed = buffer.subarray(cursor, lineEnd).toString("utf8").trim();
    consumedOffset = nlIdx + 1;
    if (trimmed) {
      lines.push(trimmed);
    }
    cursor = nlIdx + 1;
    nlIdx = buffer.indexOf(0x0a, cursor);
  }

  let hasTrailingIncomplete = false;
  if (cursor < buffer.length) {
    let lineEnd = buffer.length;
    if (lineEnd > cursor && buffer[lineEnd - 1] === 0x0d) {
      lineEnd -= 1;
    }
    let validFinalLine: string | undefined;
    try {
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(cursor, lineEnd));
      const trimmed = decoded.trim();
      if (trimmed) {
        const parsed = JSON.parse(trimmed);
        if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
          validFinalLine = trimmed;
        }
      }
    } catch {
      validFinalLine = undefined;
    }
    if (validFinalLine !== undefined) {
      consumedOffset = buffer.length;
      lines.push(validFinalLine);
    } else {
      hasTrailingIncomplete = true;
    }
  }

  return { lines, consumedOffset, hasTrailingIncomplete };
}

function buildLauncherHostStatus(share: RunningShare) {
  const baseStatus = share.sidecar.session.getHostPreviewStatus();
  return {
    ...baseStatus,
    state: share.paused ? ("paused" as const) : baseStatus.state,
    paused: share.paused,
    pauseReason: share.pauseReason,
  };
}

function buildLauncherCompactHostStatus(share: RunningShare) {
  const baseStatus = share.sidecar.session.getCompactHostStatus();
  return {
    ...baseStatus,
    state: share.paused ? ("paused" as const) : baseStatus.state,
    paused: share.paused,
    pauseReason: share.pauseReason,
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
  const contextUrl = deriveDefaultContextUrl(shareUrl);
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
  failedTransport?: Pick<TransportHandle, "close">;
  transportError?: TunnelTerminationError;
  failedHostMetaRemover?: () => Promise<void> | void;
  hostMetaError?: HostMetadataCleanupError;
  otherErrors?: Error[];
  hasRemainingShareWork?: boolean;
}

interface PendingTransportTeardown {
  shareId: string;
  handle: Pick<TransportHandle, "close">;
  notifyOnSuccess: boolean;
  lastError: TunnelTerminationError;
  stream?: ReturnType<SharedStreamSession["getStream"]>;
}

interface PendingHostMetadataCleanup {
  shareId: string;
  remove: () => Promise<void> | void;
  notifyOnSuccess: boolean;
  lastError: HostMetadataCleanupError;
  stream?: ReturnType<SharedStreamSession["getStream"]>;
}

interface ActiveStartPreparation {
  abortController: AbortController;
  settled: Promise<void>;
  getTeardownError: () => Error | undefined;
}

function extractRetryClose(reason: unknown): (() => Promise<void>) | undefined {
  let current: unknown = reason;
  for (let depth = 0; depth < 4 && current != null; depth += 1) {
    if (current instanceof TunnelTerminationError && typeof current.retryClose === "function") {
      return current.retryClose;
    }
    if (current instanceof Error && "teardownFailed" in current && current.teardownFailed &&
      "retryCleanup" in current && typeof current.retryCleanup === "function") {
      return current.retryCleanup as () => Promise<void>;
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
  const otherErrors: Error[] = [];
  if (!share.sidecarTerminated) {
    try {
      share.sidecar.stopAndTerminate(opts.terminateReason ?? "stream_stopped");
      share.sidecarTerminated = true;
    } catch (err) {
      otherErrors.push(err instanceof Error ? err : new Error(String(err)));
    }
  }

  const removeHostMetadata =
    opts.removeHostMeta !== false && !share.hostMetaRemoved ? share.removeHostMetadata : undefined;
  const hostMetaPromise = removeHostMetadata
    ? Promise.resolve()
        .then(() => removeHostMetadata())
        .then(() => {
          share.hostMetaRemoved = true;
          if (share.removeHostMetadata === removeHostMetadata) {
            share.removeHostMetadata = undefined;
          }
        })
    : Promise.resolve();

  const stopAdapter = !share.adapterStopped ? share.stopAdapter : undefined;
  const adapterPromise = stopAdapter
    ? Promise.resolve()
        .then(() => stopAdapter())
        .then(() => {
          share.adapterStopped = true;
          if (share.stopAdapter === stopAdapter) {
            share.stopAdapter = undefined;
          }
        })
    : Promise.resolve();

  const transportHandle = !share.transportClosed
    ? (share.transport ?? share.pendingTransport)
    : undefined;
  const transportPromise = transportHandle
    ? Promise.resolve()
        .then(() => transportHandle.close())
        .then(() => {
          share.transportClosed = true;
          if (share.transport === transportHandle) {
            share.transport = undefined;
          }
          if (share.pendingTransport === transportHandle) {
            share.pendingTransport = undefined;
          }
        })
    : Promise.resolve();

  const sidecarPromise = share.sidecarClosed
    ? Promise.resolve()
    : Promise.resolve()
        .then(() => share.sidecar.close())
        .then(() => {
          share.sidecarClosed = true;
        });

  const results = await Promise.allSettled([
    hostMetaPromise,
    adapterPromise,
    transportPromise,
    sidecarPromise,
  ]);
  try {
    share.driftGuard.close();
  } catch {
    // ignore
  }

  const out: DisposeShareResult = {};
  const hostMetaResult = results[0];
  if (removeHostMetadata && hostMetaResult?.status === "rejected") {
    out.failedHostMetaRemover = async () => {
      await removeHostMetadata();
      share.hostMetaRemoved = true;
      if (share.removeHostMetadata === removeHostMetadata) {
        share.removeHostMetadata = undefined;
      }
    };
    out.hostMetaError = toHostMetadataCleanupError(hostMetaResult.reason);
  }
  const transportResult = results[2];
  if (transportHandle && transportResult?.status === "rejected") {
    out.failedTransport = {
      close: async () => {
        await transportHandle.close();
        share.transportClosed = true;
        if (share.transport === transportHandle) {
          share.transport = undefined;
        }
        if (share.pendingTransport === transportHandle) {
          share.pendingTransport = undefined;
        }
      },
    };
    out.transportError = toTunnelTerminationError(transportResult.reason);
  }

  const adapterResult = results[1];
  if (adapterResult?.status === "rejected") {
    otherErrors.push(
      adapterResult.reason instanceof Error
        ? adapterResult.reason
        : new Error(String(adapterResult.reason)),
    );
  }
  const sidecarResult = results[3];
  if (sidecarResult?.status === "rejected") {
    otherErrors.push(
      sidecarResult.reason instanceof Error
        ? sidecarResult.reason
        : new Error(String(sidecarResult.reason)),
    );
  }
  if (otherErrors.length > 0) {
    out.otherErrors = otherErrors;
    out.hasRemainingShareWork = true;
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

function readWorkspaceIdentity(dirPath: string): PosixWorkspaceIdentity | undefined {
  try {
    const st = statSync(dirPath, { bigint: true });
    if (st.isDirectory()) {
      return { dev: st.dev, ino: st.ino };
    }
  } catch {
    // Directory may not exist at launcher construction time.
  }
  return undefined;
}

function verifyCanonicalDirectoryIdentity(
  dirPath: string,
  expectedPath: string,
  expectedDev: bigint,
  expectedIno: bigint,
): boolean {
  try {
    const resolvedInput = resolve(dirPath);
    const root = parse(resolvedInput).root;
    let trimmed = resolvedInput;
    while (trimmed.length > root.length && trimmed.endsWith(sep)) {
      trimmed = trimmed.slice(0, -1);
    }
    const inputStat = lstatSync(trimmed, { bigint: true });
    if (inputStat.isSymbolicLink() || !inputStat.isDirectory()) {
      return false;
    }
    const canonical = realpathSync.native(trimmed);
    if (canonical !== expectedPath) {
      return false;
    }
    const canonicalStat = lstatSync(canonical, { bigint: true });
    if (
      canonicalStat.isSymbolicLink() ||
      !canonicalStat.isDirectory() ||
      statDevBigInt(canonicalStat) !== statDevBigInt(inputStat) ||
      statInoBigInt(canonicalStat) !== statInoBigInt(inputStat)
    ) {
      return false;
    }
    return (
      statDevBigInt(canonicalStat) === expectedDev &&
      statInoBigInt(canonicalStat) === expectedIno
    );
  } catch {
    return false;
  }
}

export class PeekfeedLauncherServer {
  readonly controlSecret: string;
  private readonly workspaceDir: string;
  private readonly canonicalWorkspaceDir: string;
  private readonly workspaceIdentity?: PosixWorkspaceIdentity;
  private readonly workspaceDev?: bigint;
  private readonly workspaceIno?: bigint;
  private readonly options: LauncherServerOptions;
  private readonly consentStore: DirectoryConsentStore;
  private readonly pinSecret: Buffer;
  private readonly bootstrapTtlMs: number;
  private readonly pinTtlMs: number;
  private readonly bindTtlMs: number;
  private readonly verifyRetryDelayMs: number;
  private readonly maxPreviewBytes: number;
  private readonly maxPrimeBytes: number;
  private readonly maxPrimeLineBytes: number;
  private readonly maxPreCutoffTrackerIds: number;
  private readonly maxParserPendingEntries: number;
  private readonly now: () => number;

  private server?: Server;
  private boundPort = 0;
  private listening?: Promise<LauncherAddress>;
  private isClosing = false;
  private closing?: Promise<void>;
  private closed = false;
  private readonly shutdownAbortController = new AbortController();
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
    committed: boolean;
    activeCallers: number;
    abortController: AbortController;
    promise: Promise<ActiveShareSummary>;
  };
  private completedStarts = new Map<string, { fingerprint: string; summary: ActiveShareSummary; at: number }>();

  // Committed active share & retained failed disposals awaiting transport close retry
  private active?: RunningShare;
  private pendingDisposals = new Map<string, PendingShareDisposal>();
  private inFlightDisposals = new Set<{ shareIds: string[]; promise: Promise<void> }>();

  constructor(options: LauncherServerOptions) {
    if (options.host !== undefined && options.host !== HOST) {
      throw new Error("Launcher host must be 127.0.0.1");
    }
    this.options = options;
    this.workspaceDir = resolve(options.workspaceDir);
    this.canonicalWorkspaceDir = canonicalDir(this.workspaceDir);
    try {
      const wsReal = realpathSync.native(this.workspaceDir);
      const wsLstat = lstatSync(wsReal, { bigint: true });
      const wsStat = statSync(wsReal, { bigint: true });
      if (
        wsReal === this.canonicalWorkspaceDir &&
        !wsLstat.isSymbolicLink() &&
        wsLstat.isDirectory() &&
        wsStat.isDirectory() &&
        wsLstat.dev === wsStat.dev &&
        wsLstat.ino === wsStat.ino
      ) {
        this.workspaceDev = wsStat.dev;
        this.workspaceIno = wsStat.ino;
        this.workspaceIdentity = { dev: wsStat.dev, ino: wsStat.ino };
      }
    } catch {
      // Deferred validation occurs when starting a workspace-scoped share.
    }
    this.workspaceIdentity ??= readWorkspaceIdentity(this.canonicalWorkspaceDir);
    this.consentStore =
      options.consentStore ??
      new DirectoryConsentStore({
        configDir: options.consentConfigDir,
        homeDir: options.discoverOptions?.homeDir,
      });
    this.controlSecret = randomBytes(32).toString("hex");
    this.pinSecret = randomBytes(32);
    this.bootstrapTtlMs = options.bootstrapTtlMs ?? BOOTSTRAP_TTL_MS;
    this.pinTtlMs = options.pinTtlMs ?? PIN_TTL_MS;
    this.bindTtlMs = options.bindTtlMs ?? BIND_TTL_MS;
    this.verifyRetryDelayMs = options.verifyRetryDelayMs ?? DEFAULT_VERIFY_RETRY_DELAY_MS;
    this.maxPreviewBytes = options.maxPreviewBytes ?? MAX_PREVIEW_BYTES;
    this.maxPrimeBytes = options.maxPrimeBytes ?? MAX_PRIME_BYTES;
    this.maxPrimeLineBytes = options.maxPrimeLineBytes ?? MAX_PRIME_LINE_BYTES;
    this.maxPreCutoffTrackerIds = normalizeBoundedCap(
      options.maxPreCutoffTrackerIds,
      MAX_PRE_CUTOFF_TRACKER_IDS,
    );
    this.maxParserPendingEntries = normalizeBoundedCap(
      options.maxParserPendingEntries,
      MAX_PARSER_PENDING_ENTRIES,
    );
    this.now = options.now ?? Date.now;
    this.initialBootstrapToken = this.mintBootstrapToken().token;
  }

  get localUrl(): string {
    return `http://${HOST}:${this.boundPort}`;
  }

  get launcherUrl(): string {
    return `${this.localUrl}/#bootstrap=${encodeURIComponent(this.initialBootstrapToken)}`;
  }

  getActiveParserStateStats():
    | { parser?: RecordParserStats; tracker?: PreCutoffTrackerStats }
    | undefined {
    if (!this.active) return undefined;
    return {
      ...(this.active.getParserStats ? { parser: this.active.getParserStats() } : {}),
      ...(this.active.preCutoffTracker ? { tracker: this.active.preCutoffTracker.getStats() } : {}),
    };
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
          if (
            this.active &&
            (this.active.sidecar.session.getState() !== "active" ||
              (this.active.agent === "antigravity" &&
                this.active.sourceLocation &&
                (!this.hasMatchingAntigravityGrantRecord({
                  sourceLocation: this.active.sourceLocation,
                  authorizedRoot: this.active.authorizedRoot,
                  authorizedRootDev: this.active.authorizedRootDev,
                  authorizedRootIno: this.active.authorizedRootIno,
                }) ||
                  (!this.active.paused &&
                    !this.isAntigravitySourceAuthorized({
                      sourceLocation: this.active.sourceLocation,
                      authorizedRoot: this.active.authorizedRoot,
                      authorizedRootDev: this.active.authorizedRootDev,
                      authorizedRootIno: this.active.authorizedRootIno,
                    })))))
          ) {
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
    if (this.closed) return Promise.resolve();
    this.isClosing = true;
    if (!this.shutdownAbortController.signal.aborted) {
      this.shutdownAbortController.abort(new Error("Launcher is closing"));
    }
    // Cut off guest access on the currently active share immediately, even if a replacement
    // tunnel is still aborting/cleaning up in parallel.
    try {
      if (this.active && !this.active.sidecarTerminated) {
        this.active.sidecar.stopAndTerminate("stream_stopped");
        this.active.sidecarTerminated = true;
      }
    } catch {
      // Full disposal in shutdown() will surface any teardown errors.
    }
    if (!this.closing) {
      const attempt = this.shutdown().then(
        () => {
          this.closed = true;
        },
        (err) => {
          if (this.closing === attempt) {
            this.closing = undefined;
          }
          throw err;
        },
      );
      this.closing = attempt;
    }
    return this.closing;
  }

  private async shutdown(): Promise<void> {
    this.inFlightStart?.abortController.abort("closing");
    await this.listening?.catch(() => undefined);
    clearInterval(this.lifecycleTimer);
    this.lifecycleTimer = undefined;
    this.removeControlFile?.();
    this.removeControlFile = undefined;
    const failedShareIds = new Set<string>();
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

    const activeStop = this.runExclusive(() =>
      this.stopActiveShare({ previouslyPending, previouslyPendingHostMeta, failedShareIds }),
    );
    void activeStop.catch(() => undefined);

    const drainAndStop = async (): Promise<void> => {
      // Cancel and await all in-flight start preparations OUTSIDE runExclusive() so a
      // candidate waiting to commit inside runExclusive() can never deadlock shutdown,
      // and so any detached tunnel started during prepareAndCommitStart() is fully
      // cancelled and disposed (or tracked as a retryable pending teardown) before close() settles.
      let inFlightTeardownError: Error | undefined;
      while (this.activeStartPreparations.size > 0 || this.inFlightStart || this.inFlightDisposals.size > 0) {
        if (this.activeStartPreparations.size > 0) {
          const batch = Array.from(this.activeStartPreparations);
          for (const prep of batch) {
            prep.abortController.abort();
          }
          await Promise.allSettled(batch.map((prep) => prep.settled));
          for (const prep of batch) {
            inFlightTeardownError ??= prep.getTeardownError();
          }
          continue;
        }
        const activeStart = this.inFlightStart?.promise;
        if (activeStart) {
          await Promise.allSettled([activeStart]);
          continue;
        }
        if (this.inFlightDisposals.size > 0) {
          const inFlightEntries = Array.from(this.inFlightDisposals);
          const results = await Promise.allSettled(inFlightEntries.map((e) => e.promise));
          for (let i = 0; i < results.length; i += 1) {
            const res = results[i]!;
            if (res.status === "rejected") {
              for (const sid of inFlightEntries[i]!.shareIds) {
                if (this.pendingDisposals.has(sid)) {
                  failedShareIds.add(sid);
                }
              }
              inFlightTeardownError ??= res.reason instanceof Error
                ? res.reason
                : new Error(String(res.reason));
            }
          }
          continue;
        }
      }

      let stopError: unknown;
      try {
      await activeStop;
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
      if (this.pendingDisposals.size > 0) {
        throw new Error("Failed to complete pending share disposal");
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

  private tunnelBinary(extraExcludeDirs?: readonly string[]): string | undefined {
    // Never auto-execute a cloudflared binary supplied by an untrusted target workspace;
    // only check an explicit override, peekfeed's own installation root, or PATH outside the workspace.
    const excludeDirs = [this.workspaceDir, this.canonicalWorkspaceDir];
    if (extraExcludeDirs) {
      for (const dir of extraExcludeDirs) {
        if (dir) excludeDirs.push(dir);
      }
    }
    return resolveCloudflaredBinary({
      binaryPath: this.options.tunnelBinaryPath,
      workspaceDir: this.options.tunnelWorkspaceDir ?? TRUSTED_PEEKFEED_ROOT,
      untrustedWorkspaceDirs: excludeDirs,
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
      session.authorizedRoot ?? "",
      String(session.authorizedRootDev ?? ""),
      String(session.authorizedRootIno ?? ""),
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
      session.authorizedRoot ?? "",
      String(session.authorizedRootDev ?? ""),
      String(session.authorizedRootIno ?? ""),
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
    const resolvable =
      session.resolvable !== false &&
      Boolean(session.resolvedWorkspaceDir) &&
      (session.agent !== "antigravity" || session.matchesWorkspace);
    return {
      id: session.id,
      pin,
      identityHash,
      shortId: `sess_${session.id.slice(0, 6)}`,
      agent: session.agent,
      title: scrub(session.title),
      updatedAt: session.updatedAt,
      matchesWorkspace: session.matchesWorkspace,
      resolvable,
      branch: session.branch === undefined ? undefined : scrub(session.branch),
      workspaceHint: session.workspaceHint === undefined ? undefined : scrub(session.workspaceHint),
    };
  }

  private async refreshSessionsSnapshot() {
    this.pruneExpiredState();
    const discovery = this.options.discoverSessionsFn
      ? {
          sessions: await this.options.discoverSessionsFn({
            ...this.options.discoverOptions,
            workspaceDir: this.workspaceDir,
            consentStore: this.consentStore,
          }),
          truncated: false,
        }
      : await discoverSessionsWithMeta({
          ...this.options.discoverOptions,
          workspaceDir: this.workspaceDir,
          consentStore: this.consentStore,
        });
    const analyzed = analyzeDiscoveredSessions(discovery.sessions, undefined, {
      truncated: discovery.truncated,
    });
    const now = this.now();

    const identities = analyzed.sessions.map((s) => this.computeIdentityHash(s));
    const signature = JSON.stringify({
      identities: [...identities].sort(),
      ambiguous: analyzed.ambiguous,
      ambiguousIds: [...analyzed.ambiguousIds].sort(),
      focusId: analyzed.focusId,
      truncated: discovery.truncated,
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

    const rawAmbiguousPins = analyzed.ambiguousIds
      .map((id) => idToPin.get(id))
      .filter((pin): pin is string => Boolean(pin));
    const ambiguous = analyzed.ambiguous && rawAmbiguousPins.length >= 2;
    const ambiguousPins = ambiguous ? rawAmbiguousPins : [];
    const focus = analyzed.truncated || ambiguous
      ? null
      : (analyzed.focusId ? (idToPin.get(analyzed.focusId) ?? null) : null);

    if (reuseLatest) {
      latest.entries = entries;
      latest.ambiguousPins = ambiguousPins;
      latest.truncated = analyzed.truncated;
    } else {
      this.snapshotGenerations.push({
        snapshotId,
        signature,
        createdAt: now,
        entries,
        ambiguousPins,
        truncated: analyzed.truncated,
      });
      if (this.snapshotGenerations.length > MAX_PIN_GENERATIONS) {
        this.snapshotGenerations = this.snapshotGenerations.slice(-MAX_PIN_GENERATIONS);
      }
    }

    return {
      snapshotId,
      sessions: clientSessions,
      ambiguous,
      ambiguousPins,
      focus,
      truncated: analyzed.truncated,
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
      if (c.session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(c.session)) {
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
        dev?: FileStatId;
        ino?: FileStatId;
        baseline?: BindCandidateBaseline;
        candidate: PinnedCandidate;
      }>
    >;
    try {
      postRefreshScan = scanCandidatesForBindNonceReport(
        nonce,
        record.candidates.map((c) => {
          const baseline = record.baselines.get(c.session.sourceLocation);
          return {
            sourceLocation: c.session.sourceLocation,
            agent: c.session.agent,
            dev: baseline?.dev ?? c.session.dev,
            ino: baseline?.ino ?? c.session.ino,
            baseline,
            candidate: c,
          };
        }),
        undefined,
        this.options.bindScanFsOps,
        {
          consentStore: this.consentStore,
          onRevokedConsent: "throw",
          ...(record.matched === target
            ? { ignoreUnverifiedSourceLocation: target.session.sourceLocation }
            : {}),
        },
      );
    } catch (err) {
      if (err instanceof BindConsentRevokedError) {
        evictRecord();
        return { status: "consent_revoked" };
      }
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
    if (postRefreshScan.unreadableCandidates > 0 || (postRefreshScan.unverifiedCandidates ?? 0) > 0) {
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
      !this.isAntigravitySourceAuthorized(refreshed.candidate.session)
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

  private isAntigravitySourceAuthorized(
    target:
      | string
      | Pick<
          DiscoveredSession,
          "sourceLocation" | "authorizedRoot" | "authorizedRootDev" | "authorizedRootIno"
        >,
  ): boolean {
    const sourceLocation = typeof target === "string" ? target : target.sourceLocation;
    const authorizedRoot = typeof target === "string" ? undefined : target.authorizedRoot;
    const authorizedRootDev = typeof target === "string" ? undefined : target.authorizedRootDev;
    const authorizedRootIno = typeof target === "string" ? undefined : target.authorizedRootIno;

    let expectedRootDev: bigint | undefined;
    let expectedRootIno: bigint | undefined;
    if (authorizedRoot !== undefined) {
      try {
        expectedRootDev = parseOptionalFsIdentity(authorizedRootDev, "Authorized root device pin");
        expectedRootIno = parseOptionalFsIdentity(authorizedRootIno, "Authorized root inode pin");
      } catch {
        return false;
      }
      if (expectedRootDev === undefined || expectedRootIno === undefined) {
        return false;
      }
      if (!isWithin(authorizedRoot, sourceLocation)) {
        return false;
      }
      if (
        !verifyCanonicalDirectoryIdentity(
          authorizedRoot,
          authorizedRoot,
          expectedRootDev,
          expectedRootIno,
        )
      ) {
        return false;
      }
      const explicitBrainDir = this.options.discoverOptions?.antigravityBrainDir;
      if (
        explicitBrainDir &&
        !verifyCanonicalDirectoryIdentity(
          explicitBrainDir,
          authorizedRoot,
          expectedRootDev,
          expectedRootIno,
        )
      ) {
        return false;
      }
    }

    try {
      const snapshot = this.consentStore.snapshot();
      return snapshot.grants.some((grant) => {
        if (grant.agent !== "antigravity") {
          return false;
        }
        if (authorizedRoot !== undefined) {
          if (grant.realpath !== authorizedRoot) {
            return false;
          }
          try {
            const grantDev = parseOptionalFsIdentity(grant.dev, "Consent device pin");
            const grantIno = parseOptionalFsIdentity(grant.ino, "Consent inode pin");
            if (grantDev !== expectedRootDev || grantIno !== expectedRootIno) {
              return false;
            }
          } catch {
            return false;
          }
        }
        return (
          isWithin(grant.realpath, sourceLocation) &&
          snapshot.hasValidConsent("antigravity", grant.realpath)
        );
      });
    } catch {
      return false;
    }
  }

  private hasMatchingAntigravityGrantRecord(
    target:
      | string
      | Pick<
          DiscoveredSession,
          "sourceLocation" | "authorizedRoot" | "authorizedRootDev" | "authorizedRootIno"
        >,
  ): boolean {
    const sourceLocation = typeof target === "string" ? target : target.sourceLocation;
    const authorizedRoot = typeof target === "string" ? undefined : target.authorizedRoot;
    const authorizedRootDev = typeof target === "string" ? undefined : target.authorizedRootDev;
    const authorizedRootIno = typeof target === "string" ? undefined : target.authorizedRootIno;

    let expectedRootDev: bigint | undefined;
    let expectedRootIno: bigint | undefined;
    if (authorizedRoot !== undefined) {
      try {
        expectedRootDev = parseOptionalFsIdentity(authorizedRootDev, "Authorized root device pin");
        expectedRootIno = parseOptionalFsIdentity(authorizedRootIno, "Authorized root inode pin");
      } catch {
        return false;
      }
      if (expectedRootDev === undefined || expectedRootIno === undefined) {
        return false;
      }
    }

    try {
      const snapshot = this.consentStore.snapshot();
      return snapshot.grants.some((grant) => {
        if (grant.agent !== "antigravity") {
          return false;
        }
        if (authorizedRoot !== undefined) {
          if (grant.realpath !== authorizedRoot) {
            return false;
          }
          try {
            const grantDev = parseOptionalFsIdentity(grant.dev, "Consent device pin");
            const grantIno = parseOptionalFsIdentity(grant.ino, "Consent inode pin");
            return (
              grantDev === expectedRootDev &&
              grantIno === expectedRootIno &&
              isWithin(grant.realpath, sourceLocation)
            );
          } catch {
            return false;
          }
        }
        return isWithin(grant.realpath, sourceLocation);
      });
    } catch {
      return false;
    }
  }

  private verifyAntigravitySourceStatus(
    session: Pick<
      DiscoveredSession,
      "sourceLocation" | "authorizedRoot" | "authorizedRootDev" | "authorizedRootIno"
    >,
    expectedDev: FsIdentityValue,
    expectedIno: FsIdentityValue,
  ): { ok: true; size: number } | { ok: false; reason: "consent_revoked" | "source_lost" } {
    if (!this.hasMatchingAntigravityGrantRecord(session)) {
      return { ok: false, reason: "consent_revoked" };
    }

    if (!this.isAntigravitySourceAuthorized(session)) {
      return {
        ok: false,
        reason: this.hasMatchingAntigravityGrantRecord(session) ? "source_lost" : "consent_revoked",
      };
    }
    try {
      const expectedDevBig = parseOptionalFsIdentity(expectedDev, "Source device pin");
      const expectedInoBig = parseOptionalFsIdentity(expectedIno, "Source inode pin");
      if (expectedDevBig === undefined || expectedInoBig === undefined) {
        return { ok: false, reason: "source_lost" };
      }
      const st = lstatSync(session.sourceLocation, { bigint: true });
      if (
        st.isSymbolicLink() ||
        !st.isFile() ||
        statDevBigInt(st) !== expectedDevBig ||
        statInoBigInt(st) !== expectedInoBig
      ) {
        return { ok: false, reason: "source_lost" };
      }
      const realPath = realpathSync.native(session.sourceLocation);
      if (
        realPath !== session.sourceLocation ||
        (session.authorizedRoot !== undefined && !isWithin(session.authorizedRoot, realPath))
      ) {
        return { ok: false, reason: "source_lost" };
      }
      if (!this.isAntigravitySourceAuthorized(session)) {
        return {
          ok: false,
          reason: this.hasMatchingAntigravityGrantRecord(session) ? "source_lost" : "consent_revoked",
        };
      }
      return { ok: true, size: statSizeNumber(st) };
    } catch {
      return {
        ok: false,
        reason: this.hasMatchingAntigravityGrantRecord(session) ? "source_lost" : "consent_revoked",
      };
    }
  }

  private verifyAntigravitySourceOnDisk(
    session: Pick<
      DiscoveredSession,
      "sourceLocation" | "authorizedRoot" | "authorizedRootDev" | "authorizedRootIno"
    >,
    expectedDev: FsIdentityValue,
    expectedIno: FsIdentityValue,
  ): number | null {
    const res = this.verifyAntigravitySourceStatus(session, expectedDev, expectedIno);
    return res.ok ? res.size : null;
  }

  /**
   * Revalidates a pinned candidate on disk using `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat`
   * and returns the verified open file descriptor (caller owns and MUST close it once).
   */
  private collectWorkspaceAliases(...candidates: Array<string | undefined>): string[] {
    const aliases: string[] = [];
    for (const candidate of candidates) {
      if (typeof candidate === "string" && candidate.length > 0 && !aliases.includes(candidate)) {
        aliases.push(candidate);
      }
    }
    return aliases;
  }

  private openVerifiedPinnedCandidate(
    candidate: PinnedCandidate,
    minObservedSize?: number,
  ): {
    fd: number;
    size: number;
    dev: bigint;
    ino: bigint;
    wsDev: bigint;
    wsIno: bigint;
    canonicalWorkspaceRoot: string;
    workspaceAliases: string[];
  } {
    const { session } = candidate;
    if (
      session.resolvable === false ||
      !session.resolvedWorkspaceDir ||
      (session.agent === "antigravity" && !session.matchesWorkspace)
    ) {
      throw new HttpError(
        422,
        "Cannot verify workspace boundary for this session; launch peekfeed from its workspace or resolve a verified session",
        "unresolvable_workspace",
      );
    }
    if (session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(session)) {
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
      const st = fstatSync(fd, { bigint: true });
      const fileSize = parseExactStatSize(st.size);
      if (!st.isFile() || isUnlinkedStat(st) || fileSize === undefined) {
        throw new HttpError(409, "stale_selection", "source_invalid");
      }
      if (session.dev !== undefined && !sameStatId(session.dev, st.dev)) {
        throw new HttpError(409, "stale_selection", "source_changed");
      }
      if (session.ino !== undefined && !sameStatId(session.ino, st.ino)) {
        throw new HttpError(409, "stale_selection", "source_changed");
      }

      const wsReal = realpathSync.native(session.resolvedWorkspaceDir);
      const wsStat = statSync(wsReal, { bigint: true });
      if (!wsStat.isDirectory()) {
        throw new HttpError(409, "stale_selection", "workspace_changed");
      }
      if (session.wsDev !== undefined && !sameStatId(session.wsDev, wsStat.dev)) {
        throw new HttpError(409, "stale_selection", "workspace_changed");
      }
      if (session.wsIno !== undefined && !sameStatId(session.wsIno, wsStat.ino)) {
        throw new HttpError(409, "stale_selection", "workspace_changed");
      }
      if (session.agent === "antigravity" && !isWithin(this.canonicalWorkspaceDir, wsReal)) {
        throw new HttpError(
          422,
          "Cannot verify workspace boundary for this session; launch peekfeed from its workspace or resolve a verified session",
          "unresolvable_workspace",
        );
      }

      let verifiedSize = fileSize;
      if (minObservedSize !== undefined && verifiedSize < minObservedSize) {
        throw new HttpError(409, "stale_selection", "source_shrunk");
      }
      if (session.agent === "antigravity") {
        const diskSize = this.verifyAntigravitySourceOnDisk(session, st.dev, st.ino);
        if (diskSize === null) {
          throw new HttpError(409, "stale_selection", "consent_revoked");
        }
        if (diskSize < verifiedSize) {
          throw new HttpError(409, "stale_selection", "source_shrunk");
        }
        verifiedSize = Math.max(verifiedSize, diskSize);
      }

      return {
        fd,
        size: verifiedSize,
        dev: st.dev,
        ino: st.ino,
        wsDev: wsStat.dev,
        wsIno: wsStat.ino,
        canonicalWorkspaceRoot: wsReal,
        workspaceAliases: this.collectWorkspaceAliases(
          this.workspaceDir,
          session.resolvedWorkspaceDir,
          session.lexicalWorkspaceDir,
        ),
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

  private verifyPinnedLauncherWorkspace(): {
    canonicalWorkspaceRoot: string;
    wsDev: bigint;
    wsIno: bigint;
  } {
    if (this.workspaceDev === undefined || this.workspaceIno === undefined) {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    let resolvedConfigured: string;
    let resolvedLstat: BigIntStats;
    let resolvedStat: BigIntStats;
    try {
      resolvedConfigured = canonicalizeWorkspaceRoot(this.workspaceDir);
      resolvedLstat = lstatSync(resolvedConfigured, { bigint: true });
      resolvedStat = statSync(resolvedConfigured, { bigint: true });
    } catch {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    if (
      resolvedLstat.isSymbolicLink() ||
      !resolvedLstat.isDirectory() ||
      !resolvedStat.isDirectory() ||
      resolvedLstat.dev !== resolvedStat.dev ||
      resolvedLstat.ino !== resolvedStat.ino
    ) {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    if (
      resolvedConfigured !== this.canonicalWorkspaceDir ||
      resolvedStat.dev !== this.workspaceDev ||
      resolvedStat.ino !== this.workspaceIno ||
      !configuredWorkspaceMatchesPin(
        this.workspaceDir,
        resolvedConfigured,
        this.workspaceDev,
        this.workspaceIno,
      )
    ) {
      throw new SourceLostError("Selected workspace directory changed");
    }
    return {
      canonicalWorkspaceRoot: resolvedConfigured,
      wsDev: resolvedStat.dev,
      wsIno: resolvedStat.ino,
    };
  }

  private shareWorkspaceMatchesPin(share: RunningShare): boolean {
    if (share.wsDev === undefined || share.wsIno === undefined) {
      return true;
    }
    if (share.configuredWorkspacePath !== undefined) {
      return configuredWorkspaceMatchesPin(
        share.configuredWorkspacePath,
        share.canonicalWorkspaceRoot,
        share.wsDev,
        share.wsIno,
      );
    }
    return workspaceMatchesPin(share.canonicalWorkspaceRoot, share.wsDev, share.wsIno);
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
      const st = fstatSync(fd, { bigint: true });
      if (!st.isFile() || isUnlinkedStat(st)) {
        return false;
      }
      if (session.dev !== undefined && !sameStatId(session.dev, st.dev)) {
        return false;
      }
      if (session.ino !== undefined && !sameStatId(session.ino, st.ino)) {
        return false;
      }
      const pathStat = lstatSync(session.sourceLocation, { bigint: true });
      if (pathStat.isSymbolicLink() || !pathStat.isFile() || isUnlinkedStat(pathStat)) {
        return false;
      }
      if (!fileIdentityEqual(pathStat.dev, st.dev) || !fileIdentityEqual(pathStat.ino, st.ino)) {
        return false;
      }
      if (realpathSync.native(session.sourceLocation) !== session.sourceLocation) {
        return false;
      }
      if (session.resolvedWorkspaceDir) {
        const wsReal = realpathSync.native(session.resolvedWorkspaceDir);
        const wsStat = statSync(wsReal, { bigint: true });
        if (!wsStat.isDirectory()) {
          return false;
        }
        if (session.wsDev !== undefined && !sameStatId(session.wsDev, wsStat.dev)) {
          return false;
        }
        if (session.wsIno !== undefined && !sameStatId(session.wsIno, wsStat.ino)) {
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
    if (this.pendingDisposals.has(shareId)) {
      return true;
    }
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
  ): Promise<Error | undefined> {
    const result = await disposeShare(share, {
      removeHostMeta: opts.removeHostMeta,
      terminateReason: opts.terminateReason,
    });
    const notifyOnSuccess = opts.notifyOnStop !== false;
    const streamSnapshot = share.sidecar.session.getStream();
    let transportError: TunnelTerminationError | undefined;
    let hostMetaError: HostMetadataCleanupError | undefined;
    let otherError: Error | undefined;
    if (result.failedTransport) {
      transportError =
        result.transportError ??
        toTunnelTerminationError(new Error("Failed to close share tunnel transport"));
      this.pendingTransportClosures.add({
        shareId: share.shareId,
        handle: result.failedTransport,
        notifyOnSuccess,
        lastError: transportError,
        stream: streamSnapshot,
      });
      // The retry entry now owns this handle, including when adapter cleanup also failed.
      share.transport = undefined;
      share.pendingTransport = undefined;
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
        stream: streamSnapshot,
      });
      share.removeHostMetadata = undefined;
    }
    if (result.hasRemainingShareWork) {
      this.pendingDisposals.set(share.shareId, {
        shareId: share.shareId,
        share,
        removeHostMeta: opts.removeHostMeta !== false,
        terminateReason: opts.terminateReason ?? "stream_stopped",
        notifyStopped: notifyOnSuccess,
      });
      if (result.otherErrors && result.otherErrors.length === 1) {
        otherError = result.otherErrors[0];
      } else if (result.otherErrors && result.otherErrors.length > 1) {
        otherError = new Error(result.otherErrors.map((e) => e.message).join("; "), {
          cause: result.otherErrors,
        });
      }
    } else {
      this.pendingDisposals.delete(share.shareId);
    }
    if (transportError || hostMetaError || otherError) {
      return transportError ?? hostMetaError ?? otherError;
    }
    if (notifyOnSuccess && !this.hasPendingCleanupForShare(share.shareId)) {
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

  private async flushPendingDisposals(
    entries = Array.from(this.pendingDisposals.values()),
  ): Promise<Error | undefined> {
    let firstError: Error | undefined;
    for (const entry of entries) {
      if (!this.pendingDisposals.has(entry.shareId)) {
        continue;
      }
      const error = await this.disposeAndTrackTransport(entry.share, {
        removeHostMeta: entry.removeHostMeta,
        terminateReason: entry.terminateReason,
        notifyOnStop: entry.notifyStopped,
      });
      firstError ??= error;
    }
    return firstError;
  }

  private async stopActiveShare(
    options?:
      | string
      | {
          terminateReason?: string;
          previouslyPending?: readonly PendingTransportTeardown[];
          previouslyPendingHostMeta?: readonly PendingHostMetadataCleanup[];
          failedShareIds?: ReadonlySet<string>;
        },
  ): Promise<void> {
    const terminateReason =
      typeof options === "string" ? options : (options?.terminateReason ?? "stream_stopped");
    const previouslyPending =
      typeof options === "object" && options?.previouslyPending
        ? options.previouslyPending
        : Array.from(this.pendingTransportClosures);
    const previouslyPendingHostMeta =
      typeof options === "object" && options?.previouslyPendingHostMeta
        ? options.previouslyPendingHostMeta
        : Array.from(this.pendingHostMetadataCleanups);
    const share = this.active;
    let teardownError: Error | undefined;
    if (share) {
      this.active = undefined;
      teardownError = await this.disposeAndTrackTransport(share, {
        removeHostMeta: true,
        terminateReason,
        notifyOnStop: true,
      });
    }
    const pendingTransportError = await this.flushPendingTransportClosures(previouslyPending);
    const pendingHostMetaError = await this.flushPendingHostMetadataCleanups(
      previouslyPendingHostMeta,
    );
    const failedShareIds = typeof options === "object" ? options.failedShareIds : undefined;
    const pendingDisposalError = await this.flushPendingDisposals(
      Array.from(this.pendingDisposals.values()).filter(
        (entry) => entry.shareId !== share?.shareId && !failedShareIds?.has(entry.shareId),
      ),
    );
    const finalError =
      teardownError ?? pendingTransportError ?? pendingHostMetaError ?? pendingDisposalError;
    if (finalError) {
      throw finalError;
    }
  }

  private async stopInactiveShare(): Promise<void> {
    if (!this.active) return;
    if (this.active.sidecar.session.getState() !== "active") {
      await this.stopActiveShare();
      return;
    }
    if (this.active.agent === "antigravity" && this.active.sourceLocation) {
      const target = {
        sourceLocation: this.active.sourceLocation,
        authorizedRoot: this.active.authorizedRoot,
        authorizedRootDev: this.active.authorizedRootDev,
        authorizedRootIno: this.active.authorizedRootIno,
      };
      if (!this.hasMatchingAntigravityGrantRecord(target)) {
        await this.stopActiveShare("consent_revoked");
      } else if (!this.active.paused && !this.isAntigravitySourceAuthorized(target)) {
        this.active.paused = true;
        this.active.pauseReason = "source_lost";
        void Promise.resolve().then(() => this.active?.stopAdapter?.());
      }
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
    let targetUrl: string;
    try {
      targetUrl = buildEndpointUrl(publicUrl, "/api/info");
    } catch {
      return false;
    }
    signal = signal ? AbortSignal.any([signal, this.shutdownAbortController.signal]) : this.shutdownAbortController.signal;
    for (let attempt = 0; attempt < VERIFY_PUBLIC_ATTEMPTS; attempt += 1) {
      if (signal?.aborted || this.isClosing) {
        return false;
      }
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 4000);
      const onParentAbort = () => controller.abort();
      signal?.addEventListener("abort", onParentAbort, { once: true });
      try {
        const fetchPromise = Promise.resolve().then(() =>
          fetcher(targetUrl, {
            method: "GET",
            redirect: "error",
            signal: controller.signal,
          }),
        );
        // Prevent unhandled rejections if abort wins the race while a custom fetcher ignores `signal`.
        void fetchPromise.catch(() => undefined);

        const res = await this.raceWithAbort(fetchPromise, controller.signal);
        if (signal?.aborted || this.isClosing) {
          await res.body?.cancel().catch(() => {});
          return false;
        }
        if (!res.redirected && res.ok) {
          const textPromise = readBoundedResponseText(res, MAX_PUBLIC_INFO_BYTES);
          void textPromise.catch(() => undefined);
          const rawText = await this.raceWithAbort(textPromise, controller.signal);
          const data = JSON.parse(rawText) as { streamId?: unknown } | null;
          if (
            data &&
            typeof data === "object" &&
            !Array.isArray(data) &&
            data.streamId === expectedStreamId
          ) {
            return true;
          }
        } else {
          await res.body?.cancel().catch(() => {});
        }
      } catch {
        controller.abort();
        if (signal?.aborted || this.isClosing) {
          return false;
        }
        // Retry until attempts exhausted.
      } finally {
        clearTimeout(timeoutId);
        signal?.removeEventListener("abort", onParentAbort);
      }
      if (signal?.aborted || this.isClosing) {
        return false;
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
    inFlightMeta: {
      cancelledByRevoke: boolean;
      committed: boolean;
      abortController: AbortController;
      sourceLocation?: string;
      agent?: string;
    },
  ): Promise<ActiveShareSummary> {
    const { signal } = inFlightMeta.abortController;
    if (this.isClosing || signal.aborted) {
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
      if (this.isClosing || signal.aborted) {
        throw new HttpError(503, "Launcher is closing");
      }
    }
    const { target, level, admissionMode, ttlMs, online, shareAll, previewId } = request;

    let pinnedCandidate: PinnedCandidate | undefined;
    let verifiedInfo:
      | {
          size: number;
          dev: bigint;
          ino: bigint;
          wsDev: bigint;
          wsIno: bigint;
          canonicalWorkspaceRoot: string;
          workspaceAliases: string[];
        }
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
      const minPreviewObservedSize = boundPreview
        ? Math.max(boundPreview.maxByteOffset, boundPreview.observedByteLength)
        : undefined;
      const opened = this.openVerifiedPinnedCandidate(pinnedCandidate, minPreviewObservedSize);
      openFd = opened.fd;
      verifiedInfo = {
        size: opened.size,
        dev: opened.dev,
        ino: opened.ino,
        wsDev: opened.wsDev,
        wsIno: opened.wsIno,
        canonicalWorkspaceRoot: opened.canonicalWorkspaceRoot,
        workspaceAliases: opened.workspaceAliases,
      };
    }

    let verifiedWorkspaceLive:
      | { canonicalWorkspaceRoot: string; wsDev: bigint; wsIno: bigint }
      | undefined;
    if (target.kind === "workspace_live") {
      try {
        verifiedWorkspaceLive = this.verifyPinnedLauncherWorkspace();
      } catch (err) {
        if (err instanceof SourceLostError) {
          throw new HttpError(409, "source_lost", "source_lost");
        }
        throw err;
      }
    }

    const useCustomTunnelFactory = typeof this.options.tunnelFactory === "function";
    const binaryPath =
      online && !useCustomTunnelFactory
        ? this.tunnelBinary(
            verifiedInfo?.canonicalWorkspaceRoot ? [verifiedInfo.canonicalWorkspaceRoot] : undefined,
          )
        : undefined;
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
    const redactionWorkspace =
      verifiedInfo?.canonicalWorkspaceRoot ??
      verifiedWorkspaceLive?.canonicalWorkspaceRoot ??
      this.canonicalWorkspaceDir;
    const workspaceAliases =
      verifiedInfo?.workspaceAliases ?? this.collectWorkspaceAliases(this.workspaceDir);
    const workspaceIdentity = verifiedInfo
      ? { dev: verifiedInfo.wsDev, ino: verifiedInfo.wsIno }
      : verifiedWorkspaceLive
        ? { dev: verifiedWorkspaceLive.wsDev, ino: verifiedWorkspaceLive.wsIno }
        : this.workspaceIdentity;
    const driftGuard = createWorkspaceDriftGuard(redactionWorkspace, {
      workspaceAliases,
      workspaceIdentity,
      requirePinnedAliases: target.kind === "workspace_live",
    });
    const driftOptions: DriftGuardOptions = {
      workspaceAliases: [...driftGuard.workspaceAliases],
      workspaceIdentity,
    };

    let prepared: RunningShare | undefined;
    let liveConsentRevoked = false;
    let activeTailer: JsonlFileTailer | undefined;
    const assertStartNotCancelled = () => {
      if (this.isClosing) {
        throw new HttpError(503, "Launcher is closing");
      }
      if (inFlightMeta.cancelledByRevoke || liveConsentRevoked) {
        throw new HttpError(409, "consent_revoked", "consent_revoked");
      }
      if (signal.aborted) {
        throw new HttpError(409, "start_cancelled", "start_cancelled");
      }
    };
    try {
      if (target.kind === "workspace_live") {
        if (
          driftGuard.canonicalWorkspaceRoot !== redactionWorkspace ||
          !driftGuard.verifyBatch([]).allowed
        ) {
          throw new HttpError(409, "workspace_drift", "workspace_drift");
        }
      }

      const pinnedWorkspaceRoot =
        target.kind === "workspace_live" ? driftGuard.canonicalWorkspaceRoot : redactionWorkspace;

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
        ...loadEnvLiteralsFromDirectory(pinnedWorkspaceRoot),
        ...(target.kind === "workspace_live" ? [] : loadEnvLiteralsFromDirectory(this.workspaceDir)),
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
        workspaceRoot: pinnedWorkspaceRoot,
      });

      // Physical L2 guest-only listener: /host, /api/host/*, /api/launcher/* return 404 before auth.
      const sidecar = new PeekfeedSidecarServer({
        session,
        hostToken,
        listenerMode: "guest_only",
      });

      prepared = {
        shareId: session.id,
        sidecar,
        hostToken,
        t3IngestState: new T3IngestState(),
        agent,
        sourceLocation: discovered?.sourceLocation,
        authorizedRoot: discovered?.authorizedRoot,
        authorizedRootDev: discovered?.authorizedRootDev,
        authorizedRootIno: discovered?.authorizedRootIno,
        canonicalWorkspaceRoot: pinnedWorkspaceRoot,
        workspaceAliases: [...driftGuard.workspaceAliases],
        driftGuard,
        configuredWorkspacePath: target.kind === "workspace_live" ? this.workspaceDir : undefined,
        wsDev: verifiedInfo?.wsDev ?? verifiedWorkspaceLive?.wsDev,
        wsIno: verifiedInfo?.wsIno ?? verifiedWorkspaceLive?.wsIno,
        paused: false,
        pauseReason: null,
      };
      const share = prepared;

      if (discovered && verifiedInfo && openFd !== undefined) {
        let initialOffset = verifiedInfo.size;
        let observedByteLength = verifiedInfo.size;
        let initialPendingBytes: Buffer | undefined;
        let expectedPrefixSha256: string | undefined;
        let expectedPrefixBytes: number | undefined;
        let observedFingerprint: ObservedByteFingerprint | undefined;
        let crossingCutoffOffset: number | undefined;
        const cutoffSinceTs = shareAll ? undefined : now;
        const recordParserHandle = createRecordParser(discovered.agent, {
          maxPendingEntries: this.maxParserPendingEntries,
          sinceTs: cutoffSinceTs,
          history: true,
          requireKnownCwd: discovered.agent === "codex",
        });
        const recordParser = recordParserHandle.parseLine;
        prepared.getParserStats = recordParserHandle.getStats;
        let preCutoffTracker: PreCutoffPendingTracker | undefined;
        try {
          if (shareAll && boundPreview) {
            const minPreviewObservedSize = Math.max(
              boundPreview.maxByteOffset,
              boundPreview.observedByteLength,
            );
            if (verifiedInfo.size < minPreviewObservedSize) {
              throw new HttpError(409, "stale_selection", "source_shrunk");
            }
            observedByteLength = Math.max(observedByteLength, minPreviewObservedSize);
            let buffer: Buffer;
            let bytesRead: number;
            let sha256: string;
            try {
              ({ buffer, bytesRead, sha256 } = readBoundedFromOpenFd(
                openFd,
                boundPreview.verifiedPrefixBytes,
                { exactBytes: true, readChunk: this.options.previewReadChunk },
              ));
            } catch (err) {
              if (err instanceof SourceLostError) {
                throw new HttpError(409, "stale_selection", "source_shrunk");
              }
              throw err;
            }
            // Bind to previewed CONTENT, not just offset/inode: same-length in-place rewrites must fail
            // BEFORE any event is ingested.
            if (bytesRead !== boundPreview.verifiedPrefixBytes || !sha256HexEqual(sha256, boundPreview.contentSha256)) {
              throw new HttpError(409, "preview_mismatch", "preview_mismatch");
            }
            const postReadStat = fstatSync(openFd, { bigint: true });
            if (
              !postReadStat.isFile() ||
              statNlinkBigInt(postReadStat) === 0n ||
              statDevBigInt(postReadStat) !== verifiedInfo.dev ||
              statInoBigInt(postReadStat) !== verifiedInfo.ino
            ) {
              throw new HttpError(409, "stale_selection", "source_changed");
            }
            const postReadSize = statSizeNumber(postReadStat);
            if (postReadSize < observedByteLength) {
              throw new HttpError(409, "stale_selection", "source_shrunk");
            }
            observedByteLength = Math.max(observedByteLength, postReadSize, bytesRead);
            if (discovered.agent === "antigravity") {
              const diskSize = this.verifyAntigravitySourceOnDisk(
                discovered,
                verifiedInfo.dev,
                verifiedInfo.ino,
              );
              if (diskSize === null) {
                throw new HttpError(409, "stale_selection", "consent_revoked");
              }
              if (diskSize < observedByteLength) {
                throw new HttpError(409, "stale_selection", "source_shrunk");
              }
              observedByteLength = Math.max(observedByteLength, diskSize);
            }
            const { lines: historyLines, consumedOffset } = extractCompleteJsonlLinesFromBuffer(buffer);
            // Seed the tailer with the exact already-verified trailing partial bytes and advance
            // initialOffset to the verified read boundary while cryptographically verifying the
            // ENTIRE previewed byte range `[0, buffer.length)` (both complete records and the
            // seeded trailing partial record) on live reopen so any in-place rewrite fails closed
            // instead of stitching an old prefix to a rewritten suffix.
            initialOffset = bytesRead;
            if (consumedOffset < buffer.length) {
              initialPendingBytes = Buffer.from(buffer.subarray(consumedOffset));
            }
            expectedPrefixBytes = buffer.length;
            expectedPrefixSha256 = sha256;
            if (bytesRead > 0) {
              observedFingerprint = {
                offset: 0,
                length: bytesRead,
                sha256,
              };
            }
            let ingested = 0;
            for (const trimmed of historyLines) {
              if (prepared.paused) break;
              const recordEvents = recordParser(trimmed);
              // Record-level drift guard BEFORE emitting any event from this record (H3).
              const batchCheck = recordParserHandle.checkRecordContainment(
                trimmed,
                recordEvents,
                driftGuard,
                driftOptions,
              );
              if (!batchCheck.allowed) {
                prepared.paused = true;
                prepared.pauseReason = "workspace_drift";
                break;
              }
              if (recordEvents.length === 0) continue;
              for (const ev of recordEvents) {
                if (ingested >= boundPreview.maxEventCount) break;
                session.ingest(ev);
                ingested += 1;
              }
              // Continue scanning all remaining records in the bounded history buffer
              // so a drift record after maxEventCount can NEVER be skipped into live tailing (H3).
            }
            if (!prepared.paused) {
              const ctxCheck = recordParserHandle.checkActiveContext(redactionWorkspace, driftOptions);
              if (!ctxCheck.allowed) {
                share.paused = true;
                share.pauseReason = "workspace_drift";
              }
            }
          } else {
            if (
              discovered.agent === "codex" &&
              verifiedInfo.size > Math.min(this.maxPrimeBytes, DEFAULT_MAX_PREFIX_VERIFY_BYTES)
            ) {
              throw new HttpError(
                413,
                `Codex transcript exceeds maximum verifiable size (${DEFAULT_MAX_PREFIX_VERIFY_BYTES} bytes); start a new Codex session to share`,
                "transcript_too_large",
              );
            }
            if (verifiedInfo.size > this.maxPrimeBytes) {
              throw new HttpError(
                413,
                "Transcript exceeds live priming size limit",
                "transcript_too_large",
              );
            }
            // Always initialize preCutoffTracker in `from_now` mode (even when verifiedInfo.size === 0)
            // so delayed/buffered records with `ts < sinceTs` written after snapshot startup are
            // tracked and cannot disclose pre-cutoff tool/subagent metadata on later completions.
            preCutoffTracker = new PreCutoffPendingTracker(discovered.agent, {
              maxPreCutoffClaudeRecordIds: this.maxPreCutoffTrackerIds,
              maxPreCutoffPendingIds: this.maxPreCutoffTrackerIds,
              maxPreCutoffAliasEntries: this.maxPreCutoffTrackerIds,
              workspaceRoot: redactionWorkspace,
              checkBlocklist: (ev) => session.checkEventBlocklist(ev),
              isCodexCallHistorical: recordParserHandle.isCallHistorical,
            });
            prepared.preCutoffTracker = preCutoffTracker;
            const shouldPrimePrefix =
              verifiedInfo.size > 0 &&
              (discovered.agent === "codex" || verifiedInfo.size <= DEFAULT_MAX_PREFIX_VERIFY_BYTES);
            if (shouldPrimePrefix) {
              // Stream complete records through the verified snapshot cutoff to prime parser state
              // (session_meta, turn_context, pending calls/subagents, seq counters) without buffering
              // the full file in memory. Reject cleanly before commit if priming exceeds size limits
              // or fails to reach the verified cutoff so any existing healthy share stays live.
              const useCodexScan = discovered.agent === "codex" && !this.options.primeReadChunk && (
                this.options.maxCodexPrimeBytes !== undefined ||
                this.options.maxCodexPrimeLineBytes !== undefined ||
                this.options.codexPrimeChunkBytes !== undefined
              );
              if (useCodexScan) {
                const primed = await primeCodexParserFromOpenFdWithDigest(openFd, verifiedInfo.size, {
                  ...recordParserHandle,
                  parseLine: (line) => {
                    const events = recordParser(line, { suppressedByCutoff: true });
                    const effectiveCallId = recordParserHandle.getLastTouchedCallId?.();
                    if (effectiveCallId !== undefined) recordParserHandle.markCallHistorical?.(effectiveCallId);
                    preCutoffTracker.observePreCutoffRecord(line, events, { effectiveCallId });
                    return events;
                  },
                }, {
                  signal,
                  maxScanBytes: this.options.maxCodexPrimeBytes,
                  maxLineBytes: this.options.maxCodexPrimeLineBytes,
                  chunkSize: this.options.codexPrimeChunkBytes,
                }).catch((err) => {
                  assertStartNotCancelled();
                  if (err instanceof SourceLostError) throw mapStartupSourceLost(err);
                  throw err;
                });
                initialOffset = primed.handoffOffset;
                expectedPrefixSha256 = primed.prefixSha256;
                expectedPrefixBytes = primed.prefixSha256 === undefined ? undefined : primed.handoffOffset;
                if (initialOffset < verifiedInfo.size) crossingCutoffOffset = verifiedInfo.size;
              } else {
                let primed: StreamJsonlResult;
                try {
                  const onPrimeLine = (trimmed: string) => {
                    const primedEvents = recordParser(trimmed, { suppressedByCutoff: true });
                    const effectiveCallId = recordParserHandle.getLastTouchedCallId?.();
                    if (effectiveCallId !== undefined) {
                      recordParserHandle.markCallHistorical?.(effectiveCallId);
                    }
                    preCutoffTracker!.observePreCutoffRecord(trimmed, primedEvents, {
                      effectiveCallId,
                    });
                  };
                  const primeOpts: StreamJsonlOptions = {
                    maxBytes: verifiedInfo.size,
                    chunkSize: 64 * 1024,
                    maxLineBytes: this.maxPrimeLineBytes,
                    parseCompleteFinalLine: false,
                    readChunk: this.options.primeReadChunk,
                  };
                  primed = this.options.primeReadChunk
                    ? streamCompleteJsonlLinesFromFd(openFd, onPrimeLine, primeOpts)
                    : await streamCompleteJsonlLinesFromFdAsync(openFd, onPrimeLine, primeOpts);
                } catch (err) {
                  if (err instanceof HttpError) {
                    throw err;
                  }
                  if (err instanceof JsonlLineTooLongError) {
                    throw new HttpError(
                      413,
                      "Transcript line exceeds live priming size limit",
                      "transcript_too_large",
                    );
                  }
                  throw new HttpError(409, "stale_selection", "source_unreadable");
                }
                if (primed.eofEarly) {
                  throw new HttpError(409, "stale_selection", "source_shrunk");
                }
                initialOffset = primed.consumedOffset;
                observedByteLength = Math.max(observedByteLength, verifiedInfo.size, primed.bytesRead);
                expectedPrefixSha256 = primed.consumedSha256;
                expectedPrefixBytes = primed.consumedOffset;
                if (primed.consumedOffset < verifiedInfo.size) {
                  crossingCutoffOffset = verifiedInfo.size;
                }
              }
              const ctxCheck = recordParserHandle.checkActiveContext(redactionWorkspace, driftOptions);
              if (!ctxCheck.allowed) {
                prepared.paused = true;
                prepared.pauseReason = "workspace_drift";
              }
            }
          }
        } finally {
          // Single-owner fd release: clears openFd immediately so outer catch can never double-close (H5).
          closeOpenFd();
        }

        if (!share.paused) {
          if (discovered.agent !== "codex" || cutoffSinceTs === undefined) {
            recordParserHandle.setTimestampPolicy?.("live");
          }
          if (discovered.agent === "antigravity") {
            const diskSize = this.verifyAntigravitySourceOnDisk(
              discovered,
              verifiedInfo.dev,
              verifiedInfo.ino,
            );
            if (diskSize === null) {
              throw new HttpError(409, "stale_selection", "consent_revoked");
            }
            if (diskSize < observedByteLength) {
              throw new HttpError(409, "stale_selection", "source_shrunk");
            }
            observedByteLength = Math.max(observedByteLength, diskSize);
          }
          this.options.beforeLiveTailerStart?.();
          const mapStartupSourceLost = (err: SourceLostError): HttpError => {
            const msg = err.message.toLowerCase();
            if (msg.includes("content changed") || msg.includes("checkpoint digest mismatch")) {
              return new HttpError(409, "preview_mismatch", "source_changed");
            }
            if (msg.includes("shrunk")) {
              return new HttpError(409, "stale_selection", "source_shrunk");
            }
            return new HttpError(409, "stale_selection", "source_lost");
          };
          let tailer: JsonlFileTailer;
          try {
            tailer = new JsonlFileTailer(discovered.sourceLocation, {
              startFrom: "end",
              pollIntervalMs: 100,
              pinnedDev: verifiedInfo.dev,
              pinnedIno: verifiedInfo.ino,
              startOffset: initialOffset,
              minObservedSize: observedByteLength,
              observedByteLength,
              expectedPrefixSha256,
              expectedPrefixBytes,
              initialPendingBytes,
              observedFingerprint,
              maxLineBytes: this.maxPrimeLineBytes,
              continuityMode: expectedPrefixSha256 !== undefined ? "full" : "anchor",
            });
          } catch (err) {
            if (err instanceof JsonlLineTooLongError) {
              throw new HttpError(
                413,
                "Transcript line exceeds live priming size limit",
                "transcript_too_large",
              );
            }
            if (err instanceof SourceLostError) {
              throw mapStartupSourceLost(err);
            }
            const code = (err as NodeJS.ErrnoException)?.code;
            if (code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP") {
              throw new HttpError(409, "stale_selection", "source_lost");
            }
            throw err;
          }
          activeTailer = tailer;
          let startingTailer = true;
          let startupTailerError: Error | undefined;
          const stopTailer = tailer.start(
            (line, meta) => {
              if (share.paused) return;
              if (discovered.agent === "antigravity") {
                const verified = this.verifyAntigravitySourceStatus(
                  discovered,
                  verifiedInfo.dev,
                  verifiedInfo.ino,
                );
                if (!verified.ok) {
                  if (verified.reason === "consent_revoked") {
                    liveConsentRevoked = true;
                  }
                  if (startingTailer) {
                    startupTailerError = new SourceLostError("Antigravity transcript lost during startup");
                    tailer.stop();
                    return;
                  }
                  share.paused = true;
                  share.pauseReason = "source_lost";
                  tailer.stop();
                  if (verified.reason === "consent_revoked") {
                    share.sidecar.stopAndTerminate("consent_revoked");
                    void this.runExclusive(async () => {
                      if (this.active === share) {
                        await this.stopActiveShare("consent_revoked");
                      }
                    }).catch(() => undefined);
                  }
                  return;
                }
                const diskSize = verified.size;
                try {
                  tailer.observeVerifiedSize(diskSize);
                } catch (err) {
                  if (startingTailer) {
                    startupTailerError = err instanceof Error ? err : new Error(String(err));
                    tailer.stop();
                    return;
                  }
                  share.paused = true;
                  share.pauseReason = "source_lost";
                  tailer.stop();
                  return;
                }
              }
              const isCrossingCutoff =
                crossingCutoffOffset !== undefined && meta.startOffset < crossingCutoffOffset;
              const recordEvents = recordParser(
                line,
                isCrossingCutoff ? { suppressedByCutoff: true } : undefined,
              );
              const effectiveCallId = recordParserHandle.getLastTouchedCallId?.();
              const observePreCutoff = (evs: readonly RawAgentEvent[]): void => {
                if (effectiveCallId !== undefined) {
                  recordParserHandle.markCallHistorical?.(effectiveCallId);
                }
                preCutoffTracker?.observePreCutoffRecord(line, evs, { effectiveCallId });
              };
              // Validate ALL events and raw path evidence from the complete record BEFORE emitting its first event (H3).
              const batchCheck = recordParserHandle.checkRecordContainment(
                line,
                recordEvents,
                driftGuard,
                driftOptions,
              );
              if (!batchCheck.allowed) {
                share.paused = true;
                share.pauseReason = "workspace_drift";
                tailer.stop();
                return;
              }
              if (!workspaceMatchesPin(pinnedWorkspaceRoot, verifiedInfo.wsDev, verifiedInfo.wsIno)) {
                share.paused = true;
                share.pauseReason = "workspace_drift";
                tailer.stop();
                return;
              }
              if (isCrossingCutoff) {
                // A record that began before the `from_now` snapshot completed live after startup.
                // Keep parser state, drift containment, and pre-cutoff call tracking accurate,
                // while suppressing publication of its pre-cutoff events to guests.
                observePreCutoff(recordEvents);
                return;
              }
              if (recordEvents.length === 0) {
                if (
                  preCutoffTracker &&
                  cutoffSinceTs !== undefined &&
                  (discovered.agent === "claude" || discovered.agent === "codex") &&
                  isRawRecordTimestampExcluded(line, cutoffSinceTs)
                ) {
                  observePreCutoff(recordEvents);
                }
                return;
              }
              let liveEvents: readonly RawAgentEvent[] = recordEvents;
              if (preCutoffTracker && cutoffSinceTs !== undefined) {
                const excludedEvents: RawAgentEvent[] = [];
                const includedEvents: RawAgentEvent[] = [];
                for (const ev of recordEvents) {
                  if (!isValidTimestampMs(ev.ts) || ev.timestampOmitted === true || ev.ts < cutoffSinceTs) {
                    excludedEvents.push(ev);
                  } else {
                    includedEvents.push(ev);
                  }
                }
                if (excludedEvents.length > 0) {
                  observePreCutoff(excludedEvents);
                }
                if (includedEvents.length === 0) {
                  return;
                }
                liveEvents = includedEvents;
              }
              const eventsToIngest = preCutoffTracker
                ? preCutoffTracker.sanitizeLiveEvents(line, liveEvents, { effectiveCallId })
                : liveEvents;
              for (const ev of eventsToIngest) {
                if (prepared.paused) break;
                session.ingest(ev);
              }
            },
            (err) => {
              if (startingTailer) {
                startupTailerError = err;
                tailer.stop();
                return;
              }
              if (prepared.paused) return;
              prepared.paused = true;
              prepared.pauseReason =
                err instanceof JsonlLineTooLongError ? "line_too_long" : "source_lost";
              tailer.stop();
            },
          );
          startingTailer = false;
          if (startupTailerError) {
            stopTailer();
            if (liveConsentRevoked) {
              throw new HttpError(409, "consent_revoked", "consent_revoked");
            }
            if (startupTailerError instanceof JsonlLineTooLongError) {
              throw new HttpError(
                413,
                "Transcript line exceeds live priming size limit",
                "transcript_too_large",
              );
            }
            if (startupTailerError instanceof SourceLostError) {
              throw mapStartupSourceLost(startupTailerError);
            }
            throw startupTailerError;
          }
          prepared.stopAdapter = stopTailer;
          if (prepared.pauseReason === "source_lost") {
            throw new HttpError(409, "stale_selection", "source_changed");
          }
          if (prepared.pauseReason === "line_too_long") {
            throw new HttpError(
              413,
              "Transcript line exceeds live priming size limit",
              "transcript_too_large",
            );
          }
        }
      } else if (target.kind === "workspace_live") {
        const verifiedWs = this.verifyPinnedLauncherWorkspace();
        if (
          !verifiedWorkspaceLive ||
          verifiedWs.canonicalWorkspaceRoot !== verifiedWorkspaceLive.canonicalWorkspaceRoot ||
          verifiedWs.wsDev !== verifiedWorkspaceLive.wsDev ||
          verifiedWs.wsIno !== verifiedWorkspaceLive.wsIno
        ) {
          throw new SourceLostError("Selected workspace directory changed");
        }
        const canonicalSensorRoot = verifiedWs.canonicalWorkspaceRoot;
        const sensorWsDev = verifiedWs.wsDev;
        const sensorWsIno = verifiedWs.wsIno;
        share.canonicalWorkspaceRoot = canonicalSensorRoot;
        share.wsDev = sensorWsDev;
        share.wsIno = sensorWsIno;

        const sensor = new WorkspaceSensorAdapter({
          workspaceDir: canonicalSensorRoot,
          configuredWorkspaceDir: this.workspaceDir,
          expectedRootDev: sensorWsDev,
          expectedRootIno: sensorWsIno,
          includePaths: target.includePaths,
          debounceMs: this.options.workspaceSensorDebounceMs,
          reconcileIntervalMs: this.options.workspaceSensorReconcileIntervalMs,
        });
        const descriptor = WorkspaceSensorAdapter.descriptorForWorkspace(canonicalSensorRoot, title);
        let stopSensor: (() => void | Promise<void>) | undefined;
        let stoppedDuringStartup = false;
        const pauseWorkspaceShare = (reason: "workspace_drift" | "source_lost") => {
          if (share.paused) return;
          share.paused = true;
          share.pauseReason = reason;
          if (stopSensor) {
            void Promise.resolve().then(() => stopSensor?.());
          } else {
            stoppedDuringStartup = true;
          }
        };
        stopSensor = await sensor.watch(
          descriptor,
          (event) => {
            if (share.paused) return;
            if (!configuredWorkspaceMatchesPin(this.workspaceDir, canonicalSensorRoot, sensorWsDev, sensorWsIno)) {
              pauseWorkspaceShare("source_lost");
              return;
            }
            const check = driftGuard.verifyEvent(event);
            if (!check.allowed) {
              pauseWorkspaceShare("workspace_drift");
              return;
            }
            session.ingest(event);
          },
          () => {
            pauseWorkspaceShare("source_lost");
          },
        );
        share.stopAdapter = stopSensor;
        if (
          stoppedDuringStartup ||
          !configuredWorkspaceMatchesPin(this.workspaceDir, canonicalSensorRoot, sensorWsDev, sensorWsIno)
        ) {
          pauseWorkspaceShare("source_lost");
          await Promise.resolve(stopSensor());
          throw new SourceLostError("Selected workspace directory changed during startup");
        }
      } else if (target.kind === "demo") {
        session.ingestBatch([
          { id: "demo-goal", ts: now, kind: "goal_update", goal: "Preview live session sharing" },
          { id: "demo-chat", ts: now, kind: "message", role: "assistant", text: "This is a synthetic peekfeed session." },
        ]);
      }

      const { port } = await sidecar.start();
      assertStartNotCancelled();
      if (online) {
        const registerPendingTransport = (handle: PendingTransportHandle) => {
          share.pendingTransport = handle;
        };
        const registerSpawnedCleanup = (close: () => Promise<void>) => {
          share.pendingTransport ??= { close };
        };
        if (useCustomTunnelFactory) {
          share.transport = await this.options.tunnelFactory!({
            localPort: port,
            streamId: session.id,
            expectedLocalPort: port,
            signal,
            onPendingHandle: registerPendingTransport,
            onSpawnedCleanup: registerSpawnedCleanup,
          });
        } else {
          const tunnel = new CloudflareTunnelAdapter({
            binaryPath: this.options.tunnelBinaryPath,
            workspaceDir: this.options.tunnelWorkspaceDir ?? TRUSTED_PEEKFEED_ROOT,
            untrustedWorkspaceDirs: [this.workspaceDir, this.canonicalWorkspaceDir, redactionWorkspace],
            targetWorkspaceDir: redactionWorkspace,
            literalSecretMasker: new EnvLiteralMasker([...envLiteralSet, sidecar.hostToken]),
            expectedLocalPort: port,
          });
          share.transport = await tunnel.start({
            localPort: port,
            streamId: session.id,
            expectedLocalPort: port,
            signal,
            onPendingHandle: registerPendingTransport,
            onSpawnedCleanup: registerSpawnedCleanup,
          });
        }
        share.pendingTransport = undefined;
        assertStartNotCancelled();
        const verified = await this.verifyPublicInfo(
          share.transport.publicUrl,
          session.id,
          signal,
        );
        assertStartNotCancelled();
        if (!verified) {
          throw new HttpError(502, "tunnel_unverified", "tunnel_unverified");
        }
        try {
          sidecar.setPublicBaseUrl(share.transport.publicUrl);
        } catch (err) {
          const message = err instanceof Error ? err.message : "Invalid public share URL";
          throw new HttpError(502, message, "invalid_public_url");
        }
      }

      // Check the candidate again after async metadata validation and before rename.
      const assertCanPublish = () => {
        assertStartNotCancelled();
        if (share.pauseReason === "source_lost") {
          throw new HttpError(409, "stale_selection", "source_lost");
        }
        if (share.pauseReason === "line_too_long") {
          throw new HttpError(
            413,
            "Transcript line exceeds live priming size limit",
            "transcript_too_large",
          );
        }
        if (discovered?.agent === "antigravity") {
          const diskSize = verifiedInfo
            ? this.verifyAntigravitySourceOnDisk(discovered, verifiedInfo.dev, verifiedInfo.ino)
            : null;
          if (diskSize === null) {
            throw new HttpError(409, "consent_revoked", "consent_revoked");
          }
          if (activeTailer && !share.paused) {
            try {
              activeTailer.observeVerifiedSize(diskSize);
            } catch {
              throw new HttpError(409, "stale_selection", "source_shrunk");
            }
          }
        }
        if (target.kind === "workspace_live") {
          if (!driftGuard.verifyBatch([]).allowed) {
            throw new HttpError(409, "workspace_drift", "workspace_drift");
          }
          this.verifyPinnedLauncherWorkspace();
        }
      };

      const summary = await this.runExclusive(async () => {
        assertCanPublish();
        // Validate public URL / Discord share formatting and materialize summary BEFORE
        // publishing host metadata, stopping previous share A, or mutating this.active.
        let committedSummary: ActiveShareSummary;
        try {
          committedSummary = summarizeShare(
            { ...share, hostMetaPath: DEFAULT_HOST_FILE },
            this.localUrl,
          );
        } catch (err) {
          const message = err instanceof Error ? err.message : "Invalid public share URL";
          throw new HttpError(502, message, "invalid_public_url");
        }

        // H7: Complete fallible metadata publication BEFORE stopping active share A.
        // Use async lock acquisition & Darwin ACL inspection so waits stay off the serving event
        // loop, and re-check closing/revocation synchronously right before atomic rename.
        const ingestUrl = `${this.localUrl}/api/host/ingest`;
        const extraHostMetaOptions = this.options.hostMetaOptions;
        const publishSignal = extraHostMetaOptions?.signal
          ? AbortSignal.any([extraHostMetaOptions.signal, signal])
          : signal;
        try {
          share.removeHostMetadata = await publishHostMetadataAsync(
            {
              localUrl: this.localUrl,
              hostToken,
              ingestUrl,
              t3IngestUrl: `${ingestUrl}/t3`,
              shareUrl: sidecar.shareUrl,
              startedAt: now,
            },
            target.kind === "workspace_live" ? share.canonicalWorkspaceRoot : this.workspaceDir,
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
                share.removeHostMetadata = publication.removeHostMetadata;
                share.hostMetaPath = DEFAULT_HOST_FILE;
                inFlightMeta.committed = true;
                const previous = this.active;
                if (previous) {
                  previous.sidecar.stopAndTerminate("share_replaced");
                  previous.sidecarTerminated = true;
                  this.pendingDisposals.set(previous.shareId, {
                    shareId: previous.shareId,
                    share: previous,
                    removeHostMeta: false,
                    terminateReason: "share_replaced",
                    notifyStopped: true,
                  });
                }
                this.active = share;
                this.activeBinds.clear();
                extraHostMetaOptions?.onPublished?.(publication);
              },
            },
          );
        } catch (err) {
          if (this.active === share) {
            this.active = undefined;
          }
          if (inFlightMeta.committed) {
            await this.flushPendingDisposals();
          }
          throw err;
        }

        try {
          this.options.onShareStarted?.(committedSummary);
        } catch {
          // Listener cannot invalidate a committed share.
        }
        return committedSummary;
      });

      // Keep replacement teardown tracked while allowing the committed share to respond.
      const shareIds = Array.from(this.pendingDisposals.keys());
      if (shareIds.length > 0) {
        const promise = this.runExclusive(async () => {
          const error = await this.flushPendingDisposals();
          if (error) throw error;
        });
        const entry = { shareIds, promise };
        this.inFlightDisposals.add(entry);
        void promise.finally(() => this.inFlightDisposals.delete(entry)).catch(() => undefined);
        await Promise.race([
          promise.catch(() => undefined),
          new Promise<void>((resolveGrace) => setTimeout(resolveGrace, 15)),
        ]);
      }

      return summary;
    } catch (error) {
      closeOpenFd();
      if (prepared) {
        // A failed startup teardown supplies its own retry handle. Keep it for
        // a later stop, close, or replacement without retrying it in this attempt.
        const alreadyFailedRetryClose = !prepared.transport ? extractRetryClose(error) : undefined;
        if (alreadyFailedRetryClose) {
          prepared.pendingTransport = undefined;
        } else {
          const errPendingHandle =
            error && typeof error === "object" && "pendingHandle" in error
              ? (error as TransportErrorWithPendingHandle).pendingHandle
              : undefined;
          if (
            !prepared.transport &&
            !prepared.pendingTransport &&
            errPendingHandle &&
            typeof errPendingHandle.close === "function"
          ) {
            prepared.pendingTransport = errPendingHandle;
          }
        }
        const teardownError = await this.disposeAndTrackTransport(prepared, {
          removeHostMeta: prepared.removeHostMetadata !== undefined,
          notifyOnStop: false,
        });
        if (alreadyFailedRetryClose) {
          const startTeardownError = toTunnelTerminationError(error);
          this.pendingTransportClosures.add({
            shareId: prepared.shareId,
            handle: { close: alreadyFailedRetryClose },
            notifyOnSuccess: false,
            lastError: startTeardownError,
            stream: prepared.sidecar.session.getStream(),
          });
          throw teardownError ?? startTeardownError;
        }
        if (
          teardownError &&
          (this.isClosing ||
            error instanceof TunnelTerminationError ||
            error instanceof HostMetadataCleanupError)
        ) {
          throw teardownError;
        }
      } else {
        try {
          driftGuard.close();
        } catch {
          // No share was constructed, so release the guard directly.
        }
      }
      if (
        signal.aborted &&
        !inFlightMeta.committed &&
        !(error instanceof TunnelTerminationError) &&
        !(error instanceof HostMetadataCleanupError)
      ) {
        assertStartNotCancelled();
      }
      if (error instanceof SourceLostError) {
        if (target.kind === "workspace_live") {
          throw new HttpError(409, "source_lost", "source_lost");
        }
        throw new HttpError(409, "stale_selection", "source_changed");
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
    let buffer: Buffer;
    let bytesRead: number;
    let contentSha256: string;
    let observedByteLength = opened.size;
    try {
      // H2: Never silently truncate preview below EOF (which would allow live tail to drain unpreviewed bytes).
      if (opened.size > this.maxPreviewBytes) {
        if (candidate.session.agent === "codex" && opened.size > DEFAULT_MAX_PREFIX_VERIFY_BYTES) {
          throw new HttpError(
            413,
            `Codex transcript exceeds maximum verifiable size (${DEFAULT_MAX_PREFIX_VERIFY_BYTES} bytes); start a new Codex session to share`,
            "preview_too_large",
          );
        }
        throw new HttpError(
          413,
          "Transcript exceeds history preview size limit; share from_now instead",
          "preview_too_large",
        );
      }
      this.options.beforePreviewRead?.();
      try {
        ({ buffer, bytesRead, sha256: contentSha256 } = readBoundedFromOpenFd(
          opened.fd,
          opened.size,
          { exactBytes: true },
        ));
      } catch (err) {
        if (err instanceof SourceLostError) {
          let curSize: number | undefined;
          try {
            curSize = statSizeNumber(fstatSync(opened.fd, { bigint: true }));
          } catch {
            curSize = undefined;
          }
          if (curSize !== undefined && curSize < observedByteLength) {
            throw new HttpError(409, "stale_selection", "source_shrunk");
          }
          throw new HttpError(409, "stale_selection", "source_changed");
        }
        throw err;
      }
      if (bytesRead < observedByteLength) {
        throw new HttpError(409, "stale_selection", "source_shrunk");
      }
      if (bytesRead !== opened.size) {
        throw new HttpError(409, "stale_selection", "source_changed");
      }
      observedByteLength = Math.max(observedByteLength, bytesRead);

      this.options.beforePreviewPostReadCheck?.();
      const postReadStat = fstatSync(opened.fd, { bigint: true });
      if (
        !postReadStat.isFile() ||
        statNlinkBigInt(postReadStat) === 0n ||
        statDevBigInt(postReadStat) !== opened.dev ||
        statInoBigInt(postReadStat) !== opened.ino
      ) {
        throw new HttpError(409, "stale_selection", "source_changed");
      }
      const postReadSize = statSizeNumber(postReadStat);
      if (postReadSize < observedByteLength) {
        throw new HttpError(409, "stale_selection", "source_shrunk");
      }
      observedByteLength = Math.max(observedByteLength, postReadSize);

      if (candidate.session.agent === "antigravity") {
        this.options.beforePreviewAntigravityVerify?.();
        const diskSize = this.verifyAntigravitySourceOnDisk(
          candidate.session,
          opened.dev,
          opened.ino,
        );
        if (diskSize === null) {
          throw new HttpError(409, "stale_selection", "consent_revoked");
        }
        if (diskSize < observedByteLength) {
          throw new HttpError(409, "stale_selection", "source_shrunk");
        }
        observedByteLength = Math.max(observedByteLength, diskSize);
      }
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

    const previewDriftGuard = createWorkspaceDriftGuard(opened.canonicalWorkspaceRoot, {
      workspaceAliases: opened.workspaceAliases,
      workspaceIdentity: { dev: opened.wsDev, ino: opened.wsIno },
    });
    const previewDriftOptions: DriftGuardOptions = {
      workspaceAliases: [...previewDriftGuard.workspaceAliases],
      workspaceIdentity: { dev: opened.wsDev, ino: opened.wsIno },
    };
    const recordParser = createRecordParser(candidate.session.agent, {
      maxPendingEntries: this.maxParserPendingEntries,
      history: true,
      requireKnownCwd: candidate.session.agent === "codex",
    });
    const { lines: previewLines, consumedOffset: previewByteOffset } = extractCompleteJsonlLinesFromBuffer(buffer);
    const rejectDrift = () => {
      throw new HttpError(
        422,
        "Transcript contains paths outside the verified workspace; history opt-in rejected",
        "workspace_drift",
      );
    };
    let safeEventCount = 0;
    try {
      for (const trimmed of previewLines) {
        const recordEvents = recordParser.parseLine(trimmed);
        const check = recordParser.checkRecordContainment(
          trimmed,
          recordEvents,
          previewDriftGuard,
          previewDriftOptions,
        );
        if (!check.allowed) rejectDrift();
        for (const ev of recordEvents) {
          tempSession.ingest(ev);
          safeEventCount += 1;
        }
      }
      if (!recordParser.checkActiveContext(opened.canonicalWorkspaceRoot, previewDriftOptions).allowed) {
        rejectDrift();
      }
    } finally {
      previewDriftGuard.close();
    }

    const redactedEvents = tempSession.getHostPreviewEvents({ limit: 500 });
    const sampleLines = redactedEvents.slice(-5).map((ev) => {
      const payload = ev.payload as unknown as Record<string, unknown>;
      const payloadText =
        typeof payload.text === "string"
          ? payload.text
          : typeof payload.goal === "string"
            ? payload.goal
            : typeof payload.summary === "string"
              ? payload.summary
              : typeof payload.filePath === "string"
                ? `${ev.kind}: ${payload.filePath}`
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
      maxByteOffset: previewByteOffset,
      observedByteLength,
      maxEventCount: safeEventCount,
      verifiedPrefixBytes: buffer.length,
      contentSha256,
    });

    return {
      previewId,
      pin,
      disclosure,
      expiresAt,
      maxByteOffset: previewByteOffset,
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
      this.inFlightStart.abortController.abort("consent_revoked");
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
        await this.stopActiveShare("consent_revoked");
      }
    });

    return { revoked: true, id };
  }

  private ingestEventsWithDriftGate(share: RunningShare, events: readonly RawAgentEvent[]) {
    if (share.paused) {
      throw new HttpError(409, "share_paused", share.pauseReason ?? "source_lost");
    }
    if (
      share.agent === "antigravity" &&
      share.sourceLocation &&
      !this.isAntigravitySourceAuthorized(share.sourceLocation)
    ) {
      share.paused = true;
      share.pauseReason = "source_lost";
      share.sidecar.stopAndTerminate("consent_revoked");
      void this.runExclusive(async () => {
        if (this.active === share) {
          await this.stopActiveShare("consent_revoked");
        }
      }).catch(() => undefined);
      throw new HttpError(409, "consent_revoked", "consent_revoked");
    }
    if (!this.shareWorkspaceMatchesPin(share)) {
      share.paused = true;
      share.pauseReason = "source_lost";
      void Promise.resolve().then(() => share.stopAdapter?.());
      throw new HttpError(409, "share_paused", "source_lost");
    }
    const batchCheck = share.driftGuard.verifyBatch(events);
    if (!batchCheck.allowed) {
      share.paused = true;
      share.pauseReason = "workspace_drift";
      void Promise.resolve().then(() => share.stopAdapter?.());
      throw new HttpError(409, "workspace_drift", "workspace_drift");
    }
    const eventsToIngest = share.preCutoffTracker
      ? share.preCutoffTracker.escapeLiveSubagentEvents(events)
      : events;
    return eventsToIngest.map((event) => share.sidecar.session.ingest(event));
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

      let url: URL;
      try {
        url = new URL(req.url ?? "/", this.localUrl);
      } catch {
        sendJson(res, 400, { error: "Invalid request URL" });
        return;
      }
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

      if (method === "GET" && pathname === "/api/host/state") {
        if (req.headers.origin !== undefined) {
          sendJson(res, 403, { error: "Origin header forbidden on local host state" });
          return;
        }
        const active = this.active;
        const bearer = extractBearer(req);
        if (!active || !safeHashEqual(bearer, sha256Buf(active.hostToken))) {
          sendJson(res, 403, { error: "Host token required" });
          return;
        }
        sendJson(res, 200, {
          shareUrl: active.sidecar.shareUrl,
          paused: active.paused,
          pauseReason: active.pauseReason,
          status: buildLauncherCompactHostStatus(active),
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
        const retryStopMatch =
          method === "POST" ? pathname.match(/^\/api\/host\/shares\/([^/]+)\/stop$/) : null;
        if (retryStopMatch) {
          const shareId = safeDecodeParam(retryStopMatch[1]!);
          const retried = await this.runExclusive(async () => {
            if (this.active?.shareId === shareId) return null;
            const transports = Array.from(this.pendingTransportClosures).filter(
              (entry) => entry.shareId === shareId,
            );
            const hostMetadata = Array.from(this.pendingHostMetadataCleanups).filter(
              (entry) => entry.shareId === shareId,
            );
            const disposal = this.pendingDisposals.get(shareId);
            if (transports.length === 0 && hostMetadata.length === 0 && !disposal) return null;

            const transportError = await this.flushPendingTransportClosures(transports);
            const hostMetadataError = await this.flushPendingHostMetadataCleanups(hostMetadata);
            const disposalError = disposal ? await this.flushPendingDisposals([disposal]) : undefined;
            const retryError = transportError ?? hostMetadataError ?? disposalError;
            if (retryError) throw retryError;
            if (disposal && transports.length === 0 && hostMetadata.length === 0) {
              return { shareId, stream: disposal.share.sidecar.session.getStream() };
            }
            return { shareId, stopped: true, retried: true };
          });
          if (retried) {
            sendJson(res, 200, retried);
            return;
          }
        }
        await this.runExclusive(() => this.stopInactiveShare());
        const current = this.active;
        const shareStateMatch = method === "GET" ? pathname.match(/^\/api\/host\/shares\/([^/]+)\/state$/) : null;
        if (shareStateMatch) {
          const shareId = safeDecodeParam(shareStateMatch[1]!);
          if (!current || shareId !== current.shareId) {
            sendJson(res, 409, { error: "share_mismatch" });
            return;
          }
          const session = current.sidecar.session;
          const baseStatus = session.getHostPreviewStatus();
          const status = buildLauncherHostStatus(current);
          const redactionCount = session
            .getHostPreviewEvents()
            .reduce((sum, event) => sum + (event.redactions?.count ?? 0), 0);
          const shareUrl = current.sidecar.shareUrl;
          const isOnline = Boolean(current.sidecar.hasPublicBaseUrl && shareUrl);
          sendJson(res, 200, {
            shareId,
            status,
            paused: current.paused,
            pauseReason: current.pauseReason,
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
                  goal: baseStatus.currentGoal,
                  admissionMode: baseStatus.admissionMode,
                  state: baseStatus.state,
                })
              : null,
          });
          return;
        }

        const handled = await handleHostControlRoute(req, res, {
          activeShareId: current?.shareId,
          session: current?.sidecar.session,
          sidecar: current?.sidecar,
          onStop: async () => {
            await this.runExclusive(async () => {
              if (this.active && current && this.active.shareId === current.shareId) {
                await this.stopActiveShare("stream_stopped");
              } else {
                const pendingTransportErr = await this.flushPendingTransportClosures(
                  Array.from(this.pendingTransportClosures),
                );
                const pendingHostMetaErr = await this.flushPendingHostMetadataCleanups(
                  Array.from(this.pendingHostMetadataCleanups),
                );
                const pendingDisposalErr = await this.flushPendingDisposals();
                const err = pendingTransportErr ?? pendingHostMetaErr ?? pendingDisposalErr;
                if (err) {
                  throw err;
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
              ...this.pendingDisposals.keys(),
            ]),
          );
          if (!this.active) {
            return {
              active: false,
              ...(pendingTeardownShareIds.length > 0 ? { pendingTeardownShareIds } : {}),
            };
          }
          if (!this.active.paused && !this.shareWorkspaceMatchesPin(this.active)) {
            const activeShare = this.active;
            activeShare.paused = true;
            activeShare.pauseReason =
              activeShare.configuredWorkspacePath !== undefined ? "source_lost" : "workspace_drift";
            void Promise.resolve().then(() => activeShare.stopAdapter?.());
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
            homeDir: this.options.discoverOptions?.homeDir,
          });
        } catch (err) {
          throw new HttpError(422, err instanceof Error ? err.message : "Unable to resolve path");
        }
        if (resolved.resolvable === false || !resolved.resolvedWorkspaceDir || !resolved.matchesWorkspace) {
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
        const consentId = safeDecodeParam(consentDeleteMatch[1]!);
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
        if (generation.truncated) {
          throw new HttpError(409, "discovery_truncated", "discovery_truncated");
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
        for (const c of candidates) {
          if (c.session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(c.session)) {
            throw new HttpError(409, "consent_revoked", "consent_revoked");
          }
        }
        const baselines = new Map<string, BindCandidateBaseline>();
        for (const c of candidates) {
          // Revalidate consent immediately before opening/hashing each Antigravity transcript
          // and again before retaining its baseline so a mid-loop revocation never reads or retains it.
          if (c.session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(c.session)) {
            throw new HttpError(409, "consent_revoked", "consent_revoked");
          }
          const baseline = captureCandidateBaseline({
            sourceLocation: c.session.sourceLocation,
            agent: c.session.agent,
            dev: c.session.dev,
            ino: c.session.ino,
          });
          if (c.session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(c.session)) {
            throw new HttpError(409, "consent_revoked", "consent_revoked");
          }
          if (baseline) {
            baselines.set(c.session.sourceLocation, baseline);
          }
        }
        for (const c of candidates) {
          if (c.session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(c.session)) {
            throw new HttpError(409, "consent_revoked", "consent_revoked");
          }
        }
        const nonce = generateBindNonce();
        const command = formatBindCommand(nonce);
        const expiresAt = this.now() + this.bindTtlMs;
        this.activeBinds.set(nonce, { nonce, command, candidates, baselines, expiresAt });
        sendJson(res, 200, { nonce, command, expiresAt, candidateCount: candidates.length });
        return;
      }

      const bindGetMatch = pathname.match(/^\/api\/launcher\/bind\/([^/]+)$/);
      if (method === "GET" && bindGetMatch) {
        const nonce = safeDecodeParam(bindGetMatch[1]!);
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
          if (c.session.agent === "antigravity" && !this.isAntigravitySourceAuthorized(c.session)) {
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
            record.candidates.map((c) => {
              const baseline = record.baselines.get(c.session.sourceLocation);
              return {
                sourceLocation: c.session.sourceLocation,
                agent: c.session.agent,
                dev: baseline?.dev ?? c.session.dev,
                ino: baseline?.ino ?? c.session.ino,
                baseline,
                candidate: c,
              };
            }),
            undefined,
            this.options.bindScanFsOps,
            {
              consentStore: this.consentStore,
              onRevokedConsent: "throw",
              ...(record.matched
                ? { ignoreUnverifiedSourceLocation: record.matched.session.sourceLocation }
                : {}),
            },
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
            if (scanReport.unreadableCandidates > 0 || (scanReport.unverifiedCandidates ?? 0) > 0) {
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
          if (matched && (scanReport.unreadableCandidates > 0 || (scanReport.unverifiedCandidates ?? 0) > 0)) {
            if (
              (scanReport.unstableCandidates ?? 0) > 0 ||
              !record.candidates.every((c) => this.verifyBindCandidateIdentity(c))
            ) {
              this.activeBinds.delete(nonce);
              sendJson(res, 409, { error: "incomplete_bind_scan" });
              return;
            }
            sendJson(res, 200, { status: "pending", matched: false, incompleteScan: true });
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
          if (err instanceof BindConsentRevokedError) {
            this.activeBinds.delete(nonce);
            sendJson(res, 409, { error: "consent_revoked" });
            return;
          }
          if (err instanceof AmbiguousBindNonceError) {
            this.activeBinds.delete(nonce);
            sendJson(res, 409, { error: "ambiguous_bind_nonce" });
            return;
          }
          if (err instanceof IncompleteBindScanError) {
            sendJson(res, 200, { status: "pending", matched: false, incompleteScan: true });
            return;
          }
          throw err;
        }
      }

      if (method === "POST" && pathname === "/api/launcher/start") {
        if (this.isClosing) {
          throw new HttpError(503, "Launcher is closing");
        }
        this.pruneExpiredState();
        const body = await readJsonBody(req);
        if (this.isClosing) {
          throw new HttpError(503, "Launcher is closing");
        }
        const request = parseStartBody(body);

        if (this.inFlightStart) {
          if (this.inFlightStart.clientRequestId === request.clientRequestId) {
            if (this.inFlightStart.fingerprint !== request.fingerprint) {
              throw new HttpError(409, "client_request_id_mismatch", "client_request_id_mismatch");
            }
            const joined = this.inFlightStart;
            joined.activeCallers += 1;
            const onJoinedClose = () => {
              if (res.writableEnded) return;
              joined.activeCallers = Math.max(0, joined.activeCallers - 1);
              if (joined.activeCallers === 0 && !joined.committed) {
                joined.abortController.abort("client_disconnected");
              }
            };
            res.once("close", onJoinedClose);
            try {
              const summary = await joined.promise;
              sendJson(res, 200, summary);
            } finally {
              res.off("close", onJoinedClose);
            }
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

        const inFlightMeta: {
          cancelledByRevoke: boolean;
          committed: boolean;
          abortController: AbortController;
          sourceLocation?: string;
          agent?: string;
        } = {
          cancelledByRevoke: false,
          committed: false,
          abortController: new AbortController(),
        };
        let inFlightTeardownError: Error | undefined;
        const promise = this.prepareAndCommitStart(request, inFlightMeta).finally(() => {
          if (this.inFlightStart?.clientRequestId === request.clientRequestId) {
            this.inFlightStart = undefined;
          }
        });
        const settled = promise.then(
          () => undefined,
          (err) => {
            if (err instanceof TunnelTerminationError || err instanceof HostMetadataCleanupError) {
              inFlightTeardownError = err;
            }
          },
        );
        const prepEntry: ActiveStartPreparation = {
          abortController: inFlightMeta.abortController,
          settled,
          getTeardownError: () => inFlightTeardownError,
        };
        this.activeStartPreparations.add(prepEntry);
        void settled.finally(() => {
          this.activeStartPreparations.delete(prepEntry);
        });
        const inFlightEntry = {
          clientRequestId: request.clientRequestId,
          fingerprint: request.fingerprint,
          activeCallers: 1,
          abortController: inFlightMeta.abortController,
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
          get committed() {
            return inFlightMeta.committed;
          },
          promise,
        };
        this.inFlightStart = inFlightEntry;
        const onStartClose = () => {
          if (res.writableEnded) return;
          inFlightEntry.activeCallers = Math.max(0, inFlightEntry.activeCallers - 1);
          if (inFlightEntry.activeCallers === 0 && !inFlightEntry.committed) {
            inFlightEntry.abortController.abort("client_disconnected");
          }
        };
        res.once("close", onStartClose);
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
          res.off("close", onStartClose);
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
