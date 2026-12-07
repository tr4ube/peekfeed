#!/usr/bin/env bun
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, realpathSync, statSync, type BigIntStats } from "node:fs";
import { readFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { text } from "node:stream/consumers";
import { fileURLToPath } from "node:url";
import { AntigravityTranscriptAdapter } from "./adapters/antigravity.ts";
import {
  captureBindBaseline,
  formatBindCommand,
  generateBindNonce,
  waitForBindNonce,
  type BindWaitOptions,
} from "./adapters/bind.ts";
import { ClaudeCodeAdapter } from "./adapters/claude.ts";
import { CodexCliAdapter } from "./adapters/codex.ts";
import {
  discoverSessionsWithMeta,
  pickBestWorkspaceSession,
  type DiscoveredAgentKind,
  type DiscoveredSession,
} from "./adapters/discover.ts";
import {
  canonicalizeWorkspaceRoot,
  checkRecordBatchContainment,
  verifyEventWorkspaceContainment,
  WorkspaceDriftError,
} from "./adapters/drift-guard.ts";
import {
  sameFsIdentity,
  statDevBigInt,
  statInoBigInt,
  statNlinkBigInt,
  toFsIdentityValue,
  type FsIdentityValue,
} from "./adapters/fs-identity.ts";
import { GenericJsonlAdapter } from "./adapters/generic.ts";
import { SourceLostError } from "./adapters/jsonl-tailer.ts";
import { parseExactStatId, type FileStatId } from "./adapters/stat-id.ts";
import { T3ThreadAdapter } from "./adapters/t3-thread.ts";
import type { PublisherAdapter, SessionDescriptor } from "./adapters/types.ts";
import { WorkspaceSensorAdapter } from "./adapters/workspace-sensor.ts";
import {
  DEFAULT_TTL_MS,
  type AdmissionMode,
  type DisclosureLevel,
  type RawAgentEvent,
  type StreamFreshness,
} from "./core/model.ts";
import { SharedStreamSession } from "./core/stream.ts";
import {
  resolveLocalHostConnection,
  servePublisherMcpOverStdio,
} from "./mcp/publisher-server.ts";
import { RemoteHttpStreamClient, serveMcpOverStdio } from "./mcp/server.ts";
import { loadEnvLiteralsFromDirectory } from "./security/env-masker.ts";
import {
  defaultLauncherControlFilePath,
  readLauncherControlFile,
} from "./server/control-file.ts";
import {
  DEFAULT_HOST_FILE,
  publishHostMetadata,
} from "./server/host-meta.ts";
import {
  parseFlexibleDurationMs,
  PeekfeedSidecarServer,
} from "./server/http.ts";
import { PeekfeedLauncherServer } from "./server/launcher.ts";
import {
  CloudflareTunnelAdapter,
  CommandTunnelAdapter,
  ensureCloudflaredBinary,
  resolveCloudflaredBinary,
  type TransportHandle,
} from "./transport/index.ts";
import { HostTerminalTui, sanitizeTerminalText } from "./tui/host-tui.ts";
import { formatDiscordShareMessage } from "./web/discord.ts";
import { renderLauncherPickerHtml } from "./web/picker-ui.ts";

export function formatBindAnnouncement(bound: { agent: string; title: string }): string {
  const safeAgent = sanitizeTerminalText(bound.agent).trim() || "session";
  const safeTitle = sanitizeTerminalText(bound.title).trim();
  return `[peekfeed] Bound to ${safeAgent} session: ${safeTitle}`;
}

export function isValidWatchSeq(seq: unknown): seq is number {
  return typeof seq === "number" && Number.isSafeInteger(seq) && seq >= 0;
}

/**
 * JSON.stringify leaves DEL and C1 controls (U+007F–U+009F, e.g. CSI \x9b, OSC \x9d)
 * as raw characters. Escape them as \uXXXX so the line stays valid JSON that decodes
 * identically but cannot inject terminal escapes.
 */
export function stringifySafeJsonLine(value: unknown): string {
  const json = JSON.stringify(value) ?? "null";
  return json.replace(
    /[\u007f-\u009f]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

function formatWatchTimestamp(ts: unknown): string {
  if (typeof ts === "number" && Number.isFinite(ts)) {
    const date = new Date(ts);
    if (!Number.isNaN(date.getTime())) {
      const iso = date.toISOString();
      const tIdx = iso.indexOf("T");
      if (tIdx !== -1) {
        return iso.slice(tIdx + 1, tIdx + 9);
      }
    }
  }
  return "--:--:--";
}

export function formatWatchEventLine(ev: unknown): string {
  const record = ev && typeof ev === "object" ? (ev as Record<string, unknown>) : {};
  const time = sanitizeTerminalText(formatWatchTimestamp(record.ts));
  const seq = isValidWatchSeq(record.seq) ? String(record.seq) : "?";
  const kind =
    typeof record.kind === "string"
      ? sanitizeTerminalText(record.kind).trim() || "unknown"
      : "unknown";
  let rawPayload: string;
  try {
    rawPayload = JSON.stringify(record.payload) ?? "null";
  } catch {
    rawPayload = "[unserializable]";
  }
  const payload = sanitizeTerminalText(rawPayload);
  return sanitizeTerminalText(`[${time}] #${seq} (${kind}) ${payload}`);
}

export function parseDurationMs(input: string | undefined, fallback = DEFAULT_TTL_MS): number {
  if (!input) {
    return fallback;
  }
  return parseFlexibleDurationMs(input);
}

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

const TRUSTED_PEEKFEED_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export function parseCliArgs(argv: string[]): ParsedArgs {
  if (argv.length === 0) {
    return { command: "picker", positionals: [], flags: {} };
  }
  if (argv.includes("-h") || argv.includes("--help") || argv[0] === "help") {
    return { command: "help", positionals: [], flags: {} };
  }
  const first = argv[0]!;
  const command = first.startsWith("--") ? "picker" : first;
  const rest = first.startsWith("--") ? argv : argv.slice(1);
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i]!;
    if (token.startsWith("--")) {
      const eqIdx = token.indexOf("=");
      if (eqIdx !== -1) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = rest[i + 1];
        if (next && !next.startsWith("--")) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(token);
    }
  }

  return { command, positionals, flags };
}

function openBrowserUrl(url: string): void {
  try {
    let cmd: string;
    let args: string[];
    if (process.platform === "darwin") {
      cmd = "open";
      args = [url];
    } else if (process.platform === "win32") {
      cmd = "cmd";
      args = ["/c", "start", "", url];
    } else {
      cmd = "xdg-open";
      args = [url];
    }
    const child = spawn(cmd, args, { detached: true, stdio: "ignore" });
    child.on("error", () => {
      // Fall back quietly to the printed URL when no browser opener is available.
    });
    child.unref();
  } catch {
    // Printed URL remains available as fallback.
  }
}

function getStringFlag(
  flags: Record<string, string | boolean>,
  key: string,
): string | undefined {
  const value = flags[key];
  if (value === undefined) {
    return undefined;
  }
  if (value === true || value.trim().length === 0) {
    throw new Error(`Missing value for --${key}`);
  }
  return value;
}

function printHelp(): void {
  console.log(`peekfeed (working name) — Read-only live sharing for any AI coding agent

Commands:
  peekfeed [--port <port>] [--workspace <dir>] [--json]
    Open the local 1-click Session Picker UI (127.0.0.1 only) to pick a running session
    or start T3 push-ingest / demo sharing without CLI flags.

  peekfeed share [--agent claude|codex|antigravity|t3|generic] [options]
    With no --agent/--session, auto-detects the most recent session for this workspace.
    --workspace-live        Live-watch workspace file changes, diffs & git (~300ms, zero patches, any harness)
    --counts-only           With --workspace-live, emit aggregate change counts only (no filenames/diffs)
    --bind                  Zero-patch Nonce Bind: print \`echo pf-bind-...\` and auto-pin the exact session log
    --bind-timeout <dur>    Max wait time for --bind (default: 60s)
    --with-workspace        Layer live Workspace Sensor alongside a transcript or push share
    --antigravity-dir <dir> Opt-in Antigravity brain/transcripts directory for discovery and --bind
    --session <path>        Path to session .jsonl file (optional with auto-detect, --bind, or --demo)
    --thread <threadId>     T3 Code thread ID (optional with --source ingest)
    --source poll|ingest    T3 event source (default: ingest; poll requires --experimental-t3-runtime)
    --experimental-t3-runtime
                            Enable experimental T3 ACP runtime polling (--agent t3 --source poll)
    --env <environmentId>   Optional T3 environment ID (--agent t3)
    --poll-ms <ms>          Poll interval for live thread sync (default: 2000)
    --from-now | --all      Share from now (default) or include past history
    --ttl <duration>        Auto-expire TTL (default: 4h; presets or custom e.g. 15m, 90m, 2h)
    --level all|chat_only|activity
                            Initial disclosure ceiling (default: all)
                            Aliases: chat = all, chat-only = chat_only, logs = activity
    --auto | --manual       Guest admission mode (default: manual knock)
    --port <port>           Local sidecar port (default: 0 = ephemeral)
    --tunnel <mode>         Online tunnel: cloudflare | none (default: none)
    --tunnel-cmd <cmd>      Custom tunnel command template with {port}
    --install-tunnel        Auto-download repo-local cloudflared if missing
    --workspace <dir>       Workspace dir for .env literal masking (default: cwd)
    --json                  Agent-friendly structured JSON output (no TUI; omits hostToken by default)
    --include-host-token    Explicitly include hostToken and hostUiUrl in --json stdout
    --no-tui                Disable interactive terminal HUD
    --demo                  Run with synthetic demo events to preview UI & MCP

  peekfeed note "<text>" [--goal] [--host-file <path>]
    Send a 1-line live note (or --goal) into the currently running local peekfeed share.

  peekfeed mcp-publish [--host-file <path>] [--workspace <dir>]
    Expose a local Host-Side Publisher MCP stdio server (peek_publish_status / peek_set_goal / peek_post_update)
    so any MCP-capable host agent (Antigravity, Cursor, Windsurf, Claude Desktop, T3) can narrate milestones.

  peekfeed tunnel install
    Download official cloudflared binary into .peekfeed/bin/cloudflared (repo-local).

  peekfeed ingest t3 [--file <path>] [--host-file <path>]
    Push a T3 thread-read page from a file or stdin using .peekfeed/host.json or
    PEEKFEED_HOST_URL and PEEKFEED_HOST_TOKEN.

  peekfeed watch <share-url> [--name <guest>] [--agent <agent>] [--json]
    Knock (or auto-join), wait for approval if manual, and stream redacted live events.

  peekfeed mcp <share-url> [--name <guest>] [--agent <agent>] [--token <guestToken>]
    Expose a shared session as a Read-only MCP stdio server for any agent.
`);
}

async function knockAndWaitForApproval(
  baseUrl: string,
  guestName: string,
  agentName: string,
  log: (msg: string) => void,
): Promise<{ guestId: string; guestToken: string }> {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const knockRes = await fetch(`${cleanBase}/api/knock`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ guestName, agentName }),
  });
  if (!knockRes.ok) {
    throw new Error(`Knock failed: ${knockRes.status} ${sanitizeTerminalText(await knockRes.text())}`);
  }
  const { guestId, guestToken, state } = (await knockRes.json()) as {
    guestId: string;
    guestToken: string;
    state: string;
  };
  if (state === "approved") {
    log(`[peekfeed] Auto-approved! Connected as "${sanitizeTerminalText(guestName)}".`);
    return { guestId, guestToken };
  }
  log(
    `[peekfeed] Knocked as "${sanitizeTerminalText(guestName)}" (${sanitizeTerminalText(agentName)}). Waiting for host approval...`,
  );

  while (true) {
    const statusRes = await fetch(`${cleanBase}/api/knock/${encodeURIComponent(guestId)}/status`, {
      headers: { Authorization: `Bearer ${guestToken}` },
    });
    if (!statusRes.ok) {
      throw new Error(`Approval check failed: ${statusRes.status}`);
    }
    const status = (await statusRes.json()) as {
      state: string;
      streamState: string;
      reason?: string;
    };
    if (status.state === "approved") {
      log(`[peekfeed] Approved by host!`);
      return { guestId, guestToken };
    }
    if (status.state === "denied" || status.state === "revoked") {
      const safeReason = status.reason ? sanitizeTerminalText(status.reason) : "";
      throw new Error(`Access ${sanitizeTerminalText(status.state)}${safeReason ? `: ${safeReason}` : ""}`);
    }
    if (status.streamState !== "active") {
      throw new Error(`Stream is ${sanitizeTerminalText(status.streamState)}`);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}

export async function resolveAutoDetectedShareSession(options: {
  workspaceDir: string;
  explicitAgent?: string;
  homeDir?: string;
  antigravityBrainDir?: string;
  antigravityBrainDirPin?: { path: string; dev: FileStatId; ino: FileStatId };
  claudeProjectsDir?: string;
  codexSessionsDir?: string;
  genericDirs?: string[];
  includeDefaultAgentDirs?: boolean;
}): Promise<DiscoveredSession | undefined> {
  const explicitAgent = options.explicitAgent || undefined;
  const scopedAgent: DiscoveredAgentKind | undefined =
    explicitAgent === "claude" ||
    explicitAgent === "codex" ||
    explicitAgent === "antigravity" ||
    explicitAgent === "generic"
      ? explicitAgent
      : undefined;
  if (explicitAgent !== undefined && scopedAgent === undefined) {
    return undefined;
  }
  const discovered = await discoverSessionsWithMeta({
    workspaceDir: options.workspaceDir,
    homeDir: options.homeDir,
    antigravityBrainDir: options.antigravityBrainDir,
    antigravityBrainDirPin: options.antigravityBrainDirPin,
    claudeProjectsDir: options.claudeProjectsDir,
    codexSessionsDir: options.codexSessionsDir,
    genericDirs: options.genericDirs,
    includeDefaultAgentDirs: options.includeDefaultAgentDirs,
    ...(scopedAgent !== undefined ? { agents: [scopedAgent] } : {}),
    sessionFilter: (session) =>
      session.matchesWorkspace &&
      session.resolvable !== false &&
      (scopedAgent === undefined || session.agent === scopedAgent),
  });
  if (discovered.truncated) {
    throw new Error(
      `Session discovery for workspace "${sanitizeTerminalText(basename(options.workspaceDir))}" was truncated before all sessions could be inspected, so automatic session selection was skipped. Run \`bun run src/cli.ts\` for the Picker, pass --session <path>, or use --workspace-live.`,
    );
  }
  const best = pickBestWorkspaceSession(discovered.sessions, { truncated: discovered.truncated });
  if (!best && !explicitAgent) {
    throw new Error(
      `No active session found for workspace "${sanitizeTerminalText(basename(options.workspaceDir))}". Run \`bun run src/cli.ts\` for the 1-click Picker, \`bun run src/cli.ts share --workspace-live\`, or pass --session <path> / --demo.`,
    );
  }
  return best;
}

export interface ShareTranscriptSourceOptions {
  agent: string;
  sessionPath: string;
  title?: string;
  pinnedDev?: FsIdentityValue;
  pinnedIno?: FsIdentityValue;
  antigravityBrainDir?: string;
  antigravityPinnedBrainDir?: string;
  antigravityPinnedBrainDirDev?: FsIdentityValue;
  antigravityPinnedBrainDirIno?: FsIdentityValue;
}

export function createTranscriptAdapterForShare(
  options: ShareTranscriptSourceOptions,
): { adapter: PublisherAdapter; descriptor: SessionDescriptor } {
  const {
    agent,
    sessionPath,
    title,
    pinnedDev,
    pinnedIno,
    antigravityBrainDir,
    antigravityPinnedBrainDir,
    antigravityPinnedBrainDirDev,
    antigravityPinnedBrainDirIno,
  } = options;
  let adapter: PublisherAdapter;
  let descriptor: SessionDescriptor;
  if (agent === "claude") {
    adapter = new ClaudeCodeAdapter();
    descriptor = ClaudeCodeAdapter.descriptorForFile(sessionPath, title);
  } else if (agent === "codex") {
    adapter = new CodexCliAdapter();
    descriptor = CodexCliAdapter.descriptorForFile(sessionPath, title);
  } else if (agent === "antigravity") {
    adapter = new AntigravityTranscriptAdapter({
      ...(antigravityBrainDir !== undefined ? { brainDir: antigravityBrainDir } : {}),
      ...(antigravityPinnedBrainDir !== undefined ? { pinnedBrainDir: antigravityPinnedBrainDir } : {}),
      ...(antigravityPinnedBrainDirDev !== undefined ? { pinnedBrainDirDev: antigravityPinnedBrainDirDev } : {}),
      ...(antigravityPinnedBrainDirIno !== undefined ? { pinnedBrainDirIno: antigravityPinnedBrainDirIno } : {}),
    });
    descriptor = AntigravityTranscriptAdapter.descriptorForFile(sessionPath, title);
  } else {
    adapter = new GenericJsonlAdapter({ filePath: sessionPath });
    descriptor = GenericJsonlAdapter.descriptorForFile(sessionPath, title);
  }
  if (pinnedDev !== undefined) {
    descriptor.pinnedDev = pinnedDev;
  }
  if (pinnedIno !== undefined) {
    descriptor.pinnedIno = pinnedIno;
  }
  return { adapter, descriptor };
}

function captureCanonicalDirPin(
  dir: string | undefined,
): { path: string; dev: number | bigint; ino: number | bigint } | undefined {
  if (dir === undefined) return undefined;
  try {
    const stat = lstatSync(dir, { bigint: true });
    if (!stat.isDirectory()) return undefined;
    const canonical = realpathSync.native(dir);
    const canonicalStat = lstatSync(canonical, { bigint: true });
    const statDev = statDevBigInt(stat);
    const statIno = statInoBigInt(stat);
    const canonicalDev = statDevBigInt(canonicalStat);
    const canonicalIno = statInoBigInt(canonicalStat);
    if (!canonicalStat.isDirectory() || canonicalDev !== statDev || canonicalIno !== statIno) {
      return undefined;
    }
    return {
      path: canonical,
      dev: toFsIdentityValue(canonicalDev),
      ino: toFsIdentityValue(canonicalIno),
    };
  } catch {
    return undefined;
  }
}

function capturePinnedRegularFile(
  filePath: string,
): { path: string; dev: number | bigint; ino: number | bigint } {
  let pathStat;
  try {
    pathStat = lstatSync(filePath, { bigint: true });
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      throw new SourceLostError("Session transcript file does not exist");
    }
    throw err;
  }
  if (pathStat.isSymbolicLink() || !pathStat.isFile()) {
    throw new SourceLostError("Session transcript file is a symlink or non-file");
  }
  const pathDev = statDevBigInt(pathStat);
  const pathIno = statInoBigInt(pathStat);
  let fd: number;
  try {
    fd = openSync(
      filePath,
      constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0),
    );
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ELOOP") {
      throw new SourceLostError("Session transcript file is a symlink or non-file");
    }
    if (code === "ENOENT") {
      throw new SourceLostError("Session transcript file disappeared during selection");
    }
    throw err;
  }
  try {
    const fdStat = fstatSync(fd, { bigint: true });
    const fdDev = statDevBigInt(fdStat);
    const fdIno = statInoBigInt(fdStat);
    if (!fdStat.isFile() || fdDev !== pathDev || fdIno !== pathIno) {
      throw new SourceLostError("Session transcript file identity changed during selection");
    }
    if (statNlinkBigInt(fdStat) === 0n) {
      throw new SourceLostError("Session transcript file has been unlinked");
    }
    let canonicalPath: string;
    let canonicalStat;
    try {
      canonicalPath = realpathSync.native(filePath);
      canonicalStat = lstatSync(canonicalPath, { bigint: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new SourceLostError("Session transcript file disappeared during selection");
      }
      throw err;
    }
    if (
      canonicalStat.isSymbolicLink() ||
      !canonicalStat.isFile() ||
      statDevBigInt(canonicalStat) !== fdDev ||
      statInoBigInt(canonicalStat) !== fdIno
    ) {
      throw new SourceLostError("Session transcript file identity changed during selection");
    }
    return {
      path: canonicalPath,
      dev: toFsIdentityValue(fdDev),
      ino: toFsIdentityValue(fdIno),
    };
  } finally {
    closeSync(fd);
  }
}

function resolveVerifiedAntigravityRootPin(
  selected: DiscoveredSession,
  configuredBrainDir: string | undefined,
  initialPin: { path: string; dev: FsIdentityValue; ino: FsIdentityValue } | undefined,
): {
  authorizedRoot: string | undefined;
  pinnedBrainDir: string | undefined;
  dev: FsIdentityValue | undefined;
  ino: FsIdentityValue | undefined;
} {
  if (configuredBrainDir !== undefined) {
    if (!initialPin) {
      throw new SourceLostError(
        "Antigravity brainDir was not an existing real directory at startup",
      );
    }
    if (
      selected.authorizedRoot !== initialPin.path ||
      !sameFsIdentity(selected.authorizedRootDev, initialPin.dev) ||
      !sameFsIdentity(selected.authorizedRootIno, initialPin.ino)
    ) {
      throw new SourceLostError(
        "Antigravity brainDir changed during session selection",
      );
    }
    const currentPin = captureCanonicalDirPin(configuredBrainDir);
    if (
      !currentPin ||
      currentPin.path !== initialPin.path ||
      !sameFsIdentity(currentPin.dev, initialPin.dev) ||
      !sameFsIdentity(currentPin.ino, initialPin.ino)
    ) {
      throw new SourceLostError(
        "Antigravity brainDir changed during session selection",
      );
    }
    return {
      authorizedRoot: initialPin.path,
      pinnedBrainDir: initialPin.path,
      dev: initialPin.dev,
      ino: initialPin.ino,
    };
  }

  if (selected.authorizedRoot !== undefined) {
    return {
      authorizedRoot: selected.authorizedRoot,
      pinnedBrainDir: selected.authorizedRoot,
      dev: selected.authorizedRootDev,
      ino: selected.authorizedRootIno,
    };
  }

  return {
    authorizedRoot: undefined,
    pinnedBrainDir: undefined,
    dev: undefined,
    ino: undefined,
  };
}

export interface TranscriptShareTarget {
  agent: string;
  sessionPath: string;
  title?: string;
  pinnedDev?: FileStatId;
  pinnedIno?: FileStatId;
  requireCanonicalPath?: boolean;
  boundWorkspaceDir?: string;
  pinnedWsDev?: FileStatId;
  pinnedWsIno?: FileStatId;
  workspaceRoot?: string;
  antigravityBrainDir?: string;
  antigravityPinnedBrainDir?: string;
  antigravityPinnedBrainDirDev?: FileStatId;
  antigravityPinnedBrainDirIno?: FileStatId;
  pollIntervalMs?: number;
}

export function verifyPinnedWorkspaceIdentity(
  workspaceDir: string,
  expectedDev?: FileStatId,
  expectedIno?: FileStatId,
): void {
  if (expectedDev === undefined && expectedIno === undefined) {
    return;
  }
  const parsedExpectedDev = expectedDev !== undefined ? parseExactStatId(expectedDev) : undefined;
  if (expectedDev !== undefined && parsedExpectedDev === undefined) {
    throw new SourceLostError("Selected workspace directory device pin is invalid or lost precision");
  }
  const parsedExpectedIno = expectedIno !== undefined ? parseExactStatId(expectedIno) : undefined;
  if (expectedIno !== undefined && parsedExpectedIno === undefined) {
    throw new SourceLostError("Selected workspace directory inode pin is invalid or lost precision");
  }
  let realPath: string;
  let lstat: BigIntStats;
  let st: BigIntStats;
  try {
    realPath = realpathSync.native(workspaceDir);
    lstat = lstatSync(workspaceDir, { bigint: true });
    st = statSync(realPath, { bigint: true });
  } catch {
    throw new SourceLostError("Selected workspace directory is no longer accessible");
  }
  if (
    realPath !== workspaceDir ||
    lstat.isSymbolicLink() ||
    !lstat.isDirectory() ||
    !st.isDirectory() ||
    lstat.dev !== st.dev ||
    lstat.ino !== st.ino
  ) {
    throw new SourceLostError("Selected workspace directory changed");
  }
  if (parsedExpectedDev !== undefined && st.dev !== parsedExpectedDev) {
    throw new SourceLostError("Selected workspace directory device does not match pin");
  }
  if (parsedExpectedIno !== undefined && st.ino !== parsedExpectedIno) {
    throw new SourceLostError("Selected workspace directory inode does not match pin");
  }
}

export async function attachTranscriptShareSource(
  target: TranscriptShareTarget,
  options: {
    shareAll: boolean;
    onEvent: (event: RawAgentEvent) => void;
    onError?: (error: Error) => void;
    beforeWatch?: (descriptor: SessionDescriptor) => Promise<void> | void;
  },
): Promise<() => Promise<void> | void> {
  if (target.boundWorkspaceDir) {
    verifyPinnedWorkspaceIdentity(
      target.boundWorkspaceDir,
      target.pinnedWsDev,
      target.pinnedWsIno,
    );
  }
  const rawWorkspaceRoot = target.boundWorkspaceDir ?? target.workspaceRoot;
  let canonicalWorkspaceRoot: string | undefined;
  let pinnedWorkspace: { path: string; dev: bigint; ino: bigint } | undefined;
  if (rawWorkspaceRoot !== undefined) {
    let wsStat: BigIntStats;
    try {
      canonicalWorkspaceRoot = canonicalizeWorkspaceRoot(rawWorkspaceRoot);
      wsStat = lstatSync(canonicalWorkspaceRoot, { bigint: true });
    } catch {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    if (wsStat.isSymbolicLink() || !wsStat.isDirectory()) {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    if (target.pinnedWsDev !== undefined || target.pinnedWsIno !== undefined) {
      verifyPinnedWorkspaceIdentity(
        canonicalWorkspaceRoot,
        target.pinnedWsDev,
        target.pinnedWsIno,
      );
    }
    pinnedWorkspace = {
      path: canonicalWorkspaceRoot,
      dev: wsStat.dev,
      ino: wsStat.ino,
    };
  }
  const ensureWorkspaceIdentity = () => {
    if (pinnedWorkspace !== undefined) {
      verifyPinnedWorkspaceIdentity(
        pinnedWorkspace.path,
        pinnedWorkspace.dev,
        pinnedWorkspace.ino,
      );
    }
  };
  if (target.requireCanonicalPath && target.agent !== "antigravity") {
    let realPath: string;
    try {
      realPath = realpathSync.native(target.sessionPath);
    } catch {
      throw new SourceLostError("Selected transcript source is no longer accessible");
    }
    if (realPath !== target.sessionPath) {
      throw new SourceLostError("Selected transcript path changed before sharing started");
    }
  }

  let adapter: PublisherAdapter;
  let baseDescriptor: SessionDescriptor;
  if (target.agent === "claude") {
    adapter = new ClaudeCodeAdapter({ pollIntervalMs: target.pollIntervalMs });
    baseDescriptor = ClaudeCodeAdapter.descriptorForFile(target.sessionPath, target.title);
  } else if (target.agent === "codex") {
    adapter = new CodexCliAdapter({ pollIntervalMs: target.pollIntervalMs });
    baseDescriptor = CodexCliAdapter.descriptorForFile(target.sessionPath, target.title);
  } else if (target.agent === "antigravity") {
    adapter = new AntigravityTranscriptAdapter({
      brainDir: target.antigravityBrainDir,
      pinnedBrainDir: target.antigravityPinnedBrainDir,
      pinnedBrainDirDev: target.antigravityPinnedBrainDirDev,
      pinnedBrainDirIno: target.antigravityPinnedBrainDirIno,
      pollIntervalMs: target.pollIntervalMs,
    });
    baseDescriptor = AntigravityTranscriptAdapter.descriptorForFile(target.sessionPath, target.title);
  } else {
    adapter = new GenericJsonlAdapter({
      filePath: target.sessionPath,
      pollIntervalMs: target.pollIntervalMs,
    });
    baseDescriptor = GenericJsonlAdapter.descriptorForFile(target.sessionPath, target.title);
  }

  const descriptor: SessionDescriptor = {
    ...baseDescriptor,
    ...(target.pinnedDev !== undefined ? { pinnedDev: target.pinnedDev } : {}),
    ...(target.pinnedIno !== undefined ? { pinnedIno: target.pinnedIno } : {}),
    ...(canonicalWorkspaceRoot !== undefined ? { workspaceRoot: canonicalWorkspaceRoot } : {}),
  };

  let history: RawAgentEvent[] = [];
  if (options.shareAll) {
    history = await adapter.readHistory(descriptor);
    ensureWorkspaceIdentity();
    if (canonicalWorkspaceRoot !== undefined && history.length > 0) {
      const historyCheck = checkRecordBatchContainment(history, canonicalWorkspaceRoot);
      if (!historyCheck.allowed) {
        throw new WorkspaceDriftError(historyCheck.offendingPath);
      }
    }
  }

  const bufferedLive: RawAgentEvent[] = [];
  let ready = false;
  let stopped = false;
  let startupError: Error | undefined;
  let stop: (() => Promise<void> | void) | undefined;

  const stopWatcher = () => {
    if (stopped) return;
    stopped = true;
    const stopFn = stop;
    if (stopFn) {
      try {
        const result = stopFn();
        if (result && typeof (result as Promise<void>).catch === "function") {
          void (result as Promise<void>).catch(() => undefined);
        }
      } catch {
        // Ignore cleanup errors while stopping after failure/drift.
      }
    }
  };

  const handleAdapterError = (err: Error) => {
    if (!ready) {
      startupError ??= err;
      return;
    }
    if (stopped) return;
    if (err instanceof WorkspaceDriftError || err instanceof SourceLostError) {
      stopWatcher();
    }
    options.onError?.(err);
  };

  try {
    await options.beforeWatch?.(descriptor);
    stop = await adapter.watch(
      descriptor,
      (ev) => {
        if (stopped) return;
        try {
          ensureWorkspaceIdentity();
        } catch (err) {
          handleAdapterError(err instanceof Error ? err : new SourceLostError(String(err)));
          return;
        }
        if (canonicalWorkspaceRoot !== undefined) {
          const check = verifyEventWorkspaceContainment(ev, canonicalWorkspaceRoot);
          if (!check.allowed) {
            handleAdapterError(new WorkspaceDriftError(check.offendingPath));
            return;
          }
        }
        if (ready) {
          options.onEvent(ev);
        } else {
          bufferedLive.push(ev);
        }
      },
      handleAdapterError,
    );
  } catch (err) {
    throw startupError ?? err;
  }
  const abortStartup = async (): Promise<void> => {
    stopped = true;
    try {
      await stop?.();
    } catch {
      // Ignore cleanup errors while aborting failed startup.
    }
  };

  try {
    if (startupError) {
      throw startupError;
    }
    ensureWorkspaceIdentity();
    if (canonicalWorkspaceRoot !== undefined && bufferedLive.length > 0) {
      const bufferedCheck = checkRecordBatchContainment(bufferedLive, canonicalWorkspaceRoot);
      if (!bufferedCheck.allowed) {
        throw new WorkspaceDriftError(bufferedCheck.offendingPath);
      }
    }
    for (const ev of history) {
      if (stopped) break;
      options.onEvent(ev);
    }
    for (const ev of bufferedLive) {
      if (stopped) break;
      options.onEvent(ev);
    }
    if (startupError) {
      throw startupError;
    }
  } catch (err) {
    await abortStartup();
    throw err;
  }
  ready = true;
  return () => {
    stopped = true;
    return stop?.();
  };
}

export interface RunShareHooks {
  discoverOptions?: {
    homeDir?: string;
    claudeProjectsDir?: string;
    codexSessionsDir?: string;
    genericDirs?: string[];
    includeDefaultAgentDirs?: boolean;
  };
  bindOptions?: Pick<BindWaitOptions, "pollIntervalMs" | "onCandidatesDiscovered">;
  hostMetaBaseDir?: string;
  bindPollIntervalMs?: number;
  onBindNonceGenerated?: (nonce: string) => Promise<void> | void;
  onExplicitSessionPinned?: (pinned: { path: string; dev: FsIdentityValue; ino: FsIdentityValue }) => void | Promise<void>;
  onSessionSelected?: (session: DiscoveredSession) => Promise<void> | void;
  beforeWatch?: (descriptor: SessionDescriptor) => void | Promise<void>;
  onEventIngested?: (event: RawAgentEvent) => void;
  onAdapterError?: (error: Error) => void;
  onShareReady?: (info: {
    session: SharedStreamSession;
    shareUrl: string;
    cleanup: () => Promise<void>;
  }) => Promise<void> | void;
}

export async function runShare(
  flags: Record<string, string | boolean>,
  hooks?: RunShareHooks,
): Promise<void> {
  const explicitAgent = getStringFlag(flags, "agent");
  let agent = explicitAgent ?? "claude";
  const levelFlag = getStringFlag(flags, "level") ?? "all";
  let level: DisclosureLevel;
  switch (levelFlag) {
    case "all":
    case "chat":
      level = "activity_plus_chat";
      break;
    case "chat_only":
    case "chat-only":
      level = "chat_only";
      break;
    case "activity":
    case "logs":
      level = "activity_only";
      break;
    default:
      throw new Error("Invalid --level. Choose all, chat_only, or activity.");
  }
  const admissionMode: AdmissionMode = flags.auto === true ? "auto" : "manual";
  const ttlMs = parseDurationMs(getStringFlag(flags, "ttl"));
  const portFlag = getStringFlag(flags, "port");
  const port = portFlag !== undefined ? Number(portFlag) : 0;
  const workspaceFlag = getStringFlag(flags, "workspace");
  const workspaceDir = resolve(workspaceFlag ?? process.cwd());
  const shareAll = flags.all === true;
  const isDemo = flags.demo === true;
  const workspaceLiveOnly = flags["workspace-live"] === true;
  const countsOnly = flags["counts-only"] === true;
  const withWorkspace = flags["with-workspace"] === true || workspaceLiveOnly;
  const bindMode = flags.bind === true;
  const bindTimeoutMs = parseDurationMs(getStringFlag(flags, "bind-timeout"), 60_000);
  const experimentalT3Runtime = flags["experimental-t3-runtime"] === true;
  const includeHostToken = flags["include-host-token"] === true;
  const jsonOutput = flags.json === true;
  const disableTui = flags["no-tui"] === true || jsonOutput;
  const antigravityDirFlag = getStringFlag(flags, "antigravity-dir") ?? process.env.PEEKFEED_ANTIGRAVITY_DIR;
  const antigravityBrainDir = antigravityDirFlag?.trim() ? resolve(antigravityDirFlag.trim()) : undefined;
  const initialAntigravityRootPin = captureCanonicalDirPin(antigravityBrainDir);
  const sessionFlag = getStringFlag(flags, "session");
  let sessionPath = sessionFlag ? resolve(sessionFlag) : undefined;
  let autoTitle: string | undefined;
  let boundWorkspaceDir: string | undefined;
  let selectedSession: DiscoveredSession | undefined;
  let pinnedSourceDev: FsIdentityValue | undefined;
  let pinnedSourceIno: FsIdentityValue | undefined;
  let antigravityAuthorizedRoot: string | undefined = initialAntigravityRootPin?.path ?? antigravityBrainDir;
  let antigravityPinnedBrainDir: string | undefined = initialAntigravityRootPin?.path;
  let antigravityAuthorizedRootDev: FsIdentityValue | undefined = initialAntigravityRootPin?.dev;
  let antigravityAuthorizedRootIno: FsIdentityValue | undefined = initialAntigravityRootPin?.ino;
  const threadId = getStringFlag(flags, "thread");
  const titleFlag = getStringFlag(flags, "title");
  const environmentId = getStringFlag(flags, "env");
  const pollMsFlag = getStringFlag(flags, "poll-ms");
  const pollMs = pollMsFlag !== undefined ? Number(pollMsFlag) : undefined;
  const tunnelMode = getStringFlag(flags, "tunnel") ?? "none";
  const tunnelCmd = getStringFlag(flags, "tunnel-cmd");
  const installTunnel = flags["install-tunnel"] === true;
  const explicitSource = getStringFlag(flags, "source");
  if (
    workspaceLiveOnly &&
    (sessionPath || threadId || bindMode || isDemo || explicitAgent || explicitSource)
  ) {
    throw new Error(
      "--workspace-live cannot be combined with --session, --thread, --bind, --demo, --agent, or --source. Use --with-workspace to layer Workspace Live alongside another source.",
    );
  }
  const source = explicitSource ?? (agent === "t3" ? (threadId ? "poll" : "ingest") : "poll");
  if (source !== "poll" && (source !== "ingest" || agent !== "t3")) {
    throw new Error("Use --source poll or --source ingest with --agent t3.");
  }
  const t3Poll = agent === "t3" && source === "poll";
  const t3Push = agent === "t3" && source === "ingest";
  if (t3Poll && !experimentalT3Runtime) {
    throw new Error(
      "T3 ACP runtime polling (--agent t3 --source poll) requires --experimental-t3-runtime. Prefer --workspace-live, --bind, or --agent t3 --source ingest.",
    );
  }

  // Capture ONE canonical workspace path + 64-bit (dev, ino) pin BEFORE any discovery,
  // .env redaction literal loading, server startup, or tunnel startup so a workspace symlink
  // swap during startup can never cause WorkspaceSensorAdapter (or any live source) to share
  // a different directory than the one whose redaction literals were loaded.
  let pinnedCliWorkspace:
    | {
        configuredDir: string;
        canonicalRoot: string;
        dev: bigint;
        ino: bigint;
      }
    | undefined;
  if (!isDemo) {
    let canonicalRoot: string;
    let wsStat: BigIntStats;
    try {
      canonicalRoot = canonicalizeWorkspaceRoot(workspaceDir);
      wsStat = lstatSync(canonicalRoot, { bigint: true });
    } catch {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    if (wsStat.isSymbolicLink() || !wsStat.isDirectory()) {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    let recheckedReal: string;
    try {
      recheckedReal = realpathSync.native(workspaceDir);
    } catch {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    if (recheckedReal !== canonicalRoot) {
      throw new SourceLostError("Selected workspace directory changed");
    }
    pinnedCliWorkspace = {
      configuredDir: workspaceDir,
      canonicalRoot,
      dev: wsStat.dev,
      ino: wsStat.ino,
    };
  }

  const verifyCliWorkspacePin = () => {
    if (!pinnedCliWorkspace) return;
    let configuredReal: string;
    try {
      configuredReal = realpathSync.native(pinnedCliWorkspace.configuredDir);
    } catch {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    if (configuredReal !== pinnedCliWorkspace.canonicalRoot) {
      throw new SourceLostError("Selected workspace directory changed");
    }
    verifyPinnedWorkspaceIdentity(
      pinnedCliWorkspace.canonicalRoot,
      pinnedCliWorkspace.dev,
      pinnedCliWorkspace.ino,
    );
    let recheckedReal: string;
    try {
      recheckedReal = realpathSync.native(pinnedCliWorkspace.configuredDir);
    } catch {
      throw new SourceLostError("Selected workspace directory is no longer accessible");
    }
    if (recheckedReal !== pinnedCliWorkspace.canonicalRoot) {
      throw new SourceLostError("Selected workspace directory changed");
    }
  };

  // Pin explicit --session regular-file identity at selection time, before server/tunnel startup.
  if (!workspaceLiveOnly && agent !== "t3" && sessionPath) {
    const pinned = capturePinnedRegularFile(sessionPath);
    sessionPath = pinned.path;
    pinnedSourceDev = pinned.dev;
    pinnedSourceIno = pinned.ino;
    if (agent === "antigravity" && antigravityBrainDir !== undefined && !initialAntigravityRootPin) {
      throw new SourceLostError(
        "Antigravity brainDir was not an existing real directory at startup",
      );
    }
    await hooks?.onExplicitSessionPinned?.(pinned);
  }

  // Zero-Patch Nonce Bind: let the host agent echo a random nonce once to auto-pin its exact session log.
  if (bindMode && !sessionPath && !isDemo && !workspaceLiveOnly) {
    const bindDiscoverOptions = {
      workspaceDir,
      homeDir: hooks?.discoverOptions?.homeDir,
      antigravityBrainDir,
      antigravityBrainDirPin: initialAntigravityRootPin,
      claudeProjectsDir: hooks?.discoverOptions?.claudeProjectsDir,
      codexSessionsDir: hooks?.discoverOptions?.codexSessionsDir,
      genericDirs: hooks?.discoverOptions?.genericDirs,
      includeDefaultAgentDirs:
        hooks?.discoverOptions?.includeDefaultAgentDirs ?? flags["no-default-dirs"] !== true,
    };
    const baseline = await captureBindBaseline(bindDiscoverOptions);
    const nonce = generateBindNonce();
    const bindCommand = formatBindCommand(nonce);
    console.error(`[peekfeed] Zero-patch Nonce Bind active (timeout ${Math.ceil(bindTimeoutMs / 1000)}s).`);
    console.error(`[peekfeed] Ask your agent to run once: ${bindCommand}`);
    await hooks?.onBindNonceGenerated?.(nonce);
    const bound = await waitForBindNonce(nonce, {
      ...bindDiscoverOptions,
      ...hooks?.bindOptions,
      baseline,
      pollIntervalMs: hooks?.bindOptions?.pollIntervalMs ?? hooks?.bindPollIntervalMs,
      timeoutMs: bindTimeoutMs,
    });
    if (!bound) {
      throw new Error(
        `Timed out waiting for bind nonce "${nonce}". Run \`${bindCommand}\` inside the target session or use \`--workspace-live\`.`,
      );
    }
    selectedSession = bound;
    agent = bound.agent;
    sessionPath = bound.sourceLocation;
    autoTitle = bound.title;
    boundWorkspaceDir = bound.resolvedWorkspaceDir;
    pinnedSourceDev = bound.dev;
    pinnedSourceIno = bound.ino;
    if (bound.agent === "antigravity") {
      const verifiedRoot = resolveVerifiedAntigravityRootPin(
        bound,
        antigravityBrainDir,
        initialAntigravityRootPin,
      );
      antigravityAuthorizedRoot = verifiedRoot.authorizedRoot;
      antigravityPinnedBrainDir = verifiedRoot.pinnedBrainDir;
      antigravityAuthorizedRootDev = verifiedRoot.dev;
      antigravityAuthorizedRootIno = verifiedRoot.ino;
    }
    console.error(formatBindAnnouncement(bound));
  }

  // Zero-arg workspace auto-detection when no explicit session/thread/demo/workspace-live is given.
  if (!isDemo && !workspaceLiveOnly && !sessionPath && !threadId && !t3Push && agent !== "t3") {
    const best = await resolveAutoDetectedShareSession({
      workspaceDir,
      explicitAgent,
      homeDir: hooks?.discoverOptions?.homeDir,
      antigravityBrainDir,
      antigravityBrainDirPin: initialAntigravityRootPin,
      claudeProjectsDir: hooks?.discoverOptions?.claudeProjectsDir,
      codexSessionsDir: hooks?.discoverOptions?.codexSessionsDir,
      genericDirs: hooks?.discoverOptions?.genericDirs,
      includeDefaultAgentDirs:
        hooks?.discoverOptions?.includeDefaultAgentDirs ?? flags["no-default-dirs"] !== true,
    });
    if (best) {
      selectedSession = best;
      agent = best.agent;
      sessionPath = best.sourceLocation;
      autoTitle = best.title;
      boundWorkspaceDir = best.resolvedWorkspaceDir;
      pinnedSourceDev = best.dev;
      pinnedSourceIno = best.ino;
      if (best.agent === "antigravity") {
        const verifiedRoot = resolveVerifiedAntigravityRootPin(
          best,
          antigravityBrainDir,
          initialAntigravityRootPin,
        );
        antigravityAuthorizedRoot = verifiedRoot.authorizedRoot;
        antigravityPinnedBrainDir = verifiedRoot.pinnedBrainDir;
        antigravityAuthorizedRootDev = verifiedRoot.dev;
        antigravityAuthorizedRootIno = verifiedRoot.ino;
      }
    }
  }

  if (selectedSession) {
    await hooks?.onSessionSelected?.(selectedSession);
    if (selectedSession.dev === undefined || selectedSession.ino === undefined) {
      throw new SourceLostError("Selected session is missing verified file identity");
    }
    if (boundWorkspaceDir) {
      verifyPinnedWorkspaceIdentity(
        boundWorkspaceDir,
        selectedSession.wsDev,
        selectedSession.wsIno,
      );
    }
  }

  const now = Date.now();
  verifyCliWorkspacePin();
  const pinnedEnvWorkspace = pinnedCliWorkspace?.canonicalRoot ?? workspaceDir;
  const redactionWorkspace = boundWorkspaceDir ?? pinnedEnvWorkspace;
  const primaryEnvLiterals = loadEnvLiteralsFromDirectory(pinnedEnvWorkspace);
  verifyCliWorkspacePin();
  let boundEnvLiterals: string[] = [];
  if (boundWorkspaceDir && boundWorkspaceDir !== pinnedEnvWorkspace) {
    if (selectedSession) {
      verifyPinnedWorkspaceIdentity(
        boundWorkspaceDir,
        selectedSession.wsDev,
        selectedSession.wsIno,
      );
    }
    boundEnvLiterals = loadEnvLiteralsFromDirectory(boundWorkspaceDir);
    if (selectedSession) {
      verifyPinnedWorkspaceIdentity(
        boundWorkspaceDir,
        selectedSession.wsDev,
        selectedSession.wsIno,
      );
    }
    verifyCliWorkspacePin();
  }
  const envLiterals = Array.from(new Set([...primaryEnvLiterals, ...boundEnvLiterals]));
  const hostToken = randomBytes(24).toString("hex");
  const effectiveAgent = workspaceLiveOnly ? "workspace" : agent;
  const publisherKind = effectiveAgent === "claude" || effectiveAgent === "codex" ? effectiveAgent : "custom";
  const safeSessionId = threadId ?? (sessionPath ? basename(sessionPath, ".jsonl") : undefined);

  if (!workspaceLiveOnly && agent === "t3" && !t3Push && !threadId) {
    throw new Error("--thread <threadId> is required when using --agent t3 --source poll");
  }

  const freshness: StreamFreshness = isDemo
    ? { mode: "demo", label: "安全デモ", workspaceLive: false, chatLive: false }
    : workspaceLiveOnly
      ? {
          mode: "workspace_live",
          label: countsOnly
            ? "Workspace ライブ (件数のみ) · 会話は手動同期"
            : "Workspace ライブ · 会話は手動同期",
          workspaceLive: true,
          chatLive: false,
        }
      : t3Push && !withWorkspace
        ? {
            mode: "snapshot_push",
            label: "Push / スナップショット同期",
            workspaceLive: false,
            chatLive: false,
          }
        : t3Push && withWorkspace
          ? {
              mode: "workspace_live",
              label: "Workspace ライブ · 会話は Push 同期",
              workspaceLive: true,
              chatLive: false,
            }
          : withWorkspace
            ? {
                mode: "hybrid_live",
                label: "ライブ · 会話＋Workspace",
                workspaceLive: true,
                chatLive: true,
              }
            : {
                mode: "transcript_live",
                label: "ライブ · トランスクリプト",
                workspaceLive: false,
                chatLive: true,
              };

  const session = new SharedStreamSession({
    title:
      titleFlag ??
      (workspaceLiveOnly
        ? `${basename(workspaceDir)} (Workspace Live)`
        : (autoTitle ?? `${effectiveAgent} live session`)),
    publisher: { kind: publisherKind, sessionId: safeSessionId },
    scope: {
      kind: workspaceLiveOnly ? "project" : "session",
      cutoff: shareAll ? { mode: "all" } : { mode: "from_now", sinceTs: now },
    },
    disclosure: { level },
    admissionMode,
    freshness,
    ttlMs,
    // Register the generated hostToken as a redaction literal so it can never leak in guest content.
    envLiterals: [...envLiterals, hostToken],
    workspaceRoot: redactionWorkspace,
  });

  // Physical L1/L2 split (Host UX v3 §3):
  // - L2 (guestSidecar, listenerMode: "guest_only") is the ONLY port ever exposed to a tunnel.
  // - L1 (hostServer, 127.0.0.1:0, NEVER tunneled) serves /host, /api/host/*, ingest, and host.json.
  const guestSidecar = new PeekfeedSidecarServer({
    session,
    port,
    hostToken,
    listenerMode: "guest_only",
  });
  const hostServer = new PeekfeedSidecarServer({
    session,
    port: 0,
    hostToken,
    t3ThreadId: t3Push ? threadId : undefined,
    listenerMode: "combined",
    guestSidecar,
  });
  const guestStarted = await guestSidecar.start();
  const hostStarted = await hostServer.start();
  hostServer.setPublicBaseUrl(guestStarted.localUrl);
  const ingestUrl = `${hostStarted.localUrl}/api/host/ingest`;
  const t3IngestUrl = `${ingestUrl}/t3`;

  let transportHandle: TransportHandle | undefined;
  const adapterStops: Array<() => Promise<void> | void> = [];
  let removeHostMetadata: (() => void) | undefined;

  const cleanupResources = async () => {
    removeHostMetadata?.();
    removeHostMetadata = undefined;
    guestSidecar.stopAndTerminate("stream_stopped");
    hostServer.stopAndTerminate("stream_stopped");
    await Promise.allSettled(adapterStops.map((stop) => Promise.resolve().then(() => stop())));
    await transportHandle?.close();
    await Promise.allSettled([guestSidecar.close(), hostServer.close()]);
  };

  let fatalAdapterError: Error | undefined;
  let onFatalLiveStop: ((err: Error) => void) | undefined;

  const stopShareForFatalError = (err: Error) => {
    if (fatalAdapterError) return;
    fatalAdapterError = err;
    const reason = err instanceof WorkspaceDriftError ? "workspace_drift" : "source_lost";
    console.error(`[peekfeed] Stopping share (${reason}): ${sanitizeTerminalText(err.message)}`);
    removeHostMetadata?.();
    removeHostMetadata = undefined;
    guestSidecar.stopAndTerminate(reason);
    hostServer.stopAndTerminate(reason);
    for (const stopFn of adapterStops) {
      try {
        const result = stopFn();
        if (result && typeof (result as Promise<void>).catch === "function") {
          void (result as Promise<void>).catch(() => undefined);
        }
      } catch {
        // Ignore cleanup errors while stopping after fatal adapter error.
      }
    }
    hooks?.onAdapterError?.(err);
    onFatalLiveStop?.(err);
  };

  try {
    verifyCliWorkspacePin();
    if (tunnelCmd) {
      const adapter = new CommandTunnelAdapter({ commandTemplate: tunnelCmd });
      transportHandle = await adapter.start({ localPort: guestStarted.port, streamId: session.id });
    } else if (tunnelMode === "cloudflare" || tunnelMode === "cf") {
      // Never auto-execute cloudflared from an untrusted target --workspace directory.
      let binaryPath = resolveCloudflaredBinary({ workspaceDir: TRUSTED_PEEKFEED_ROOT });
      if (!binaryPath && installTunnel) {
        binaryPath = await ensureCloudflaredBinary({
          workspaceDir: TRUSTED_PEEKFEED_ROOT,
          onLog: (m) => console.error(sanitizeTerminalText(m)),
        });
      }
      const adapter = new CloudflareTunnelAdapter({
        binaryPath,
        workspaceDir: TRUSTED_PEEKFEED_ROOT,
        expectedLocalPort: guestStarted.port,
      });
      transportHandle = await adapter.start({
        localPort: guestStarted.port,
        streamId: session.id,
        expectedLocalPort: guestStarted.port,
      });
    } else if (tunnelMode !== "none") {
      throw new Error(`Unknown --tunnel mode: "${tunnelMode}". Use "cloudflare" or "none".`);
    }

    verifyCliWorkspacePin();

    if (transportHandle) {
      guestSidecar.setPublicBaseUrl(transportHandle.publicUrl);
      hostServer.setPublicBaseUrl(transportHandle.publicUrl);
    }

    const reportAdapterError = (err: Error) => {
      if (err instanceof WorkspaceDriftError || err instanceof SourceLostError) {
        stopShareForFatalError(err);
        return;
      }
      console.error(`[peekfeed] adapter error: ${sanitizeTerminalText(err.message)}`);
      hooks?.onAdapterError?.(err);
    };

    if (!workspaceLiveOnly && agent === "t3" && !t3Push) {
      const adapter = new T3ThreadAdapter({
        threadId: threadId!,
        environmentId,
        pollIntervalMs: Number.isFinite(pollMs) && pollMs! > 0 ? pollMs : 2000,
        sinceTs: shareAll ? undefined : now,
      });
      const [descriptor] = await adapter.discoverSessions();
      if (shareAll && descriptor) {
        const history = await adapter.readHistory(descriptor);
        for (const ev of history) {
          session.ingest(ev);
        }
      }
      if (descriptor) {
        const stopT3 = await adapter.watch(
          descriptor,
          (ev) => {
            if (fatalAdapterError) return;
            session.ingest(ev);
          },
          reportAdapterError,
        );
        adapterStops.push(stopT3);
      }
    } else if (!workspaceLiveOnly && agent !== "t3" && sessionPath) {
      verifyCliWorkspacePin();
      const stopTranscript = await attachTranscriptShareSource(
        {
          agent,
          sessionPath,
          title: autoTitle,
          pinnedDev: selectedSession?.dev ?? pinnedSourceDev,
          pinnedIno: selectedSession?.ino ?? pinnedSourceIno,
          requireCanonicalPath: selectedSession !== undefined || pinnedSourceDev !== undefined,
          boundWorkspaceDir,
          pinnedWsDev: selectedSession?.wsDev ?? (boundWorkspaceDir ? undefined : pinnedCliWorkspace?.dev),
          pinnedWsIno: selectedSession?.wsIno ?? (boundWorkspaceDir ? undefined : pinnedCliWorkspace?.ino),
          workspaceRoot: redactionWorkspace,
          antigravityBrainDir: antigravityAuthorizedRoot,
          antigravityPinnedBrainDir,
          antigravityPinnedBrainDirDev: antigravityAuthorizedRootDev,
          antigravityPinnedBrainDirIno: antigravityAuthorizedRootIno,
          pollIntervalMs: Number.isFinite(pollMs) && pollMs! > 0 ? pollMs : undefined,
        },
        {
          shareAll,
          beforeWatch: hooks?.beforeWatch,
          onEvent: (ev) => {
            if (fatalAdapterError) return;
            try {
              verifyCliWorkspacePin();
            } catch (err) {
              stopShareForFatalError(err instanceof Error ? err : new SourceLostError(String(err)));
              return;
            }
            hooks?.onEventIngested?.(ev);
            session.ingest(ev);
          },
          onError: reportAdapterError,
        },
      );
      adapterStops.push(stopTranscript);
    }

    if (withWorkspace && !isDemo) {
      if (!pinnedCliWorkspace) {
        throw new SourceLostError("Selected workspace directory is no longer accessible");
      }
      verifyCliWorkspacePin();
      const canonicalSensorRoot = pinnedCliWorkspace.canonicalRoot;
      const sensor = new WorkspaceSensorAdapter({
        workspaceDir: canonicalSensorRoot,
        configuredWorkspaceDir: pinnedCliWorkspace.configuredDir,
        expectedRootDev: pinnedCliWorkspace.dev,
        expectedRootIno: pinnedCliWorkspace.ino,
        includePaths: !countsOnly,
      });
      const sensorDescriptor = WorkspaceSensorAdapter.descriptorForWorkspace(canonicalSensorRoot);
      if (shareAll) {
        const dirty = await sensor.readHistory(sensorDescriptor);
        verifyCliWorkspacePin();
        const dirtyCheck = checkRecordBatchContainment(dirty, canonicalSensorRoot);
        if (!dirtyCheck.allowed) {
          throw new WorkspaceDriftError(dirtyCheck.offendingPath);
        }
        session.ingestBatch(dirty);
      }
      verifyCliWorkspacePin();
      const stopSensor = await sensor.watch(
        sensorDescriptor,
        (ev) => {
          if (fatalAdapterError) return;
          try {
            verifyCliWorkspacePin();
          } catch (err) {
            stopShareForFatalError(err instanceof Error ? err : new SourceLostError(String(err)));
            return;
          }
          const check = verifyEventWorkspaceContainment(ev, canonicalSensorRoot);
          if (!check.allowed) {
            stopShareForFatalError(new WorkspaceDriftError(check.offendingPath));
            return;
          }
          session.ingest(ev);
        },
        reportAdapterError,
      );
      adapterStops.push(stopSensor);
    }
    verifyCliWorkspacePin();
    if (fatalAdapterError) {
      throw fatalAdapterError;
    }
    removeHostMetadata = publishHostMetadata({
      localUrl: hostStarted.localUrl,
      hostToken: hostServer.hostToken,
      ingestUrl,
      t3IngestUrl,
      shareUrl: guestSidecar.shareUrl,
      startedAt: now,
    }, hooks?.hostMetaBaseDir);
  } catch (err) {
    await cleanupResources();
    throw err;
  }

  const shareUrl = guestSidecar.shareUrl;

  if (agent !== "t3" && !sessionPath && isDemo) {
    const demoEvents: RawAgentEvent[] = [
      {
        id: "demo-1",
        ts: now + 1,
        kind: "goal_update",
        goal: "共有ストリームの Read-only MCP サーバーと Claude Code アダプタを繋ぐ",
      },
      {
        id: "demo-2",
        ts: now + 2,
        kind: "message",
        role: "user",
        text: "Claude Code のアダプタから始めて、どのエージェントからでも Read-only MCP で接続できるようにしてほしい。",
      },
      {
        id: "demo-3",
        ts: now + 3,
        kind: "file_change",
        filePath: "src/mcp/server.ts",
        changeType: "modify",
        diffSummary: "peek_status / peek_recent_events / peek_diff_summary / peek_search を追加",
      },
      {
        id: "demo-4",
        ts: now + 4,
        kind: "subagent_event",
        parentEventId: "demo-3",
        childId: "sub-security-audit",
        title: "Verify secret redaction",
        status: "done",
        touchedFiles: ["src/security/scrubber.ts", "tests/redaction.test.ts"],
        summary: "Bearer・ダミー .env の漏れゼロを確認（生ログ折りたたみ）",
        rawTranscript: "Internal subagent transcript hidden by default",
      },
      {
        id: "demo-5",
        ts: now + 5,
        kind: "message",
        role: "assistant",
        text: "接続完了しました。Authorization: Bearer DemoSecretToken123456 は自動で伏せているので、Discord のリンクを開いた相手はそのまま自分のエージェントへ渡せます。",
      },
    ];
    for (const ev of demoEvents) {
      session.ingest(ev);
    }
  }

  if (hooks?.onShareReady) {
    try {
      await hooks.onShareReady({ session, shareUrl, cleanup: cleanupResources });
    } finally {
      await cleanupResources();
    }
    return;
  }

  let stopTui: (() => void) | undefined;
  let expiryWatcher: ReturnType<typeof setInterval> | undefined;
  let shuttingDown = false;

  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (expiryWatcher) {
      clearInterval(expiryWatcher);
      expiryWatcher = undefined;
    }
    stopTui?.();
    await cleanupResources();
    process.exit(0);
  };

  onFatalLiveStop = () => {
    void shutdown();
  };
  if (fatalAdapterError) {
    void shutdown();
    return;
  }

  expiryWatcher = setInterval(() => {
    if (session.getState() !== "active") {
      void shutdown();
    }
  }, 5000);

  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());

  const contextUrl = `${shareUrl}/context.md`;
  const guestAgentPrompt = `この共有セッションを読んで今の作業状況を教えて: ${contextUrl}`;
  const discordShareText = formatDiscordShareMessage({
    shareUrl,
    contextUrl,
    goal: session.getHostPreviewStatus().currentGoal,
    admissionMode,
    state: session.getState(),
  });

  if (jsonOutput) {
    console.log(
      JSON.stringify({
        shareUrl,
        localUrl: hostStarted.localUrl,
        guestLocalUrl: guestStarted.localUrl,
        tunnelActive: Boolean(transportHandle),
        contextUrl,
        ...(includeHostToken
          ? { hostUiUrl: hostStarted.hostUiUrl, hostToken: hostServer.hostToken }
          : {}),
        hostControlUrl: `${hostStarted.localUrl}/api/host`,
        ingestUrl,
        t3IngestUrl,
        hostMetaPath: DEFAULT_HOST_FILE,
        admissionMode,
        disclosureLevel: level,
        freshness: session.getHostPreviewStatus().freshness,
        expiresAt: session.getStream().expiresAt,
        envLiteralsArmed: envLiterals.length,
        discordShareText,
        guestAgentPrompt,
        mcpCommand: `bun run src/cli.ts mcp ${shareUrl}`,
        watchCommand: `bun run src/cli.ts watch ${shareUrl} --json`,
      }),
    );
    return;
  }

  if (!disableTui && process.stdin.isTTY && process.stdout.isTTY) {
    const tui = new HostTerminalTui({
      session,
      shareUrl,
      hostUiUrl: hostStarted.hostUiUrl,
      onStop: shutdown,
    });
    stopTui = tui.start();
    return;
  }

  const safeShareUrl = sanitizeTerminalText(shareUrl);
  const safeHostUiUrl = sanitizeTerminalText(hostStarted.hostUiUrl);
  const safeGuestAgentPrompt = sanitizeTerminalText(guestAgentPrompt);

  console.log(`\npeekfeed sidecar running!`);
  console.log(`  Guest Share URL : ${safeShareUrl}${transportHandle ? " (online tunnel)" : " (local only)"}`);
  console.log(`  Host Preview UI : ${safeHostUiUrl} (local only)`);
  console.log(`  Admission       : ${admissionMode}`);
  console.log(`  Disclosure      : ${level} (rawStdout=OFF, subagentLogs=OFF)`);
  console.log(`  Cutoff          : ${shareAll ? "all" : "from_now"}`);
  console.log(`  .env literals   : ${envLiterals.length} values armed`);
  console.log(`\nPass to ANY agent (simplest):`);
  console.log(`  ${safeGuestAgentPrompt}`);
  console.log(`\nOr connect via Read-only MCP:`);
  console.log(`  bun run src/cli.ts mcp ${safeShareUrl}`);
}

async function runHostNote(
  positionals: string[],
  flags: Record<string, string | boolean>,
): Promise<void> {
  const hostFilePath = getStringFlag(flags, "host-file");
  const workspaceFlag = getStringFlag(flags, "workspace");
  const isGoal = flags.goal === true;
  const textValue = positionals.join(" ").trim();
  if (!textValue) {
    throw new Error('Usage: peekfeed note "<text>" [--goal] [--host-file <path>]');
  }
  const connection = resolveLocalHostConnection({
    workspaceDir: workspaceFlag ? resolve(workspaceFlag) : process.cwd(),
    hostFilePath,
  });
  if (!connection) {
    throw new Error("No active peekfeed share found (.peekfeed/host.json missing). Start peekfeed first.");
  }
  const now = Date.now();
  const payload: RawAgentEvent = isGoal
    ? { id: `cli-goal-${now}`, ts: now, kind: "goal_update", goal: textValue.slice(0, 500) }
    : {
        id: `cli-note-${now}`,
        ts: now,
        kind: "message",
        role: "assistant",
        speaker: { name: "Host", kind: "human" },
        text: textValue.slice(0, 4000),
      };
  const response = await fetch(`${connection.localUrl}/api/host/ingest`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${connection.hostToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
    redirect: "error",
  });
  const body = (await response.json()) as { status?: string; reason?: string; error?: string };
  console.log(JSON.stringify(body));
  if (!response.ok || body?.status !== "emitted") process.exitCode = 1;
}

function runPublisherMcp(flags: Record<string, string | boolean>): void {
  const hostFilePath = getStringFlag(flags, "host-file");
  const workspaceFlag = getStringFlag(flags, "workspace");
  console.error("[peekfeed] Host Publisher MCP stdio server ready (peek_publish_status / peek_set_goal / peek_post_update)");
  servePublisherMcpOverStdio({
    workspaceDir: workspaceFlag ? resolve(workspaceFlag) : process.cwd(),
    hostFilePath,
  });
}

async function runT3Ingest(flags: Record<string, string | boolean>): Promise<void> {
  if (flags.file === true || flags["host-file"] === true) {
    throw new Error("Provide a path for --file or --host-file.");
  }
  let localUrl: unknown = process.env.PEEKFEED_HOST_URL;
  let hostToken: unknown = process.env.PEEKFEED_HOST_TOKEN;
  if (localUrl === undefined && hostToken === undefined) {
    const path = typeof flags["host-file"] === "string" ? flags["host-file"] : DEFAULT_HOST_FILE;
    const metadata = await readFile(path, "utf8");
    try {
      ({ localUrl, hostToken } = JSON.parse(metadata));
    } catch {
      throw new Error("Invalid peekfeed host metadata");
    }
  }
  if (typeof localUrl !== "string" || typeof hostToken !== "string" || !hostToken.trim()) {
    throw new Error("Provide localUrl and hostToken in the host file or set both PEEKFEED_HOST_URL and PEEKFEED_HOST_TOKEN.");
  }
  const invalidHost = "The peekfeed host URL must be an HTTP loopback URL.";
  let url: URL;
  try {
    url = new URL(localUrl);
  } catch {
    throw new Error(invalidHost);
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    url.username || url.password
  ) {
    throw new Error(invalidHost);
  }
  const body = typeof flags.file === "string" ? await readFile(flags.file, "utf8") : await text(process.stdin);
  const response = await fetch(new URL("/api/host/ingest/t3", url), {
    method: "POST",
    headers: { Authorization: `Bearer ${hostToken}`, "Content-Type": "application/json" },
    body,
    redirect: "error",
  });
  console.log(JSON.stringify(await response.json()));
  if (!response.ok) process.exitCode = 1;
}

async function runWatch(
  shareUrl: string | undefined,
  flags: Record<string, string | boolean>,
): Promise<void> {
  if (!shareUrl) {
    throw new Error("Usage: peekfeed watch <share-url>");
  }
  const guestName = getStringFlag(flags, "name") ?? "CLI Watcher";
  const agentName = getStringFlag(flags, "agent") ?? "peekfeed-cli";
  const asJson = flags.json === true;

  const { guestToken } = await knockAndWaitForApproval(shareUrl, guestName, agentName, (m) =>
    console.error(m),
  );

  const client = new RemoteHttpStreamClient(shareUrl, guestToken);
  let cursor = 0;

  while (true) {
    const events = await client.getRecentEvents({ afterSeq: cursor, limit: 50 });
    for (const ev of Array.isArray(events) ? events : []) {
      if (ev && typeof ev === "object" && isValidWatchSeq(ev.seq) && ev.seq > cursor) {
        cursor = ev.seq;
      }
      if (asJson) {
        console.log(stringifySafeJsonLine(ev));
      } else {
        console.log(formatWatchEventLine(ev));
      }
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}

async function runMcp(
  shareUrl: string | undefined,
  flags: Record<string, string | boolean>,
): Promise<void> {
  if (!shareUrl) {
    throw new Error("Usage: peekfeed mcp <share-url>");
  }
  const guestName = getStringFlag(flags, "name") ?? "MCP Agent";
  const agentName = getStringFlag(flags, "agent") ?? "mcp-client";
  let guestToken = getStringFlag(flags, "token");

  if (!guestToken) {
    const approved = await knockAndWaitForApproval(shareUrl, guestName, agentName, (m) =>
      console.error(m),
    );
    guestToken = approved.guestToken;
  }

  const client = new RemoteHttpStreamClient(shareUrl, guestToken);
  console.error(`[peekfeed] Read-only MCP stdio server ready for ${sanitizeTerminalText(shareUrl)}`);
  serveMcpOverStdio(client);
}

async function runPicker(flags: Record<string, string | boolean>): Promise<void> {
  const workspaceDir = resolve(getStringFlag(flags, "workspace") ?? process.cwd());
  const antigravityDirFlag = getStringFlag(flags, "antigravity-dir") ?? process.env.PEEKFEED_ANTIGRAVITY_DIR;
  const antigravityBrainDir = antigravityDirFlag?.trim() ? resolve(antigravityDirFlag.trim()) : undefined;
  const portFlag = getStringFlag(flags, "port");
  const port = portFlag !== undefined ? Number(portFlag) : 0;
  const controlFileFlag = getStringFlag(flags, "control-file");
  const controlFilePath = controlFileFlag ? resolve(controlFileFlag) : defaultLauncherControlFilePath(workspaceDir);
  const jsonOutput = flags.json === true;
  // Never auto-execute cloudflared from an untrusted --workspace directory.
  const tunnelBinaryPath = resolveCloudflaredBinary({ workspaceDir: TRUSTED_PEEKFEED_ROOT });

  // Re-entry path (Host UX v3 §4): if a live launcher daemon already owns this workspace,
  // mint a fresh 60s #bootstrap=<tok> URL into the existing Live Pill without stopping the share.
  const existing = readLauncherControlFile(controlFilePath);
  if (existing && (port === 0 || existing.port === port)) {
    try {
      const reentryRes = await fetch(`${existing.localUrl}/api/launcher/reentry`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${existing.controlSecret}`,
        },
        redirect: "error",
        signal: AbortSignal.timeout(2000),
      });
      if (reentryRes.ok) {
        const data = (await reentryRes.json()) as {
          launcherUrl: string;
          expiresAt: number;
          activeShareId: string | null;
        };
        if (jsonOutput) {
          console.log(
            JSON.stringify({
              reentry: true,
              pickerUrl: data.launcherUrl,
              launcherUrl: data.launcherUrl,
              localUrl: existing.localUrl,
              port: existing.port,
              activeShareId: data.activeShareId,
              expiresAt: data.expiresAt,
              workspaceDir: basename(workspaceDir),
              tunnelAvailable: Boolean(tunnelBinaryPath),
            }),
          );
        } else {
          if (process.stdout.isTTY && flags["no-open"] !== true) {
            openBrowserUrl(data.launcherUrl);
          }
          console.log(`\npeekfeed — Re-entering existing Shutter (127.0.0.1 only)`);
          console.log(`  Open in browser: ${sanitizeTerminalText(data.launcherUrl)}`);
          console.log(`  Workspace:       ${sanitizeTerminalText(basename(workspaceDir))}`);
          if (data.activeShareId) {
            console.log(`  Active share:    ${sanitizeTerminalText(data.activeShareId)} (untouched)`);
          }
          console.log("");
        }
        return;
      }
    } catch {
      // Stale or unreachable daemon — fall through to start a fresh launcher.
    }
  }

  const launcher = new PeekfeedLauncherServer({
    workspaceDir,
    port,
    controlFilePath,
    tunnelBinaryPath,
    discoverOptions: {
      workspaceDir,
      antigravityBrainDir,
      includeDefaultAgentDirs: flags["no-default-dirs"] !== true,
    },
    renderHtml: renderLauncherPickerHtml,
  });

  const started = await launcher.start();
  if (jsonOutput) {
    console.log(
      JSON.stringify({
        reentry: false,
        pickerUrl: started.launcherUrl,
        launcherUrl: started.launcherUrl,
        localUrl: started.localUrl,
        port: started.port,
        workspaceDir: basename(workspaceDir),
        tunnelAvailable: Boolean(tunnelBinaryPath),
      }),
    );
  } else {
    if (process.stdout.isTTY && flags["no-open"] !== true) {
      openBrowserUrl(started.launcherUrl);
    }
    console.log(`\npeekfeed — Host Shutter (127.0.0.1 only)`);
    console.log(`  Open in browser: ${sanitizeTerminalText(started.launcherUrl)}`);
    console.log(`  Workspace:       ${sanitizeTerminalText(basename(workspaceDir))}`);
    console.log(`  Online tunnel:   ${tunnelBinaryPath ? "Cloudflare ready" : "Not installed (run \`bun run src/cli.ts tunnel install\`)"}`);
    console.log(`  Press Ctrl+C to stop.\n`);
  }

  const shutdown = async () => {
    await launcher.close();
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());
}

async function main(): Promise<void> {
  const { command, positionals, flags } = parseCliArgs(process.argv.slice(2));
  if (command === "picker" || command === "open") {
    await runPicker(flags);
  } else if (command === "share") {
    await runShare(flags);
  } else if (command === "note") {
    await runHostNote(positionals, flags);
  } else if (command === "mcp-publish") {
    runPublisherMcp(flags);
  } else if (command === "ingest" && positionals[0] === "t3") {
    await runT3Ingest(flags);
  } else if (command === "watch") {
    await runWatch(positionals[0], flags);
  } else if (command === "mcp") {
    await runMcp(positionals[0], flags);
  } else if (command === "tunnel" && positionals[0] === "install") {
    const bin = await ensureCloudflaredBinary({
      workspaceDir: TRUSTED_PEEKFEED_ROOT,
      onLog: (m) => console.log(sanitizeTerminalText(m)),
    });
    console.log(`Installed: ${sanitizeTerminalText(bin)}`);
  } else {
    printHelp();
  }
}

if (import.meta.main) {
  main().catch((err) => {
    console.error(`[peekfeed] Error: ${sanitizeTerminalText(err instanceof Error ? err.message : String(err))}`);
    process.exit(1);
  });
}
