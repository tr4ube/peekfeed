#!/usr/bin/env bun
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { lstatSync, realpathSync, statSync, type BigIntStats } from "node:fs";
import { readFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { text } from "node:stream/consumers";
import { fileURLToPath } from "node:url";
import { AntigravityTranscriptAdapter } from "./adapters/antigravity.ts";
import { captureBindBaseline, formatBindCommand, generateBindNonce, waitForBindNonce } from "./adapters/bind.ts";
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
  appendUrlPath,
  buildShellCommands,
  detectHostShell,
  formatLabeledShellCommands,
  formatSafeUrlForLog,
} from "./core/url.ts";
import {
  resolveLocalHostConnection,
  servePublisherMcpOverStdio,
} from "./mcp/publisher-server.ts";
import { RemoteHttpStreamClient, serveMcpOverStdio } from "./mcp/server.ts";
import { EnvLiteralMasker, loadEnvLiteralsFromDirectory } from "./security/env-masker.ts";
import {
  defaultLauncherControlFilePath,
  readLauncherControlFile,
} from "./server/control-file.ts";
import {
  DEFAULT_HOST_FILE,
  publishHostMetadata,
  resolveHostMetadataPath,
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
  type TransportTeardownError,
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

export interface ShareCleanupTargets {
  abortStartup?: () => void;
  waitForPendingTransport?: () => Promise<void>;
  getPendingTransportCleanup?: () => (() => Promise<void>) | undefined;
  clearPendingTransportCleanup?: () => void;
  getRemoveHostMetadata: () => (() => void) | undefined;
  clearRemoveHostMetadata: () => void;
  stopSidecars: () => void;
  getAdapterStops: () => Array<() => Promise<void> | void>;
  setAdapterStops: (remaining: Array<() => Promise<void> | void>) => void;
  getTransportHandle: () => TransportHandle | undefined;
  clearTransportHandle: () => void;
  closeGuestSidecar: () => Promise<void>;
  closeHostServer: () => Promise<void>;
}

function isTransportTeardownFailure(err: unknown): err is TransportTeardownError {
  return (
    typeof err === "object" &&
    err !== null &&
    (err as { teardownFailed?: unknown }).teardownFailed === true
  );
}

export interface TransportStartupTracker {
  readonly signal: AbortSignal;
  start(
    startFn: (
      signal: AbortSignal,
      onSpawnedCleanup: (cleanup: () => Promise<void>) => void,
    ) => Promise<TransportHandle>,
  ): Promise<TransportHandle>;
  abortStartup(reason?: Error): void;
  waitForPendingStart(): Promise<void>;
  getPendingTransportCleanup(): (() => Promise<void>) | undefined;
  clearPendingTransportCleanup(): void;
  getTransportHandle(): TransportHandle | undefined;
  clearTransportHandle(): void;
}

/**
 * Tracks an in-flight transport startup so shutdown can abort it, await its internal teardown,
 * and retain a callable retry handle if startup teardown fails before a TransportHandle exists.
 */
export function createTransportStartupTracker(): TransportStartupTracker {
  const abortController = new AbortController();
  let transportHandle: TransportHandle | undefined;
  let pendingTransportStart: Promise<void> | undefined;
  let pendingTransportCleanup: (() => Promise<void>) | undefined;

  return {
    get signal() {
      return abortController.signal;
    },
    abortStartup(reason = new Error("Share startup interrupted")) {
      if (!abortController.signal.aborted) {
        abortController.abort(reason);
      }
    },
    waitForPendingStart() {
      return pendingTransportStart ?? Promise.resolve();
    },
    getPendingTransportCleanup() {
      return pendingTransportCleanup;
    },
    clearPendingTransportCleanup() {
      pendingTransportCleanup = undefined;
    },
    getTransportHandle() {
      return transportHandle;
    },
    clearTransportHandle() {
      transportHandle = undefined;
    },
    async start(startFn) {
      let attemptCleanup: (() => Promise<void>) | undefined;
      const onSpawnedCleanup = (cleanup: () => Promise<void>) => {
        attemptCleanup = cleanup;
        pendingTransportCleanup = cleanup;
      };
      const startPromise = startFn(abortController.signal, onSpawnedCleanup);
      const tracked = startPromise.then(
        (handle) => {
          if (!transportHandle) {
            transportHandle = handle;
          }
          if (pendingTransportCleanup === attemptCleanup) {
            pendingTransportCleanup = undefined;
          }
        },
        (err) => {
          if (isTransportTeardownFailure(err)) {
            const retryFn =
              typeof err.retryCleanup === "function" ? err.retryCleanup : attemptCleanup;
            pendingTransportCleanup = retryFn ?? (() => Promise.reject(err));
            throw err;
          }
          if (pendingTransportCleanup === attemptCleanup) {
            pendingTransportCleanup = undefined;
          }
        },
      );
      // Observe `tracked` so a startup teardown failure without a concurrent shutdown never
      // emits an unhandled promise rejection.
      tracked.catch(() => {});
      pendingTransportStart = tracked;
      try {
        const handle = await startPromise;
        transportHandle = handle;
        if (pendingTransportCleanup === attemptCleanup) {
          pendingTransportCleanup = undefined;
        }
        return handle;
      } finally {
        if (pendingTransportStart === tracked) {
          pendingTransportStart = undefined;
        }
      }
    },
  };
}

/**
 * Attempts every teardown step (startup abort, host metadata cleanup, sidecar termination,
 * pending transport teardown, adapter stops, tunnel transport close, and both HTTP listeners)
 * using settlement so one failure never skips remaining cleanups. Retains failed cleanups for
 * retry and propagates any failure.
 */
export async function cleanupShareResources(targets: ShareCleanupTargets): Promise<void> {
  const errors: Error[] = [];
  const pushError = (err: unknown) => {
    errors.push(err instanceof Error ? err : new Error(String(err)));
  };

  if (targets.abortStartup) {
    try {
      targets.abortStartup();
    } catch (err) {
      pushError(err);
    }
  }

  const removeMeta = targets.getRemoveHostMetadata();
  if (removeMeta) {
    try {
      removeMeta();
      targets.clearRemoveHostMetadata();
    } catch (err) {
      pushError(err);
    }
  }

  try {
    targets.stopSidecars();
  } catch (err) {
    pushError(err);
  }

  let pendingStartFailed = false;
  if (targets.waitForPendingTransport) {
    try {
      await targets.waitForPendingTransport();
    } catch (err) {
      pendingStartFailed = true;
      pushError(err);
    }
  }

  const stops = targets.getAdapterStops();
  const transport = targets.getTransportHandle();
  const pendingTransportCleanup =
    !transport && !pendingStartFailed ? targets.getPendingTransportCleanup?.() : undefined;

  const [adapterResults, transportResult, pendingCleanupResult, guestResult, hostResult] =
    await Promise.all([
      Promise.allSettled(stops.map((stop) => Promise.resolve().then(() => stop()))),
      transport
        ? Promise.resolve()
            .then(() => transport.close())
            .then(
              () => ({ status: "fulfilled" as const }),
              (reason) => ({ status: "rejected" as const, reason }),
            )
        : Promise.resolve({ status: "fulfilled" as const }),
      pendingTransportCleanup
        ? Promise.resolve()
            .then(() => pendingTransportCleanup())
            .then(
              () => ({ status: "fulfilled" as const }),
              (reason) => ({ status: "rejected" as const, reason }),
            )
        : Promise.resolve({ status: "fulfilled" as const }),
      Promise.resolve()
        .then(() => targets.closeGuestSidecar())
        .then(
          () => ({ status: "fulfilled" as const }),
          (reason) => ({ status: "rejected" as const, reason }),
        ),
      Promise.resolve()
        .then(() => targets.closeHostServer())
        .then(
          () => ({ status: "fulfilled" as const }),
          (reason) => ({ status: "rejected" as const, reason }),
        ),
    ]);

  const remainingStops: Array<() => Promise<void> | void> = [];
  for (let i = 0; i < adapterResults.length; i += 1) {
    const result = adapterResults[i]!;
    if (result.status === "rejected") {
      remainingStops.push(stops[i]!);
      pushError(result.reason);
    }
  }
  targets.setAdapterStops(remainingStops);

  if (transportResult.status === "fulfilled") {
    if (transport) {
      targets.clearTransportHandle();
    }
  } else {
    pushError(transportResult.reason);
  }

  if (pendingCleanupResult.status === "fulfilled") {
    if (pendingTransportCleanup) {
      targets.clearPendingTransportCleanup?.();
    }
  } else {
    pushError(pendingCleanupResult.reason);
  }

  if (guestResult.status === "rejected") {
    pushError(guestResult.reason);
  }
  if (hostResult.status === "rejected") {
    pushError(hostResult.reason);
  }

  if (errors.length === 1) {
    throw errors[0]!;
  }
  if (errors.length > 1) {
    throw new AggregateError(
      errors,
      `Teardown failed: ${errors.map((e) => e.message).join("; ")}`,
    );
  }
}

/**
 * Coordinates idempotent shutdown while resetting the in-flight guard on failure so a subsequent
 * call or signal can retry teardown instead of silently dropping it.
 */
export function createShutdownHandler(options: {
  beforeCleanup?: () => void;
  cleanup: () => Promise<void>;
  onSuccess?: () => void;
  onFailure?: (error: Error) => void;
}): () => Promise<void> {
  let inFlight: Promise<void> | undefined;
  let completed = false;

  return () => {
    if (completed) {
      return Promise.resolve();
    }
    if (inFlight) {
      return inFlight;
    }
    const attempt = (async () => {
      const errors: Error[] = [];
      const pushError = (err: unknown) => {
        errors.push(err instanceof Error ? err : new Error(String(err)));
      };
      try {
        options.beforeCleanup?.();
      } catch (err) {
        pushError(err);
      }
      try {
        await options.cleanup();
      } catch (err) {
        pushError(err);
      }
      if (errors.length === 1) {
        throw errors[0]!;
      }
      if (errors.length > 1) {
        throw new AggregateError(
          errors,
          `Shutdown failed: ${errors.map((e) => e.message).join("; ")}`,
        );
      }
      completed = true;
      options.onSuccess?.();
    })().catch((err) => {
      const error = err instanceof Error ? err : new Error(String(err));
      if (inFlight === attempt) {
        inFlight = undefined;
      }
      options.onFailure?.(error);
      throw error;
    });
    inFlight = attempt;
    return attempt;
  };
}

/**
 * Wraps a shutdown handler so fire-and-forget callbacks (signal handlers, timers, TUI keys)
 * never trigger unhandled promise rejections while keeping retryability intact.
 */
export function createSafeShutdownTrigger(shutdown: () => Promise<void>): () => void {
  return () => {
    void shutdown().catch(() => {
      // Failure is logged and recorded via onFailure / process.exitCode = 1; guard resets so retry works.
    });
  };
}

export interface SignalTarget {
  on(event: "SIGINT" | "SIGTERM", listener: () => void): unknown;
  off(event: "SIGINT" | "SIGTERM", listener: () => void): unknown;
}

export interface ShareShutdownControllerOptions {
  beforeCleanup?: () => void;
  cleanup: () => Promise<void>;
  isAborted: () => boolean;
  signalTarget?: SignalTarget;
  onExit?: (code: number) => void;
  onSetExitCode?: (code: number) => void;
  onErrorLog?: (message: string) => void;
  keepaliveIntervalMs?: number;
}

export interface ShareShutdownController {
  readonly shutdown: () => Promise<void>;
  readonly triggerShutdown: () => void;
  readonly installSignals: () => void;
  readonly detachSignals: () => void;
  readonly hasUnconfirmedTeardown: () => boolean;
  readonly handleStartupError: (err: unknown) => Promise<{ rethrow: boolean }>;
  readonly handlePostStartupAbort: () => Promise<void>;
}

/**
 * Coordinates SIGINT/SIGTERM lifecycle, retryable teardown, and startup-error cleanup so
 * signal handlers and the retained tunnel cleanup handle are NEVER discarded while tunnel
 * termination remains unconfirmed.
 */
export function createShareShutdownController(
  options: ShareShutdownControllerOptions,
): ShareShutdownController {
  const signalTarget = options.signalTarget ?? process;
  const onExit = options.onExit ?? ((code: number) => process.exit(code));
  const onSetExitCode =
    options.onSetExitCode ??
    ((code: number) => {
      process.exitCode = code;
    });
  const onErrorLog = options.onErrorLog ?? ((message: string) => console.error(message));
  const keepaliveIntervalMs = options.keepaliveIntervalMs ?? 60_000;

  let signalsInstalled = false;
  let startupFailed = false;
  let startupErrorCleanupActive = false;
  let unconfirmedTeardown = false;
  let lastShutdownAttempt: Promise<void> | undefined;
  let keepaliveTimer: ReturnType<typeof setInterval> | undefined;

  const clearKeepalive = () => {
    if (keepaliveTimer !== undefined) {
      clearInterval(keepaliveTimer);
      keepaliveTimer = undefined;
    }
  };

  const ensureKeepalive = () => {
    if (keepaliveTimer === undefined && keepaliveIntervalMs > 0) {
      keepaliveTimer = setInterval(() => {}, keepaliveIntervalMs);
    }
  };

  const detachSignals = () => {
    if (!signalsInstalled) {
      return;
    }
    signalsInstalled = false;
    signalTarget.off("SIGINT", triggerShutdown);
    signalTarget.off("SIGTERM", triggerShutdown);
  };

  const shutdown = createShutdownHandler({
    beforeCleanup: options.beforeCleanup,
    cleanup: options.cleanup,
    onSuccess: () => {
      unconfirmedTeardown = false;
      clearKeepalive();
      detachSignals();
      if (!startupErrorCleanupActive) {
        onExit(startupFailed ? 1 : 0);
      }
    },
    onFailure: (error) => {
      unconfirmedTeardown = true;
      onSetExitCode(1);
      ensureKeepalive();
      if (!startupErrorCleanupActive) {
        onErrorLog(
          `[peekfeed] Shutdown cleanup failed: ${sanitizeTerminalText(error.message)}`,
        );
      }
    },
  });

  const triggerShutdown = createSafeShutdownTrigger(() => {
    const attempt = shutdown();
    lastShutdownAttempt = attempt;
    return attempt;
  });

  const installSignals = () => {
    if (signalsInstalled) {
      return;
    }
    signalsInstalled = true;
    signalTarget.on("SIGINT", triggerShutdown);
    signalTarget.on("SIGTERM", triggerShutdown);
  };

  const handleStartupError = async (err: unknown): Promise<{ rethrow: boolean }> => {
    if (options.isAborted()) {
      await (lastShutdownAttempt ?? shutdown()).catch(() => {
        // Failure is logged and recorded via onFailure / exitCode = 1; signals remain installed for retry.
      });
      return { rethrow: false };
    }

    startupFailed = true;
    startupErrorCleanupActive = true;
    let cleanupErr: unknown;
    let cleanupFailed = false;
    try {
      const attempt = shutdown();
      lastShutdownAttempt = attempt;
      await attempt;
    } catch (caught) {
      cleanupFailed = true;
      cleanupErr = caught;
    } finally {
      startupErrorCleanupActive = false;
    }

    if (!cleanupFailed) {
      // Teardown is confirmed and signals were detached in onSuccess; caller may rethrow startup error.
      return { rethrow: true };
    }

    // Teardown remains unconfirmed: keep SIGINT/SIGTERM installed and keep the event loop alive
    // so a subsequent signal/retry can invoke the retained tunnel cleanup handle instead of
    // propagating to main() -> process.exit(1) and stranding a detached tunnel.
    const baseMsg = err instanceof Error ? err.message : String(err);
    const cleanupMsg = cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr);
    onSetExitCode(1);
    ensureKeepalive();
    onErrorLog(
      `[peekfeed] Error: ${sanitizeTerminalText(baseMsg)}\nCleanup failed: ${sanitizeTerminalText(cleanupMsg)}\n[peekfeed] Tunnel cleanup is still pending; send SIGINT or SIGTERM to retry teardown.`,
    );
    return { rethrow: false };
  };

  const handlePostStartupAbort = async (): Promise<void> => {
    await (lastShutdownAttempt ?? shutdown()).catch(() => {
      // Failure is logged and recorded via onFailure / exitCode = 1; signals remain installed for retry.
    });
  };

  return {
    shutdown,
    triggerShutdown,
    installSignals,
    detachSignals,
    hasUnconfirmedTeardown: () => unconfirmedTeardown,
    handleStartupError,
    handlePostStartupAbort,
  };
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

export async function knockAndWaitForApproval(
  baseUrl: string,
  guestName: string,
  agentName: string,
  log: (msg: string) => void,
): Promise<{ guestId: string; guestToken: string }> {
  const knockRes = await fetch(appendUrlPath(baseUrl, "/api/knock"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ guestName, agentName }),
    redirect: "error",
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
    const statusRes = await fetch(
      appendUrlPath(baseUrl, `/api/knock/${encodeURIComponent(guestId)}/status`),
      {
        headers: { Authorization: `Bearer ${guestToken}` },
        redirect: "error",
      },
    );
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

export interface RunShareRuntimeOptions {
  copyToClipboard?: (text: string) => boolean;
}

export async function resolveAutoDetectedShareSession(options: {
  workspaceDir: string;
  explicitAgent?: string;
  homeDir?: string;
  antigravityBrainDir?: string;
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
  if (target.requireCanonicalPath) {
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

export interface RunShareHooks extends RunShareRuntimeOptions {
  discoverOptions?: {
    homeDir?: string;
    claudeProjectsDir?: string;
    codexSessionsDir?: string;
    genericDirs?: string[];
    includeDefaultAgentDirs?: boolean;
  };
  hostMetaBaseDir?: string;
  bindPollIntervalMs?: number;
  onBindNonceGenerated?: (nonce: string) => Promise<void> | void;
  onSessionSelected?: (session: DiscoveredSession) => Promise<void> | void;
  onAdapterError?: (error: Error) => void;
  onShareReady?: (info: {
    session: SharedStreamSession;
    shareUrl: string;
    cleanup: () => Promise<void>;
  }) => Promise<void> | void;
}

export async function runShare(
  flags: Record<string, string | boolean>,
  hooks: RunShareHooks = {},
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
  const sessionFlag = getStringFlag(flags, "session");
  let sessionPath = sessionFlag ? resolve(sessionFlag) : undefined;
  let autoTitle: string | undefined;
  let boundWorkspaceDir: string | undefined;
  let selectedSession: DiscoveredSession | undefined;
  const threadId = getStringFlag(flags, "thread");
  const titleFlag = getStringFlag(flags, "title");
  const environmentId = getStringFlag(flags, "env");
  const pollMsFlag = getStringFlag(flags, "poll-ms");
  const pollMs = pollMsFlag !== undefined ? Number(pollMsFlag) : undefined;
  const tunnelMode = getStringFlag(flags, "tunnel") ?? "none";
  const tunnelBin = getStringFlag(flags, "tunnel-bin");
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

  // Zero-Patch Nonce Bind: let the host agent echo a random nonce once to auto-pin its exact session log.
  if (bindMode && !sessionPath && !isDemo && !workspaceLiveOnly) {
    const bindDiscoverOptions = {
      workspaceDir,
      homeDir: hooks?.discoverOptions?.homeDir,
      antigravityBrainDir,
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
      baseline,
      pollIntervalMs: hooks?.bindPollIntervalMs,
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
    console.error(formatBindAnnouncement(bound));
  }

  // Zero-arg workspace auto-detection when no explicit session/thread/demo/workspace-live is given.
  if (!isDemo && !workspaceLiveOnly && !sessionPath && !threadId && !t3Push && agent !== "t3") {
    const best = await resolveAutoDetectedShareSession({
      workspaceDir,
      explicitAgent,
      homeDir: hooks?.discoverOptions?.homeDir,
      antigravityBrainDir,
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

  const transportTracker = createTransportStartupTracker();
  let adapterStops: Array<() => Promise<void> | void> = [];
  let removeHostMetadata: (() => void) | undefined;
  let stopTui: (() => void) | undefined;
  let expiryWatcher: ReturnType<typeof setInterval> | undefined;

  let fatalAdapterError: Error | undefined;
  let onFatalLiveStop: ((err: Error) => void) | undefined;

  const cleanupResources = () =>
    cleanupShareResources({
      abortStartup: () => {
        transportTracker.abortStartup(new Error("Share startup interrupted"));
      },
      waitForPendingTransport: () => transportTracker.waitForPendingStart(),
      getPendingTransportCleanup: () => transportTracker.getPendingTransportCleanup(),
      clearPendingTransportCleanup: () => {
        transportTracker.clearPendingTransportCleanup();
      },
      getRemoveHostMetadata: () => removeHostMetadata,
      clearRemoveHostMetadata: () => {
        removeHostMetadata = undefined;
      },
      stopSidecars: () => {
        const reason =
          fatalAdapterError instanceof WorkspaceDriftError
            ? "workspace_drift"
            : fatalAdapterError
              ? "source_lost"
              : "stream_stopped";
        guestSidecar.stopAndTerminate(reason);
        hostServer.stopAndTerminate(reason);
      },
      getAdapterStops: () => adapterStops,
      setAdapterStops: (remaining) => {
        adapterStops = remaining;
      },
      getTransportHandle: () => transportTracker.getTransportHandle(),
      clearTransportHandle: () => {
        transportTracker.clearTransportHandle();
      },
      closeGuestSidecar: () => guestSidecar.close(),
      closeHostServer: () => hostServer.close(),
    });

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

  const shutdownController = createShareShutdownController({
    beforeCleanup: () => {
      const errors: Error[] = [];
      const runStep = (fn: () => void) => {
        try {
          fn();
        } catch (err) {
          errors.push(err instanceof Error ? err : new Error(String(err)));
        }
      };
      runStep(() => transportTracker.abortStartup(new Error("Share shutdown requested")));
      runStep(() => {
        if (expiryWatcher) {
          clearInterval(expiryWatcher);
          expiryWatcher = undefined;
        }
      });
      runStep(() => {
        const tuiStop = stopTui;
        stopTui = undefined;
        tuiStop?.();
      });
      if (errors.length === 1) {
        throw errors[0]!;
      }
      if (errors.length > 1) {
        throw new AggregateError(
          errors,
          `Pre-cleanup failed: ${errors.map((e) => e.message).join("; ")}`,
        );
      }
    },
    cleanup: cleanupResources,
    isAborted: () => transportTracker.signal.aborted,
  });
  // Install shutdown signal handlers BEFORE launching any detached tunnel process so Ctrl-C /
  // SIGTERM during startup aborts and awaits full tunnel process-group termination.
  shutdownController.installSignals();

  const throwIfStartupAborted = () => {
    if (transportTracker.signal.aborted) {
      const reason = transportTracker.signal.reason;
      const err = reason instanceof Error ? reason : new Error("Share startup interrupted");
      err.name = "AbortError";
      throw err;
    }
  };

  const tunnelLiteralMasker = new EnvLiteralMasker([...envLiterals, hostToken]);
  const untrustedTunnelDirs =
    boundWorkspaceDir && boundWorkspaceDir !== workspaceDir
      ? [workspaceDir, boundWorkspaceDir]
      : [workspaceDir];

  const hostMetaBaseDir = hooks?.hostMetaBaseDir ?? workspaceDir;
  let publishedHostMetaPath = resolveHostMetadataPath(hostMetaBaseDir);
  let readyShareUrl: string | undefined;
  try {
    verifyCliWorkspacePin();
    if (tunnelCmd) {
      const adapter = new CommandTunnelAdapter({
        commandTemplate: tunnelCmd,
        expectedLocalPort: guestStarted.port,
        workspaceRoot: redactionWorkspace,
        literalSecretMasker: tunnelLiteralMasker,
      });
      await transportTracker.start((signal, onSpawnedCleanup) =>
        adapter.start({
          localPort: guestStarted.port,
          streamId: session.id,
          expectedLocalPort: guestStarted.port,
          signal,
          onSpawnedCleanup,
        }),
      );
    } else if (tunnelMode === "cloudflare" || tunnelMode === "cf") {
      // Never auto-execute cloudflared from an untrusted target --workspace directory;
      // honor explicit --tunnel-bin overrides as intended.
      let binaryPath: string | undefined;
      if (tunnelBin !== undefined) {
        binaryPath = tunnelBin;
      } else {
        binaryPath = resolveCloudflaredBinary({
          workspaceDir: TRUSTED_PEEKFEED_ROOT,
          targetWorkspaceDir: redactionWorkspace,
          excludeDirs: untrustedTunnelDirs,
        });
        if (!binaryPath && installTunnel) {
          binaryPath = await ensureCloudflaredBinary({
            workspaceDir: TRUSTED_PEEKFEED_ROOT,
            targetWorkspaceDir: redactionWorkspace,
            excludeDirs: untrustedTunnelDirs,
            onLog: (m) => console.error(sanitizeTerminalText(m)),
            signal: transportTracker.signal,
          });
        }
      }
      throwIfStartupAborted();
      const adapter = new CloudflareTunnelAdapter({
        binaryPath,
        workspaceDir: TRUSTED_PEEKFEED_ROOT,
        targetWorkspaceDir: redactionWorkspace,
        excludeDirs: untrustedTunnelDirs,
        expectedLocalPort: guestStarted.port,
        literalSecretMasker: tunnelLiteralMasker,
      });
      await transportTracker.start((signal, onSpawnedCleanup) =>
        adapter.start({
          localPort: guestStarted.port,
          streamId: session.id,
          expectedLocalPort: guestStarted.port,
          signal,
          onSpawnedCleanup,
        }),
      );
    } else if (tunnelMode !== "none") {
      throw new Error(`Unknown --tunnel mode: "${tunnelMode}". Use "cloudflare" or "none".`);
    }

    throwIfStartupAborted();
    verifyCliWorkspacePin();
    const activeTransport = transportTracker.getTransportHandle();
    if (activeTransport) {
      guestSidecar.setPublicBaseUrl(activeTransport.publicUrl);
      hostServer.setPublicBaseUrl(activeTransport.publicUrl);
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
      throwIfStartupAborted();
      if (shareAll && descriptor) {
        const history = await adapter.readHistory(descriptor);
        throwIfStartupAborted();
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
        throwIfStartupAborted();
      }
    } else if (!workspaceLiveOnly && agent !== "t3" && sessionPath) {
      verifyCliWorkspacePin();
      const stopTranscript = await attachTranscriptShareSource(
        {
          agent,
          sessionPath,
          title: autoTitle,
          pinnedDev: selectedSession?.dev,
          pinnedIno: selectedSession?.ino,
          requireCanonicalPath: selectedSession !== undefined,
          boundWorkspaceDir,
          pinnedWsDev: selectedSession?.wsDev ?? (boundWorkspaceDir ? undefined : pinnedCliWorkspace?.dev),
          pinnedWsIno: selectedSession?.wsIno ?? (boundWorkspaceDir ? undefined : pinnedCliWorkspace?.ino),
          workspaceRoot: redactionWorkspace,
          antigravityBrainDir: selectedSession ? antigravityBrainDir : undefined,
          pollIntervalMs: Number.isFinite(pollMs) && pollMs! > 0 ? pollMs : undefined,
        },
        {
          shareAll,
          onEvent: (ev) => {
            if (fatalAdapterError) return;
            try {
              verifyCliWorkspacePin();
            } catch (err) {
              stopShareForFatalError(err instanceof Error ? err : new SourceLostError(String(err)));
              return;
            }
            session.ingest(ev);
          },
          onError: reportAdapterError,
        },
      );
      adapterStops.push(stopTranscript);
      throwIfStartupAborted();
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
        throwIfStartupAborted();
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
      throwIfStartupAborted();
    }
    throwIfStartupAborted();
    verifyCliWorkspacePin();
    if (fatalAdapterError) {
      throw fatalAdapterError;
    }
    const hostMetadataCleanup = publishHostMetadata(
      {
        localUrl: hostStarted.localUrl,
        hostToken: hostServer.hostToken,
        ingestUrl,
        t3IngestUrl,
        shareUrl: guestSidecar.shareUrl,
        startedAt: now,
      },
      hostMetaBaseDir,
    );
    publishedHostMetaPath = hostMetadataCleanup.hostMetaPath;
    removeHostMetadata = hostMetadataCleanup;
    throwIfStartupAborted();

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

    readyShareUrl = shareUrl;
    if (!hooks?.onShareReady) {
      onFatalLiveStop = () => {
        shutdownController.triggerShutdown();
      };
      if (fatalAdapterError) {
        shutdownController.triggerShutdown();
        return;
      }

      expiryWatcher = setInterval(() => {
        if (session.getState() !== "active") {
          shutdownController.triggerShutdown();
        }
      }, 5000);

      const contextUrl = appendUrlPath(shareUrl, "/context.md");
      const guestAgentPrompt = `この共有セッションを読んで今の作業状況を教えて: ${contextUrl}`;
      const discordShareText = formatDiscordShareMessage({
        shareUrl,
        contextUrl,
        goal: session.getHostPreviewStatus().currentGoal,
        admissionMode,
        state: session.getState(),
      });

      const hostShell = detectHostShell();
      const mcpCommands = buildShellCommands("bun run src/cli.ts mcp", shareUrl);
      const watchCommands = buildShellCommands("bun run src/cli.ts watch", shareUrl, "--json");

      if (jsonOutput) {
        console.log(
          JSON.stringify({
            shareUrl,
            localUrl: hostStarted.localUrl,
            guestLocalUrl: guestStarted.localUrl,
            tunnelActive: Boolean(transportTracker.getTransportHandle()),
            contextUrl,
            ...(includeHostToken
              ? { hostUiUrl: hostStarted.hostUiUrl, hostToken: hostServer.hostToken }
              : {}),
            hostControlUrl: `${hostStarted.localUrl}/api/host`,
            ingestUrl,
            t3IngestUrl,
            hostMetaPath:
              hooks?.hostMetaBaseDir !== undefined ||
              workspaceFlag !== undefined ||
              workspaceDir !== resolve(process.cwd())
                ? publishedHostMetaPath
                : DEFAULT_HOST_FILE,
            admissionMode,
            disclosureLevel: level,
            freshness: session.getHostPreviewStatus().freshness,
            expiresAt: session.getStream().expiresAt,
            envLiteralsArmed: envLiterals.length,
            discordShareText,
            guestAgentPrompt,
            commandShell: hostShell,
            mcpCommand: mcpCommands[hostShell],
            watchCommand: watchCommands[hostShell],
            mcpCommands,
            watchCommands,
          }),
        );
      } else if (!disableTui && process.stdin.isTTY && process.stdout.isTTY) {
        const tui = new HostTerminalTui({
          session,
          shareUrl,
          hostUiUrl: hostStarted.hostUiUrl,
          onStop: shutdownController.triggerShutdown,
          copyToClipboard: hooks.copyToClipboard,
        });
        stopTui = tui.start();
      } else {
        const safeShareUrl = sanitizeTerminalText(shareUrl);
        const safeHostUiUrl = sanitizeTerminalText(hostStarted.hostUiUrl);
        const safeGuestAgentPrompt = sanitizeTerminalText(guestAgentPrompt);

        console.log(`\npeekfeed sidecar running!`);
        console.log(`  Guest Share URL : ${safeShareUrl}${transportTracker.getTransportHandle() ? " (online tunnel)" : " (local only)"}`);
        console.log(`  Host Preview UI : ${safeHostUiUrl} (local only)`);
        console.log(`  Admission       : ${admissionMode}`);
        console.log(`  Disclosure      : ${level} (rawStdout=OFF, subagentLogs=OFF)`);
        console.log(`  Cutoff          : ${shareAll ? "all" : "from_now"}`);
        console.log(`  .env literals   : ${envLiterals.length} values armed`);
        console.log(`\nPass to ANY agent (simplest):`);
        console.log(`  ${safeGuestAgentPrompt}`);
        console.log(`\nOr connect via Read-only MCP:`);
        for (const cmdLine of formatLabeledShellCommands("bun run src/cli.ts mcp", safeShareUrl)) {
          console.log(`  ${cmdLine}`);
        }
      }
    }
  } catch (err) {
    const { rethrow } = await shutdownController.handleStartupError(err);
    if (rethrow) {
      throw err;
    }
    return;
  }

  if (hooks?.onShareReady && readyShareUrl !== undefined) {
    try {
      await hooks.onShareReady({ session, shareUrl: readyShareUrl, cleanup: cleanupResources });
    } finally {
      try {
        await cleanupResources();
      } finally {
        shutdownController.detachSignals();
      }
    }
    return;
  }

  if (transportTracker.signal.aborted) {
    await shutdownController.handlePostStartupAbort();
    return;
  }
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

export interface RunMcpIo {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  log?: (message: string) => void;
}

export async function runMcp(
  shareUrl: string | undefined,
  flags: Record<string, string | boolean>,
  io: RunMcpIo = {},
): Promise<{ close: () => void }> {
  if (!shareUrl) {
    throw new Error("Usage: peekfeed mcp <share-url>");
  }
  const log = io.log ?? ((m: string) => console.error(m));
  const guestName = getStringFlag(flags, "name") ?? "MCP Agent";
  const agentName = getStringFlag(flags, "agent") ?? "mcp-client";
  let guestToken = getStringFlag(flags, "token");

  if (!guestToken) {
    const approved = await knockAndWaitForApproval(shareUrl, guestName, agentName, log);
    guestToken = approved.guestToken;
  }

  const client = new RemoteHttpStreamClient(shareUrl, guestToken);
  log(
    `[peekfeed] Read-only MCP stdio server ready for ${sanitizeTerminalText(formatSafeUrlForLog(shareUrl))}`,
  );
  return serveMcpOverStdio(client, io.input, io.output);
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
  const tunnelBin = getStringFlag(flags, "tunnel-bin");
  // Never auto-execute cloudflared from an untrusted --workspace directory; honor explicit --tunnel-bin.
  const tunnelBinaryPath =
    tunnelBin !== undefined
      ? tunnelBin
      : resolveCloudflaredBinary({
          workspaceDir: TRUSTED_PEEKFEED_ROOT,
          targetWorkspaceDir: workspaceDir,
          excludeDirs: [workspaceDir],
        });
  const tunnelAvailable = Boolean(
    tunnelBin !== undefined
      ? resolveCloudflaredBinary({ binaryPath: tunnelBin })
      : tunnelBinaryPath,
  );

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
              tunnelAvailable,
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
        tunnelAvailable,
      }),
    );
  } else {
    if (process.stdout.isTTY && flags["no-open"] !== true) {
      openBrowserUrl(started.launcherUrl);
    }
    console.log(`\npeekfeed — Host Shutter (127.0.0.1 only)`);
    console.log(`  Open in browser: ${sanitizeTerminalText(started.launcherUrl)}`);
    console.log(`  Workspace:       ${sanitizeTerminalText(basename(workspaceDir))}`);
    console.log(`  Online tunnel:   ${tunnelAvailable ? "Cloudflare ready" : "Not installed (run \`bun run src/cli.ts tunnel install\`)"}`);
    console.log(`  Press Ctrl+C to stop.\n`);
  }

  const shutdownController = createShareShutdownController({
    cleanup: () => launcher.close(),
    isAborted: () => false,
  });
  shutdownController.installSignals();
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
    const workspaceFlag = getStringFlag(flags, "workspace");
    const targetWorkspaceDir = workspaceFlag ? resolve(workspaceFlag) : undefined;
    const bin = await ensureCloudflaredBinary({
      workspaceDir: TRUSTED_PEEKFEED_ROOT,
      targetWorkspaceDir,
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
