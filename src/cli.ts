#!/usr/bin/env bun
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";
import { text } from "node:stream/consumers";
import { fileURLToPath } from "node:url";
import { ClaudeCodeAdapter } from "./adapters/claude.ts";
import { CodexCliAdapter } from "./adapters/codex.ts";
import { discoverSessions, pickBestWorkspaceSession } from "./adapters/discover.ts";
import { GenericJsonlAdapter } from "./adapters/generic.ts";
import { T3ThreadAdapter } from "./adapters/t3-thread.ts";
import type { PublisherAdapter, SessionDescriptor } from "./adapters/types.ts";
import {
  DEFAULT_TTL_MS,
  type AdmissionMode,
  type DisclosureLevel,
  type RawAgentEvent,
  type StreamScope,
} from "./core/model.ts";
import { SharedStreamSession } from "./core/stream.ts";
import { RemoteHttpStreamClient, serveMcpOverStdio } from "./mcp/server.ts";
import { loadEnvLiteralsFromDirectory } from "./security/env-masker.ts";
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
import { HostTerminalTui } from "./tui/host-tui.ts";
import { formatDiscordShareMessage } from "./web/discord.ts";
import { renderLauncherPickerHtml } from "./web/picker-ui.ts";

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

  peekfeed share [--agent claude|codex|t3|generic] [options]
    With no --agent/--session, auto-detects the most recent session for this workspace.
    --session <path>        Path to session .jsonl file (optional with auto-detect or --demo)
    --thread <threadId>     T3 Code thread ID (optional with --source ingest)
    --source poll|ingest    T3 event source (default: poll)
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
    --json                  Agent-friendly structured JSON output (no TUI)
    --no-tui                Disable interactive terminal HUD
    --demo                  Run with synthetic demo events to preview UI & MCP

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
    throw new Error(`Knock failed: ${knockRes.status} ${await knockRes.text()}`);
  }
  const { guestId, guestToken, state } = (await knockRes.json()) as {
    guestId: string;
    guestToken: string;
    state: string;
  };
  if (state === "approved") {
    log(`[peekfeed] Auto-approved! Connected as "${guestName}".`);
    return { guestId, guestToken };
  }
  log(`[peekfeed] Knocked as "${guestName}" (${agentName}). Waiting for host approval...`);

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
      throw new Error(`Access ${status.state}${status.reason ? `: ${status.reason}` : ""}`);
    }
    if (status.streamState !== "active") {
      throw new Error(`Stream is ${status.streamState}`);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}

async function runShare(flags: Record<string, string | boolean>): Promise<void> {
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
  const jsonOutput = flags.json === true;
  const disableTui = flags["no-tui"] === true || jsonOutput;
  const sessionFlag = getStringFlag(flags, "session");
  let sessionPath = sessionFlag ? resolve(sessionFlag) : undefined;
  let autoTitle: string | undefined;
  const threadId = getStringFlag(flags, "thread");
  const titleFlag = getStringFlag(flags, "title");
  const environmentId = getStringFlag(flags, "env");
  const pollMsFlag = getStringFlag(flags, "poll-ms");
  const pollMs = pollMsFlag !== undefined ? Number(pollMsFlag) : undefined;
  const tunnelMode = getStringFlag(flags, "tunnel") ?? "none";
  const tunnelCmd = getStringFlag(flags, "tunnel-cmd");
  const installTunnel = flags["install-tunnel"] === true;
  const source = getStringFlag(flags, "source") ?? "poll";
  if (source !== "poll" && (source !== "ingest" || agent !== "t3")) {
    throw new Error("Use --source poll or --source ingest with --agent t3.");
  }
  const t3Push = agent === "t3" && source === "ingest";

  // Zero-arg workspace auto-detection when no explicit session/thread/demo is given.
  if (!isDemo && !sessionPath && !threadId && !t3Push && agent !== "t3") {
    const discovered = await discoverSessions({
      workspaceDir,
      includeDefaultAgentDirs: flags["no-default-dirs"] !== true,
    });
    const candidates = explicitAgent
      ? discovered.filter((s) => s.agent === explicitAgent)
      : discovered;
    const best = pickBestWorkspaceSession(candidates);
    if (best) {
      agent = best.agent;
      sessionPath = best.sourceLocation;
      autoTitle = best.title;
    } else if (!explicitAgent) {
      throw new Error(
        `No active session found for workspace "${basename(workspaceDir)}". Run \`bun run src/cli.ts\` to open the 1-click Session Picker, or pass --session <path> / --demo.`,
      );
    }
  }

  const now = Date.now();
  const envLiterals = loadEnvLiteralsFromDirectory(workspaceDir);
  const hostToken = randomBytes(24).toString("hex");
  const publisherKind = agent === "claude" || agent === "codex" ? agent : "custom";
  const safeSessionId = threadId ?? (sessionPath ? basename(sessionPath, ".jsonl") : undefined);

  if (agent === "t3" && !t3Push && !threadId) {
    throw new Error("--thread <threadId> is required when using --agent t3");
  }

  const session = new SharedStreamSession({
    title: titleFlag ?? (autoTitle ?? `${agent} live session`),
    publisher: { kind: publisherKind, sessionId: safeSessionId },
    scope: {
      kind: "session",
      cutoff: shareAll ? { mode: "all" } : { mode: "from_now", sinceTs: now },
    },
    disclosure: { level },
    admissionMode,
    ttlMs,
    // Register the generated hostToken as a redaction literal so it can never leak in guest content.
    envLiterals: [...envLiterals, hostToken],
    workspaceRoot: workspaceDir,
  });

  const sidecar = new PeekfeedSidecarServer({
    session,
    port,
    hostToken,
    t3ThreadId: t3Push ? threadId : undefined,
  });
  const started = await sidecar.start();
  const ingestUrl = `${started.localUrl}/api/host/ingest`;
  const t3IngestUrl = `${ingestUrl}/t3`;

  let transportHandle: TransportHandle | undefined;
  let stopAdapter: (() => Promise<void> | void) | undefined;
  let removeHostMetadata: (() => void) | undefined;

  const cleanupResources = async () => {
    removeHostMetadata?.();
    session.stop();
    await stopAdapter?.();
    await transportHandle?.close();
    await sidecar.close();
  };

  try {
    if (tunnelCmd) {
      const adapter = new CommandTunnelAdapter({ commandTemplate: tunnelCmd });
      transportHandle = await adapter.start({ localPort: started.port, streamId: session.id });
    } else if (tunnelMode === "cloudflare" || tunnelMode === "cf") {
      // Never auto-execute cloudflared from an untrusted target --workspace directory.
      let binaryPath = resolveCloudflaredBinary({ workspaceDir: TRUSTED_PEEKFEED_ROOT });
      if (!binaryPath && installTunnel) {
        binaryPath = await ensureCloudflaredBinary({
          workspaceDir: TRUSTED_PEEKFEED_ROOT,
          onLog: (m) => console.error(m),
        });
      }
      const adapter = new CloudflareTunnelAdapter({
        binaryPath,
        workspaceDir: TRUSTED_PEEKFEED_ROOT,
      });
      transportHandle = await adapter.start({ localPort: started.port, streamId: session.id });
    } else if (tunnelMode !== "none") {
      throw new Error(`Unknown --tunnel mode: "${tunnelMode}". Use "cloudflare" or "none".`);
    }

    if (transportHandle) {
      sidecar.setPublicBaseUrl(transportHandle.publicUrl);
    }

    const reportAdapterError = (err: Error) => {
      console.error(`[peekfeed] adapter error: ${err.message}`);
    };

    if (agent === "t3" && !t3Push) {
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
        stopAdapter = await adapter.watch(
          descriptor,
          (ev) => {
            session.ingest(ev);
          },
          reportAdapterError,
        );
      }
    } else if (agent !== "t3" && sessionPath) {
      let adapter: PublisherAdapter;
      let descriptor: SessionDescriptor;
      if (agent === "claude") {
        adapter = new ClaudeCodeAdapter();
        descriptor = ClaudeCodeAdapter.descriptorForFile(sessionPath);
      } else if (agent === "codex") {
        adapter = new CodexCliAdapter();
        descriptor = CodexCliAdapter.descriptorForFile(sessionPath);
      } else {
        adapter = new GenericJsonlAdapter({ filePath: sessionPath });
        descriptor = GenericJsonlAdapter.descriptorForFile(sessionPath);
      }

      if (shareAll) {
        const history = await adapter.readHistory(descriptor);
        for (const ev of history) {
          session.ingest(ev);
        }
      }
      stopAdapter = await adapter.watch(
        descriptor,
        (ev) => {
          session.ingest(ev);
        },
        reportAdapterError,
      );
    }
    removeHostMetadata = publishHostMetadata({
      localUrl: started.localUrl,
      hostToken: sidecar.hostToken,
      ingestUrl,
      t3IngestUrl,
      shareUrl: sidecar.shareUrl,
      startedAt: now,
    });
  } catch (err) {
    await cleanupResources();
    throw err;
  }

  const shareUrl = sidecar.shareUrl;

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
        localUrl: started.localUrl,
        tunnelActive: Boolean(transportHandle),
        contextUrl,
        hostUiUrl: started.hostUiUrl,
        hostControlUrl: `${started.localUrl}/api/host`,
        hostToken: sidecar.hostToken,
        ingestUrl,
        t3IngestUrl,
        hostMetaPath: DEFAULT_HOST_FILE,
        admissionMode,
        disclosureLevel: level,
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
      hostUiUrl: started.hostUiUrl,
      onStop: shutdown,
    });
    stopTui = tui.start();
    return;
  }

  console.log(`\npeekfeed sidecar running!`);
  console.log(`  Guest Share URL : ${shareUrl}${transportHandle ? " (online tunnel)" : " (local only)"}`);
  console.log(`  Host Preview UI : ${started.hostUiUrl} (local only)`);
  console.log(`  Admission       : ${admissionMode}`);
  console.log(`  Disclosure      : ${level} (rawStdout=OFF, subagentLogs=OFF)`);
  console.log(`  Cutoff          : ${shareAll ? "all" : "from_now"}`);
  console.log(`  .env literals   : ${envLiterals.length} values armed`);
  console.log(`\nPass to ANY agent (simplest):`);
  console.log(`  ${guestAgentPrompt}`);
  console.log(`\nOr connect via Read-only MCP:`);
  console.log(`  bun run src/cli.ts mcp ${shareUrl}`);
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
    for (const ev of events) {
      cursor = ev.seq;
      if (asJson) {
        console.log(JSON.stringify(ev));
      } else {
        const time = new Date(ev.ts).toISOString().slice(11, 19);
        console.log(`[${time}] #${ev.seq} (${ev.kind}) ${JSON.stringify(ev.payload)}`);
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
  console.error(`[peekfeed] Read-only MCP stdio server ready for ${shareUrl}`);
  serveMcpOverStdio(client);
}

async function runPicker(flags: Record<string, string | boolean>): Promise<void> {
  const workspaceDir = resolve(getStringFlag(flags, "workspace") ?? process.cwd());
  const portFlag = getStringFlag(flags, "port");
  const port = portFlag !== undefined ? Number(portFlag) : 0;
  const jsonOutput = flags.json === true;
  // Never auto-execute cloudflared from an untrusted --workspace directory.
  const tunnelBinaryPath = resolveCloudflaredBinary({ workspaceDir: TRUSTED_PEEKFEED_ROOT });
  const launcher = new PeekfeedLauncherServer({
    workspaceDir,
    port,
    tunnelBinaryPath,
    discoverOptions: {
      workspaceDir,
      includeDefaultAgentDirs: flags["no-default-dirs"] !== true,
    },
    renderHtml: renderLauncherPickerHtml,
  });

  const started = await launcher.start();
  if (jsonOutput) {
    console.log(
      JSON.stringify({
        pickerUrl: started.launcherUrl,
        launcherUrl: started.launcherUrl,
        localUrl: started.localUrl,
        port: started.port,
        workspaceDir: basename(workspaceDir),
        tunnelAvailable: Boolean(tunnelBinaryPath),
      }),
    );
  } else {
    console.log(`\npeekfeed — Local Session Picker (127.0.0.1 only)`);
    console.log(`  Open in browser: ${started.launcherUrl}`);
    console.log(`  Workspace:       ${basename(workspaceDir)}`);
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
  } else if (command === "ingest" && positionals[0] === "t3") {
    await runT3Ingest(flags);
  } else if (command === "watch") {
    await runWatch(positionals[0], flags);
  } else if (command === "mcp") {
    await runMcp(positionals[0], flags);
  } else if (command === "tunnel" && positionals[0] === "install") {
    const bin = await ensureCloudflaredBinary({
      workspaceDir: TRUSTED_PEEKFEED_ROOT,
      onLog: (m) => console.log(m),
    });
    console.log(`Installed: ${bin}`);
  } else {
    printHelp();
  }
}

if (import.meta.main) {
  main().catch((err) => {
    console.error(`[peekfeed] Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
