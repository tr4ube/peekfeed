import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { createHash, randomUUID } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  truncateSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  ClaudeCodeAdapter,
  ClaudeSessionParser,
  DEFAULT_MAX_PENDING_CLAUDE_ENTRIES,
} from "../src/adapters/claude.ts";
import {
  CodexCliAdapter,
  CodexSessionParser,
  DEFAULT_MAX_CODEX_PENDING_ENTRIES,
  MAX_PENDING_SUBAGENTS,
} from "../src/adapters/codex.ts";
import { verifyEventWorkspaceContainment } from "../src/adapters/drift-guard.ts";
import { GenericJsonlAdapter, parseGenericEventLine } from "../src/adapters/generic.ts";
import {
  JsonlFileTailer,
  SourceLostError,
  streamCompleteJsonlLinesFromFd,
} from "../src/adapters/jsonl-tailer.ts";
import {
  DEFAULT_DISCLOSURE_CONFIG,
  type ProjectedStreamEvent,
  type RawAgentEvent,
} from "../src/core/model.ts";
import { evaluateScope, sliceEventsForScope } from "../src/core/scope.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { PathSourceBlocklist } from "../src/security/blocklist.ts";
import { RedactionPipeline } from "../src/security/projection.ts";
import { PeekfeedPublisherMcpServer } from "../src/mcp/publisher-server.ts";
import {
  PeekfeedLauncherServer,
  PreCutoffPendingTracker,
  type ActiveShareSummary,
  type LauncherAddress,
  type LauncherServerOptions,
} from "../src/server/launcher.ts";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";

function writeJsonl(path: string, updatedAt: number, ...records: unknown[]): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, records.map((r) => JSON.stringify(r) + "\n").join(""), "utf8");
  utimesSync(path, updatedAt / 1000, updatedAt / 1000);
  return path;
}

async function waitFor(predicate: () => boolean | Promise<boolean>, timeoutMs = 2500): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 30));
  }
  throw new Error("Timed out waiting for condition");
}

async function rawHttpRequest(
  port: number,
  options: { method?: string; path: string; headers?: Record<string, string>; body?: string },
): Promise<{ status: number; body: string }> {
  return new Promise((resolveReq, rejectReq) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        method: options.method ?? "GET",
        path: options.path,
        headers: {
          Host: `127.0.0.1:${port}`,
          ...options.headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.once("end", () =>
          resolveReq({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    req.once("error", rejectReq);
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

async function bootstrapLauncher(started: LauncherAddress) {
  const res = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: started.localUrl,
      "Sec-Fetch-Site": "same-origin",
    },
    body: JSON.stringify({ bootstrap: started.bootstrapToken }),
  });
  expect(res.status).toBe(200);
  const { sessionBearer } = (await res.json()) as { sessionBearer: string };
  const getHeaders = {
    Authorization: `Bearer ${sessionBearer}`,
    "Sec-Fetch-Site": "same-origin",
  };
  const postHeaders = {
    ...getHeaders,
    "Content-Type": "application/json",
    Origin: started.localUrl,
  };
  return { sessionBearer, getHeaders, postHeaders };
}

async function knockGuest(localUrl: string): Promise<string> {
  const res = await fetch(`${localUrl}/api/knock`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ guestName: "Synthetic Viewer" }),
  });
  expect(res.status).toBe(201);
  const { guestToken } = (await res.json()) as { guestToken: string };
  return guestToken;
}

async function fetchGuestEvents(localUrl: string, guestToken: string): Promise<ProjectedStreamEvent[]> {
  const res = await fetch(`${localUrl}/api/stream/events`, {
    headers: { Authorization: `Bearer ${guestToken}` },
  });
  expect(res.status).toBe(200);
  const data = (await res.json()) as { events: ProjectedStreamEvent[] };
  return data.events;
}

async function fetchGuestStatus(localUrl: string, guestToken: string) {
  const res = await fetch(`${localUrl}/api/stream/status`, {
    headers: { Authorization: `Bearer ${guestToken}` },
  });
  expect(res.status).toBe(200);
  return (await res.json()) as {
    subagents: Array<{ childId: string; title: string; status: string; finalSummary?: string }>;
    currentGoal?: string;
    state: string;
  };
}

let root: string;
let workspaceDir: string;
let otherWorkspaceDir: string;
let claudeDir: string;
let codexDir: string;
let launcher: PeekfeedLauncherServer | undefined;
let launchers: PeekfeedLauncherServer[] = [];

beforeEach(() => {
  launchers = [];
  root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-launcher-parser-state-")));
  workspaceDir = join(root, "repo-alpha");
  otherWorkspaceDir = join(root, "repo-beta");
  claudeDir = join(root, "claude-projects");
  codexDir = join(root, "codex-sessions");
  mkdirSync(join(workspaceDir, ".git"), { recursive: true, mode: 0o755 });
  mkdirSync(join(workspaceDir, "sub"), { recursive: true });
  mkdirSync(join(otherWorkspaceDir, ".git"), { recursive: true });
});

afterEach(async () => {
  try {
    for (const instance of launchers.splice(0).reverse()) {
      await instance.close();
    }
  } finally {
    launcher = undefined;
    rmSync(root, { recursive: true, force: true });
  }
});

function createLauncher(overrides: Partial<LauncherServerOptions> = {}): PeekfeedLauncherServer {
  const index = launchers.length + 1;
  launcher = new PeekfeedLauncherServer({
    workspaceDir,
    discoverOptions: {
      workspaceDir,
      claudeProjectsDir: claudeDir,
      codexSessionsDir: codexDir,
      genericDirs: [],
      includeDefaultAgentDirs: false,
    },
    consentConfigDir: join(root, "config", "peekfeed"),
    controlFilePath: join(root, "runtime", `peekfeed-${index}`, "launcher.json"),
    renderHtml: renderLauncherPickerHtml,
    tunnelBinaryPath: join(root, "absent-cloudflared"),
    verifyRetryDelayMs: 10,
    ...overrides,
  });
  launchers.push(launcher);
  return launcher;
}

async function closeLauncher(instance: PeekfeedLauncherServer | undefined): Promise<void> {
  if (!instance) return;
  const idx = launchers.indexOf(instance);
  if (idx !== -1) {
    launchers.splice(idx, 1);
  }
  if (launcher === instance) {
    launcher = undefined;
  }
  await instance.close();
}

describe("launcher shared history + live parser state", () => {
  test.each([
    { scenario: "matched completion", escapingFile: undefined, matched: true },
    { scenario: "escaping primary file", escapingFile: "main.ts", matched: true },
    { scenario: "escaping touched file", escapingFile: "result.ts", matched: true },
    { scenario: "unmatched completion", escapingFile: undefined, matched: false },
  ])("Codex launcher checks the completion base: $scenario", async ({ escapingFile, matched }) => {
    const src = join(workspaceDir, "src");
    const outside = join(otherWorkspaceDir, "outside.ts");
    mkdirSync(join(src, "src"), { recursive: true });
    writeFileSync(outside, "synthetic outside");
    for (const path of [join(workspaceDir, "main.ts"), join(workspaceDir, "result.ts"), join(src, "src", "result.ts")]) {
      symlinkSync(outside, path);
    }
    for (const file of ["main.ts", "result.ts"]) {
      const target = join(src, file);
      if (file === escapingFile) symlinkSync(outside, target);
      else writeFileSync(target, "synthetic inside");
    }
    const now = Date.now();
    const start = {
      timestamp: now - 3_000,
      type: "event_msg",
      payload: { type: "exec_command_begin", call_id: "synthetic-call", cwd: "src" },
    };
    const end = {
      timestamp: now - 2_000,
      type: "event_msg",
      payload: {
        type: "exec_command_end", call_id: "synthetic-call", file_path: "main.ts", touched_files: ["result.ts"],
      },
    };
    const rollout = writeJsonl(
      join(codexDir, "rollout-completion-base.jsonl"),
      now,
      ...(matched ? [start] : []),
      end,
      // Discovery can read metadata later in the transcript. The earlier call has no session cwd.
      { timestamp: now - 1_000, type: "session_meta", payload: { cwd: workspaceDir } },
    );
    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const pin = sessions.find((s) => s.agent === "codex")!.pin;
    const previewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ pin, disclosure: "activity_plus_chat" }),
    });
    if (!matched || escapingFile) {
      expect(previewRes.status).toBe(422);
      expect(await previewRes.json()).toMatchObject({ code: "workspace_drift" });
      return;
    }

    expect(previewRes.status).toBe(200);
    const { previewId } = (await previewRes.json()) as { previewId: string };
    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
        admissionMode: "auto",
        shareAll: true,
        previewId,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    expect(share.paused).toBe(false);
    const guest = await knockGuest(share.localUrl);
    expect((await fetchGuestEvents(share.localUrl, guest)).map((ev) => ev.id)).toContain("codex-2:out");

    // Once the call is consumed, a repeated completion has no retained base.
    appendFileSync(rollout, JSON.stringify({ ...end, timestamp: Date.now() }) + "\n");
    await waitFor(async () => {
      const res = await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders });
      const active = (await res.json()) as { share?: ActiveShareSummary };
      return active.share?.pauseReason === "workspace_drift";
    });
  });

  test("Claude shareAll=true carries pendingTools, pendingSubagents, and lineSeq into live tailing", async () => {
    const now = Date.now();
    const sessPath = writeJsonl(
      join(claudeDir, "proj-alpha", "claude-shared.jsonl"),
      now,
      // UUID-less history record -> claude-1:asst
      {
        type: "assistant",
        cwd: workspaceDir,
        timestamp: now - 5000,
        message: { role: "assistant", content: "History uuid-less message" },
      },
      // In-flight Bash tool_use + Task subagent started in history
      {
        type: "assistant",
        uuid: "hist-tools",
        cwd: workspaceDir,
        timestamp: now - 4000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-bash-1",
              name: "Bash",
              input: { command: "bun test", description: "Run unit tests" },
            },
            {
              type: "tool_use",
              id: "tu-sub-1",
              name: "Task",
              input: { description: "Audit parser state", prompt: "Verify handoff" },
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);

    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const claudeSess = sessions.find((s) => s.agent === "claude");
    expect(claudeSess).toBeDefined();

    const preview = (await (
      await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: claudeSess!.pin, disclosure: "activity_plus_chat" }),
      })
    ).json()) as { previewId: string };

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: claudeSess!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: preview.previewId,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Append live tool_result for both history calls + another UUID-less assistant message
    const liveRecords = [
      {
        type: "user",
        uuid: "live-results",
        cwd: workspaceDir,
        timestamp: Date.now() + 100,
        message: {
          role: "user",
          content: [
            { type: "tool_result", tool_use_id: "tu-bash-1", content: "All tests passed" },
            { type: "tool_result", tool_use_id: "tu-sub-1", content: "Parser handoff verified" },
          ],
        },
      },
      {
        type: "assistant",
        cwd: workspaceDir,
        timestamp: Date.now() + 200,
        message: { role: "assistant", content: "Live uuid-less message" },
      },
    ];
    appendFileSync(sessPath, liveRecords.map((r) => JSON.stringify(r) + "\n").join(""), "utf8");

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "Live uuid-less message");
    });

    // Pending tool_use from history completed live (not dropped)
    const completedTool = events.find(
      (e) => e.kind === "activity" && e.payload.summary.includes("Run unit tests") && e.payload.summary.includes("completed"),
    );
    expect(completedTool).toBeDefined();

    // Pending Task subagent from history completed live (not dropped)
    const completedSub = events.find(
      (e) => e.kind === "subagent_summary" && e.payload.childId === "tu-sub-1" && e.payload.status === "done",
    );
    expect(completedSub).toBeDefined();

    const status = await fetchGuestStatus(share.localUrl, guestToken);
    expect(status.subagents.some((s) => s.childId === "tu-sub-1" && s.status === "done")).toBe(true);

    // UUID-less history and live records must not collide on claude-1:asst
    const histMsg = events.find((e) => e.kind === "chat" && e.payload.text === "History uuid-less message");
    const liveMsg = events.find((e) => e.kind === "chat" && e.payload.text === "Live uuid-less message");
    expect(histMsg).toBeDefined();
    expect(liveMsg).toBeDefined();
    expect(histMsg!.id).toBe("claude-1:asst");
    expect(liveMsg!.id).not.toBe(histMsg!.id);
    expect(liveMsg!.id).toBe("claude-4:asst");
  });

  test("Codex shareAll=true preserves session_meta cwd/context, pendingCalls, and monotonic seq into live tailing", async () => {
    const now = Date.now();
    const rolloutPath = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-shared.jsonl"),
      now,
      {
        timestamp: now - 5000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/codex-shared" } },
      },
      {
        timestamp: now - 4000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-hist-1",
          name: "shell",
          arguments: JSON.stringify({ command: "bun --version" }),
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);

    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const preview = (await (
      await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin: codexSess!.pin, disclosure: "activity_plus_chat" }),
      })
    ).json()) as { previewId: string };

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: preview.previewId,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Append live completion for history call-hist-1 + a live relative-path tool call proving session_meta cwd survived
    const liveRecords = [
      {
        timestamp: Date.now() + 100,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-hist-1",
          output: "1.4.4",
        },
      },
      {
        timestamp: Date.now() + 200,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-live-2",
          name: "read_file",
          arguments: JSON.stringify({ workdir: "sub", file_path: "app.ts" }),
        },
      },
    ];
    appendFileSync(rolloutPath, liveRecords.map((r) => JSON.stringify(r) + "\n").join(""), "utf8");

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    });

    // History call start was codex-2:call; live completion must be emitted with codex-3:out (no codex-1 collision)
    const histCall = events.find((e) => e.id === "codex-2:call");
    const liveOut = events.find((e) => e.kind === "activity" && e.payload.summary.includes("completed"));
    const liveRead = events.find((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    expect(histCall).toBeDefined();
    expect(liveOut).toBeDefined();
    expect(liveOut!.id).toBe("codex-3:out");
    expect(liveRead).toBeDefined();
    expect(liveRead!.id).toBe("codex-4:call");
    // Proves session_meta cwd (workspaceDir/sub) stayed active across history -> live
    expect(liveRead!.payload.filePath).toBe("sub/app.ts");
  });

  test("Codex shareAll=false (from_now) primes pre-cutoff state: sanitizes pre-cutoff command text, preserves blocklist, and detects drift on out-of-workspace pre-cutoff call", async () => {
    const now = Date.now();
    const preCutoffMarker = "PRE_CUTOFF_SYNTHETIC_CMD_MARKER_9412";
    const inWsRollout = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-from-now-ok.jsonl"),
      now,
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/from-now" } },
      },
      {
        timestamp: now - 20_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-pre-ok",
          name: "shell",
          arguments: JSON.stringify({ command: `echo ${preCutoffMarker}` }),
        },
      },
      {
        timestamp: now - 19_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-pre-env",
          name: "shell",
          arguments: JSON.stringify({ command: "cat .env" }),
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);

    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    // Start from_now (shareAll: false)
    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    expect(share.paused).toBe(false);
    const guestToken = await knockGuest(share.localUrl);

    // Pre-cutoff history must not be emitted
    expect(await fetchGuestEvents(share.localUrl, guestToken)).toHaveLength(0);

    // Append live completions for pre-cutoff calls (normal + .env blocked) + live relative file call
    appendFileSync(
      inWsRollout,
      [
        {
          timestamp: Date.now() + 200,
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-pre-ok", output: "ready" },
        },
        {
          timestamp: Date.now() + 250,
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-pre-env", output: "SECRET=1" },
        },
        {
          timestamp: Date.now() + 300,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-after-ok",
            name: "read_file",
            arguments: JSON.stringify({ workdir: "sub", file_path: "live.ts" }),
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    });

    // Live completion of pre-cutoff call is emitted with generic summary and NO pre-cutoff command/marker
    const preCompletion = events.find((e) => e.kind === "activity" && e.payload.toolName === "shell");
    expect(preCompletion).toBeDefined();
    expect(preCompletion!.payload.summary).toBe("shell (completed)");
    expect(preCompletion!.payload.command).toBeUndefined();
    expect(JSON.stringify(events)).not.toContain(preCutoffMarker);
    // Pre-cutoff `cat .env` completion must still be blocked by PathSourceBlocklist (only 1 shell completion)
    expect(events.filter((e) => e.kind === "activity" && e.payload.toolName === "shell")).toHaveLength(1);
    const liveRead = events.find((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    expect(liveRead?.payload.filePath).toBe("sub/live.ts");

    await launcher!.close();
    launcher = undefined;

    // Now test pre-cutoff out-of-workspace call completing live -> must NOT trip drift on start,
    // and MUST trip workspace_drift when the live completion arrives (even though its command would be sanitized).
    const driftCodexDir = join(root, "codex-drift");
    const driftRollout = writeJsonl(
      join(driftCodexDir, "2026", "12", "06", "rollout-from-now-drift.jsonl"),
      Date.now(),
      {
        timestamp: Date.now() - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
      {
        timestamp: Date.now() - 20_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-pre-outside",
          name: "shell",
          arguments: JSON.stringify({
            command: "echo PRE_CUTOFF_OUTSIDE_MARKER_7731",
            workdir: otherWorkspaceDir,
          }),
        },
      },
    );

    const driftStarted = await createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty"),
        codexSessionsDir: driftCodexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const driftAuth = await bootstrapLauncher(driftStarted);
    const driftSessions = (await (
      await fetch(`${driftStarted.localUrl}/api/launcher/sessions`, { headers: driftAuth.getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const driftPin = driftSessions.sessions[0]!.pin;

    const driftStartRes = await fetch(`${driftStarted.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: driftAuth.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: driftPin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(driftStartRes.status).toBe(200);
    const driftShare = (await driftStartRes.json()) as ActiveShareSummary;
    expect(driftShare.paused).toBe(false);
    const driftGuest = await knockGuest(driftShare.localUrl);

    // Now the pre-cutoff outside-workspace call completes live -> must trigger workspace_drift!
    appendFileSync(
      driftRollout,
      JSON.stringify({
        timestamp: Date.now() + 200,
        type: "response_item",
        payload: { type: "function_call_output", call_id: "call-pre-outside", output: "secret-dir" },
      }) + "\n",
      "utf8",
    );

    let activeState: { active: boolean; share?: ActiveShareSummary } = { active: false };
    await waitFor(async () => {
      activeState = (await (
        await fetch(`${driftStarted.localUrl}/api/launcher/active`, { headers: driftAuth.getHeaders })
      ).json()) as { active: boolean; share?: ActiveShareSummary };
      return activeState.share?.paused === true;
    });

    expect(activeState.share?.pauseReason).toBe("workspace_drift");
    // Drifted completion must never have been emitted to guests
    expect(await fetchGuestEvents(driftShare.localUrl, driftGuest)).toHaveLength(0);
  });

  test("Claude shareAll=false (from_now) strips pre-cutoff tool command/description and subagent title on live completion", async () => {
    const now = Date.now();
    const preCmdMarker = "CLAUDE_PRE_CUTOFF_CMD_MARKER_5521";
    const preDescMarker = "CLAUDE_PRE_CUTOFF_DESC_MARKER_8832";
    const preSubMarker = "CLAUDE_PRE_CUTOFF_SUB_TITLE_4410";
    const sessPath = writeJsonl(
      join(claudeDir, "proj-alpha", "claude-from-now-sanitize.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "pre-u1",
        cwd: workspaceDir,
        timestamp: now - 10_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-pre-bash",
              name: "Bash",
              input: { command: `echo ${preCmdMarker}`, description: preDescMarker },
            },
            {
              type: "tool_use",
              id: "tu-pre-sub",
              name: "Task",
              input: { description: preSubMarker, prompt: "Pre-cutoff hidden prompt" },
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const claudeSess = sessions.find((s) => s.agent === "claude");
    expect(claudeSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: claudeSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Append live tool_use + live tool_results completing both pre-cutoff and post-cutoff calls
    appendFileSync(
      sessPath,
      [
        {
          type: "assistant",
          uuid: "live-u1",
          cwd: workspaceDir,
          timestamp: Date.now() + 100,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "tu-live-bash",
                name: "Bash",
                input: { command: "echo LIVE_OK", description: "Live visible step" },
              },
            ],
          },
        },
        {
          type: "user",
          uuid: "live-u2",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "tu-pre-bash", content: "pre done" },
              { type: "tool_result", tool_use_id: "tu-pre-sub", content: "sub done" },
              { type: "tool_result", tool_use_id: "tu-live-bash", content: "live done" },
            ],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "activity" && e.payload.summary.includes("Live visible step") && e.payload.summary.includes("completed"));
    });

    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(preCmdMarker);
    expect(serialized).not.toContain(preDescMarker);
    expect(serialized).not.toContain(preSubMarker);

    const preBashDone = events.find((e) => e.id === "live-u2:res:1" && e.kind === "activity");
    expect(preBashDone).toBeDefined();
    expect(preBashDone!.kind === "activity" && preBashDone!.payload.summary).toBe("Bash (completed)");
    expect(preBashDone!.kind === "activity" && preBashDone!.payload.command).toBeUndefined();

    const preSubDone = events.find((e) => e.id === "live-u2:subdone:2" && e.kind === "subagent_summary");
    expect(preSubDone).toBeDefined();
    expect(preSubDone!.kind === "subagent_summary" && preSubDone!.payload.title).toBe("Subagent");

    // Post-cutoff live call still retains its live summary/command
    const liveBashDone = events.find((e) => e.id === "live-u2:res:3" && e.kind === "activity");
    expect(liveBashDone).toBeDefined();
    expect(liveBashDone!.kind === "activity" && liveBashDone!.payload.summary).toContain("Live visible step");
  });

  test("Codex shareAll=false streams past byte 65,536 to pick up late turn_context cwd drift and fails closed when exceeding maxPrimeBytes", async () => {
    const largeCodexDir = join(root, "codex-large-drift");
    const now = Date.now();
    const padding = "x".repeat(1024);
    const records: unknown[] = [
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/large-prime" } },
      },
    ];
    // Push > 75 KiB of pre-cutoff records so the turn_context cwd change sits strictly after byte 65,536.
    for (let i = 0; i < 75; i += 1) {
      records.push({
        timestamp: now - 25_000 + i,
        type: "response_item",
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: `pad-${i}-${padding}` }],
        },
      });
    }
    // Late turn_context after byte 65,536 switches session cwd outside workspaceDir.
    records.push({
      timestamp: now - 1_000,
      type: "turn_context",
      payload: { cwd: otherWorkspaceDir },
    });

    const rolloutPath = writeJsonl(
      join(largeCodexDir, "2026", "12", "06", "rollout-large-drift.jsonl"),
      now,
      ...records,
    );
    expect(statSync(rolloutPath).size).toBeGreaterThan(70 * 1024);

    // Set maxPreviewBytes smaller than the rollout file to confirm from_now streams beyond both maxPreviewBytes and 64 KiB.
    const started = await createLauncher({
      maxPreviewBytes: 2048,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty"),
        codexSessionsDir: largeCodexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string }> };

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessions[0]!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    // Priming streams past 64 KiB, observes the drifted late turn_context cwd, and fails closed immediately.
    expect(share.paused).toBe(true);
    expect(share.pauseReason).toBe("workspace_drift");
    const guestToken = await knockGuest(share.localUrl);

    // Appending a live relative-path call under the drifted cwd must NEVER reach guests.
    appendFileSync(
      rolloutPath,
      JSON.stringify({
        timestamp: Date.now() + 200,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-late-rel",
          name: "read_file",
          arguments: JSON.stringify({ file_path: "outside.ts" }),
        },
      }) + "\n",
      "utf8",
    );

    const activeState = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean; share?: ActiveShareSummary };
    expect(activeState.share?.paused).toBe(true);
    expect(activeState.share?.pauseReason).toBe("workspace_drift");
    // Drifted live event must NEVER have reached guests
    expect(await fetchGuestEvents(share.localUrl, guestToken)).toHaveLength(0);

    await launcher!.close();
    launcher = undefined;

    // Now test exceeding maxPrimeBytes -> rejects cleanly with 413 transcript_too_large (not workspace_drift)
    // and commits no share.
    const cappedStarted = await createLauncher({
      maxPrimeBytes: 4096,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty"),
        codexSessionsDir: largeCodexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const cappedAuth = await bootstrapLauncher(cappedStarted);
    const cappedSessions = (await (
      await fetch(`${cappedStarted.localUrl}/api/launcher/sessions`, { headers: cappedAuth.getHeaders })
    ).json()) as { sessions: Array<{ pin: string }> };

    const cappedStartRes = await fetch(`${cappedStarted.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: cappedAuth.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: cappedSessions.sessions[0]!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(cappedStartRes.status).toBe(413);
    const cappedBody = (await cappedStartRes.json()) as { error: string; code?: string };
    expect(cappedBody.code).toBe("transcript_too_large");
    expect(cappedBody.code).not.toBe("workspace_drift");
    expect(cappedBody.error).not.toContain("workspace_drift");

    const cappedActive = (await (
      await fetch(`${cappedStarted.localUrl}/api/launcher/active`, { headers: cappedAuth.getHeaders })
    ).json()) as { active: boolean; share?: ActiveShareSummary };
    expect(cappedActive.active).toBe(false);
    expect(cappedActive.share).toBeUndefined();
  });

  test("from_now suppresses a crossing incomplete trailing record while preserving parser state, tracking, and drift containment", async () => {
    // Part 1: Timestamp-less Generic JSONL record written WITHOUT trailing '\n' before from_now start.
    const genericPath = join(workspaceDir, ".peekfeed", "crossing-generic.jsonl");
    mkdirSync(dirname(genericPath), { mode: 0o700 });
    const preCutoffGenericMarker = "PRE_CUTOFF_CROSSING_GENERIC_6142";
    const liveGenericMarker = "LIVE_AFTER_CROSSING_GENERIC_6143";
    // Write WITHOUT '\n' so consumedOffset (0) < snapshotSize
    writeFileSync(
      genericPath,
      JSON.stringify({
        kind: "message",
        role: "assistant",
        text: preCutoffGenericMarker,
        context: { repoPath: workspaceDir },
      }),
      "utf8",
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const genericSess = sessions.find((s) => s.agent === "generic");
    expect(genericSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: genericSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    expect(share.paused).toBe(false);
    const guestToken = await knockGuest(share.localUrl);

    // Complete the crossing pre-cutoff record with '\n' AND append a second live record (also timestamp-less)
    appendFileSync(
      genericPath,
      "\n" +
        JSON.stringify({
          kind: "message",
          role: "assistant",
          text: liveGenericMarker,
          context: { repoPath: workspaceDir },
        }) +
        "\n",
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === liveGenericMarker);
    });
    await new Promise((r) => setTimeout(r, 80));
    events = await fetchGuestEvents(share.localUrl, guestToken);

    // Guest MUST receive ONLY the second live record — never the crossing pre-cutoff record!
    expect(events).toHaveLength(1);
    expect(events[0]!.kind).toBe("chat");
    expect(events[0]!.kind === "chat" && events[0]!.payload.text).toBe(liveGenericMarker);
    // Parser seq advanced across the suppressed crossing record (generic-1 -> generic-2)
    expect(events[0]!.id).toBe("generic-2");
    expect(JSON.stringify(events)).not.toContain(preCutoffGenericMarker);

    await launcher!.close();
    launcher = undefined;

    // Part 2: Codex crossing incomplete trailing function_call (timestamp-less, no '\n')
    // Must stay suppressed on completion of '\n', preserve parser state + PreCutoffPendingTracker
    // so its later live output is emitted sanitized, and still detect drift if out-of-workspace.
    const crossingCodexDir = join(root, "codex-crossing");
    const crossingRollout = join(crossingCodexDir, "2026", "12", "06", "rollout-crossing.jsonl");
    mkdirSync(dirname(crossingRollout), { recursive: true });
    const crossingCmdMarker = "PRE_CUTOFF_CROSSING_CMD_7290";
    const metaLine =
      JSON.stringify({
        timestamp: Date.now() - 10_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/crossing" } },
      }) + "\n";
    // Incomplete trailing function_call WITHOUT timestamp and WITHOUT '\n'
    const crossingCallPrefix = JSON.stringify({
      type: "response_item",
      payload: {
        type: "function_call",
        call_id: "call-crossing-1",
        name: "shell",
        arguments: JSON.stringify({ command: `echo ${crossingCmdMarker}` }),
      },
    });
    writeFileSync(crossingRollout, metaLine + crossingCallPrefix, "utf8");

    const codexStarted = await createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty-cross"),
        codexSessionsDir: crossingCodexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const codexAuth = await bootstrapLauncher(codexStarted);
    const codexSessions = (await (
      await fetch(`${codexStarted.localUrl}/api/launcher/sessions`, { headers: codexAuth.getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = codexSessions.sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const codexStartRes = await fetch(`${codexStarted.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: codexAuth.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(codexStartRes.status).toBe(200);
    const codexShare = (await codexStartRes.json()) as ActiveShareSummary;
    expect(codexShare.paused).toBe(false);
    const codexGuest = await knockGuest(codexShare.localUrl);

    // Finish the crossing call with '\n', then append its live completion + a live assistant message
    appendFileSync(
      crossingRollout,
      "\n" +
        [
          {
            timestamp: Date.now() + 100,
            type: "response_item",
            payload: { type: "function_call_output", call_id: "call-crossing-1", output: "ok" },
          },
          {
            timestamp: Date.now() + 200,
            type: "response_item",
            payload: {
              type: "message",
              role: "assistant",
              content: [{ type: "output_text", text: "Post-crossing live message" }],
            },
          },
        ]
          .map((r) => JSON.stringify(r) + "\n")
          .join(""),
      "utf8",
    );

    let codexEvents: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      codexEvents = await fetchGuestEvents(codexShare.localUrl, codexGuest);
      return codexEvents.some((e) => e.kind === "chat" && e.payload.text === "Post-crossing live message");
    });

    // The crossing call start itself must NOT have been published, while its live completion
    // IS emitted (parser state preserved) with its pre-cutoff command sanitized (tracker updated).
    const shellEvents = codexEvents.filter((e) => e.kind === "activity" && e.payload.toolName === "shell");
    expect(shellEvents).toHaveLength(1);
    expect(shellEvents[0]!.payload.summary).toBe("shell (completed)");
    expect(shellEvents[0]!.payload.command).toBeUndefined();
    expect(JSON.stringify(codexEvents)).not.toContain(crossingCmdMarker);

    await launcher!.close();
    launcher = undefined;

    // Part 3: A crossing incomplete trailing record referencing an out-of-workspace path
    // MUST still trip workspace_drift when its '\n' arrives, without publishing to guests.
    const driftCrossCodexDir = join(root, "codex-crossing-drift");
    const driftCrossRollout = join(driftCrossCodexDir, "2026", "12", "06", "rollout-crossing-drift.jsonl");
    mkdirSync(dirname(driftCrossRollout), { recursive: true });
    writeFileSync(
      driftCrossRollout,
      JSON.stringify({
        timestamp: Date.now() - 10_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      }) +
        "\n" +
        // Incomplete crossing call (no '\n') pointing at otherWorkspaceDir
        JSON.stringify({
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-crossing-drift",
            name: "shell",
            arguments: JSON.stringify({ command: "ls", workdir: otherWorkspaceDir }),
          },
        }),
      "utf8",
    );

    const driftCrossStarted = await createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty-cross-drift"),
        codexSessionsDir: driftCrossCodexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const driftCrossAuth = await bootstrapLauncher(driftCrossStarted);
    const driftCrossSessions = (await (
      await fetch(`${driftCrossStarted.localUrl}/api/launcher/sessions`, { headers: driftCrossAuth.getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const driftCrossStartRes = await fetch(`${driftCrossStarted.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: driftCrossAuth.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: driftCrossSessions.sessions[0]!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(driftCrossStartRes.status).toBe(200);
    const driftCrossShare = (await driftCrossStartRes.json()) as ActiveShareSummary;
    expect(driftCrossShare.paused).toBe(false);
    const driftCrossGuest = await knockGuest(driftCrossShare.localUrl);

    // Complete the out-of-workspace crossing record -> must pause with workspace_drift!
    appendFileSync(driftCrossRollout, "\n", "utf8");

    let driftCrossActive: { active: boolean; share?: ActiveShareSummary } = { active: false };
    await waitFor(async () => {
      driftCrossActive = (await (
        await fetch(`${driftCrossStarted.localUrl}/api/launcher/active`, { headers: driftCrossAuth.getHeaders })
      ).json()) as { active: boolean; share?: ActiveShareSummary };
      return driftCrossActive.share?.paused === true;
    });
    expect(driftCrossActive.share?.pauseReason).toBe("workspace_drift");
    expect(await fetchGuestEvents(driftCrossShare.localUrl, driftCrossGuest)).toHaveLength(0);
  });

  test("Codex shareAll=false (from_now) sanitizes live completions referencing parser-generated fallback call IDs", async () => {
    const now = Date.now();
    const fallbackCmdMarker = "FALLBACK_PRE_CUTOFF_CMD_9911";
    const fallbackSubMarker = "FALLBACK_PRE_CUTOFF_SUB_8822";
    const fallbackDoneBeforeCutoffMarker = "FALLBACK_ALREADY_DONE_7700";

    const fallbackCodexDir = join(root, "codex-fallback-ids");
    const rolloutPath = writeJsonl(
      join(fallbackCodexDir, "2026", "12", "06", "rollout-fallback-ids.jsonl"),
      now,
      // seq 1: session_meta
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/fallback-ids" } },
      },
      // seq 2: function_call WITHOUT call_id -> fallback callId = "codex-2" (completed BEFORE cutoff)
      {
        timestamp: now - 25_000,
        type: "response_item",
        payload: {
          type: "function_call",
          name: "shell",
          arguments: JSON.stringify({ command: `echo ${fallbackDoneBeforeCutoffMarker}` }),
        },
      },
      // seq 3: completes "codex-2" before cutoff
      {
        timestamp: now - 24_000,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "codex-2",
          output: "done pre-cutoff",
        },
      },
      // seq 4: function_call WITHOUT call_id -> fallback callId = "codex-4" (still pending at cutoff!)
      {
        timestamp: now - 20_000,
        type: "response_item",
        payload: {
          type: "function_call",
          name: "shell",
          arguments: JSON.stringify({ command: `echo ${fallbackCmdMarker}` }),
        },
      },
      // seq 5: spawn_agent function_call WITHOUT call_id -> fallback callId = "codex-5" (pending at cutoff!)
      {
        timestamp: now - 19_000,
        type: "response_item",
        payload: {
          type: "function_call",
          name: "spawn_agent",
          arguments: JSON.stringify({ role: fallbackSubMarker, task: "Pre-cutoff hidden task" }),
        },
      },
      // seq 6: exec_command_begin WITHOUT call_id -> fallback callId = "codex-6" with blocked `.env` command
      {
        timestamp: now - 18_000,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          command: "cat .env",
        },
      },
    );

    const started = await createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty-fallback"),
        codexSessionsDir: fallbackCodexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    expect(share.paused).toBe(false);
    const guestToken = await knockGuest(share.localUrl);

    // Append live completions referencing the parser-generated fallback IDs + a live post-cutoff call
    appendFileSync(
      rolloutPath,
      [
        {
          timestamp: Date.now() + 100,
          type: "response_item",
          payload: { type: "function_call_output", call_id: "codex-4", output: "fallback tool ok" },
        },
        {
          timestamp: Date.now() + 150,
          type: "response_item",
          payload: { type: "function_call_output", call_id: "codex-5", output: "fallback subagent ok" },
        },
        {
          timestamp: Date.now() + 200,
          type: "event_msg",
          payload: { type: "exec_command_end", call_id: "codex-6", stdout: "SYNTHETIC_SECRET=1" },
        },
        {
          timestamp: Date.now() + 250,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-live-after-fallback",
            name: "read_file",
            arguments: JSON.stringify({ file_path: "sub/after.ts" }),
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    });

    const serialized = JSON.stringify(events);
    // Neither pre-cutoff fallback command nor pre-cutoff fallback subagent title may leak
    expect(serialized).not.toContain(fallbackCmdMarker);
    expect(serialized).not.toContain(fallbackSubMarker);
    expect(serialized).not.toContain(fallbackDoneBeforeCutoffMarker);

    // Live completion of fallback call codex-4 is sanitized to generic summary with no command
    const shellCompletions = events.filter((e) => e.kind === "activity" && e.payload.toolName === "shell");
    expect(shellCompletions).toHaveLength(1);
    expect(shellCompletions[0]!.payload.summary).toBe("shell (completed)");
    expect(shellCompletions[0]!.payload.command).toBeUndefined();

    // Live completion of fallback subagent codex-5 is sanitized to generic "Subagent" title and opaque childId
    expect(serialized).not.toContain("codex-5");
    const subEvents = events.filter((e) => e.kind === "subagent_summary");
    expect(subEvents).toHaveLength(1);
    expect(subEvents[0]!.kind === "subagent_summary" && subEvents[0]!.payload.title).toBe("Subagent");
    expect(subEvents[0]!.kind === "subagent_summary" && subEvents[0]!.payload.childId).toMatch(
      /^pre-cutoff-child-\d+$/,
    );

    // Live completion of fallback exec_command codex-6 (`cat .env`) is still blocked by PathSourceBlocklist
    expect(events.filter((e) => e.kind === "activity" && e.payload.toolName === "exec_command")).toHaveLength(0);

    // Live post-cutoff call still publishes normally with session_meta context intact
    const liveRead = events.find((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    expect(liveRead?.kind === "activity" && liveRead.payload.filePath).toBe("sub/after.ts");
  });

  test("Claude shareAll=false (from_now) catches workspace_drift when a pre-cutoff shell tool or subagent started outside workspace completes live with in-workspace cwd", async () => {
    const now = Date.now();
    // Part 1: Pre-cutoff Claude Bash tool (no filePath) started in otherWorkspaceDir, completed live in workspaceDir
    const driftClaudeDir = join(root, "claude-pre-cwd-drift");
    const sessPath = writeJsonl(
      join(driftClaudeDir, "proj-alpha", "claude-pre-cwd-drift.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "pre-in-ws",
        cwd: workspaceDir,
        timestamp: now - 20_000,
        message: { role: "assistant", content: "Started in shared workspace" },
      },
      {
        type: "assistant",
        uuid: "pre-out-bash",
        cwd: otherWorkspaceDir,
        timestamp: now - 10_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-pre-outside-bash",
              name: "Bash",
              input: { command: "ls -la", description: "Inspect outside repo" },
            },
          ],
        },
      },
    );

    const started = await createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: driftClaudeDir,
        codexSessionsDir: join(root, "codex-empty-claude-drift"),
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const claudeSess = sessions.find((s) => s.agent === "claude");
    expect(claudeSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: claudeSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    expect(share.paused).toBe(false);
    const guestToken = await knockGuest(share.localUrl);

    // Complete the outside-workspace shell tool live with an IN-WORKSPACE cwd -> MUST trip workspace_drift!
    appendFileSync(
      sessPath,
      JSON.stringify({
        type: "user",
        uuid: "live-in-ws-res",
        cwd: workspaceDir,
        timestamp: Date.now() + 200,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "tu-pre-outside-bash", content: "outside-listing" }],
        },
      }) + "\n",
      "utf8",
    );

    let activeState: { active: boolean; share?: ActiveShareSummary } = { active: false };
    await waitFor(async () => {
      activeState = (await (
        await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
      ).json()) as { active: boolean; share?: ActiveShareSummary };
      return activeState.share?.paused === true;
    });

    expect(activeState.share?.pauseReason).toBe("workspace_drift");
    expect(await fetchGuestEvents(share.localUrl, guestToken)).toHaveLength(0);

    await launcher!.close();
    launcher = undefined;

    // Part 2: Pre-cutoff Claude Task subagent started in otherWorkspaceDir, completed live in workspaceDir
    const subDriftClaudeDir = join(root, "claude-pre-sub-cwd-drift");
    const subSessPath = writeJsonl(
      join(subDriftClaudeDir, "proj-alpha", "claude-pre-sub-cwd-drift.jsonl"),
      Date.now(),
      {
        type: "assistant",
        uuid: "pre-sub-in-ws",
        cwd: workspaceDir,
        timestamp: Date.now() - 20_000,
        message: { role: "assistant", content: "Started in shared workspace" },
      },
      {
        type: "assistant",
        uuid: "pre-out-sub",
        cwd: otherWorkspaceDir,
        timestamp: Date.now() - 10_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-pre-outside-sub",
              name: "Task",
              input: { description: "Audit outside repo", prompt: "Inspect external tree" },
            },
          ],
        },
      },
    );

    const subStarted = await createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: subDriftClaudeDir,
        codexSessionsDir: join(root, "codex-empty-claude-sub-drift"),
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const subAuth = await bootstrapLauncher(subStarted);
    const subSessions = (await (
      await fetch(`${subStarted.localUrl}/api/launcher/sessions`, { headers: subAuth.getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const subPin = subSessions.sessions.find((s) => s.agent === "claude")!.pin;

    const subStartRes = await fetch(`${subStarted.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: subAuth.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: subPin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(subStartRes.status).toBe(200);
    const subShare = (await subStartRes.json()) as ActiveShareSummary;
    expect(subShare.paused).toBe(false);
    const subGuest = await knockGuest(subShare.localUrl);

    appendFileSync(
      subSessPath,
      JSON.stringify({
        type: "user",
        uuid: "live-sub-in-ws-res",
        cwd: workspaceDir,
        timestamp: Date.now() + 200,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "tu-pre-outside-sub", content: "outside subagent summary" }],
        },
      }) + "\n",
      "utf8",
    );

    let subActiveState: { active: boolean; share?: ActiveShareSummary } = { active: false };
    await waitFor(async () => {
      subActiveState = (await (
        await fetch(`${subStarted.localUrl}/api/launcher/active`, { headers: subAuth.getHeaders })
      ).json()) as { active: boolean; share?: ActiveShareSummary };
      return subActiveState.share?.paused === true;
    });

    expect(subActiveState.share?.pauseReason).toBe("workspace_drift");
    expect(await fetchGuestEvents(subShare.localUrl, subGuest)).toHaveLength(0);
  });
});

describe("adapter readHistory() -> watch() handoff", () => {
  test("ClaudeCodeAdapter hands off parser state, lineSeq, and byte offset (catching lines appended between readHistory and watch)", async () => {
    const sessPath = join(root, "claude-handoff.jsonl");
    writeFileSync(
      sessPath,
      [
        // UUID-less history line -> claude-1:asst
        { type: "assistant", timestamp: 1000, message: { role: "assistant", content: "History msg" } },
        {
          type: "assistant",
          uuid: "u-hist",
          timestamp: 1001,
          message: {
            role: "assistant",
            content: [
              { type: "tool_use", id: "tu-1", name: "Bash", input: { command: "echo hi", description: "Say hi" } },
              { type: "tool_use", id: "tu-sub", name: "Task", input: { description: "Check handoff" } },
            ],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    const adapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const desc = ClaudeCodeAdapter.descriptorForFile(sessPath);
    const history = await adapter.readHistory(desc);
    expect(history.map((e) => e.id)).toEqual(["claude-1:asst", "u-hist:tool:1", "u-hist:substart:2"]);

    // Append records BETWEEN readHistory() and watch() — must not be lost!
    appendFileSync(
      sessPath,
      [
        {
          type: "user",
          uuid: "u-gap",
          timestamp: 1002,
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "tu-1", content: "hi" },
              { type: "tool_result", tool_use_id: "tu-sub", content: "handoff ok" },
            ],
          },
        },
        // UUID-less live line -> must NOT collide with claude-1:asst
        { type: "assistant", timestamp: 1003, message: { role: "assistant", content: "Gap msg" } },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => live.push(ev));
    try {
      await waitFor(() => live.length >= 3);
      expect(live.some((e) => e.kind === "tool_call" && e.summary.includes("Say hi") && e.summary.includes("completed"))).toBe(true);
      expect(live.some((e) => e.kind === "subagent_event" && e.childId === "tu-sub" && e.status === "done")).toBe(true);
      const gapMsg = live.find((e) => e.kind === "message" && e.text === "Gap msg");
      expect(gapMsg).toBeDefined();
      expect(gapMsg!.id).toBe("claude-4:asst");
    } finally {
      await stop();
    }
  });

  test("GenericJsonlAdapter hands off seq counter and byte offset (catching lines appended between readHistory and watch)", async () => {
    const logPath = join(root, "generic-handoff.jsonl");
    writeFileSync(
      logPath,
      [
        { ts: 1000, kind: "goal_update", goal: "First" },
        { ts: 1001, kind: "message", role: "assistant", text: "Second" },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    const adapter = new GenericJsonlAdapter({ filePath: logPath, pollIntervalMs: 25 });
    const desc = GenericJsonlAdapter.descriptorForFile(logPath);
    const history = await adapter.readHistory(desc);
    expect(history.map((e) => e.id)).toEqual(["generic-1", "generic-2"]);

    // Append between readHistory() and watch()
    appendFileSync(
      logPath,
      JSON.stringify({ ts: 1002, kind: "message", role: "assistant", text: "In the gap" }) + "\n",
      "utf8",
    );

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => live.push(ev));
    try {
      await waitFor(() => live.length >= 1);
      appendFileSync(
        logPath,
        JSON.stringify({ ts: 1003, kind: "message", role: "assistant", text: "After watch" }) + "\n",
        "utf8",
      );
      await waitFor(() => live.length >= 2);
      expect(live.map((e) => e.id)).toEqual(["generic-3", "generic-4"]);
    } finally {
      await stop();
    }
  });

  test("adapters fall back to fresh parser/seq when startOffset is explicit or sourceLocation differs", async () => {
    const firstPath = join(root, "generic-first.jsonl");
    const secondPath = join(root, "generic-second.jsonl");
    writeFileSync(firstPath, JSON.stringify({ ts: 1000, kind: "goal_update", goal: "First" }) + "\n", "utf8");
    writeFileSync(secondPath, JSON.stringify({ ts: 1001, kind: "goal_update", goal: "Second" }) + "\n", "utf8");

    const adapter = new GenericJsonlAdapter({ pollIntervalMs: 25 });
    const firstDesc = GenericJsonlAdapter.descriptorForFile(firstPath);
    const secondDesc = GenericJsonlAdapter.descriptorForFile(secondPath);
    expect((await adapter.readHistory(firstDesc)).map((e) => e.id)).toEqual(["generic-1"]);

    // Watching a different sourceLocation must use a fresh seq counter and not reuse firstPath's offset/pin
    const liveOther: RawAgentEvent[] = [];
    const stopOther = await adapter.watch(secondDesc, (ev) => liveOther.push(ev));
    try {
      appendFileSync(secondPath, JSON.stringify({ ts: 1002, kind: "message", role: "assistant", text: "Other live" }) + "\n", "utf8");
      await waitFor(() => liveOther.length >= 1);
      expect(liveOther[0]!.id).toBe("generic-1");
    } finally {
      await stopOther();
    }

    // Explicit startOffset bypasses handoff state and starts with a fresh seq counter from that offset
    const claudePath = join(root, "claude-explicit-offset.jsonl");
    writeFileSync(
      claudePath,
      JSON.stringify({ type: "assistant", timestamp: 2000, message: { role: "assistant", content: "Explicit start" } }) + "\n",
      "utf8",
    );
    const claudeAdapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const claudeDesc = ClaudeCodeAdapter.descriptorForFile(claudePath);
    expect((await claudeAdapter.readHistory(claudeDesc)).map((e) => e.id)).toEqual(["claude-1:asst"]);

    const replayed: RawAgentEvent[] = [];
    const stopExplicit = await claudeAdapter.watch({ ...claudeDesc, startOffset: 0 }, (ev) => replayed.push(ev));
    try {
      await waitFor(() => replayed.length >= 1);
      expect(replayed[0]!.id).toBe("claude-1:asst");
    } finally {
      await stopExplicit();
    }
  });

  test("ClaudeCodeAdapter preserves a record split mid-UTF-8 multibyte character across readHistory() -> watch()", async () => {
    const sessPath = join(root, "claude-split-utf8.jsonl");
    const completeLine =
      JSON.stringify({
        type: "assistant",
        uuid: "u-before",
        timestamp: 1000,
        message: { role: "assistant", content: "Complete history line" },
      }) + "\n";
    const splitPayloadText = "Split 🚀 日本語 record intact";
    const splitLineBuf = Buffer.from(
      JSON.stringify({
        type: "assistant",
        uuid: "u-split",
        timestamp: 1001,
        message: { role: "assistant", content: splitPayloadText },
      }) + "\n",
      "utf8",
    );
    const rocketBytes = Buffer.from("🚀", "utf8");
    const rocketIdx = splitLineBuf.indexOf(rocketBytes);
    expect(rocketIdx).toBeGreaterThan(0);
    // Split RIGHT in the middle of the 4-byte UTF-8 sequence for 🚀 (after byte 2 of 4)
    const firstHalf = splitLineBuf.subarray(0, rocketIdx + 2);
    const secondHalf = splitLineBuf.subarray(rocketIdx + 2);

    writeFileSync(sessPath, Buffer.concat([Buffer.from(completeLine, "utf8"), firstHalf]));

    const adapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const desc = ClaudeCodeAdapter.descriptorForFile(sessPath);
    const history = await adapter.readHistory(desc);
    // Incomplete trailing line must NOT be consumed or corrupted during readHistory
    expect(history).toHaveLength(1);
    expect(history[0]!.id).toBe("u-before:asst");

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => live.push(ev));
    try {
      // Finish writing the remaining UTF-8 bytes + newline
      appendFileSync(sessPath, secondHalf);
      await waitFor(() => live.length >= 1);
      await new Promise((r) => setTimeout(r, 80));
      expect(live).toHaveLength(1);
      expect(live[0]!.kind).toBe("message");
      expect(live[0]!.kind === "message" && live[0]!.text).toBe(splitPayloadText);
      expect(live[0]!.kind === "message" && live[0]!.text).not.toContain("\ufffd");
    } finally {
      await stop();
    }
  });

  test("GenericJsonlAdapter preserves a record split mid-UTF-8 multibyte character across readHistory() -> watch()", async () => {
    const logPath = join(root, "generic-split-utf8.jsonl");
    const completeLine =
      JSON.stringify({ ts: 1000, kind: "goal_update", goal: "Initial goal" }) + "\n";
    const splitText = "Generic 🚀 マルチバイト line";
    const splitLineBuf = Buffer.from(
      JSON.stringify({ ts: 1001, kind: "message", role: "assistant", text: splitText }) + "\n",
      "utf8",
    );
    const rocketBytes = Buffer.from("🚀", "utf8");
    const rocketIdx = splitLineBuf.indexOf(rocketBytes);
    expect(rocketIdx).toBeGreaterThan(0);
    const firstHalf = splitLineBuf.subarray(0, rocketIdx + 2);
    const secondHalf = splitLineBuf.subarray(rocketIdx + 2);

    writeFileSync(logPath, Buffer.concat([Buffer.from(completeLine, "utf8"), firstHalf]));

    const adapter = new GenericJsonlAdapter({ filePath: logPath, pollIntervalMs: 25 });
    const desc = GenericJsonlAdapter.descriptorForFile(logPath);
    const history = await adapter.readHistory(desc);
    expect(history.map((e) => e.id)).toEqual(["generic-1"]);

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => live.push(ev));
    try {
      appendFileSync(logPath, secondHalf);
      await waitFor(() => live.length >= 1);
      await new Promise((r) => setTimeout(r, 80));
      expect(live).toHaveLength(1);
      expect(live[0]!.id).toBe("generic-2");
      expect(live[0]!.kind).toBe("message");
      expect(live[0]!.kind === "message" && live[0]!.text).toBe(splitText);
      expect(live[0]!.kind === "message" && live[0]!.text).not.toContain("\ufffd");
    } finally {
      await stop();
    }
  });

  test("ClaudeCodeAdapter validates pins in readHistory() and never combines stale handoff with a rotated larger inode", async () => {
    const sessPath = join(root, "claude-rotate.jsonl");
    writeFileSync(
      sessPath,
      [
        { type: "assistant", timestamp: 1000, message: { role: "assistant", content: "Old file msg" } },
        {
          type: "assistant",
          uuid: "u-old-tool",
          timestamp: 1001,
          message: {
            role: "assistant",
            content: [
              { type: "tool_use", id: "tu-old-only", name: "Bash", input: { command: "echo OLD_INODE_SECRET" } },
            ],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );
    const oldStat = lstatSync(sessPath);
    const adapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const baseDesc = ClaudeCodeAdapter.descriptorForFile(sessPath);

    // Mismatched explicit pin in readHistory() must reject BEFORE reading history
    await expect(
      adapter.readHistory({ ...baseDesc, pinnedDev: oldStat.dev, pinnedIno: oldStat.ino + 99999 }),
    ).rejects.toThrow(SourceLostError);
    await expect(
      adapter.readHistory({ ...baseDesc, pinnedDev: oldStat.dev + 1, pinnedIno: oldStat.ino }),
    ).rejects.toThrow(SourceLostError);

    // Matching pin succeeds and caches handoff for old inode (pending tool tu-old-only, lineSeq=2)
    const history = await adapter.readHistory({
      ...baseDesc,
      pinnedDev: oldStat.dev,
      pinnedIno: oldStat.ino,
    });
    expect(history).toHaveLength(2);

    // Rotate to a replacement file at least as large as the old file (so shrink detection cannot mask stale handoff)
    const tmpReplacement = join(root, "claude-rotate.replacement.jsonl");
    writeFileSync(
      tmpReplacement,
      [
        {
          type: "assistant",
          uuid: "u-new-pre",
          timestamp: 2000,
          message: { role: "assistant", content: "Replacement file padding ".repeat(20) },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );
    renameSync(tmpReplacement, sessPath);
    const newStat = lstatSync(sessPath);
    expect(newStat.ino).not.toBe(oldStat.ino);
    expect(newStat.size).toBeGreaterThanOrEqual(oldStat.size);

    // Watch with explicit pin for the NEW inode: must discard stale handoff (no tu-old-only, fresh lineSeq, start at new EOF)
    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(
      { ...baseDesc, pinnedDev: newStat.dev, pinnedIno: newStat.ino },
      (ev) => live.push(ev),
    );
    try {
      appendFileSync(
        sessPath,
        [
          // If stale parser state had leaked across rotation, this tool_result would emit OLD_INODE_SECRET!
          {
            type: "user",
            uuid: "u-new-res",
            timestamp: 2001,
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: "tu-old-only", content: "should be ignored" }],
            },
          },
          // UUID-less message must get fresh claude-2:asst (line 1 was u-new-res, line 2 is this message), not claude-4:asst!
          { type: "assistant", timestamp: 2002, message: { role: "assistant", content: "Fresh inode msg" } },
        ]
          .map((r) => JSON.stringify(r) + "\n")
          .join(""),
        "utf8",
      );
      await waitFor(() => live.some((e) => e.kind === "message" && e.text === "Fresh inode msg"));
      await new Promise((r) => setTimeout(r, 60));
      expect(live).toHaveLength(1);
      expect(live[0]!.id).toBe("claude-2:asst");
      expect(JSON.stringify(live)).not.toContain("OLD_INODE_SECRET");
    } finally {
      await stop();
    }

    // Reusing the SAME descriptor after rotation enforces the handoff (dev, ino) pin and rejects with SourceLostError,
    // keeping the handoff intact until pinned tailer startup succeeds (so a retry also rejects).
    const history2 = await adapter.readHistory(baseDesc);
    expect(history2.length).toBeGreaterThanOrEqual(2);
    const tmpReplacement2 = join(root, "claude-rotate.replacement2.jsonl");
    writeFileSync(
      tmpReplacement2,
      JSON.stringify({
        type: "assistant",
        uuid: "u-new-pre-2",
        timestamp: 3000,
        message: { role: "assistant", content: "Second replacement padding ".repeat(40) },
      }) + "\n",
      "utf8",
    );
    renameSync(tmpReplacement2, sessPath);
    expect(lstatSync(sessPath).size).toBeGreaterThanOrEqual(newStat.size);

    await expect(adapter.watch(baseDesc, () => {})).rejects.toThrow(SourceLostError);
    // Handoff was NOT deleted on failed pinned startup, so a second attempt also rejects instead of silently opening the new file
    await expect(adapter.watch(baseDesc, () => {})).rejects.toThrow(SourceLostError);

    // Watching with a fresh descriptor (no prior history handoff) opens the replacement cleanly with a fresh parser
    const freshDesc = ClaudeCodeAdapter.descriptorForFile(sessPath);
    const liveNoPin: RawAgentEvent[] = [];
    const stopNoPin = await adapter.watch(freshDesc, (ev) => liveNoPin.push(ev));
    try {
      appendFileSync(
        sessPath,
        JSON.stringify({ type: "assistant", timestamp: 3001, message: { role: "assistant", content: "No-pin fresh" } }) + "\n",
        "utf8",
      );
      await waitFor(() => liveNoPin.length >= 1);
      expect(liveNoPin).toHaveLength(1);
      expect(liveNoPin[0]!.id).toBe("claude-1:asst");
    } finally {
      await stopNoPin();
    }
  });

  test("GenericJsonlAdapter validates pins in readHistory() and never combines stale handoff with a rotated larger inode", async () => {
    const logPath = join(root, "generic-rotate.jsonl");
    writeFileSync(
      logPath,
      [
        { ts: 1000, kind: "goal_update", goal: "Old 1" },
        { ts: 1001, kind: "message", role: "assistant", text: "Old 2" },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );
    const oldStat = lstatSync(logPath);
    const adapter = new GenericJsonlAdapter({ filePath: logPath, pollIntervalMs: 25 });
    const baseDesc = GenericJsonlAdapter.descriptorForFile(logPath);

    // Mismatched explicit pin in readHistory() must reject BEFORE reading
    await expect(
      adapter.readHistory({ ...baseDesc, pinnedDev: oldStat.dev, pinnedIno: oldStat.ino + 99999 }),
    ).rejects.toThrow(SourceLostError);

    expect(
      (await adapter.readHistory({ ...baseDesc, pinnedDev: oldStat.dev, pinnedIno: oldStat.ino })).map((e) => e.id),
    ).toEqual(["generic-1", "generic-2"]);

    // Rotate to a replacement file at least as large as old file
    const tmpReplacement = join(root, "generic-rotate.replacement.jsonl");
    writeFileSync(
      tmpReplacement,
      JSON.stringify({
        ts: 2000,
        kind: "message",
        role: "assistant",
        text: "Replacement padding ".repeat(20),
      }) + "\n",
      "utf8",
    );
    renameSync(tmpReplacement, logPath);
    const newStat = lstatSync(logPath);
    expect(newStat.ino).not.toBe(oldStat.ino);
    expect(newStat.size).toBeGreaterThanOrEqual(oldStat.size);

    // Watch with explicit pin for the NEW inode -> stale offset & seq=2 must NOT be applied to new inode
    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(
      { ...baseDesc, pinnedDev: newStat.dev, pinnedIno: newStat.ino },
      (ev) => live.push(ev),
    );
    try {
      appendFileSync(
        logPath,
        JSON.stringify({ ts: 2001, kind: "message", role: "assistant", text: "Fresh generic live" }) + "\n",
        "utf8",
      );
      await waitFor(() => live.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(live).toHaveLength(1);
      expect(live[0]!.id).toBe("generic-1");
    } finally {
      await stop();
    }

    // Reusing the SAME descriptor after rotation enforces the handoff (dev, ino) pin and rejects with SourceLostError
    // on repeated attempts until pinned tailer startup succeeds.
    expect((await adapter.readHistory(baseDesc)).length).toBeGreaterThanOrEqual(2);
    const tmpReplacement2 = join(root, "generic-rotate.replacement2.jsonl");
    writeFileSync(
      tmpReplacement2,
      JSON.stringify({
        ts: 3000,
        kind: "message",
        role: "assistant",
        text: "Second generic replacement padding ".repeat(30),
      }) + "\n",
      "utf8",
    );
    renameSync(tmpReplacement2, logPath);
    await expect(adapter.watch(baseDesc, () => {})).rejects.toThrow(SourceLostError);
    await expect(adapter.watch(baseDesc, () => {})).rejects.toThrow(SourceLostError);
  });

  test("streamCompleteJsonlLinesFromFd bounds reads strictly to snapshot maxBytes and handles multi-chunk UTF-8 boundaries", async () => {
    const filePath = join(root, "bounded-stream.jsonl");
    // Construct a > 70 KiB file where a multibyte UTF-8 character straddles a 64 KiB chunk boundary
    const prefixPad = "a".repeat(65_500);
    const line1 = JSON.stringify({ id: "l1", ts: 1000, kind: "message", role: "assistant", text: `${prefixPad}🚀日本語` }) + "\n";
    const line2 = JSON.stringify({ id: "l2", ts: 1001, kind: "message", role: "assistant", text: "Beyond snapshot" }) + "\n";
    const line1Bytes = Buffer.byteLength(line1, "utf8");
    writeFileSync(filePath, line1 + line2, "utf8");

    const fd = openSync(filePath, constants.O_RDONLY | constants.O_NONBLOCK);
    const received: string[] = [];
    try {
      // Bound strictly to line1Bytes -> line2 MUST NOT be read even though it is already on disk
      const res = streamCompleteJsonlLinesFromFd(fd, (line) => received.push(line), {
        maxBytes: line1Bytes,
        chunkSize: 64 * 1024,
      });
      expect(res.bytesRead).toBe(line1Bytes);
      expect(res.consumedOffset).toBe(line1Bytes);
      expect(res.hasTrailingIncomplete).toBe(false);
      expect(res.eofEarly).toBe(false);
    } finally {
      closeSync(fd);
    }

    expect(received).toHaveLength(1);
    const parsed = JSON.parse(received[0]!) as { text: string };
    expect(parsed.text).toBe(`${prefixPad}🚀日本語`);
    expect(parsed.text).not.toContain("\ufffd");

    // Verify GenericJsonlAdapter also parses multi-chunk > 64 KiB history cleanly
    const adapter = new GenericJsonlAdapter({ filePath, pollIntervalMs: 25 });
    const history = await adapter.readHistory(GenericJsonlAdapter.descriptorForFile(filePath));
    expect(history).toHaveLength(2);
    expect(history[0]!.kind === "message" && history[0]!.text).toBe(`${prefixPad}🚀日本語`);
    expect(history[1]!.kind === "message" && history[1]!.text).toBe("Beyond snapshot");
  });

  test("ClaudeCodeAdapter.readHistory() throws SourceLostError and caches no handoff state on mid-read truncation", async () => {
    const sessPath = join(root, "claude-mid-read-trunc.jsonl");
    const line1 =
      JSON.stringify({
        type: "assistant",
        uuid: "u-trunc-1",
        timestamp: 1000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-trunc-secret",
              name: "Bash",
              input: { command: "echo TRUNCATED_CLAUDE_SECRET" },
            },
          ],
        },
      }) + "\n";
    // Second line pushes total size past 64 KiB so readHistory spans multiple chunks
    const line2 =
      JSON.stringify({
        type: "assistant",
        uuid: "u-trunc-2",
        timestamp: 1001,
        message: { role: "assistant", content: "x".repeat(70_000) },
      }) + "\n";
    writeFileSync(sessPath, line1 + line2, "utf8");
    const line1Bytes = Buffer.byteLength(line1, "utf8");

    let chunkReads = 0;
    const adapter = new ClaudeCodeAdapter({
      pollIntervalMs: 25,
      historyReadChunk: (fd, buf, offset, length, position) => {
        chunkReads += 1;
        const n = readSync(fd, buf, offset, length, position);
        if (chunkReads === 1) {
          // Deterministically truncate the file after chunk 1 so chunk 2 hits early EOF
          truncateSync(sessPath, line1Bytes);
        }
        return n;
      },
    });
    const desc = ClaudeCodeAdapter.descriptorForFile(sessPath);
    await expect(adapter.readHistory(desc)).rejects.toThrow(SourceLostError);
    expect(chunkReads).toBeGreaterThanOrEqual(2);

    // No handoff state may have been cached from the aborted partial read:
    // watch() must start fresh at current EOF with a brand-new parser (no tu-trunc-secret, fresh lineSeq).
    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => live.push(ev));
    try {
      appendFileSync(
        sessPath,
        [
          {
            type: "user",
            uuid: "u-after-trunc",
            timestamp: 2000,
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: "tu-trunc-secret", content: "ignored" }],
            },
          },
          { type: "assistant", timestamp: 2001, message: { role: "assistant", content: "Fresh post-trunc msg" } },
        ]
          .map((r) => JSON.stringify(r) + "\n")
          .join(""),
        "utf8",
      );
      await waitFor(() => live.some((e) => e.kind === "message" && e.text === "Fresh post-trunc msg"));
      await new Promise((r) => setTimeout(r, 60));
      expect(live).toHaveLength(1);
      // Fresh parser: line 1 was u-after-trunc (ignored), line 2 is this UUID-less message -> claude-2:asst
      expect(live[0]!.id).toBe("claude-2:asst");
      expect(JSON.stringify(live)).not.toContain("TRUNCATED_CLAUDE_SECRET");
    } finally {
      await stop();
    }
  });

  test("GenericJsonlAdapter.readHistory() throws SourceLostError and caches no handoff state on mid-read truncation", async () => {
    const logPath = join(root, "generic-mid-read-trunc.jsonl");
    const line1 = JSON.stringify({ ts: 1000, kind: "goal_update", goal: "Chunk 1 goal" }) + "\n";
    // Second line pushes total size past 64 KiB so readHistory spans multiple chunks
    const line2 =
      JSON.stringify({ ts: 1001, kind: "message", role: "assistant", text: "y".repeat(70_000) }) + "\n";
    writeFileSync(logPath, line1 + line2, "utf8");
    const line1Bytes = Buffer.byteLength(line1, "utf8");

    let chunkReads = 0;
    const adapter = new GenericJsonlAdapter({
      filePath: logPath,
      pollIntervalMs: 25,
      historyReadChunk: (fd, buf, offset, length, position) => {
        chunkReads += 1;
        const n = readSync(fd, buf, offset, length, position);
        if (chunkReads === 1) {
          // Deterministically truncate the file after chunk 1 so chunk 2 hits early EOF
          truncateSync(logPath, line1Bytes);
        }
        return n;
      },
    });
    const desc = GenericJsonlAdapter.descriptorForFile(logPath);
    await expect(adapter.readHistory(desc)).rejects.toThrow(SourceLostError);
    expect(chunkReads).toBeGreaterThanOrEqual(2);

    // No handoff state may have been cached from the aborted partial read:
    // watch() must start fresh at current EOF with seq=0 (generic-1, not generic-2).
    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => live.push(ev));
    try {
      appendFileSync(
        logPath,
        JSON.stringify({ ts: 2000, kind: "message", role: "assistant", text: "Fresh generic post-trunc" }) + "\n",
        "utf8",
      );
      await waitFor(() => live.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(live).toHaveLength(1);
      expect(live[0]!.id).toBe("generic-1");
      expect(live[0]!.kind === "message" && live[0]!.text).toBe("Fresh generic post-trunc");
    } finally {
      await stop();
    }
  });

  test("ClaudeCodeAdapter isolates per-descriptor handoffs across interleaved readers and consumes handoff on explicit startOffset", async () => {
    const sessPath = join(root, "claude-interleaved.jsonl");
    writeFileSync(
      sessPath,
      [
        { type: "assistant", timestamp: 1000, message: { role: "assistant", content: "Initial msg" } },
        {
          type: "assistant",
          uuid: "u-tool-a",
          timestamp: 1001,
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: "tu-a", name: "Bash", input: { command: "echo A", description: "Tool A" } }],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    const adapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const descA = ClaudeCodeAdapter.descriptorForFile(sessPath);
    const descB = ClaudeCodeAdapter.descriptorForFile(sessPath);

    // Reader A reads initial history (lines 1..2)
    const histA = await adapter.readHistory(descA);
    expect(histA.map((e) => e.id)).toEqual(["claude-1:asst", "u-tool-a:tool:1"]);

    // Middle records arrive on the SAME inode before Reader B reads history
    appendFileSync(
      sessPath,
      [
        { type: "assistant", timestamp: 1002, message: { role: "assistant", content: "Middle msg" } },
        {
          type: "assistant",
          uuid: "u-tool-b",
          timestamp: 1003,
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: "tu-b", name: "Bash", input: { command: "echo B", description: "Tool B" } }],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    // Reader B reads history (lines 1..4) — must NOT clobber Reader A's offset or parser state!
    const histB = await adapter.readHistory(descB);
    expect(histB.map((e) => e.id)).toEqual([
      "claude-1:asst",
      "u-tool-a:tool:1",
      "claude-3:asst",
      "u-tool-b:tool:1",
    ]);

    const liveA: RawAgentEvent[] = [];
    const liveB: RawAgentEvent[] = [];
    const stopA = await adapter.watch(descA, (ev) => liveA.push(ev));
    const stopB = await adapter.watch(descB, (ev) => liveB.push(ev));
    try {
      // Reader A must receive the middle records (lines 3..4) while Reader B receives none yet
      await waitFor(() => liveA.length >= 2);
      await new Promise((r) => setTimeout(r, 60));
      expect(liveA.map((e) => e.id)).toEqual(["claude-3:asst", "u-tool-b:tool:1"]);
      expect(liveB).toHaveLength(0);

      // Append final live completions for BOTH tools + a UUID-less message (lines 5..6)
      appendFileSync(
        sessPath,
        [
          {
            type: "user",
            uuid: "u-res-ab",
            timestamp: 1004,
            message: {
              role: "user",
              content: [
                { type: "tool_result", tool_use_id: "tu-a", content: "res A" },
                { type: "tool_result", tool_use_id: "tu-b", content: "res B" },
              ],
            },
          },
          { type: "assistant", timestamp: 1005, message: { role: "assistant", content: "Final live msg" } },
        ]
          .map((r) => JSON.stringify(r) + "\n")
          .join(""),
        "utf8",
      );

      await waitFor(() => liveA.length >= 5 && liveB.length >= 3);
      expect(liveA.map((e) => e.id)).toEqual([
        "claude-3:asst",
        "u-tool-b:tool:1",
        "u-res-ab:res:1",
        "u-res-ab:res:2",
        "claude-6:asst",
      ]);
      expect(liveB.map((e) => e.id)).toEqual([
        "u-res-ab:res:1",
        "u-res-ab:res:2",
        "claude-6:asst",
      ]);
    } finally {
      await stopA();
      await stopB();
    }

    // Explicit startOffset on the SAME descriptor must delete its cached handoff so a later watch() does not reuse it
    const explicitPath = join(root, "claude-explicit-consume.jsonl");
    writeFileSync(
      explicitPath,
      [
        {
          type: "assistant",
          uuid: "u-stale",
          timestamp: 2000,
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: "tu-stale", name: "Bash", input: { command: "echo STALE_HANDOFF" } }],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );
    const sameDesc = ClaudeCodeAdapter.descriptorForFile(explicitPath);
    expect(await adapter.readHistory(sameDesc)).toHaveLength(1);

    // Watch with explicit startOffset=0 on the SAME descriptor object -> consumes & deletes the cached handoff
    sameDesc.startOffset = 0;
    const replayed: RawAgentEvent[] = [];
    const stopReplay = await adapter.watch(sameDesc, (ev) => replayed.push(ev));
    try {
      await waitFor(() => replayed.length >= 1);
      expect(replayed[0]!.id).toBe("u-stale:tool:1");
    } finally {
      await stopReplay();
    }

    // Remove startOffset and watch SAME descriptor again -> must NOT resurrect the deleted handoff!
    delete sameDesc.startOffset;
    const afterExplicit: RawAgentEvent[] = [];
    const stopAfter = await adapter.watch(sameDesc, (ev) => afterExplicit.push(ev));
    try {
      appendFileSync(
        explicitPath,
        [
          {
            type: "user",
            uuid: "u-stale-res",
            timestamp: 2001,
            message: {
              role: "user",
              content: [{ type: "tool_result", tool_use_id: "tu-stale", content: "ignored" }],
            },
          },
          { type: "assistant", timestamp: 2002, message: { role: "assistant", content: "Fresh after explicit" } },
        ]
          .map((r) => JSON.stringify(r) + "\n")
          .join(""),
        "utf8",
      );
      await waitFor(() => afterExplicit.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(afterExplicit).toHaveLength(1);
      // Fresh parser: line 1 was u-stale-res (unmatched -> no event), line 2 is UUID-less -> claude-2:asst
      expect(afterExplicit[0]!.id).toBe("claude-2:asst");
      expect(JSON.stringify(afterExplicit)).not.toContain("STALE_HANDOFF");
    } finally {
      await stopAfter();
    }
  });

  test("GenericJsonlAdapter isolates per-descriptor handoffs across interleaved readers and consumes handoff on explicit startOffset", async () => {
    const logPath = join(root, "generic-interleaved.jsonl");
    writeFileSync(
      logPath,
      JSON.stringify({ ts: 1000, kind: "goal_update", goal: "Initial goal" }) + "\n",
      "utf8",
    );

    const adapter = new GenericJsonlAdapter({ filePath: logPath, pollIntervalMs: 25 });
    const descA = GenericJsonlAdapter.descriptorForFile(logPath);
    const descB = GenericJsonlAdapter.descriptorForFile(logPath);

    // Reader A reads record 1
    expect((await adapter.readHistory(descA)).map((e) => e.id)).toEqual(["generic-1"]);

    // Record 2 arrives on the same inode before Reader B reads history
    appendFileSync(
      logPath,
      JSON.stringify({ ts: 1001, kind: "message", role: "assistant", text: "Middle record" }) + "\n",
      "utf8",
    );

    // Reader B reads records 1..2 — must NOT overwrite Reader A's handoff!
    expect((await adapter.readHistory(descB)).map((e) => e.id)).toEqual(["generic-1", "generic-2"]);

    const liveA: RawAgentEvent[] = [];
    const liveB: RawAgentEvent[] = [];
    const stopA = await adapter.watch(descA, (ev) => liveA.push(ev));
    const stopB = await adapter.watch(descB, (ev) => liveB.push(ev));
    try {
      await waitFor(() => liveA.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(liveA.map((e) => e.id)).toEqual(["generic-2"]);
      expect(liveB).toHaveLength(0);

      appendFileSync(
        logPath,
        JSON.stringify({ ts: 1002, kind: "message", role: "assistant", text: "Live record 3" }) + "\n",
        "utf8",
      );
      await waitFor(() => liveA.length >= 2 && liveB.length >= 1);
      expect(liveA.map((e) => e.id)).toEqual(["generic-2", "generic-3"]);
      expect(liveB.map((e) => e.id)).toEqual(["generic-3"]);
    } finally {
      await stopA();
      await stopB();
    }

    // Explicit startOffset on the SAME descriptor consumes its handoff so a later watch() starts fresh (seq=0)
    const explicitPath = join(root, "generic-explicit-consume.jsonl");
    writeFileSync(
      explicitPath,
      [
        { ts: 2000, kind: "goal_update", goal: "One" },
        { ts: 2001, kind: "message", role: "assistant", text: "Two" },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );
    const sameDesc = GenericJsonlAdapter.descriptorForFile(explicitPath);
    expect((await adapter.readHistory(sameDesc)).map((e) => e.id)).toEqual(["generic-1", "generic-2"]);

    sameDesc.startOffset = 0;
    const replayed: RawAgentEvent[] = [];
    const stopReplay = await adapter.watch(sameDesc, (ev) => replayed.push(ev));
    try {
      await waitFor(() => replayed.length >= 2);
      expect(replayed.map((e) => e.id)).toEqual(["generic-1", "generic-2"]);
    } finally {
      await stopReplay();
    }

    delete sameDesc.startOffset;
    const afterExplicit: RawAgentEvent[] = [];
    const stopAfter = await adapter.watch(sameDesc, (ev) => afterExplicit.push(ev));
    try {
      appendFileSync(
        explicitPath,
        JSON.stringify({ ts: 2002, kind: "message", role: "assistant", text: "Fresh after explicit" }) + "\n",
        "utf8",
      );
      await waitFor(() => afterExplicit.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(afterExplicit).toHaveLength(1);
      // Fresh seq counter (generic-1, NOT generic-3 from the deleted handoff)
      expect(afterExplicit[0]!.id).toBe("generic-1");
    } finally {
      await stopAfter();
    }
  });

  test("ClaudeCodeAdapter parses a complete final JSON line without trailing newline, avoids duplication on later newline, and still defers incomplete JSON", async () => {
    // Part 1: Complete final JSON line without trailing '\n'
    const completePath = join(root, "claude-eof-no-nl.jsonl");
    const line1 =
      JSON.stringify({
        type: "assistant",
        uuid: "u-eof-1",
        timestamp: 1000,
        message: { role: "assistant", content: "Line 1 with newline" },
      }) + "\n";
    const line2NoNl = JSON.stringify({
      type: "assistant",
      uuid: "u-eof-2",
      timestamp: 1001,
      message: { role: "assistant", content: "Final line 🚀 without newline" },
    });
    writeFileSync(completePath, line1 + line2NoNl, "utf8");

    const adapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const desc = ClaudeCodeAdapter.descriptorForFile(completePath);
    const history = await adapter.readHistory(desc);
    expect(history.map((e) => e.id)).toEqual(["u-eof-1:asst", "u-eof-2:asst"]);
    expect(history[1]!.kind === "message" && history[1]!.text).toBe("Final line 🚀 without newline");

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => live.push(ev));
    try {
      // Appending '\n' alone must NOT duplicate line 2; a subsequent record must arrive once with monotonic seq (claude-3)
      appendFileSync(completePath, "\n", "utf8");
      await new Promise((r) => setTimeout(r, 70));
      expect(live).toHaveLength(0);

      appendFileSync(
        completePath,
        JSON.stringify({ type: "assistant", timestamp: 1002, message: { role: "assistant", content: "Live after EOF" } }) + "\n",
        "utf8",
      );
      await waitFor(() => live.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(live).toHaveLength(1);
      expect(live[0]!.id).toBe("claude-3:asst");
      expect(live[0]!.kind === "message" && live[0]!.text).toBe("Live after EOF");
    } finally {
      await stop();
    }

    // Part 2: Incomplete/partial JSON line at EOF is deferred to watch() and delivered once
    const partialPath = join(root, "claude-eof-partial.jsonl");
    const fullLine2 =
      JSON.stringify({
        type: "assistant",
        uuid: "u-partial-2",
        timestamp: 2001,
        message: { role: "assistant", content: "Deferred partial record" },
      }) + "\n";
    const cut = Math.floor(fullLine2.length / 2);
    writeFileSync(partialPath, line1 + fullLine2.slice(0, cut), "utf8");

    const partialDesc = ClaudeCodeAdapter.descriptorForFile(partialPath);
    const partialHistory = await adapter.readHistory(partialDesc);
    expect(partialHistory.map((e) => e.id)).toEqual(["u-eof-1:asst"]);

    const partialLive: RawAgentEvent[] = [];
    const stopPartial = await adapter.watch(partialDesc, (ev) => partialLive.push(ev));
    try {
      appendFileSync(partialPath, fullLine2.slice(cut), "utf8");
      await waitFor(() => partialLive.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(partialLive).toHaveLength(1);
      expect(partialLive[0]!.id).toBe("u-partial-2:asst");
      expect(partialLive[0]!.kind === "message" && partialLive[0]!.text).toBe("Deferred partial record");
    } finally {
      await stopPartial();
    }
  });

  test("GenericJsonlAdapter parses a complete final JSON line without trailing newline, avoids duplication on later newline, and still defers incomplete JSON", async () => {
    // Part 1: Complete final JSON line without trailing '\n'
    const completePath = join(root, "generic-eof-no-nl.jsonl");
    const line1 = JSON.stringify({ ts: 1000, kind: "goal_update", goal: "Line 1" }) + "\n";
    const line2NoNl = JSON.stringify({
      ts: 1001,
      kind: "message",
      role: "assistant",
      text: "Final generic 🚀 without newline",
    });
    writeFileSync(completePath, line1 + line2NoNl, "utf8");

    const adapter = new GenericJsonlAdapter({ filePath: completePath, pollIntervalMs: 25 });
    const desc = GenericJsonlAdapter.descriptorForFile(completePath);
    const history = await adapter.readHistory(desc);
    expect(history.map((e) => e.id)).toEqual(["generic-1", "generic-2"]);
    expect(history[1]!.kind === "message" && history[1]!.text).toBe("Final generic 🚀 without newline");

    const live: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => live.push(ev));
    try {
      appendFileSync(completePath, "\n", "utf8");
      await new Promise((r) => setTimeout(r, 70));
      expect(live).toHaveLength(0);

      appendFileSync(
        completePath,
        JSON.stringify({ ts: 1002, kind: "message", role: "assistant", text: "Generic live after EOF" }) + "\n",
        "utf8",
      );
      await waitFor(() => live.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(live).toHaveLength(1);
      expect(live[0]!.id).toBe("generic-3");
      expect(live[0]!.kind === "message" && live[0]!.text).toBe("Generic live after EOF");
    } finally {
      await stop();
    }

    // Part 2: Incomplete/partial JSON line at EOF is deferred to watch() and delivered once
    const partialPath = join(root, "generic-eof-partial.jsonl");
    const fullLine2 =
      JSON.stringify({ ts: 2001, kind: "message", role: "assistant", text: "Deferred generic partial" }) + "\n";
    const cut = Math.floor(fullLine2.length / 2);
    writeFileSync(partialPath, line1 + fullLine2.slice(0, cut), "utf8");

    const partialDesc = GenericJsonlAdapter.descriptorForFile(partialPath);
    const partialHistory = await adapter.readHistory(partialDesc);
    expect(partialHistory.map((e) => e.id)).toEqual(["generic-1"]);

    const partialLive: RawAgentEvent[] = [];
    const stopPartial = await adapter.watch(partialDesc, (ev) => partialLive.push(ev));
    try {
      appendFileSync(partialPath, fullLine2.slice(cut), "utf8");
      await waitFor(() => partialLive.length >= 1);
      await new Promise((r) => setTimeout(r, 60));
      expect(partialLive).toHaveLength(1);
      expect(partialLive[0]!.id).toBe("generic-2");
      expect(partialLive[0]!.kind === "message" && partialLive[0]!.text).toBe("Deferred generic partial");
    } finally {
      await stopPartial();
    }
  });
});

describe("JsonlFileTailer post-stop callback leak", () => {
  test("stops delivering remaining lines in a multi-line burst once onLine calls stop()", async () => {
    const filePath = join(root, "burst-initial.jsonl");
    writeFileSync(filePath, '{"n":1}\n{"n":2}\n{"n":3}\n', "utf8");

    const receivedInitial: string[] = [];
    const tailer1 = new JsonlFileTailer(filePath, { startFrom: "start", pollIntervalMs: 25 });
    tailer1.start((line) => {
      receivedInitial.push(line);
      tailer1.stop();
    });
    await new Promise((r) => setTimeout(r, 60));
    expect(receivedInitial).toEqual(['{"n":1}']);

    // Also verify a multi-line burst appended live during tailing
    const livePath = join(root, "burst-live.jsonl");
    writeFileSync(livePath, "", "utf8");
    const receivedLive: string[] = [];
    const tailer2 = new JsonlFileTailer(livePath, { startFrom: "end", pollIntervalMs: 25 });
    const stop2 = tailer2.start((line) => {
      receivedLive.push(line);
      tailer2.stop();
    });
    try {
      appendFileSync(livePath, '{"n":10}\n{"n":11}\n{"n":12}\n', "utf8");
      await waitFor(() => receivedLive.length >= 1);
      await new Promise((r) => setTimeout(r, 80));
      expect(receivedLive).toEqual(['{"n":10}']);
    } finally {
      stop2();
    }
  });
});

describe("Launcher L1 GET /api/host/state and malformed URL/URI hardening", () => {
  test("GET /api/host/state works end-to-end with PeekfeedPublisherMcpServer and enforces Origin, Bearer, and active state", async () => {
    const started = await createLauncher().start();
    const { postHeaders } = await bootstrapLauncher(started);

    // No active share -> 403 (fail closed without leaking active-share state; Origin also rejected with 403)
    const noShareRes = await fetch(`${started.localUrl}/api/host/state`);
    expect(noShareRes.status).toBe(403);

    const originBeforeStart = await fetch(`${started.localUrl}/api/host/state`, {
      headers: { Origin: started.localUrl },
    });
    expect(originBeforeStart.status).toBe(403);

    // Start a demo share -> publishes .peekfeed/host.json in workspaceDir
    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "demo" },
        admissionMode: "auto",
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;

    const hostMeta = JSON.parse(readFileSync(join(workspaceDir, ".peekfeed", "host.json"), "utf8")) as {
      localUrl: string;
      hostToken: string;
    };
    expect(hostMeta.localUrl).toBe(started.localUrl);

    // Rejects requests with an Origin header (even with valid hostToken)
    const withOrigin = await fetch(`${started.localUrl}/api/host/state`, {
      headers: {
        Origin: started.localUrl,
        Authorization: `Bearer ${hostMeta.hostToken}`,
      },
    });
    expect(withOrigin.status).toBe(403);

    // Rejects wrong Bearer token
    const wrongToken = await fetch(`${started.localUrl}/api/host/state`, {
      headers: { Authorization: "Bearer wrong-synthetic-token" },
    });
    expect(wrongToken.status).toBe(403);

    // Valid Bearer + no Origin returns { shareUrl, status } without hostToken/hostUiUrl
    const validStateRes = await fetch(`${started.localUrl}/api/host/state`, {
      headers: { Authorization: `Bearer ${hostMeta.hostToken}` },
    });
    expect(validStateRes.status).toBe(200);
    const stateBody = (await validStateRes.json()) as Record<string, unknown>;
    expect(stateBody.shareUrl).toBe(share.shareUrl);
    expect((stateBody.status as { state?: string })?.state).toBe("active");
    expect(stateBody.hostToken).toBeUndefined();
    expect(stateBody.hostUiUrl).toBeUndefined();
    expect(JSON.stringify(stateBody)).not.toContain(hostMeta.hostToken);

    // End-to-end with PeekfeedPublisherMcpServer (peek_publish_status) reading .peekfeed/host.json
    const pubMcp = new PeekfeedPublisherMcpServer({ workspaceDir, env: {} });
    const rpc = await pubMcp.handle({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "peek_publish_status", arguments: {} },
    });
    const result = rpc!.result as {
      isError: boolean;
      structuredContent: { active: boolean; shareUrl: string; state: string };
      content: Array<{ text: string }>;
    };
    expect(result.isError).toBe(false);
    expect(result.structuredContent.active).toBe(true);
    expect(result.structuredContent.state).toBe("active");
    expect(result.structuredContent.shareUrl).toBe(share.shareUrl);
    expect(result.content[0]!.text).not.toContain(hostMeta.hostToken);

    // Stop share -> GET /api/host/state rejects stale host token with 403
    const stopRes = await fetch(`${started.localUrl}/api/host/shares/${share.shareId}/stop`, {
      method: "POST",
      headers: postHeaders,
      body: "{}",
    });
    expect(stopRes.status).toBe(200);

    const afterStop = await fetch(`${started.localUrl}/api/host/state`, {
      headers: { Authorization: `Bearer ${hostMeta.hostToken}` },
    });
    expect(afterStop.status).toBe(403);
  });

  test("returns 400 (not 500) on malformed percent-encoding and malformed request URLs", async () => {
    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);

    const badBind = await rawHttpRequest(started.port, {
      method: "GET",
      path: "/api/launcher/bind/%E0%A4%A",
      headers: getHeaders,
    });
    expect(badBind.status).toBe(400);
    expect(JSON.parse(badBind.body)).toEqual({ error: "Invalid URL encoding" });

    const badConsent = await rawHttpRequest(started.port, {
      method: "DELETE",
      path: "/api/launcher/consents/%E0%A4%A",
      headers: postHeaders,
      body: "{}",
    });
    expect(badConsent.status).toBe(400);
    expect(JSON.parse(badConsent.body)).toEqual({ error: "Invalid URL encoding" });

    const badUrl = await rawHttpRequest(started.port, {
      method: "GET",
      path: "//[invalid",
    });
    expect(badUrl.status).toBe(400);
    expect(JSON.parse(badUrl.body)).toEqual({ error: "Invalid request URL" });
  });

  test("GET /api/host/state and /api/host/shares/:shareId/state surface launcher pause state and reason on workspace_drift and source_lost while ingest is rejected", async () => {
    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);

    // 1. workspace_drift pause via local host ingest
    const demoStartRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "demo" },
        admissionMode: "auto",
      }),
    });
    expect(demoStartRes.status).toBe(200);
    const demoShare = (await demoStartRes.json()) as ActiveShareSummary;

    const demoMeta = JSON.parse(readFileSync(join(workspaceDir, ".peekfeed", "host.json"), "utf8")) as {
      hostToken: string;
    };

    // Unpaused baseline: GET /api/host/state and /api/host/shares/:shareId/state report paused: false
    const unpausedHostState = (await (
      await fetch(`${started.localUrl}/api/host/state`, {
        headers: { Authorization: `Bearer ${demoMeta.hostToken}` },
      })
    ).json()) as {
      shareUrl: string;
      paused: boolean;
      pauseReason: string | null;
      status: { state: string; paused: boolean; pauseReason: string | null };
    };
    expect(unpausedHostState.paused).toBe(false);
    expect(unpausedHostState.pauseReason).toBeNull();
    expect(unpausedHostState.status.state).toBe("active");
    expect(unpausedHostState.status.paused).toBe(false);
    expect(unpausedHostState.status.pauseReason).toBeNull();

    // Trigger workspace_drift via ingest
    const outsideFile = join(otherWorkspaceDir, "outside-drift.ts");
    writeFileSync(outsideFile, "export const outside = true;\n", "utf8");
    const driftRes = await fetch(`${started.localUrl}/api/host/ingest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${demoMeta.hostToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        id: "drift-1",
        ts: Date.now(),
        kind: "file_change",
        filePath: outsideFile,
        changeType: "modify",
      }),
    });
    expect(driftRes.status).toBe(409);
    expect(await driftRes.json()).toEqual({ error: "workspace_drift", code: "workspace_drift" });

    // Subsequent in-workspace ingest is rejected as share_paused
    const pausedIngestRes = await fetch(`${started.localUrl}/api/host/ingest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${demoMeta.hostToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        id: "ok-after-pause",
        ts: Date.now(),
        kind: "message",
        role: "assistant",
        text: "Should be rejected while paused",
      }),
    });
    expect(pausedIngestRes.status).toBe(409);
    expect(await pausedIngestRes.json()).toEqual({ error: "share_paused", code: "workspace_drift" });

    // GET /api/host/state clearly surfaces the pause state & reason (and never leaks hostToken)
    const pausedHostStateRes = await fetch(`${started.localUrl}/api/host/state`, {
      headers: { Authorization: `Bearer ${demoMeta.hostToken}` },
    });
    expect(pausedHostStateRes.status).toBe(200);
    const pausedHostState = (await pausedHostStateRes.json()) as {
      shareUrl: string;
      paused: boolean;
      pauseReason: string | null;
      status: { state: string; paused: boolean; pauseReason: string | null };
    };
    expect(pausedHostState.shareUrl).toBe(demoShare.shareUrl);
    expect(pausedHostState.paused).toBe(true);
    expect(pausedHostState.pauseReason).toBe("workspace_drift");
    expect(pausedHostState.status.state).toBe("paused");
    expect(pausedHostState.status.paused).toBe(true);
    expect(pausedHostState.status.pauseReason).toBe("workspace_drift");
    expect(JSON.stringify(pausedHostState)).not.toContain(demoMeta.hostToken);

    // GET /api/host/shares/:shareId/state also surfaces the pause state & reason
    const pausedShareStateRes = await fetch(
      `${started.localUrl}/api/host/shares/${demoShare.shareId}/state`,
      { headers: getHeaders },
    );
    expect(pausedShareStateRes.status).toBe(200);
    const pausedShareState = (await pausedShareStateRes.json()) as {
      paused: boolean;
      pauseReason: string | null;
      status: { state: string; paused: boolean; pauseReason: string | null };
    };
    expect(pausedShareState.paused).toBe(true);
    expect(pausedShareState.pauseReason).toBe("workspace_drift");
    expect(pausedShareState.status.state).toBe("paused");
    expect(pausedShareState.status.paused).toBe(true);
    expect(pausedShareState.status.pauseReason).toBe("workspace_drift");

    // PeekfeedPublisherMcpServer also sees paused state rather than claiming active: true
    const pubMcp = new PeekfeedPublisherMcpServer({ workspaceDir, env: {} });
    const pausedRpc = await pubMcp.handle({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "peek_publish_status", arguments: {} },
    });
    const pausedMcpResult = pausedRpc!.result as {
      isError: boolean;
      structuredContent: { active: boolean; state: string };
    };
    expect(pausedMcpResult.isError).toBe(false);
    expect(pausedMcpResult.structuredContent.active).toBe(false);
    expect(pausedMcpResult.structuredContent.state).toBe("paused");

    // 2. source_lost pause via unlinked discovered transcript
    const now = Date.now();
    const codexPath = writeJsonl(
      join(codexDir, "2026", "12", "07", "rollout-source-lost-host-state.jsonl"),
      now,
      {
        timestamp: new Date(now - 2000).toISOString(),
        type: "session_meta",
        payload: { id: "codex-src-lost", cwd: workspaceDir },
      },
      {
        timestamp: new Date(now - 1000).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "Initial message" },
      },
    );
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string }> };
    const startCodexRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessions[0]!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startCodexRes.status).toBe(200);

    const codexMeta = JSON.parse(readFileSync(join(workspaceDir, ".peekfeed", "host.json"), "utf8")) as {
      hostToken: string;
    };

    // Remove the transcript so JsonlFileTailer raises SourceLostError and pauses the share
    rmSync(codexPath);

    await waitFor(async () => {
      const res = await fetch(`${started.localUrl}/api/host/state`, {
        headers: { Authorization: `Bearer ${codexMeta.hostToken}` },
      });
      if (res.status !== 200) return false;
      const body = (await res.json()) as { paused?: boolean };
      return body.paused === true;
    });

    const lostState = (await (
      await fetch(`${started.localUrl}/api/host/state`, {
        headers: { Authorization: `Bearer ${codexMeta.hostToken}` },
      })
    ).json()) as {
      paused: boolean;
      pauseReason: string | null;
      status: { state: string; paused: boolean; pauseReason: string | null };
    };
    expect(lostState.paused).toBe(true);
    expect(lostState.pauseReason).toBe("source_lost");
    expect(lostState.status.state).toBe("paused");
    expect(lostState.status.paused).toBe(true);
    expect(lostState.status.pauseReason).toBe("source_lost");

    const lostIngest = await fetch(`${started.localUrl}/api/host/ingest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${codexMeta.hostToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        id: "after-source-lost",
        ts: Date.now(),
        kind: "message",
        role: "assistant",
        text: "Rejected after source loss",
      }),
    });
    expect(lostIngest.status).toBe(409);
    expect(await lostIngest.json()).toEqual({ error: "share_paused", code: "source_lost" });
  });
});

describe("shareAll split record at preview boundary", () => {
  test("Codex shareAll=true reassembles a half-written turn_context split at the preview boundary and enforces workspace_drift", async () => {
    const now = Date.now();
    const sessPath = join(codexDir, "2026", "12", "07", "rollout-shareall-split-drift.jsonl");
    mkdirSync(dirname(sessPath), { recursive: true });

    const metaLine =
      JSON.stringify({
        timestamp: new Date(now - 3000).toISOString(),
        type: "session_meta",
        payload: { id: "codex-split-drift", cwd: workspaceDir },
      }) + "\n";
    const previewMsgLine =
      JSON.stringify({
        timestamp: new Date(now - 2000).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "Safe message before split turn_context" },
      }) + "\n";
    const fullTurnContextLine =
      JSON.stringify({
        timestamp: new Date(now - 1000).toISOString(),
        type: "turn_context",
        payload: { cwd: otherWorkspaceDir },
      }) + "\n";

    // Split turn_context right in the middle before its closing brace and newline
    const splitAt = Math.floor(fullTurnContextLine.length / 2);
    const turnContextFirstHalf = fullTurnContextLine.slice(0, splitAt);
    const turnContextSecondHalf = fullTurnContextLine.slice(splitAt);
    expect(turnContextFirstHalf).not.toContain("\n");

    writeFileSync(sessPath, metaLine + previewMsgLine + turnContextFirstHalf, "utf8");
    utimesSync(sessPath, now / 1000, now / 1000);

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string }> };
    expect(sessions.length).toBe(1);
    const pin = sessions[0]!.pin;

    const previewRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ pin, disclosure: "activity_plus_chat" }),
    });
    expect(previewRes.status).toBe(200);
    const preview = (await previewRes.json()) as {
      previewId: string;
      maxByteOffset: number;
      maxEventCount: number;
    };
    expect(preview.maxByteOffset).toBe(Buffer.byteLength(metaLine + previewMsgLine, "utf8"));
    expect(preview.maxEventCount).toBe(1);

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: preview.previewId,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    expect(share.paused).toBe(false);

    const guestToken = await knockGuest(share.localUrl);
    const initialEvents = await fetchGuestEvents(share.localUrl, guestToken);
    expect(initialEvents.map((e) => e.payload.text)).toContain("Safe message before split turn_context");

    // Finish the split turn_context line (switching cwd outside workspaceDir) and append an event
    const outsideMsgLine =
      JSON.stringify({
        timestamp: new Date(Date.now() + 2000).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "Secret outside message after split turn_context" },
      }) + "\n";
    appendFileSync(sessPath, turnContextSecondHalf + outsideMsgLine, "utf8");

    // Reassembled turn_context must update cwd so the subsequent event triggers workspace_drift!
    await waitFor(async () => {
      const active = (await (
        await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true;
    });

    const active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(active.share.pauseReason).toBe("workspace_drift");

    const finalEvents = await fetchGuestEvents(share.localUrl, guestToken);
    expect(JSON.stringify(finalEvents)).not.toContain("Secret outside message after split turn_context");
  });

  test("Codex shareAll=true reassembles a half-written in-workspace event at the preview boundary and emits it exactly once", async () => {
    const now = Date.now();
    const sessPath = join(codexDir, "2026", "12", "07", "rollout-shareall-split-event.jsonl");
    mkdirSync(dirname(sessPath), { recursive: true });

    const metaLine =
      JSON.stringify({
        timestamp: new Date(now - 3000).toISOString(),
        type: "session_meta",
        payload: { id: "codex-split-event", cwd: workspaceDir },
      }) + "\n";
    const firstMsgLine =
      JSON.stringify({
        timestamp: new Date(now - 2000).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "History message before split" },
      }) + "\n";
    const crossingMsgLine =
      JSON.stringify({
        timestamp: new Date(now - 1000).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "Reassembled crossing record 日本語" },
      }) + "\n";

    // Split mid-UTF-8 multibyte character across the preview boundary
    const crossingBuf = Buffer.from(crossingMsgLine, "utf8");
    const jpOffset = crossingBuf.indexOf(Buffer.from("日本語", "utf8"));
    const firstHalfBuf = crossingBuf.subarray(0, jpOffset + 2);
    const secondHalfBuf = crossingBuf.subarray(jpOffset + 2);

    writeFileSync(
      sessPath,
      Buffer.concat([Buffer.from(metaLine + firstMsgLine, "utf8"), firstHalfBuf]),
    );
    utimesSync(sessPath, now / 1000, now / 1000);

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string }> };
    const pin = sessions[0]!.pin;

    const preview = (await (
      await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({ pin, disclosure: "activity_plus_chat" }),
      })
    ).json()) as { previewId: string; maxEventCount: number };
    expect(preview.maxEventCount).toBe(1);

    const share = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin },
          admissionMode: "auto",
          shareAll: true,
          previewId: preview.previewId,
        }),
      })
    ).json()) as ActiveShareSummary;
    expect(share.paused).toBe(false);

    const guestToken = await knockGuest(share.localUrl);

    // Complete the split record and append a follow-up event
    const followUpLine =
      JSON.stringify({
        timestamp: new Date(Date.now() + 2000).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "Follow-up after split" },
      }) + "\n";
    appendFileSync(sessPath, Buffer.concat([secondHalfBuf, Buffer.from(followUpLine, "utf8")]));

    await waitFor(async () => {
      const events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.payload.text === "Follow-up after split");
    });

    const events = await fetchGuestEvents(share.localUrl, guestToken);
    const texts = events.map((e) => e.payload.text);
    expect(texts.filter((t) => t === "History message before split")).toHaveLength(1);
    expect(texts.filter((t) => t === "Reassembled crossing record 日本語")).toHaveLength(1);
    expect(texts.filter((t) => t === "Follow-up after split")).toHaveLength(1);
  });
});

describe("GenericJsonlAdapter invalid timestamp rejection with from_now cutoff", () => {
  test("rejects explicitly invalid, non-finite, and out-of-range timestamps so historical lines cannot bypass from_now cutoff", async () => {
    const cutoffTs = Date.now() + 60_000;
    const fromNowScope = {
      kind: "session" as const,
      cutoff: { mode: "from_now" as const, sinceTs: cutoffTs },
    };

    // Direct parser checks
    expect(
      parseGenericEventLine('{"id":"inf","ts":1e400,"kind":"message","role":"assistant","text":"overflow"}', 1)?.ts,
    ).toBeNaN();
    expect(
      parseGenericEventLine('{"id":"ninf","ts":-1e400,"kind":"message","role":"assistant","text":"neg-overflow"}', 2)?.ts,
    ).toBeNaN();
    expect(
      parseGenericEventLine('{"id":"str","ts":"invalid","kind":"message","role":"assistant","text":"bad-str"}', 3)?.ts,
    ).toBeNaN();
    expect(
      parseGenericEventLine('{"id":"null-ts","ts":null,"kind":"message","role":"assistant","text":"null-ts"}', 4)?.ts,
    ).toBeNaN();
    expect(
      parseGenericEventLine('{"id":"oob","ts":9000000000000000,"kind":"message","role":"assistant","text":"oob"}', 5)?.ts,
    ).toBeNaN();
    expect(
      parseGenericEventLine('{"id":"noob","ts":-9000000000000000,"kind":"message","role":"assistant","text":"noob"}', 6)?.ts,
    ).toBeNaN();

    // End-to-end GenericJsonlAdapter + from_now scope cutoff
    const logPath = join(root, "generic-invalid-ts.jsonl");
    const historicalTs = cutoffTs - 120_000;
    const validLiveTs = cutoffTs + 1000;
    writeFileSync(
      logPath,
      [
        '{"id":"bad-inf","ts":1e400,"kind":"message","role":"assistant","text":"Historical overflow attempt"}',
        '{"id":"bad-str","ts":"invalid","kind":"message","role":"assistant","text":"Historical invalid string ts"}',
        '{"id":"bad-oob","ts":8640000000000001,"kind":"message","role":"assistant","text":"Out-of-range Date ts"}',
        JSON.stringify({ id: "hist-valid", ts: historicalTs, kind: "message", role: "assistant", text: "Valid historical" }),
        JSON.stringify({ id: "live-valid", ts: validLiveTs, kind: "message", role: "assistant", text: "Valid live" }),
        JSON.stringify({ id: "omitted-ts", kind: "message", role: "assistant", text: "Omitted ts historical", tsOmitted: false }),
      ].join("\n") + "\n",
      "utf8",
    );

    const adapter = new GenericJsonlAdapter({ filePath: logPath, pollIntervalMs: 25 });
    const desc = GenericJsonlAdapter.descriptorForFile(logPath);
    const parsed = await adapter.readHistory(desc);

    // Invalid rows and omitted timestamps remain distinct until cutoff evaluation.
    expect(parsed.slice(0, 3).every((ev) => Number.isNaN(ev.ts) && !ev.tsOmitted)).toBe(true);
    parsed.splice(0, 3);
    expect(parsed.map((e) => e.id)).toEqual(["hist-valid", "live-valid", "omitted-ts"]);
    expect(parsed[0]!.ts).toBe(historicalTs);
    expect(parsed[1]!.ts).toBe(validLiveTs);
    expect(parsed[2]!.tsOmitted).toBe(true);
    expect(parsed[2]!.ts).toBeNaN();

    // None of the invalid-ts, historical, or historical-omitted-ts records can pass a from_now or time_window cutoff
    const scopedAtFuture = sliceEventsForScope(parsed, fromNowScope);
    expect(scopedAtFuture.map((e) => e.id)).toEqual(["live-valid"]);

    const nowCutoffScope = {
      kind: "session" as const,
      cutoff: { mode: "from_now" as const, sinceTs: historicalTs + 1000 },
    };
    expect(evaluateScope(parsed[0]!, nowCutoffScope)).toEqual({ allowed: false, reason: "before_cutoff" });
    expect(evaluateScope(parsed[1]!, nowCutoffScope)).toEqual({ allowed: true });
    expect(evaluateScope(parsed[2]!, nowCutoffScope)).toEqual({ allowed: false, reason: "before_cutoff" });
    expect(sliceEventsForScope(parsed, nowCutoffScope).map((e) => e.id)).toEqual(["live-valid"]);

    // Even a zero/negative cutoff or time_window cutoff rejects historical rows with omitted timestamps,
    // while non-time cutoffs (`all`) still admit them.
    expect(
      evaluateScope(parsed[2]!, { kind: "session", cutoff: { mode: "from_now", sinceTs: 0 } }),
    ).toEqual({ allowed: false, reason: "before_cutoff" });
    expect(
      evaluateScope(parsed[2]!, { kind: "session", cutoff: { mode: "time_window", sinceTs: 0, untilTs: validLiveTs } }),
    ).toEqual({ allowed: false, reason: "before_cutoff" });
    expect(
      evaluateScope(parsed[2]!, { kind: "session", cutoff: { mode: "all" } }),
    ).toEqual({ allowed: true });

    // Also verify SharedStreamSession with from_now cutoff during live watch rejects 1e400 and "invalid"
    // while live records with omitted `ts` still receive arrival time (`Date.now()`) and pass.
    const watchStart = Date.now();
    const session = new SharedStreamSession({
      title: "Generic from_now test",
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "from_now", sinceTs: watchStart - 5000 } },
      disclosure: { level: "activity_plus_chat" },
      admissionMode: "auto",
      workspaceRoot: workspaceDir,
    });
    const receivedLive: RawAgentEvent[] = [];
    const stop = await adapter.watch(desc, (ev) => {
      receivedLive.push(ev);
      session.ingest(ev);
    });
    try {
      appendFileSync(
        logPath,
        [
          '{"id":"live-inf","ts":1e400,"kind":"message","role":"assistant","text":"Live overflow"}',
          '{"id":"live-str","ts":"not-a-timestamp","kind":"message","role":"assistant","text":"Live bad str"}',
          '{"id":"live-omitted","kind":"message","role":"assistant","text":"Live omitted ts"}',
        ].join("\n") + "\n",
        "utf8",
      );
      await waitFor(() => receivedLive.some((e) => e.id === "live-omitted"));
      expect(receivedLive.map((e) => e.id)).toEqual(["live-omitted"]);
      expect(receivedLive[0]!.tsOmitted).toBeUndefined();
      expect(receivedLive[0]!.ts).toBeGreaterThanOrEqual(watchStart - 1000);
      const emitted = session.getHostPreviewEvents();
      expect(emitted.map((e) => e.payload.text)).toEqual(["Live omitted ts"]);
    } finally {
      stop();
    }
  });
});

describe("Astra re-review regressions (anchored Claude paths, strict tool IDs, atomic handoff, minObservedSize shrink)", () => {
  test("Claude shareAll=false (from_now) anchors relative Read filePath to start cwd and catches symlink workspace_drift when completing in another in-workspace cwd", async () => {
    const now = Date.now();
    const appDir = join(workspaceDir, "app");
    const otherSubDir = join(workspaceDir, "other");
    const outsideTargetDir = join(root, "outside-symlink-target");
    mkdirSync(appDir, { recursive: true });
    mkdirSync(join(otherSubDir, "assets"), { recursive: true });
    mkdirSync(outsideTargetDir, { recursive: true });
    writeFileSync(join(outsideTargetDir, "report"), "OUTSIDE_SENSITIVE_REPORT\n", "utf8");
    // A decoy in-workspace file under /ws/other/assets/report proves that checking relative
    // to the completion cwd (/ws/other) would have missed the symlink escape in /ws/app/assets!
    writeFileSync(join(otherSubDir, "assets", "report"), "benign other report\n", "utf8");
    symlinkSync(outsideTargetDir, join(appDir, "assets"));

    // Unit-level parser assertion: anchored path is preserved in both filePath and context.extraPaths
    const parser = new ClaudeSessionParser();
    parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "u-parse-start",
        cwd: appDir,
        timestamp: now - 10_000,
        message: {
          role: "assistant",
          content: [{ type: "tool_use", id: "tu-parse", name: "Read", input: { file_path: "assets/report" } }],
        },
      }),
    );
    const completed = parser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "u-parse-end",
        cwd: otherSubDir,
        timestamp: now + 1000,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "tu-parse", content: "data" }],
        },
      }),
    );
    expect(completed).toHaveLength(1);
    expect(completed[0]!.kind).toBe("tool_call");
    if (completed[0]!.kind === "tool_call") {
      expect(completed[0]!.filePath).toBe(`${appDir}/assets/report`);
      expect(completed[0]!.context?.extraPaths).toContain(appDir);
      expect(completed[0]!.context?.extraPaths).toContain(`${appDir}/assets/report`);
    }

    // End-to-end launcher from_now regression test
    const sessPath = writeJsonl(
      join(claudeDir, "proj-anchor", "claude-anchor-symlink-drift.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "pre-ws",
        cwd: workspaceDir,
        timestamp: now - 20_000,
        message: { role: "assistant", content: "Working inside workspace" },
      },
      {
        type: "assistant",
        uuid: "pre-read-app",
        cwd: appDir,
        timestamp: now - 10_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-rel-symlink-read",
              name: "Read",
              input: { file_path: "assets/report" },
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const pin = sessions.find((s) => s.agent === "claude")!.pin;

    const share = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      })
    ).json()) as ActiveShareSummary;
    expect(share.paused).toBe(false);
    const guestToken = await knockGuest(share.localUrl);

    // Complete the pre-cutoff Read after cutoff from /ws/other (in-workspace), followed by a live message
    appendFileSync(
      sessPath,
      [
        {
          type: "user",
          uuid: "live-read-done",
          cwd: otherSubDir,
          timestamp: Date.now() + 2000,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "tu-rel-symlink-read",
                content: "OUTSIDE_SENSITIVE_REPORT",
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "live-after-drift",
          cwd: workspaceDir,
          timestamp: Date.now() + 3000,
          message: { role: "assistant", content: "Must not publish after symlink drift" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(async () => {
      const active = (await (
        await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true;
    });

    const active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(active.share.pauseReason).toBe("workspace_drift");

    const guestEvents = await fetchGuestEvents(share.localUrl, guestToken);
    expect(JSON.stringify(guestEvents)).not.toContain("OUTSIDE_SENSITIVE_REPORT");
    expect(JSON.stringify(guestEvents)).not.toContain("Must not publish after symlink drift");
  });

  test("Claude shareAll=false (from_now) rejects malformed numeric tool_use.id / tool_result.tool_use_id without exposing pre-cutoff command or summary", async () => {
    const now = Date.now();
    const numericSecret = "PRE_CUTOFF_NUMERIC_ID_SECRET_4242";
    const numericSummary = "Secret numeric id bash description";
    const numericSubTitle = "Secret numeric id subagent title";
    const validPreSecret = "PRE_CUTOFF_VALID_ID_SECRET_9999";

    // Unit-level parser check: numeric or empty IDs are never retained or matched
    const parser = new ClaudeSessionParser();
    parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "u-num-start",
        cwd: workspaceDir,
        timestamp: now - 5000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: 42,
              name: "Bash",
              input: { command: `echo ${numericSecret}`, description: numericSummary },
            },
            {
              type: "tool_use",
              id: "",
              name: "Bash",
              input: { command: "echo EMPTY_ID_SECRET" },
            },
            {
              type: "tool_use",
              id: 99,
              name: "Task",
              input: { description: numericSubTitle },
            },
          ],
        },
      }),
    );
    const numResult = parser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "u-num-end",
        cwd: workspaceDir,
        timestamp: now + 1000,
        message: {
          role: "user",
          content: [
            { type: "tool_result", tool_use_id: 42, content: "ok" },
            { type: "tool_result", tool_use_id: "", content: "ok" },
            { type: "tool_result", tool_use_id: 99, content: "ok" },
          ],
        },
      }),
    );
    expect(numResult).toEqual([]);

    // End-to-end launcher from_now check
    const sessPath = writeJsonl(
      join(claudeDir, "proj-num-id", "claude-numeric-tool-id.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "pre-num-start",
        cwd: workspaceDir,
        timestamp: now - 15_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: 42,
              name: "Bash",
              input: { command: `echo ${numericSecret}`, description: numericSummary },
            },
            {
              type: "tool_use",
              id: 99,
              name: "Task",
              input: { description: numericSubTitle },
            },
            {
              type: "tool_use",
              id: "tu-valid-pre",
              name: "Bash",
              input: { command: `echo ${validPreSecret}`, description: "Pre-cutoff valid command" },
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const pin = sessions.find((s) => s.agent === "claude")!.pin;

    const share = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      })
    ).json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      sessPath,
      [
        {
          type: "user",
          uuid: "live-num-results",
          cwd: workspaceDir,
          timestamp: Date.now() + 2000,
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: 42, content: "numeric tool output" },
              { type: "tool_result", tool_use_id: 99, content: "numeric subagent output" },
              { type: "tool_result", tool_use_id: "tu-valid-pre", content: "valid pre output" },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "live-sentinel",
          cwd: workspaceDir,
          timestamp: Date.now() + 3000,
          message: { role: "assistant", content: "Live sentinel after numeric tool_result" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "Live sentinel after numeric tool_result");
    });

    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(numericSecret);
    expect(serialized).not.toContain(numericSummary);
    expect(serialized).not.toContain(numericSubTitle);
    expect(serialized).not.toContain(validPreSecret);
    expect(serialized).not.toContain("Pre-cutoff valid command");

    // Only the valid string-id pre-cutoff Bash completion is emitted (sanitized); numeric id: 42 is never matched
    const bashCompletions = events.filter((e) => e.kind === "activity" && e.payload.toolName === "Bash");
    expect(bashCompletions).toHaveLength(1);
    expect(bashCompletions[0]!.payload.summary).toBe("Bash (completed)");
    expect(bashCompletions[0]!.payload.command).toBeUndefined();
  });

  test("ClaudeCodeAdapter and GenericJsonlAdapter consume history handoff before synchronous onEvent drain so re-entrant watch() cannot replay or share parser state", async () => {
    // 1. ClaudeCodeAdapter re-entrant watch() inside synchronous onEvent
    const claudePath = join(root, "claude-reentrant-handoff.jsonl");
    writeFileSync(
      claudePath,
      [
        {
          type: "assistant",
          uuid: "h1",
          cwd: workspaceDir,
          timestamp: 1000,
          message: {
            role: "assistant",
            content: [{ type: "tool_use", id: "tu-re", name: "Bash", input: { command: "echo REENTRANT_ONCE" } }],
          },
        },
        {
          type: "assistant",
          cwd: workspaceDir,
          timestamp: 1001,
          message: { role: "assistant", content: "History line 2" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    const claudeAdapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const claudeDesc = ClaudeCodeAdapter.descriptorForFile(claudePath);
    const claudeHistory = await claudeAdapter.readHistory(claudeDesc);
    expect(claudeHistory).toHaveLength(2);

    // Append records between readHistory() and watch() so tailer.start() synchronously invokes onEvent
    appendFileSync(
      claudePath,
      [
        {
          type: "user",
          uuid: "l1",
          cwd: workspaceDir,
          timestamp: 2000,
          message: {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: "tu-re", content: "done" }],
          },
        },
        {
          type: "assistant",
          cwd: workspaceDir,
          timestamp: 2001,
          message: { role: "assistant", content: "Buffered Claude line 2" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    const firstClaude: RawAgentEvent[] = [];
    const secondClaude: RawAgentEvent[] = [];
    let secondClaudePromise: Promise<() => void> | undefined;
    const stopClaude1 = await claudeAdapter.watch(claudeDesc, (ev) => {
      firstClaude.push(ev);
      if (!secondClaudePromise) {
        secondClaudePromise = claudeAdapter.watch(claudeDesc, (ev2) => {
          secondClaude.push(ev2);
        });
      }
    });
    const stopClaude2 = await secondClaudePromise!;
    try {
      // First watch consumed the handoff cleanly: tool_result matched tu-re, lineSeq continued at 4
      expect(firstClaude).toHaveLength(2);
      expect(firstClaude[0]!.kind).toBe("tool_call");
      expect(firstClaude[1]!.id).toBe("claude-4:asst");
      // Re-entrant second watch did NOT re-consume the handoff or replay buffered records
      expect(secondClaude).toHaveLength(0);

      // Appending a new UUID-less record proves the two watches have independent parsers (lineSeq 5 vs 1)
      appendFileSync(
        claudePath,
        JSON.stringify({
          type: "assistant",
          cwd: workspaceDir,
          timestamp: 2002,
          message: { role: "assistant", content: "Post-reentrant Claude message" },
        }) + "\n",
        "utf8",
      );
      await waitFor(
        () =>
          firstClaude.some((e) => e.kind === "message" && e.text === "Post-reentrant Claude message") &&
          secondClaude.some((e) => e.kind === "message" && e.text === "Post-reentrant Claude message"),
      );
      expect(firstClaude[2]!.id).toBe("claude-5:asst");
      expect(secondClaude).toHaveLength(1);
      expect(secondClaude[0]!.id).toBe("claude-1:asst");
    } finally {
      stopClaude1();
      stopClaude2();
    }

    // 2. GenericJsonlAdapter re-entrant watch() inside synchronous onEvent
    const genericPath = join(root, "generic-reentrant-handoff.jsonl");
    writeFileSync(
      genericPath,
      JSON.stringify({ ts: 1000, kind: "message", role: "assistant", text: "Generic history 1" }) + "\n",
      "utf8",
    );
    const genericAdapter = new GenericJsonlAdapter({ filePath: genericPath, pollIntervalMs: 25 });
    const genericDesc = GenericJsonlAdapter.descriptorForFile(genericPath);
    const genericHistory = await genericAdapter.readHistory(genericDesc);
    expect(genericHistory.map((e) => e.id)).toEqual(["generic-1"]);

    appendFileSync(
      genericPath,
      [
        { ts: 2000, kind: "message", role: "assistant", text: "Generic buffered 1" },
        { ts: 2001, kind: "message", role: "assistant", text: "Generic buffered 2" },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    const firstGeneric: RawAgentEvent[] = [];
    const secondGeneric: RawAgentEvent[] = [];
    let secondGenericPromise: Promise<() => void> | undefined;
    const stopGeneric1 = await genericAdapter.watch(genericDesc, (ev) => {
      firstGeneric.push(ev);
      if (!secondGenericPromise) {
        secondGenericPromise = genericAdapter.watch(genericDesc, (ev2) => {
          secondGeneric.push(ev2);
        });
      }
    });
    const stopGeneric2 = await secondGenericPromise!;
    try {
      expect(firstGeneric.map((e) => e.id)).toEqual(["generic-2", "generic-3"]);
      expect(secondGeneric).toHaveLength(0);

      appendFileSync(
        genericPath,
        JSON.stringify({ ts: 2002, kind: "message", role: "assistant", text: "Generic post-reentrant" }) + "\n",
        "utf8",
      );
      await waitFor(
        () =>
          firstGeneric.some((e) => e.kind === "message" && e.text === "Generic post-reentrant") &&
          secondGeneric.some((e) => e.kind === "message" && e.text === "Generic post-reentrant"),
      );
      expect(firstGeneric[2]!.id).toBe("generic-4");
      expect(secondGeneric).toHaveLength(1);
      expect(secondGeneric[0]!.id).toBe("generic-1");
    } finally {
      stopGeneric1();
      stopGeneric2();
    }
  });

  test("JsonlFileTailer, adapter handoffs, and launcher from_now raise SourceLostError on same-inode truncation of a partial trailing record", async () => {
    // 1. Direct JsonlFileTailer + ClaudeCodeAdapter + GenericJsonlAdapter handoff tests
    const claudePath = join(root, "claude-partial-shrink.jsonl");
    const claudeLine1 =
      JSON.stringify({
        type: "assistant",
        uuid: "c-complete-1",
        cwd: workspaceDir,
        timestamp: 1000,
        message: { role: "assistant", content: "Complete history line before partial trailing record" },
      }) + "\n";
    const claudePartial =
      '{"type":"assistant","uuid":"c-partial-2","timestamp":1001,"message":{"role":"assistant","content":"unfinished trailing record';
    writeFileSync(claudePath, claudeLine1 + claudePartial, "utf8");
    const claudeConsumed = Buffer.byteLength(claudeLine1, "utf8");
    const claudeObserved = Buffer.byteLength(claudeLine1 + claudePartial, "utf8");
    expect(claudeObserved).toBeGreaterThan(claudeConsumed + 30);

    const claudeAdapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const claudeDesc = ClaudeCodeAdapter.descriptorForFile(claudePath);
    const claudeHist = await claudeAdapter.readHistory(claudeDesc);
    expect(claudeHist.map((e) => e.id)).toEqual(["c-complete-1:asst"]);

    // Truncate in-place back to consumedOffset (removing the partial line) and write shorter live data
    truncateSync(claudePath, claudeConsumed);
    appendFileSync(claudePath, '{"type":"x"}\n', "utf8");
    expect(lstatSync(claudePath).size).toBeGreaterThan(claudeConsumed);
    expect(lstatSync(claudePath).size).toBeLessThan(claudeObserved);

    await expect(claudeAdapter.watch(claudeDesc, () => {})).rejects.toThrow(SourceLostError);

    // Same for GenericJsonlAdapter handoff
    const genericPath = join(root, "generic-partial-shrink.jsonl");
    const genericLine1 =
      JSON.stringify({ id: "g-complete-1", ts: 1000, kind: "message", role: "assistant", text: "Complete generic line" }) +
      "\n";
    const genericPartial =
      '{"id":"g-partial-2","ts":1001,"kind":"message","role":"assistant","text":"unterminated trailing partial payload';
    writeFileSync(genericPath, genericLine1 + genericPartial, "utf8");
    const genericConsumed = Buffer.byteLength(genericLine1, "utf8");
    const genericObserved = Buffer.byteLength(genericLine1 + genericPartial, "utf8");
    expect(genericObserved).toBeGreaterThan(genericConsumed + 30);

    const genericAdapter = new GenericJsonlAdapter({ filePath: genericPath, pollIntervalMs: 25 });
    const genericDesc = GenericJsonlAdapter.descriptorForFile(genericPath);
    const genericHist = await genericAdapter.readHistory(genericDesc);
    expect(genericHist.map((e) => e.id)).toEqual(["g-complete-1"]);

    // Truncate in-place back to exact consumedOffset (size === consumedOffset < minObservedSize)
    truncateSync(genericPath, genericConsumed);
    await expect(genericAdapter.watch(genericDesc, () => {})).rejects.toThrow(SourceLostError);

    // Direct JsonlFileTailer test: open with startOffset < minObservedSize when intact, then truncate to startOffset
    const directPath = join(root, "tailer-min-observed.jsonl");
    writeFileSync(directPath, genericLine1 + genericPartial, "utf8");
    const directStat = lstatSync(directPath);
    const tailer = new JsonlFileTailer(directPath, {
      startFrom: "end",
      pollIntervalMs: 20,
      pinnedDev: directStat.dev,
      pinnedIno: directStat.ino,
      startOffset: genericConsumed,
      minObservedSize: genericObserved,
    });
    const tailerErrors: Error[] = [];
    const stopTailer = tailer.start(() => {}, (err) => tailerErrors.push(err));
    try {
      truncateSync(directPath, genericConsumed);
      await waitFor(() => tailerErrors.length >= 1);
      expect(tailerErrors[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopTailer();
    }

    // 2. Launcher from_now test: file ends with partial trailing record, truncated in-place
    // right between priming and tailer open, then new live data is written -> must reject
    // before commit with 409 stale_selection/source_lost instead of committing a broken share!
    const now = Date.now();
    const launcherPath = join(claudeDir, "proj-partial-shrink", "claude-from-now-partial-shrink.jsonl");
    mkdirSync(dirname(launcherPath), { recursive: true });
    const completePreLine =
      JSON.stringify({
        type: "assistant",
        uuid: "pre-complete",
        cwd: workspaceDir,
        timestamp: now - 10_000,
        message: { role: "assistant", content: "Complete pre-cutoff record" },
      }) + "\n";
    const partialPreLine =
      '{"type":"assistant","uuid":"pre-partial","cwd":"' +
      workspaceDir +
      '","timestamp":' +
      (now - 5000) +
      ',"message":{"role":"assistant","content":"truncated partial pre-cutoff payload';
    writeFileSync(launcherPath, completePreLine + partialPreLine, "utf8");
    utimesSync(launcherPath, now / 1000, now / 1000);
    const consumedLen = Buffer.byteLength(completePreLine, "utf8");
    const observedLen = Buffer.byteLength(completePreLine + partialPreLine, "utf8");

    let truncatedAtHandoff = false;
    const started = await createLauncher({
      primeReadChunk: (fd, buffer, offset, length, position) => {
        const n = readSync(fd, buffer, offset, length, position);
        if (!truncatedAtHandoff && position + n >= observedLen) {
          truncatedAtHandoff = true;
          // Truncate away the partial trailing line and append a shorter live record so
          // consumedLen < size < observedLen (bypassing a naive size < consumedLen check).
          truncateSync(launcherPath, consumedLen);
          appendFileSync(launcherPath, '{"type":"x"}\n', "utf8");
        }
        return n;
      },
    }).start();

    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const pin = sessions.find((s) => s.agent === "claude")!.pin;

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });

    expect(truncatedAtHandoff).toBe(true);
    expect(startRes.status).toBe(409);
    expect(await startRes.json()).toEqual({ error: "stale_selection", code: "source_shrunk" });

    // No share should have been committed on pre-commit SourceLostError
    const active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean; share?: ActiveShareSummary };
    expect(active.active).toBe(false);
    expect(active.share).toBeUndefined();
  });

  test("failed from_now replacement priming (maxPrimeBytes, maxPrimeLineBytes, read error, early EOF) rejects before commit and keeps previous active share intact", async () => {
    const now = Date.now();
    // Healthy share A: small Claude transcript
    const healthyPath = writeJsonl(
      join(claudeDir, "proj-alpha", "claude-healthy-active.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "healthy-pre-1",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "Healthy pre-cutoff line" },
      },
    );

    // Oversized transcript B: exceeds maxPrimeBytes (4096)
    const oversizedRecords: unknown[] = [
      {
        timestamp: now - 4_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/prime-reject" } },
      },
    ];
    for (let i = 0; i < 12; i += 1) {
      oversizedRecords.push({
        timestamp: now - 3_000 + i,
        type: "response_item",
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: `oversize-pad-${i}-${"p".repeat(512)}` }],
        },
      });
    }
    const oversizedPath = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-oversized-prime.jsonl"),
      now - 100,
      ...oversizedRecords,
    );
    expect(statSync(oversizedPath).size).toBeGreaterThan(4096);

    // Single-line-too-long transcript C: total size <= 4096, single line > maxPrimeLineBytes (1024)
    const longLinePath = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-long-line-prime.jsonl"),
      now - 200,
      {
        timestamp: now - 3_500,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/long-line" } },
      },
      {
        timestamp: now - 3_000,
        type: "response_item",
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "L".repeat(1500) }],
        },
      },
    );
    expect(statSync(longLinePath).size).toBeLessThanOrEqual(4096);
    expect(statSync(longLinePath).size).toBeGreaterThan(1024);

    // Normal-sized transcript D for read-error and early-EOF replacement failure tests
    const flakyPath = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-flaky-prime.jsonl"),
      now - 300,
      {
        timestamp: now - 3_500,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/flaky-prime" } },
      },
      {
        timestamp: now - 3_000,
        type: "response_item",
        payload: {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "Flaky prime record" }],
        },
      },
    );

    let primeMode: "normal" | "throw_io" | "eof_early" = "normal";
    let stopNotifications = 0;
    const started = await createLauncher({
      maxPrimeBytes: 4096,
      maxPrimeLineBytes: 1024,
      onShareStopped: () => {
        stopNotifications += 1;
      },
      primeReadChunk: (fd, buffer, offset, length, position) => {
        if (primeMode === "throw_io") {
          throw new Error("Synthetic EIO during priming");
        }
        if (primeMode === "eof_early") {
          return 0;
        }
        return readSync(fd, buffer, offset, length, position);
      },
    }).start();

    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };

    const healthySess = sessions.find((s) => s.agent === "claude" && s.title.includes("claude-healthy-active"));
    const oversizedSess = sessions.find((s) => s.agent === "codex" && s.title.includes("rollout-oversized-prime"));
    const longLineSess = sessions.find((s) => s.agent === "codex" && s.title.includes("rollout-long-line-prime"));
    const flakySess = sessions.find((s) => s.agent === "codex" && s.title.includes("rollout-flaky-prime"));
    expect(healthySess).toBeDefined();
    expect(oversizedSess).toBeDefined();
    expect(longLineSess).toBeDefined();
    expect(flakySess).toBeDefined();
    void flakyPath;

    // 1. Start healthy active share A
    const startHealthyRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: healthySess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startHealthyRes.status).toBe(200);
    const shareA = (await startHealthyRes.json()) as ActiveShareSummary;
    expect(shareA.paused).toBe(false);
    expect(shareA.pauseReason).toBeNull();
    const guestA = await knockGuest(shareA.localUrl);

    // 2. Replacement from_now targeting oversized transcript B (> maxPrimeBytes) -> 413 transcript_too_large
    const oversizedRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: oversizedSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(oversizedRes.status).toBe(413);
    const oversizedErr = (await oversizedRes.json()) as { error: string; code?: string };
    expect(oversizedErr.code).toBe("transcript_too_large");
    expect(oversizedErr.code).not.toBe("workspace_drift");
    expect(oversizedErr.error).not.toContain("workspace_drift");

    // 3. Replacement from_now targeting single-line-too-long transcript C (> maxPrimeLineBytes) -> 413 transcript_too_large
    const longLineRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: longLineSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(longLineRes.status).toBe(413);
    const longLineErr = (await longLineRes.json()) as { error: string; code?: string };
    expect(longLineErr.code).toBe("transcript_too_large");
    expect(longLineErr.code).not.toBe("workspace_drift");

    // 4. Replacement from_now hitting read failure during priming -> 409 source_unreadable
    primeMode = "throw_io";
    const ioErrRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: flakySess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(ioErrRes.status).toBe(409);
    expect(await ioErrRes.json()).toEqual({ error: "stale_selection", code: "source_unreadable" });

    // 5. Replacement from_now hitting early EOF during priming -> 409 source_shrunk
    primeMode = "eof_early";
    const eofRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: flakySess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(eofRes.status).toBe(409);
    expect(await eofRes.json()).toEqual({ error: "stale_selection", code: "source_shrunk" });
    primeMode = "normal";

    // Previous active share A MUST remain running, unpaused, and undisposed across all rejected replacements
    expect(stopNotifications).toBe(0);
    const activeAfter = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean; share?: ActiveShareSummary };
    expect(activeAfter.active).toBe(true);
    expect(activeAfter.share?.shareId).toBe(shareA.shareId);
    expect(activeAfter.share?.paused).toBe(false);
    expect(activeAfter.share?.pauseReason).toBeNull();

    const guestStatusA = await fetchGuestStatus(shareA.localUrl, guestA);
    expect(guestStatusA.state).toBe("active");

    // Live events appended to share A's transcript MUST continue flowing to guest A
    appendFileSync(
      healthyPath,
      JSON.stringify({
        type: "assistant",
        uuid: "healthy-live-after-rejected-replacements",
        cwd: workspaceDir,
        timestamp: Date.now() + 500,
        message: { role: "assistant", content: "Share A still streaming live" },
      }) + "\n",
      "utf8",
    );
    let eventsA: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      eventsA = await fetchGuestEvents(shareA.localUrl, guestA);
      return eventsA.some((e) => e.kind === "chat" && e.payload.text === "Share A still streaming live");
    });
    expect(eventsA.some((e) => e.kind === "chat" && e.payload.text === "Share A still streaming live")).toBe(true);
  });

  test("ClaudeSessionParser fails closed when a pre-cutoff tool and subagent share the same ID", async () => {
    const now = Date.now();
    const sharedId = "tu-shared-sub-and-tool";
    const secretCmd = "echo PRE_CUTOFF_SHARED_ID_COMMAND_ALPHA";
    const secretFile = join(workspaceDir, "pre-cutoff-shared-notes.txt");
    const secretSummary = "Pre-cutoff shared-id historical bash description";

    // Pre-cutoff: both a tool_use (Bash) and a subagent (Task) share `sharedId`.
    // Simultaneous pending collision marks `sharedId` ambiguous so neither pre-cutoff nor
    // post-cutoff tool_result blocks can leak raw tool output as a subagent summary or
    // disclose pre-cutoff tool metadata.
    const sessPath = writeJsonl(
      join(claudeDir, "proj-shared-id", "claude-shared-tool-subagent-id.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "pre-asst-both",
        cwd: workspaceDir,
        timestamp: now - 15_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: sharedId,
              name: "Bash",
              input: {
                command: secretCmd,
                file_path: secretFile,
                description: secretSummary,
              },
            },
            {
              type: "tool_use",
              id: sharedId,
              name: "Task",
              input: {
                description: "Pre-cutoff subagent sharing tool_use_id",
              },
            },
          ],
        },
      },
      {
        type: "user",
        uuid: "pre-user-first-result",
        cwd: workspaceDir,
        timestamp: now - 10_000,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: sharedId,
              content: "Pre-cutoff subagent completed",
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const pin = sessions.find((s) => s.agent === "claude")!.pin;

    const shareRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(shareRes.status).toBe(200);
    const share = (await shareRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Live (post-cutoff): second tool_result with the same ambiguous sharedId stays suppressed!
    appendFileSync(
      sessPath,
      [
        {
          type: "user",
          uuid: "live-user-second-result",
          cwd: workspaceDir,
          timestamp: Date.now() + 2000,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: sharedId,
                content: "live tool output after cutoff",
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "live-sentinel-shared-id",
          cwd: workspaceDir,
          timestamp: Date.now() + 3000,
          message: { role: "assistant", content: "Live sentinel after shared-id tool_result" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "Live sentinel after shared-id tool_result");
    });

    const bashCompletions = events.filter((e) => e.kind === "activity" && e.payload.toolName === "Bash");
    expect(bashCompletions).toHaveLength(0);
    expect(events.some((e) => e.kind === "subagent_summary")).toBe(false);
    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(secretCmd);
    expect(serialized).not.toContain("pre-cutoff-shared-notes.txt");
    expect(serialized).not.toContain(secretSummary);
    expect(serialized).not.toContain("live tool output after cutoff");
  });

  test("replacement share hitting SourceLostError at JsonlFileTailer open rejects with 409 source_lost and keeps existing healthy share active", async () => {
    const now = Date.now();
    // Healthy active share A
    const healthyPath = writeJsonl(
      join(claudeDir, "proj-keep-healthy", "claude-keep-healthy.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "keep-healthy-pre",
        cwd: workspaceDir,
        timestamp: now - 8_000,
        message: { role: "assistant", content: "Healthy share A pre-cutoff" },
      },
    );

    // Replacement transcript B ending with a partial trailing record that will be truncated
    // right between priming and JsonlFileTailer open -> SourceLostError at tailer open
    const shrinkingPath = join(claudeDir, "proj-shrink-replace", "claude-shrink-replace.jsonl");
    mkdirSync(dirname(shrinkingPath), { recursive: true });
    const completeB =
      JSON.stringify({
        type: "assistant",
        uuid: "replace-b-pre",
        cwd: workspaceDir,
        timestamp: now - 4_000,
        message: { role: "assistant", content: "Replacement B complete pre-cutoff record" },
      }) + "\n";
    const partialB =
      '{"type":"assistant","uuid":"replace-b-partial","cwd":"' +
      workspaceDir +
      '","timestamp":' +
      (now - 3_000) +
      ',"message":{"role":"assistant","content":"unfinished trailing replacement record';
    writeFileSync(shrinkingPath, completeB + partialB, "utf8");
    utimesSync(shrinkingPath, (now - 100) / 1000, (now - 100) / 1000);
    const consumedB = Buffer.byteLength(completeB, "utf8");
    const observedB = Buffer.byteLength(completeB + partialB, "utf8");

    let armReplacementShrink = false;
    let shrankReplacementAtHandoff = false;
    let stopNotifications = 0;
    const started = await createLauncher({
      onShareStopped: () => {
        stopNotifications += 1;
      },
      primeReadChunk: (fd, buffer, offset, length, position) => {
        const n = readSync(fd, buffer, offset, length, position);
        if (armReplacementShrink && !shrankReplacementAtHandoff && position + n >= observedB) {
          shrankReplacementAtHandoff = true;
          truncateSync(shrinkingPath, consumedB);
          appendFileSync(shrinkingPath, '{"type":"x"}\n', "utf8");
        }
        return n;
      },
    }).start();

    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };

    const healthySess = sessions.find((s) => s.title.includes("claude-keep-healthy"));
    const replaceSess = sessions.find((s) => s.title.includes("claude-shrink-replace"));
    expect(healthySess).toBeDefined();
    expect(replaceSess).toBeDefined();

    // 1. Start healthy active share A
    const startARes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: healthySess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startARes.status).toBe(200);
    const shareA = (await startARes.json()) as ActiveShareSummary;
    expect(shareA.paused).toBe(false);
    const guestA = await knockGuest(shareA.localUrl);

    // 2. Attempt replacement share B which shrinks after priming and triggers SourceLostError at tailer open
    armReplacementShrink = true;
    const startBRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: replaceSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(shrankReplacementAtHandoff).toBe(true);
    expect(startBRes.status).toBe(409);
    expect(await startBRes.json()).toEqual({ error: "stale_selection", code: "source_shrunk" });

    // 3. Existing healthy share A MUST remain active, unpaused, and streaming live
    expect(stopNotifications).toBe(0);
    const activeAfter = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean; share?: ActiveShareSummary };
    expect(activeAfter.active).toBe(true);
    expect(activeAfter.share?.shareId).toBe(shareA.shareId);
    expect(activeAfter.share?.paused).toBe(false);
    expect(activeAfter.share?.pauseReason).toBeNull();

    const guestStatusA = await fetchGuestStatus(shareA.localUrl, guestA);
    expect(guestStatusA.state).toBe("active");

    appendFileSync(
      healthyPath,
      JSON.stringify({
        type: "assistant",
        uuid: "keep-healthy-live-after-409",
        cwd: workspaceDir,
        timestamp: Date.now() + 1000,
        message: { role: "assistant", content: "Share A unaffected by replacement source_lost" },
      }) + "\n",
      "utf8",
    );
    let eventsA: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      eventsA = await fetchGuestEvents(shareA.localUrl, guestA);
      return eventsA.some(
        (e) => e.kind === "chat" && e.payload.text === "Share A unaffected by replacement source_lost",
      );
    });
    expect(
      eventsA.some((e) => e.kind === "chat" && e.payload.text === "Share A unaffected by replacement source_lost"),
    ).toBe(true);
  });

  test("Claude sidechain records extract notebook_path and anchor relative paths against input.cwd/input.workdir for workspace containment", async () => {
    const now = Date.now();
    const outsideDir = join(root, "outside-sidechain-target");
    const subAppDir = join(workspaceDir, "sidechain-app");
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(subAppDir, { recursive: true });
    const outsideNotebook = join(outsideDir, "secret-analysis.ipynb");
    writeFileSync(outsideNotebook, "{}", "utf8");
    writeFileSync(join(outsideDir, "escape-report.txt"), "OUTSIDE_SIDECHAIN_SECRET\n", "utf8");
    symlinkSync(outsideDir, join(subAppDir, "linked-assets"));

    const parser = new ClaudeSessionParser();

    // 1. Sidechain NotebookEdit with out-of-workspace notebook_path
    const nbEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "sc-nb-1",
        isSidechain: true,
        agentId: "sub-nb",
        cwd: workspaceDir,
        timestamp: now,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-sc-nb",
              name: "NotebookEdit",
              input: { notebook_path: outsideNotebook, new_source: "print('hi')" },
            },
          ],
        },
      }),
    );
    expect(nbEvents).toHaveLength(1);
    const nbEv = nbEvents[0]!;
    expect(nbEv.kind).toBe("subagent_event");
    if (nbEv.kind === "subagent_event") {
      expect(nbEv.touchedFiles).toEqual([outsideNotebook]);
      expect(nbEv.context?.extraPaths).toContain(outsideNotebook);
    }
    const nbCheck = verifyEventWorkspaceContainment(nbEv, workspaceDir);
    expect(nbCheck.allowed).toBe(false);
    if (!nbCheck.allowed) {
      expect(nbCheck.reason).toBe("workspace_drift");
    }

    // 2. Sidechain tool_use with input.cwd (out of workspace) + relative file_path
    const cwdEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "sc-cwd-1",
        isSidechain: true,
        agentId: "sub-cwd",
        cwd: workspaceDir,
        timestamp: now + 1,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-sc-cwd",
              name: "Read",
              input: { cwd: outsideDir, file_path: "escape-report.txt" },
            },
          ],
        },
      }),
    );
    expect(cwdEvents).toHaveLength(1);
    const cwdEv = cwdEvents[0]!;
    expect(cwdEv.kind).toBe("subagent_event");
    if (cwdEv.kind === "subagent_event") {
      expect(cwdEv.touchedFiles).toEqual([`${outsideDir}/escape-report.txt`]);
      expect(cwdEv.context?.extraPaths).toContain(outsideDir);
      expect(cwdEv.context?.extraPaths).toContain(`${outsideDir}/escape-report.txt`);
    }
    const cwdCheck = verifyEventWorkspaceContainment(cwdEv, workspaceDir);
    expect(cwdCheck.allowed).toBe(false);

    // 3. Sidechain tool_use with relative input.workdir pointing to in-workspace dir containing an escaping symlink
    const workdirEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "sc-workdir-1",
        isSidechain: true,
        agentId: "sub-workdir",
        cwd: workspaceDir,
        timestamp: now + 2,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-sc-workdir",
              name: "Read",
              input: { workdir: "sidechain-app", path: "linked-assets/escape-report.txt" },
            },
          ],
        },
      }),
    );
    expect(workdirEvents).toHaveLength(1);
    const workdirEv = workdirEvents[0]!;
    expect(workdirEv.kind).toBe("subagent_event");
    if (workdirEv.kind === "subagent_event") {
      expect(workdirEv.touchedFiles).toEqual([`${workspaceDir}/sidechain-app/linked-assets/escape-report.txt`]);
      expect(workdirEv.context?.extraPaths).toContain(`${workspaceDir}/sidechain-app`);
    }
    const workdirCheck = verifyEventWorkspaceContainment(workdirEv, workspaceDir);
    expect(workdirCheck.allowed).toBe(false);

    // 4. End-to-end launcher drift pause when a live sidechain NotebookEdit targets an out-of-workspace notebook
    const sessPath = writeJsonl(
      join(claudeDir, "proj-sidechain-nb", "claude-sidechain-nb.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "sc-pre-ok",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "In-workspace pre-cutoff message" },
      },
    );
    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const pin = sessions.find((s) => s.agent === "claude")!.pin;

    const share = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      })
    ).json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      sessPath,
      [
        {
          type: "assistant",
          uuid: "sc-live-nb-escape",
          isSidechain: true,
          agentId: "sub-nb-live",
          cwd: workspaceDir,
          timestamp: Date.now() + 1000,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "tu-sc-nb-live",
                name: "NotebookEdit",
                input: { notebook_path: outsideNotebook },
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "sc-live-after-drift",
          cwd: workspaceDir,
          timestamp: Date.now() + 2000,
          message: { role: "assistant", content: "Must not publish after sidechain NotebookEdit drift" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(async () => {
      const active = (await (
        await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true;
    });
    const active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(active.share.pauseReason).toBe("workspace_drift");

    const guestEvents = await fetchGuestEvents(share.localUrl, guestToken);
    expect(JSON.stringify(guestEvents)).not.toContain("Must not publish after sidechain NotebookEdit drift");
  });

  test("JsonlFileTailer raises SourceLostError when file grows between initial fstat and lstat or post-short-read fstat and then shrinks before next poll", async () => {
    // Case A: Growth observed by verified same-inode lstat, followed by shrink before next poll
    const lstatPath = join(root, "tailer-lstat-growth-shrink.jsonl");
    const initialContent = JSON.stringify({ id: "init-1", text: "baseline" }) + "\n";
    writeFileSync(lstatPath, initialContent, "utf8");
    const initialSize = Buffer.byteLength(initialContent, "utf8");
    const initStat = lstatSync(lstatPath);

    let lstatDrainCalls = 0;
    let injectedLstatGrowth = false;
    let shrankAfterLstat = false;
    let fstatDrainCalls = 0;
    let openFinishedA = false;
    const errorsA: Error[] = [];

    const tailerA = new JsonlFileTailer(lstatPath, {
      startFrom: "end",
      pollIntervalMs: 15,
      pinnedDev: initStat.dev,
      pinnedIno: initStat.ino,
      fstatSync: (fd) => {
        if (openFinishedA) {
          fstatDrainCalls += 1;
          // Before poll 2's fstat runs, shrink the file back to initialSize (< grown size observed by lstat)
          if (fstatDrainCalls === 2 && injectedLstatGrowth && !shrankAfterLstat) {
            shrankAfterLstat = true;
            truncateSync(lstatPath, initialSize);
          }
        }
        return fstatSync(fd);
      },
      lstatSync: (p) => {
        if (openFinishedA) {
          lstatDrainCalls += 1;
          // Between poll 1's initial fstat (size === initialSize === offset) and lstat, grow the file in-place
          if (lstatDrainCalls === 1 && !injectedLstatGrowth) {
            injectedLstatGrowth = true;
            appendFileSync(lstatPath, JSON.stringify({ id: "grown-lstat", text: "extra-bytes" }) + "\n", "utf8");
          }
        }
        return lstatSync(p);
      },
    });
    openFinishedA = true;
    const stopA = tailerA.start(() => {}, (err) => errorsA.push(err));
    try {
      await waitFor(() => errorsA.length >= 1);
      expect(injectedLstatGrowth).toBe(true);
      expect(shrankAfterLstat).toBe(true);
      expect(errorsA[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopA();
    }

    // Case B: Growth observed by post-short-read fstat, followed by shrink before next poll
    const shortReadPath = join(root, "tailer-short-read-growth-shrink.jsonl");
    const line1 = JSON.stringify({ id: "sr-1", text: "initial-line-for-short-read" }) + "\n";
    writeFileSync(shortReadPath, line1, "utf8");
    const size1 = Buffer.byteLength(line1, "utf8");
    const srInitStat = lstatSync(shortReadPath);

    let openFinishedB = false;
    let shortReadInjected = false;
    let shrankAfterShortRead = false;
    let fstatCallsB = 0;
    const errorsB: Error[] = [];

    const tailerB = new JsonlFileTailer(shortReadPath, {
      startFrom: "start",
      pollIntervalMs: 15,
      pinnedDev: srInitStat.dev,
      pinnedIno: srInitStat.ino,
      readSync: (fd, buffer, offset, length, position) => {
        if (!shortReadInjected && length > 8) {
          shortReadInjected = true;
          // Return a short read while growing the file so post-short-read fstat observes size2 > size1
          const partialBytes = readSync(fd, buffer, offset, 8, position);
          appendFileSync(shortReadPath, JSON.stringify({ id: "grown-post-read", text: "more-data" }) + "\n", "utf8");
          return partialBytes;
        }
        return readSync(fd, buffer, offset, length, position);
      },
      fstatSync: (fd) => {
        if (openFinishedB) {
          fstatCallsB += 1;
          // Call 1 = poll 1 initial fstat (size1), Call 2 = poll 1 post-short-read fstat (size2 > size1),
          // Call 3 = poll 2 initial fstat: shrink back to size1 (still >= offset and === initial size1, but < size2!)
          if (fstatCallsB === 3 && shortReadInjected && !shrankAfterShortRead) {
            shrankAfterShortRead = true;
            truncateSync(shortReadPath, size1);
          }
        }
        return fstatSync(fd);
      },
    });
    openFinishedB = true;
    const stopB = tailerB.start(() => {}, (err) => errorsB.push(err));
    try {
      await waitFor(() => errorsB.length >= 1);
      expect(shortReadInjected).toBe(true);
      expect(shrankAfterShortRead).toBe(true);
      expect(errorsB[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopB();
    }
  });

  test("Finding 1: live subagent reusing a pre-cutoff tool ID does not retire historical tool sanitization in Codex or Claude", async () => {
    const now = Date.now();

    // 1. Codex end-to-end: pre-cutoff tool call "shared-codex-id", live spawn_agent collides on
    // "shared-codex-id" -> CodexSessionParser fails closed (compromises the colliding call_id and
    // suppresses both the colliding subagent start and subsequent outputs so neither historical
    // command/path metadata nor misattributed tool output can leak), while unrelated live events
    // continue streaming normally.
    const codexPreFile = join(workspaceDir, "codex-pre-cutoff-secret-file.txt");
    const codexPath = writeJsonl(
      join(codexDir, "2026", "12", "07", "rollout-codex-live-subagent-reuse.jsonl"),
      now,
      {
        timestamp: now - 10_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
      {
        timestamp: now - 8_000,
        type: "response_item",
        payload: {
          type: "function_call",
          name: "shell",
          call_id: "shared-codex-id",
          arguments: JSON.stringify({
            cmd: "echo SYNTHETIC_PRE_CUTOFF_CODEX_SECRET_CMD",
            path: codexPreFile,
          }),
        },
      },
    );

    const startedCodex = await createLauncher().start();
    const { getHeaders: codexGet, postHeaders: codexPost } = await bootstrapLauncher(startedCodex);
    const { sessions: codexSessions } = (await (
      await fetch(`${startedCodex.localUrl}/api/launcher/sessions`, { headers: codexGet })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
    const codexSess = codexSessions.find((s) => s.title.includes("rollout-codex-live-subagent-reuse"));
    expect(codexSess).toBeDefined();

    const codexStartRes = await fetch(`${startedCodex.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: codexPost,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(codexStartRes.status).toBe(200);
    const codexShare = (await codexStartRes.json()) as ActiveShareSummary;
    const codexGuest = await knockGuest(codexShare.localUrl);

    // Live: spawn_agent collides with the pre-cutoff tool's call_id, followed by outputs for
    // that colliding call_id and a distinct live sentinel tool event.
    appendFileSync(
      codexPath,
      [
        {
          timestamp: Date.now() + 500,
          type: "response_item",
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "shared-codex-id",
            arguments: JSON.stringify({ role: "Live reused Codex subagent" }),
          },
        },
        {
          timestamp: Date.now() + 600,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "shared-codex-id",
            output: "SYNTHETIC_COLLIDING_SUBAGENT_OUTPUT_SECRET",
          },
        },
        {
          timestamp: Date.now() + 700,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "shared-codex-id",
            output: "SYNTHETIC_COLLIDING_HISTORICAL_TOOL_OUTPUT_SECRET",
          },
        },
        {
          timestamp: Date.now() + 800,
          type: "response_item",
          payload: {
            type: "function_call",
            name: "shell",
            call_id: "live-codex-sentinel",
            arguments: JSON.stringify({ cmd: "echo live-sentinel-ok" }),
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let codexEvents: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      codexEvents = await fetchGuestEvents(codexShare.localUrl, codexGuest);
      return codexEvents.some(
        (e) => e.kind === "activity" && e.payload.summary.includes("echo live-sentinel-ok"),
      );
    });
    const codexSerialized = JSON.stringify(codexEvents);
    expect(codexEvents.some((e) => e.kind === "subagent_summary")).toBe(false);
    expect(codexSerialized).not.toContain("Live reused Codex subagent");
    expect(codexSerialized).not.toContain("SYNTHETIC_COLLIDING_SUBAGENT_OUTPUT_SECRET");
    expect(codexSerialized).not.toContain("SYNTHETIC_COLLIDING_HISTORICAL_TOOL_OUTPUT_SECRET");
    expect(codexSerialized).not.toContain("SYNTHETIC_PRE_CUTOFF_CODEX_SECRET_CMD");
    expect(codexSerialized).not.toContain("codex-pre-cutoff-secret-file.txt");

    await closeLauncher(launcher);

    // 2. Claude end-to-end: test BOTH separate-message completion AND same-message dual tool_result
    // when a live subagent reuses a pre-cutoff tool_use.id.
    const claudePreFileA = join(workspaceDir, "claude-pre-cutoff-secret-a.txt");
    const claudePreFileB = join(workspaceDir, "claude-pre-cutoff-secret-b.txt");
    const claudePath = writeJsonl(
      join(claudeDir, "proj-live-subagent-reuse", "claude-live-subagent-reuse.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "cl-pre-1",
        cwd: workspaceDir,
        timestamp: now - 9_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "shared-claude-sep",
              name: "Bash",
              input: {
                command: "echo SYNTHETIC_PRE_CUTOFF_CLAUDE_SECRET_SEP",
                file_path: claudePreFileA,
              },
            },
            {
              type: "tool_use",
              id: "shared-claude-same",
              name: "Bash",
              input: {
                command: "echo SYNTHETIC_PRE_CUTOFF_CLAUDE_SECRET_SAME",
                file_path: claudePreFileB,
              },
            },
          ],
        },
      },
    );

    const startedClaude = await createLauncher().start();
    const { getHeaders: claudeGet, postHeaders: claudePost } = await bootstrapLauncher(startedClaude);
    const { sessions: claudeSessions } = (await (
      await fetch(`${startedClaude.localUrl}/api/launcher/sessions`, { headers: claudeGet })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
    const claudeSess = claudeSessions.find((s) => s.title.includes("claude-live-subagent-reuse"));
    expect(claudeSess).toBeDefined();

    const claudeStartRes = await fetch(`${startedClaude.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: claudePost,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: claudeSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(claudeStartRes.status).toBe(200);
    const claudeShare = (await claudeStartRes.json()) as ActiveShareSummary;
    const claudeGuest = await knockGuest(claudeShare.localUrl);

    appendFileSync(
      claudePath,
      [
        {
          type: "assistant",
          uuid: "cl-live-substart",
          cwd: workspaceDir,
          timestamp: Date.now() + 500,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "shared-claude-sep",
                name: "Task",
                input: { description: "Live Claude subagent sep" },
              },
              {
                type: "tool_use",
                id: "shared-claude-same",
                name: "Task",
                input: { description: "Live Claude subagent same" },
              },
            ],
          },
        },
        // Separate user messages: first completes live subagent, second completes historical tool
        {
          type: "user",
          uuid: "cl-live-sep-1",
          cwd: workspaceDir,
          timestamp: Date.now() + 600,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "shared-claude-sep",
                content: "Live Claude sep subagent done",
              },
            ],
          },
        },
        {
          type: "user",
          uuid: "cl-live-sep-2",
          cwd: workspaceDir,
          timestamp: Date.now() + 700,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "shared-claude-sep",
                content: "Historical Claude sep tool done",
              },
            ],
          },
        },
        // Single user message containing BOTH tool_result blocks for the same ID
        {
          type: "user",
          uuid: "cl-live-same-both",
          cwd: workspaceDir,
          timestamp: Date.now() + 800,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "shared-claude-same",
                content: "Live Claude same subagent done",
              },
              {
                type: "tool_result",
                tool_use_id: "shared-claude-same",
                content: "Historical Claude same tool done",
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "cl-live-sentinel",
          cwd: workspaceDir,
          timestamp: Date.now() + 900,
          message: {
            role: "assistant",
            content: "Live Claude sentinel after colliding IDs",
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let claudeEvents: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      claudeEvents = await fetchGuestEvents(claudeShare.localUrl, claudeGuest);
      return claudeEvents.some(
        (e) => e.kind === "chat" && e.payload.text === "Live Claude sentinel after colliding IDs",
      );
    });
    const completedBashCount = claudeEvents.filter(
      (e) => e.kind === "activity" && e.payload.summary.endsWith("(completed)"),
    ).length;
    const doneSubCount = claudeEvents.filter(
      (e) => e.kind === "subagent_summary" && e.payload.status === "done",
    ).length;
    expect(completedBashCount).toBe(0);
    expect(doneSubCount).toBe(0);
    const claudeSerialized = JSON.stringify(claudeEvents);
    expect(claudeSerialized).toContain("Live Claude subagent sep");
    expect(claudeSerialized).toContain("Live Claude subagent same");
    expect(claudeSerialized).not.toContain("Live Claude sep subagent done");
    expect(claudeSerialized).not.toContain("Historical Claude sep tool done");
    expect(claudeSerialized).not.toContain("Live Claude same subagent done");
    expect(claudeSerialized).not.toContain("Historical Claude same tool done");
    expect(claudeSerialized).not.toContain("SYNTHETIC_PRE_CUTOFF_CLAUDE_SECRET_SEP");
    expect(claudeSerialized).not.toContain("SYNTHETIC_PRE_CUTOFF_CLAUDE_SECRET_SAME");
    expect(claudeSerialized).not.toContain("claude-pre-cutoff-secret-a.txt");
    expect(claudeSerialized).not.toContain("claude-pre-cutoff-secret-b.txt");
  });

  test("Finding 2: Claude parser validates every supplied directory and file path alias for sidechain, subagent, and ordinary tools", async () => {
    const outsideDir = join(root, "outside-alias-target");
    const deepSubDir = join(workspaceDir, "nested-a", "nested-b");
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(deepSubDir, { recursive: true });
    const insidePath = join(workspaceDir, "safe.ipynb");
    const outsideNotebook = join(outsideDir, "escaped.ipynb");
    writeFileSync(insidePath, "{}", "utf8");
    writeFileSync(outsideNotebook, "{}", "utf8");

    const parser = new ClaudeSessionParser();

    // 1. Sidechain NotebookEdit with BOTH in-workspace `path` AND out-of-workspace `notebook_path`
    const scBothFiles = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "alias-sc-nb",
        isSidechain: true,
        agentId: "sub-nb",
        cwd: workspaceDir,
        timestamp: Date.now(),
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-alias-sc-nb",
              name: "NotebookEdit",
              input: { path: insidePath, notebook_path: outsideNotebook },
            },
          ],
        },
      }),
    );
    expect(scBothFiles).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(scBothFiles[0]!, workspaceDir).allowed).toBe(false);
    if (scBothFiles[0]!.kind === "subagent_event") {
      expect(scBothFiles[0]!.touchedFiles).toContain(outsideNotebook);
      expect(scBothFiles[0]!.context?.extraPaths).toContain(outsideNotebook);
    }

    // 2. Sidechain tool_use with BOTH in-workspace `cwd` AND out-of-workspace `workdir`
    const scBothDirs = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "alias-sc-dirs",
        isSidechain: true,
        agentId: "sub-dirs",
        cwd: workspaceDir,
        timestamp: Date.now(),
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-alias-sc-dirs",
              name: "Bash",
              input: { cwd: deepSubDir, workdir: outsideDir, command: "ls" },
            },
          ],
        },
      }),
    );
    expect(scBothDirs).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(scBothDirs[0]!, workspaceDir).allowed).toBe(false);
    expect(scBothDirs[0]!.context?.extraPaths).toContain(outsideDir);

    // 3. Sidechain tool_use with two in-workspace dirs (`cwd: nested-a/nested-b`, `workdir: .`)
    // and relative `path: "../outside.txt"` (inside under `cwd`, outside under `workdir`)
    const scAmbiguousRel = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "alias-sc-rel",
        isSidechain: true,
        agentId: "sub-rel",
        cwd: workspaceDir,
        timestamp: Date.now(),
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-alias-sc-rel",
              name: "Read",
              input: { cwd: "nested-a/nested-b", workdir: ".", path: "../outside.txt" },
            },
          ],
        },
      }),
    );
    expect(scAmbiguousRel).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(scAmbiguousRel[0]!, workspaceDir).allowed).toBe(false);

    // 4. Ordinary NotebookEdit (`FILE_MODIFY_TOOLS`) with in-workspace `path` + out-of-workspace `notebook_path`
    const ordNotebook = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "alias-ord-nb",
        cwd: workspaceDir,
        timestamp: Date.now(),
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-alias-ord-nb",
              name: "NotebookEdit",
              input: { path: insidePath, notebook_path: outsideNotebook, new_source: "1+1" },
            },
          ],
        },
      }),
    );
    expect(ordNotebook).toHaveLength(1);
    expect(ordNotebook[0]!.kind).toBe("file_change");
    expect(ordNotebook[0]!.context?.extraPaths).toContain(outsideNotebook);
    expect(verifyEventWorkspaceContainment(ordNotebook[0]!, workspaceDir).allowed).toBe(false);

    // 5. Ordinary Read tool_use with in-workspace `file_path` + out-of-workspace `notebook_path`
    // AND in-workspace `cwd` + out-of-workspace `workdir` -> BOTH start and completion fail containment
    const ordToolStart = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "alias-ord-tool-start",
        cwd: workspaceDir,
        timestamp: Date.now(),
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-alias-ord-tool",
              name: "Read",
              input: {
                cwd: deepSubDir,
                workdir: outsideDir,
                file_path: insidePath,
                notebook_path: outsideNotebook,
              },
            },
          ],
        },
      }),
    );
    expect(ordToolStart).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(ordToolStart[0]!, workspaceDir).allowed).toBe(false);
    expect(ordToolStart[0]!.context?.extraPaths).toContain(outsideDir);
    expect(ordToolStart[0]!.context?.extraPaths).toContain(outsideNotebook);

    const ordToolDone = parser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "alias-ord-tool-done",
        cwd: workspaceDir,
        timestamp: Date.now() + 100,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "tu-alias-ord-tool", content: "ok" }],
        },
      }),
    );
    expect(ordToolDone).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(ordToolDone[0]!, workspaceDir).allowed).toBe(false);

    // 6. Subagent Task tool_use with in-workspace `path` + out-of-workspace `notebook_path`
    const subStart = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "alias-sub-start",
        cwd: workspaceDir,
        timestamp: Date.now(),
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-alias-sub",
              name: "Task",
              input: {
                description: "Inspect notebook",
                cwd: deepSubDir,
                workdir: outsideDir,
                path: insidePath,
                notebook_path: outsideNotebook,
              },
            },
          ],
        },
      }),
    );
    expect(subStart).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(subStart[0]!, workspaceDir).allowed).toBe(false);

    const subDone = parser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "alias-sub-done",
        cwd: workspaceDir,
        timestamp: Date.now() + 100,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "tu-alias-sub", content: "done" }],
        },
      }),
    );
    expect(subDone).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(subDone[0]!, workspaceDir).allowed).toBe(false);

    // 7. End-to-end launcher drift pause when a live sidechain NotebookEdit hides an out-of-workspace
    // `notebook_path` behind an in-workspace `path`.
    const now = Date.now();
    const transcriptPath = writeJsonl(
      join(claudeDir, "proj-alias-drift", "claude-alias-drift.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "alias-drift-pre",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "Pre-cutoff baseline" },
      },
    );
    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
    const sess = sessions.find((s) => s.title.includes("claude-alias-drift"));
    expect(sess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      transcriptPath,
      [
        {
          type: "assistant",
          uuid: "alias-drift-live-sc",
          isSidechain: true,
          agentId: "sub-nb-alias",
          cwd: workspaceDir,
          timestamp: Date.now() + 500,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "tu-live-alias-nb",
                name: "NotebookEdit",
                input: { path: insidePath, notebook_path: outsideNotebook },
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "alias-drift-after",
          cwd: workspaceDir,
          timestamp: Date.now() + 600,
          message: { role: "assistant", content: "Must not publish after hidden notebook_path drift" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(async () => {
      const active = (await (
        await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true && active.share?.pauseReason === "workspace_drift";
    });
    const guestEvents = await fetchGuestEvents(share.localUrl, guestToken);
    expect(JSON.stringify(guestEvents)).not.toContain("Must not publish after hidden notebook_path drift");
  });

  test("Finding 3: verified shrink during open is rejected by JsonlFileTailer, ClaudeCodeAdapter.readHistory, and GenericJsonlAdapter.readHistory", async () => {
    // 1. JsonlFileTailer: lstat sees pinned inode shrunk below minObservedSize/startOffset, then
    // the same inode regrows >= floor before fstat -> MUST throw SourceLostError.
    const tailerPath = join(root, "tailer-lstat-below-floor-regrow.jsonl");
    const baseline =
      JSON.stringify({ id: "t-1", text: "first line long enough to set a clear floor" }) +
      "\n" +
      JSON.stringify({ id: "t-2", text: "second line for floor" }) +
      "\n";
    writeFileSync(tailerPath, baseline, "utf8");
    const baselineStat = lstatSync(tailerPath);
    const floorSize = baselineStat.size;

    // Truncate in-place below floor BEFORE openPinnedFd's lstat runs
    truncateSync(tailerPath, 10);
    let sawLstatBelowFloor = false;
    let regrewBeforeFstat = false;

    expect(
      () =>
        new JsonlFileTailer(tailerPath, {
          startFrom: "end",
          pinnedDev: baselineStat.dev,
          pinnedIno: baselineStat.ino,
          startOffset: floorSize - 20,
          minObservedSize: floorSize,
          lstatSync: (p) => {
            const st = lstatSync(p);
            if (st.size < floorSize) sawLstatBelowFloor = true;
            return st;
          },
          fstatSync: (fd) => {
            if (!regrewBeforeFstat) {
              regrewBeforeFstat = true;
              // Regrow same inode past floorSize before fstat executes
              appendFileSync(tailerPath, "x".repeat(floorSize + 40) + "\n", "utf8");
            }
            return fstatSync(fd);
          },
        }),
    ).toThrow(SourceLostError);
    expect(sawLstatBelowFloor).toBe(true);
    expect(regrewBeforeFstat).toBe(true);

    // 2. ClaudeCodeAdapter.readHistory: same inode shrinks between lstat and fstat -> SourceLostError
    const claudeShrinkPath = writeJsonl(
      join(claudeDir, "proj-open-shrink", "claude-open-shrink.jsonl"),
      Date.now(),
      {
        type: "assistant",
        uuid: "open-shrink-1",
        cwd: workspaceDir,
        timestamp: Date.now() - 2_000,
        message: { role: "assistant", content: "Line one before shrink" },
      },
      {
        type: "assistant",
        uuid: "open-shrink-2",
        cwd: workspaceDir,
        timestamp: Date.now() - 1_000,
        message: { role: "assistant", content: "Line two truncated between lstat and fstat" },
      },
    );
    const claudeBeforeSize = lstatSync(claudeShrinkPath).size;
    let claudeShrankDuringOpen = false;
    const claudeAdapter = new ClaudeCodeAdapter({
      historyFstatSync: (fd) => {
        if (!claudeShrankDuringOpen) {
          claudeShrankDuringOpen = true;
          truncateSync(claudeShrinkPath, Math.floor(claudeBeforeSize / 2));
        }
        return fstatSync(fd);
      },
    });
    const claudeDesc = ClaudeCodeAdapter.descriptorForFile(claudeShrinkPath);
    await expect(claudeAdapter.readHistory(claudeDesc)).rejects.toThrow(SourceLostError);
    expect(claudeShrankDuringOpen).toBe(true);

    // 3. GenericJsonlAdapter.readHistory: same inode shrinks between lstat and fstat -> SourceLostError
    const genericShrinkPath = writeJsonl(
      join(root, "generic-open-shrink.jsonl"),
      Date.now(),
      { kind: "message", role: "assistant", text: "Generic line one before shrink", ts: Date.now() - 2_000 },
      { kind: "message", role: "assistant", text: "Generic line two truncated during open", ts: Date.now() - 1_000 },
    );
    const genericBeforeSize = lstatSync(genericShrinkPath).size;
    let genericShrankDuringOpen = false;
    const genericAdapter = new GenericJsonlAdapter({
      filePath: genericShrinkPath,
      historyFstatSync: (fd) => {
        if (!genericShrankDuringOpen) {
          genericShrankDuringOpen = true;
          truncateSync(genericShrinkPath, Math.floor(genericBeforeSize / 2));
        }
        return fstatSync(fd);
      },
    });
    const genericDesc = GenericJsonlAdapter.descriptorForFile(genericShrinkPath);
    await expect(genericAdapter.readHistory(genericDesc)).rejects.toThrow(SourceLostError);
    expect(genericShrankDuringOpen).toBe(true);

    // 4. Unpinned JsonlFileTailer (NO pinnedDev or pinnedIno): shrink during open (between lstat
    // and fstat), shrink below startOffset/minObservedSize, and symlink/ELOOP MUST propagate
    // SourceLostError from the constructor rather than silently swallowing and retrying on start().
    const unpinnedShrinkPath = join(root, "unpinned-open-shrink.jsonl");
    const unpinnedBaseline =
      JSON.stringify({ id: "u-1", text: "first unpinned line before open-time truncation" }) +
      "\n" +
      JSON.stringify({ id: "u-2", text: "second unpinned line truncated between lstat and fstat" }) +
      "\n";
    writeFileSync(unpinnedShrinkPath, unpinnedBaseline, "utf8");
    const unpinnedSize = lstatSync(unpinnedShrinkPath).size;
    let unpinnedShrankBetweenStats = false;

    expect(
      () =>
        new JsonlFileTailer(unpinnedShrinkPath, {
          startFrom: "end",
          fstatSync: (fd) => {
            if (!unpinnedShrankBetweenStats) {
              unpinnedShrankBetweenStats = true;
              truncateSync(unpinnedShrinkPath, Math.floor(unpinnedSize / 2));
            }
            return fstatSync(fd);
          },
        }),
    ).toThrow(SourceLostError);
    expect(unpinnedShrankBetweenStats).toBe(true);

    // Unpinned JsonlFileTailer with explicit startOffset/minObservedSize greater than current size
    expect(
      () =>
        new JsonlFileTailer(unpinnedShrinkPath, {
          startOffset: unpinnedSize,
          minObservedSize: unpinnedSize,
        }),
    ).toThrow(SourceLostError);

    // Unpinned JsonlFileTailer encountering symlink swap (ELOOP) between lstat and openSync
    const unpinnedSwapTarget = join(root, "unpinned-swap-target.jsonl");
    const unpinnedSwapPath = join(root, "unpinned-swap-source.jsonl");
    writeFileSync(unpinnedSwapTarget, '{"target":1}\n', "utf8");
    writeFileSync(unpinnedSwapPath, '{"orig":1}\n', "utf8");
    expect(
      () =>
        new JsonlFileTailer(unpinnedSwapPath, {
          startFrom: "start",
          lstatSync: (p) => {
            const st = lstatSync(p);
            unlinkSync(p);
            symlinkSync(unpinnedSwapTarget, p);
            return st;
          },
        }),
    ).toThrow(SourceLostError);

    // Unpinned JsonlFileTailer pointed directly at an existing symlink
    expect(() => new JsonlFileTailer(unpinnedSwapPath, { startFrom: "start" })).toThrow(SourceLostError);
  });

  test("Finding 4: source disappearance during pinned tailer construction maps ENOENT/ENOTDIR/ELOOP to SourceLostError and returns HTTP 409 source_lost without disturbing active share", async () => {
    // 1. Direct JsonlFileTailer strict-pin error mapping tests
    const missingPath = join(root, "never-existed-pinned.jsonl");
    expect(
      () => new JsonlFileTailer(missingPath, { pinnedDev: 1, pinnedIno: 1, startOffset: 0 }),
    ).toThrow(SourceLostError);

    // ENOTDIR: parent path is a regular file
    const fileAsParent = join(root, "not-a-dir-file");
    writeFileSync(fileAsParent, "plain-file", "utf8");
    expect(
      () =>
        new JsonlFileTailer(join(fileAsParent, "child.jsonl"), {
          pinnedDev: 1,
          pinnedIno: 1,
          startOffset: 0,
        }),
    ).toThrow(SourceLostError);

    // Disappearance between lstatSync and openSync (openSync throws ENOENT)
    const vanishBetweenPath = join(root, "vanish-between-lstat-open.jsonl");
    writeFileSync(vanishBetweenPath, '{"a":1}\n', "utf8");
    const vanishStat = lstatSync(vanishBetweenPath);
    expect(
      () =>
        new JsonlFileTailer(vanishBetweenPath, {
          pinnedDev: vanishStat.dev,
          pinnedIno: vanishStat.ino,
          startOffset: 0,
          lstatSync: (p) => {
            const st = lstatSync(p);
            unlinkSync(p);
            return st;
          },
        }),
    ).toThrow(SourceLostError);

    // Symlink swap between lstatSync and openSync (openSync with O_NOFOLLOW throws ELOOP)
    const swapTarget = join(root, "swap-symlink-target.jsonl");
    const swapPath = join(root, "swap-between-lstat-open.jsonl");
    writeFileSync(swapTarget, '{"target":1}\n', "utf8");
    writeFileSync(swapPath, '{"orig":1}\n', "utf8");
    const swapStat = lstatSync(swapPath);
    expect(
      () =>
        new JsonlFileTailer(swapPath, {
          pinnedDev: swapStat.dev,
          pinnedIno: swapStat.ino,
          startOffset: 0,
          lstatSync: (p) => {
            const st = lstatSync(p);
            unlinkSync(p);
            symlinkSync(swapTarget, p);
            return st;
          },
        }),
    ).toThrow(SourceLostError);

    // Unpinned deferred tailer still allows ENOENT before file creation
    const deferredPath = join(root, "deferred-unpinned.jsonl");
    const deferredTailer = new JsonlFileTailer(deferredPath, { startFrom: "start", pollIntervalMs: 15 });
    const deferredLines: string[] = [];
    const stopDeferred = deferredTailer.start((line) => deferredLines.push(line));
    try {
      writeFileSync(deferredPath, '{"deferred":true}\n', "utf8");
      await waitFor(() => deferredLines.includes('{"deferred":true}'));
    } finally {
      stopDeferred();
    }

    // 2. End-to-end launcher test: healthy share A is active; replacement share B vanishes right
    // after priming completes (before new JsonlFileTailer reopens it) -> HTTP 409 stale_selection /
    // source_lost (NOT 500) and healthy share A stays live!
    const now = Date.now();
    const healthyPath = writeJsonl(
      join(claudeDir, "proj-healthy-enoent", "claude-healthy-enoent.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "healthy-enoent-pre",
        cwd: workspaceDir,
        timestamp: now - 8_000,
        message: { role: "assistant", content: "Healthy share A baseline" },
      },
    );
    const vanishingPath = writeJsonl(
      join(claudeDir, "proj-vanish-enoent", "claude-vanish-enoent.jsonl"),
      now - 100,
      {
        type: "assistant",
        uuid: "vanish-enoent-pre",
        cwd: workspaceDir,
        timestamp: now - 4_000,
        message: { role: "assistant", content: "Replacement B record that vanishes before tailer open" },
      },
    );
    const vanishSize = lstatSync(vanishingPath).size;

    let armVanish = false;
    let unlinkedBeforeTailer = false;
    let stopNotifications = 0;
    const started = await createLauncher({
      onShareStopped: () => {
        stopNotifications += 1;
      },
      primeReadChunk: (fd, buffer, offset, length, position) => {
        const n = readSync(fd, buffer, offset, length, position);
        if (armVanish && !unlinkedBeforeTailer && position + n >= vanishSize) {
          unlinkedBeforeTailer = true;
          unlinkSync(vanishingPath);
        }
        return n;
      },
    }).start();

    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };

    const healthySess = sessions.find((s) => s.title.includes("claude-healthy-enoent"));
    const vanishSess = sessions.find((s) => s.title.includes("claude-vanish-enoent"));
    expect(healthySess).toBeDefined();
    expect(vanishSess).toBeDefined();

    // Start healthy active share A
    const startARes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: healthySess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startARes.status).toBe(200);
    const shareA = (await startARes.json()) as ActiveShareSummary;
    const guestA = await knockGuest(shareA.localUrl);

    // Attempt replacement share B which disappears right before JsonlFileTailer construction
    armVanish = true;
    const startBRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: vanishSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(unlinkedBeforeTailer).toBe(true);
    expect(startBRes.status).toBe(409);
    expect(await startBRes.json()).toEqual({ error: "stale_selection", code: "source_lost" });

    // Healthy share A must remain untouched and streaming live
    expect(stopNotifications).toBe(0);
    const activeAfter = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean; share?: ActiveShareSummary };
    expect(activeAfter.active).toBe(true);
    expect(activeAfter.share?.shareId).toBe(shareA.shareId);
    expect(activeAfter.share?.paused).toBe(false);

    appendFileSync(
      healthyPath,
      JSON.stringify({
        type: "assistant",
        uuid: "healthy-enoent-live",
        cwd: workspaceDir,
        timestamp: Date.now() + 1_000,
        message: { role: "assistant", content: "Share A still live after replacement ENOENT 409" },
      }) + "\n",
      "utf8",
    );
    let eventsA: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      eventsA = await fetchGuestEvents(shareA.localUrl, guestA);
      return eventsA.some(
        (e) => e.kind === "chat" && e.payload.text === "Share A still live after replacement ENOENT 409",
      );
    });
    expect(
      eventsA.some((e) => e.kind === "chat" && e.payload.text === "Share A still live after replacement ENOENT 409"),
    ).toBe(true);
  });

  test("Re-review Finding 1: shareAll verifies full previewed byte range including trailing partial record and fails closed on in-place partial rewrite", async () => {
    const now = Date.now();
    const otherWorkspaceDir = join(root, "repo-delta");
    mkdirSync(join(otherWorkspaceDir, ".git"), { recursive: true });
    expect(Buffer.byteLength(otherWorkspaceDir, "utf8")).toBe(Buffer.byteLength(workspaceDir, "utf8"));

    // Case A: Same-length in-place overwrite of trailing partial prefix (including workspace `cwd`
    // change) right after preview hash verification (before tailer open/drain), without suffix yet.
    // Must fail closed with HTTP 409 `source_lost` so the launcher never stitches an old cached
    // prefix to a later disk suffix.
    const transcriptA = join(claudeDir, "proj-handoff-rewrite-a", "claude-handoff-rewrite-a.jsonl");
    mkdirSync(dirname(transcriptA), { recursive: true });
    const completeLineA =
      JSON.stringify({
        type: "assistant",
        uuid: "handoff-a-1",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "Complete verified history line A" },
      }) + "\n";
    const verifiedPrefixA =
      '{"type":"assistant","uuid":"handoff-a-2","cwd":' +
      JSON.stringify(workspaceDir) +
      ',"timestamp":' +
      String(now + 200) +
      ',"message":{"role":"assistant","content":"VERIFIED_PREFIX_A_12345';
    const tamperedPrefixA =
      '{"type":"assistant","uuid":"handoff-a-2","cwd":' +
      JSON.stringify(otherWorkspaceDir) +
      ',"timestamp":' +
      String(now + 200) +
      ',"message":{"role":"assistant","content":"TAMPERED_PREFIX_A_99999';
    expect(Buffer.byteLength(tamperedPrefixA, "utf8")).toBe(Buffer.byteLength(verifiedPrefixA, "utf8"));
    const suffixA = '_COMPLETED_SUFFIX_A"}}\n';

    const completeLenA = Buffer.byteLength(completeLineA, "utf8");
    const previewBytesA = Buffer.byteLength(completeLineA + verifiedPrefixA, "utf8");
    writeFileSync(transcriptA, completeLineA + verifiedPrefixA, "utf8");
    utimesSync(transcriptA, now / 1000, now / 1000);

    let rewroteA = false;
    const startedA = await createLauncher({
      previewReadChunk: (fd, buffer, offset, length, position) => {
        const n = readSync(fd, buffer, offset, length, position);
        if (!rewroteA && position + n >= previewBytesA) {
          rewroteA = true;
          const rwFd = openSync(transcriptA, "r+");
          try {
            const tamperedBuf = Buffer.from(tamperedPrefixA, "utf8");
            writeSync(rwFd, tamperedBuf, 0, tamperedBuf.length, completeLenA);
          } finally {
            closeSync(rwFd);
          }
        }
        return n;
      },
    }).start();

    const { getHeaders: getA, postHeaders: postA } = await bootstrapLauncher(startedA);
    const { sessions: sessionsA } = (await (
      await fetch(`${startedA.localUrl}/api/launcher/sessions`, { headers: getA })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessA = sessionsA.find((s) => s.title.includes("claude-handoff-rewrite-a"));
    expect(sessA).toBeDefined();

    const previewResA = await fetch(`${startedA.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postA,
      body: JSON.stringify({ pin: sessA!.pin, disclosure: "activity_plus_chat" }),
    });
    expect(previewResA.status).toBe(200);
    const { previewId: previewIdA } = (await previewResA.json()) as { previewId: string };

    const startResA = await fetch(`${startedA.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postA,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessA!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: previewIdA,
      }),
    });
    expect(rewroteA).toBe(true);
    expect(startResA.status).toBe(409);
    expect(await startResA.json()).toEqual({ error: "preview_mismatch", code: "source_changed" });
    const activeA = (await (
      await fetch(`${startedA.localUrl}/api/launcher/active`, { headers: getA })
    ).json()) as { active: boolean };
    expect(activeA.active).toBe(false);
    await closeLauncher(launcher);

    // Case B: Same-length overwrite of trailing partial record AND completing suffix + newline BOTH
    // arrive during the handoff window before JsonlFileTailer opens. Must ALSO fail closed with
    // HTTP 409 `source_lost` instead of publishing a stitched record that never existed on disk.
    const transcriptB = join(claudeDir, "proj-handoff-rewrite-b", "claude-handoff-rewrite-b.jsonl");
    mkdirSync(dirname(transcriptB), { recursive: true });
    const completeLineB =
      JSON.stringify({
        type: "assistant",
        uuid: "handoff-b-1",
        cwd: workspaceDir,
        timestamp: now - 4_000,
        message: { role: "assistant", content: "Complete verified history line B" },
      }) + "\n";
    const verifiedPrefixB =
      '{"type":"assistant","uuid":"handoff-b-2","cwd":' +
      JSON.stringify(workspaceDir) +
      ',"timestamp":' +
      String(now + 300) +
      ',"message":{"role":"assistant","content":"VERIFIED_PREFIX_B_ABCDE';
    const tamperedPrefixB =
      '{"type":"assistant","uuid":"handoff-b-2","cwd":' +
      JSON.stringify(otherWorkspaceDir) +
      ',"timestamp":' +
      String(now + 300) +
      ',"message":{"role":"assistant","content":"TAMPERED_PREFIX_B_ZZZZZ';
    expect(Buffer.byteLength(tamperedPrefixB, "utf8")).toBe(Buffer.byteLength(verifiedPrefixB, "utf8"));
    const suffixB = '_SYNC_DRAIN_SUFFIX_B"}}\n';

    const completeLenB = Buffer.byteLength(completeLineB, "utf8");
    const previewBytesB = Buffer.byteLength(completeLineB + verifiedPrefixB, "utf8");
    writeFileSync(transcriptB, completeLineB + verifiedPrefixB, "utf8");
    utimesSync(transcriptB, now / 1000, now / 1000);

    let rewroteB = false;
    const startedB = await createLauncher({
      previewReadChunk: (fd, buffer, offset, length, position) => {
        const n = readSync(fd, buffer, offset, length, position);
        if (!rewroteB && position + n >= previewBytesB) {
          rewroteB = true;
          const rwFd = openSync(transcriptB, "r+");
          try {
            const tamperedBuf = Buffer.from(tamperedPrefixB, "utf8");
            writeSync(rwFd, tamperedBuf, 0, tamperedBuf.length, completeLenB);
          } finally {
            closeSync(rwFd);
          }
          appendFileSync(transcriptB, suffixB, "utf8");
        }
        return n;
      },
    }).start();

    const { getHeaders: getB, postHeaders: postB } = await bootstrapLauncher(startedB);
    const { sessions: sessionsB } = (await (
      await fetch(`${startedB.localUrl}/api/launcher/sessions`, { headers: getB })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessB = sessionsB.find((s) => s.title.includes("claude-handoff-rewrite-b"));
    expect(sessB).toBeDefined();

    const previewResB = await fetch(`${startedB.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postB,
      body: JSON.stringify({ pin: sessB!.pin, disclosure: "activity_plus_chat" }),
    });
    expect(previewResB.status).toBe(200);
    const { previewId: previewIdB } = (await previewResB.json()) as { previewId: string };

    const startResB = await fetch(`${startedB.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postB,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessB!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: previewIdB,
      }),
    });
    expect(rewroteB).toBe(true);
    expect(startResB.status).toBe(409);
    expect(await startResB.json()).toEqual({ error: "preview_mismatch", code: "source_changed" });
    const activeB = (await (
      await fetch(`${startedB.localUrl}/api/launcher/active`, { headers: getB })
    ).json()) as { active: boolean };
    expect(activeB.active).toBe(false);
    await closeLauncher(launcher);

    // Case C: Unchanged trailing partial record — completing suffix arrives AFTER start() returns.
    // Must succeed with HTTP 200 and deliver both history and completed record cleanly.
    const transcriptC = join(claudeDir, "proj-handoff-unchanged-c", "claude-handoff-unchanged-c.jsonl");
    mkdirSync(dirname(transcriptC), { recursive: true });
    writeFileSync(transcriptC, completeLineA + verifiedPrefixA, "utf8");
    utimesSync(transcriptC, now / 1000, now / 1000);

    const startedC = await createLauncher().start();
    const { getHeaders: getC, postHeaders: postC } = await bootstrapLauncher(startedC);
    const { sessions: sessionsC } = (await (
      await fetch(`${startedC.localUrl}/api/launcher/sessions`, { headers: getC })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessC = sessionsC.find((s) => s.title.includes("claude-handoff-unchanged-c"));
    expect(sessC).toBeDefined();

    const previewResC = await fetch(`${startedC.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postC,
      body: JSON.stringify({ pin: sessC!.pin, disclosure: "activity_plus_chat" }),
    });
    expect(previewResC.status).toBe(200);
    const { previewId: previewIdC } = (await previewResC.json()) as { previewId: string };

    const startResC = await fetch(`${startedC.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postC,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessC!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: previewIdC,
      }),
    });
    expect(startResC.status).toBe(200);
    const shareC = (await startResC.json()) as ActiveShareSummary;
    const guestC = await knockGuest(shareC.localUrl);

    appendFileSync(transcriptC, suffixA, "utf8");
    let eventsC: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      eventsC = await fetchGuestEvents(shareC.localUrl, guestC);
      return eventsC.some(
        (e) => e.kind === "chat" && e.payload.text === "VERIFIED_PREFIX_A_12345_COMPLETED_SUFFIX_A",
      );
    });
    expect(
      eventsC.filter(
        (e) => e.kind === "chat" && e.payload.text === "VERIFIED_PREFIX_A_12345_COMPLETED_SUFFIX_A",
      ),
    ).toHaveLength(1);
    await closeLauncher(launcher);

    // Case D: Unchanged trailing partial record — completing suffix arrives during the handoff
    // window BEFORE JsonlFileTailer opens (so the record completes during the synchronous drain).
    const transcriptD = join(claudeDir, "proj-handoff-unchanged-d", "claude-handoff-unchanged-d.jsonl");
    mkdirSync(dirname(transcriptD), { recursive: true });
    writeFileSync(transcriptD, completeLineB + verifiedPrefixB, "utf8");
    utimesSync(transcriptD, now / 1000, now / 1000);

    let appendedD = false;
    const startedD = await createLauncher({
      previewReadChunk: (fd, buffer, offset, length, position) => {
        const n = readSync(fd, buffer, offset, length, position);
        if (!appendedD && position + n >= previewBytesB) {
          appendedD = true;
          appendFileSync(transcriptD, suffixB, "utf8");
        }
        return n;
      },
    }).start();
    const { getHeaders: getD, postHeaders: postD } = await bootstrapLauncher(startedD);
    const { sessions: sessionsD } = (await (
      await fetch(`${startedD.localUrl}/api/launcher/sessions`, { headers: getD })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessD = sessionsD.find((s) => s.title.includes("claude-handoff-unchanged-d"));
    expect(sessD).toBeDefined();

    const previewResD = await fetch(`${startedD.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postD,
      body: JSON.stringify({ pin: sessD!.pin, disclosure: "activity_plus_chat" }),
    });
    expect(previewResD.status).toBe(200);
    const { previewId: previewIdD } = (await previewResD.json()) as { previewId: string };

    const startResD = await fetch(`${startedD.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postD,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessD!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: previewIdD,
      }),
    });
    expect(appendedD).toBe(true);
    expect(startResD.status).toBe(200);
    const shareD = (await startResD.json()) as ActiveShareSummary;
    const guestD = await knockGuest(shareD.localUrl);

    const eventsD = await fetchGuestEvents(shareD.localUrl, guestD);
    expect(
      eventsD.filter(
        (e) => e.kind === "chat" && e.payload.text === "VERIFIED_PREFIX_B_ABCDE_SYNC_DRAIN_SUFFIX_B",
      ),
    ).toHaveLength(1);
  });

  test("Re-review Finding 3: Claude same-kind ID reuse clears only that kind so live completions preserve metadata while opposite-kind pre-cutoff entries stay sanitized", async () => {
    const now = Date.now();
    const preToolSecretFile = join(workspaceDir, "pre-same-kind-secret-tool.txt");
    const liveToolVisibleFile = join(workspaceDir, "live-same-kind-visible-tool.txt");
    const preDualToolSecretFile = join(workspaceDir, "pre-dual-secret-tool.txt");
    const liveDualToolVisibleFile = join(workspaceDir, "live-dual-visible-tool.txt");
    const preDualSubSecretFile = join(workspaceDir, "pre-dual-sub-secret-tool.txt");

    const claudePath = writeJsonl(
      join(claudeDir, "proj-same-kind-reuse", "claude-same-kind-reuse.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "sk-pre-1",
        cwd: workspaceDir,
        timestamp: now - 10_000,
        message: {
          role: "assistant",
          content: [
            // 1. Pre-cutoff tool whose ID will be reused by a live tool
            {
              type: "tool_use",
              id: "id-same-tool",
              name: "Bash",
              input: {
                command: "echo PRE_CUTOFF_TOOL_SECRET_1",
                file_path: preToolSecretFile,
              },
            },
            // 2. Pre-cutoff subagent whose ID will be reused by a live subagent
            {
              type: "tool_use",
              id: "id-same-sub",
              name: "Task",
              input: { description: "PRE_CUTOFF_SUBAGENT_SECRET_TITLE_2" },
            },
            // 3. BOTH a pre-cutoff tool AND a pre-cutoff subagent sharing "id-dual-tool-reused":
            //    live will reuse "id-dual-tool-reused" for a NEW tool only (must preserve pendingSubagentIds!)
            {
              type: "tool_use",
              id: "id-dual-tool-reused",
              name: "Bash",
              input: {
                command: "echo PRE_CUTOFF_DUAL_TOOL_SECRET_3",
                file_path: preDualToolSecretFile,
              },
            },
            {
              type: "tool_use",
              id: "id-dual-tool-reused",
              name: "Task",
              input: { description: "PRE_CUTOFF_DUAL_SUBAGENT_SECRET_3" },
            },
            // 4. BOTH a pre-cutoff tool AND a pre-cutoff subagent sharing "id-dual-sub-reused":
            //    live will reuse "id-dual-sub-reused" for a NEW subagent only (must preserve pendingToolIds!)
            {
              type: "tool_use",
              id: "id-dual-sub-reused",
              name: "Bash",
              input: {
                command: "echo PRE_CUTOFF_DUAL_TOOL_SECRET_4",
                file_path: preDualSubSecretFile,
              },
            },
            {
              type: "tool_use",
              id: "id-dual-sub-reused",
              name: "Task",
              input: { description: "PRE_CUTOFF_DUAL_SUBAGENT_SECRET_4" },
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sess = sessions.find((s) => s.title.includes("claude-same-kind-reuse"));
    expect(sess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      claudePath,
      [
        // Live starts reusing each ID for the specified kind
        {
          type: "assistant",
          uuid: "sk-live-starts",
          cwd: workspaceDir,
          timestamp: Date.now() + 500,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "id-same-tool",
                name: "Bash",
                input: {
                  command: "echo LIVE_REPLACED_TOOL_CMD_1",
                  file_path: liveToolVisibleFile,
                },
              },
              {
                type: "tool_use",
                id: "id-same-sub",
                name: "Task",
                input: { description: "LIVE_REPLACED_SUBAGENT_TITLE_2" },
              },
              {
                type: "tool_use",
                id: "id-dual-tool-reused",
                name: "Bash",
                input: {
                  command: "echo LIVE_DUAL_REPLACED_TOOL_CMD_3",
                  file_path: liveDualToolVisibleFile,
                },
              },
              {
                type: "tool_use",
                id: "id-dual-sub-reused",
                name: "Task",
                input: { description: "LIVE_DUAL_REPLACED_SUBAGENT_TITLE_4" },
              },
            ],
          },
        },
        // Live completions for all 6 pending entries:
        // - id-same-tool -> completes live Bash tool (keeps real command/path/summary)
        // - id-same-sub -> completes live Task subagent (keeps real title)
        // - id-dual-tool-reused (1st) -> completes PRE-CUTOFF Task subagent (MUST scrub title to "Subagent")
        // - id-dual-tool-reused (2nd) -> completes LIVE Bash tool (keeps real command/path/summary)
        // - id-dual-sub-reused (1st) -> completes LIVE Task subagent (keeps real title)
        // - id-dual-sub-reused (2nd) -> completes PRE-CUTOFF Bash tool (MUST scrub command/path/summary)
        {
          type: "user",
          uuid: "sk-live-results",
          cwd: workspaceDir,
          timestamp: Date.now() + 700,
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "id-same-tool", content: "live tool 1 ok" },
              { type: "tool_result", tool_use_id: "id-same-sub", content: "live subagent 2 ok" },
              { type: "tool_result", tool_use_id: "id-dual-tool-reused", content: "pre subagent 3 ok" },
              { type: "tool_result", tool_use_id: "id-dual-tool-reused", content: "live tool 3 ok" },
              { type: "tool_result", tool_use_id: "id-dual-sub-reused", content: "live subagent 4 ok" },
              { type: "tool_result", tool_use_id: "id-dual-sub-reused", content: "pre tool 4 ok" },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "sk-live-sentinel",
          cwd: workspaceDir,
          timestamp: Date.now() + 800,
          message: { role: "assistant", content: "Live sentinel after same-kind reuse" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "Live sentinel after same-kind reuse");
    });

    const completedTools = events.filter(
      (e): e is Extract<ProjectedStreamEvent, { kind: "activity" }> =>
        e.kind === "activity" && e.payload.summary.endsWith("(completed)"),
    );
    const doneSubs = events.filter(
      (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> =>
        e.kind === "subagent_summary" && e.payload.status === "done",
    );

    // 1. Live same-kind tool replacement keeps its legitimate filePath and summary
    expect(completedTools).toHaveLength(1);
    expect(
      completedTools.some(
        (e) =>
          e.payload.filePath?.endsWith("live-same-kind-visible-tool.txt") &&
          e.payload.summary.includes("live-same-kind-visible-tool.txt") &&
          e.payload.summary.endsWith("(completed)"),
      ),
    ).toBe(true);
    // 2. Live same-kind subagent replacement keeps its real title on completion
    expect(doneSubs).toHaveLength(1);
    expect(doneSubs.some((e) => e.payload.title === "LIVE_REPLACED_SUBAGENT_TITLE_2")).toBe(true);
    // 3 & 4. Cross-kind colliding IDs (`id-dual-tool-reused` and `id-dual-sub-reused`) are
    // marked ambiguous on simultaneous tool+subagent collision, so their tool_results fail closed.
    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain("pre subagent 3 ok");
    expect(serialized).not.toContain("live tool 3 ok");
    expect(serialized).not.toContain("live subagent 4 ok");
    expect(serialized).not.toContain("pre tool 4 ok");

    // Zero pre-cutoff secrets leaked anywhere
    expect(serialized).not.toContain("PRE_CUTOFF_TOOL_SECRET_1");
    expect(serialized).not.toContain("pre-same-kind-secret-tool.txt");
    expect(serialized).not.toContain("PRE_CUTOFF_SUBAGENT_SECRET_TITLE_2");
    expect(serialized).not.toContain("PRE_CUTOFF_DUAL_TOOL_SECRET_3");
    expect(serialized).not.toContain("pre-dual-secret-tool.txt");
    expect(serialized).not.toContain("PRE_CUTOFF_DUAL_SUBAGENT_SECRET_3");
    expect(serialized).not.toContain("PRE_CUTOFF_DUAL_TOOL_SECRET_4");
    expect(serialized).not.toContain("pre-dual-sub-secret-tool.txt");
    expect(serialized).not.toContain("PRE_CUTOFF_DUAL_SUBAGENT_SECRET_4");
  });

  test("Re-review Finding 4: sanitizing a large batched Claude tool_result runs in linear time with exact metadata scrubbing", async () => {
    const now = Date.now();
    const preToolOkCount = 700;
    const preToolErrCount = 50;
    const preSubCount = 700;
    const liveToolCount = 25;
    const liveSubCount = 25;
    const totalBatchResults = preToolOkCount + preToolErrCount + preSubCount + liveToolCount + liveSubCount;

    const preStartBlocks: unknown[] = [];
    for (let i = 0; i < preToolOkCount; i += 1) {
      preStartBlocks.push({
        type: "tool_use",
        id: `batch-pre-tool-ok-${i}`,
        name: "Bash",
        input: {
          command: `echo PRE_BATCH_SECRET_CMD_OK_${i}`,
          file_path: join(workspaceDir, `pre-batch-secret-ok-${i}.txt`),
        },
      });
    }
    for (let i = 0; i < preToolErrCount; i += 1) {
      preStartBlocks.push({
        type: "tool_use",
        id: `batch-pre-tool-err-${i}`,
        name: "Bash",
        input: {
          command: `echo PRE_BATCH_SECRET_CMD_ERR_${i}`,
          file_path: join(workspaceDir, `pre-batch-secret-err-${i}.txt`),
        },
      });
    }
    for (let i = 0; i < preSubCount; i += 1) {
      preStartBlocks.push({
        type: "tool_use",
        id: `batch-pre-sub-${i}`,
        name: "Task",
        input: { description: `PRE_BATCH_SECRET_SUB_TITLE_${i}` },
      });
    }

    const claudePath = writeJsonl(
      join(claudeDir, "proj-large-batch", "claude-large-batch.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "batch-pre-head",
        cwd: workspaceDir,
        timestamp: now - 11_000,
        message: { role: "assistant", content: "Pre-cutoff workspace anchor line" },
      },
      {
        type: "assistant",
        uuid: "batch-pre-starts",
        cwd: workspaceDir,
        timestamp: now - 10_000,
        message: { role: "assistant", content: preStartBlocks },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sess = sessions.find((s) => s.title.includes("claude-large-batch"));
    expect(sess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    const liveStartBlocks: unknown[] = [];
    for (let i = 0; i < liveToolCount; i += 1) {
      liveStartBlocks.push({
        type: "tool_use",
        id: `batch-live-tool-${i}`,
        name: "Bash",
        input: {
          command: `echo LIVE_BATCH_TOOL_CMD_${i}`,
          file_path: join(workspaceDir, `live-batch-tool-${i}.txt`),
        },
      });
    }
    for (let i = 0; i < liveSubCount; i += 1) {
      liveStartBlocks.push({
        type: "tool_use",
        id: `batch-live-sub-${i}`,
        name: "Task",
        input: { description: `LIVE_BATCH_SUB_TITLE_${i}` },
      });
    }

    const batchResultBlocks: unknown[] = [];
    for (let i = 0; i < preToolOkCount; i += 1) {
      batchResultBlocks.push({ type: "tool_result", tool_use_id: `batch-pre-tool-ok-${i}`, content: `ok-${i}` });
    }
    for (let i = 0; i < preToolErrCount; i += 1) {
      batchResultBlocks.push({
        type: "tool_result",
        tool_use_id: `batch-pre-tool-err-${i}`,
        is_error: true,
        content: `err-${i}`,
      });
    }
    for (let i = 0; i < preSubCount; i += 1) {
      batchResultBlocks.push({ type: "tool_result", tool_use_id: `batch-pre-sub-${i}`, content: `sub-${i}` });
    }
    for (let i = 0; i < liveToolCount; i += 1) {
      batchResultBlocks.push({ type: "tool_result", tool_use_id: `batch-live-tool-${i}`, content: `live-t-${i}` });
    }
    for (let i = 0; i < liveSubCount; i += 1) {
      batchResultBlocks.push({ type: "tool_result", tool_use_id: `batch-live-sub-${i}`, content: `live-s-${i}` });
    }
    expect(batchResultBlocks).toHaveLength(totalBatchResults);

    const expectedTotalEvents = liveToolCount + liveSubCount + totalBatchResults;
    const t0 = performance.now();
    appendFileSync(
      claudePath,
      [
        {
          type: "assistant",
          uuid: "batch-live-starts",
          cwd: workspaceDir,
          timestamp: Date.now() + 500,
          message: { role: "assistant", content: liveStartBlocks },
        },
        {
          type: "user",
          uuid: "batch-live-results",
          cwd: workspaceDir,
          timestamp: Date.now() + 700,
          message: { role: "user", content: batchResultBlocks },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(async () => {
      const status = await fetchGuestStatus(share.localUrl, guestToken);
      return status.latestSeq >= expectedTotalEvents;
    }, 5000);
    const elapsedMs = performance.now() - t0;
    // Linear-time O(N) sanitization for 1,500 batched results completes well under 2 seconds
    expect(elapsedMs).toBeLessThan(2000);

    // Fetch all emitted events via forward pagination and verify exact counts & metadata scrubbing
    const allEvents: ProjectedStreamEvent[] = [];
    let afterSeq = 0;
    while (allEvents.length < expectedTotalEvents) {
      const res = await fetch(`${share.localUrl}/api/stream/events?afterSeq=${afterSeq}&limit=500`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      });
      expect(res.status).toBe(200);
      const page = ((await res.json()) as { events: ProjectedStreamEvent[] }).events;
      if (page.length === 0) break;
      allEvents.push(...page);
      afterSeq = page[page.length - 1]!.seq;
    }
    expect(allEvents).toHaveLength(expectedTotalEvents);

    const scrubbedOkTools = allEvents.filter(
      (e) => e.kind === "activity" && e.payload.summary === "Bash (completed)" && e.payload.filePath === undefined,
    );
    const scrubbedErrTools = allEvents.filter(
      (e) => e.kind === "activity" && e.payload.summary === "Bash (error)" && e.payload.filePath === undefined,
    );
    const scrubbedSubs = allEvents.filter(
      (e) => e.kind === "subagent_summary" && e.payload.status === "done" && e.payload.title === "Subagent",
    );
    const liveCompletedTools = allEvents.filter(
      (e) =>
        e.kind === "activity" &&
        e.payload.summary.includes("live-batch-tool-") &&
        e.payload.summary.endsWith("(completed)") &&
        e.payload.filePath?.includes("live-batch-tool-"),
    );
    const liveDoneSubs = allEvents.filter(
      (e) =>
        e.kind === "subagent_summary" &&
        e.payload.status === "done" &&
        e.payload.title.startsWith("LIVE_BATCH_SUB_TITLE_"),
    );

    expect(scrubbedOkTools).toHaveLength(preToolOkCount);
    expect(scrubbedErrTools).toHaveLength(preToolErrCount);
    expect(scrubbedSubs).toHaveLength(preSubCount);
    expect(liveCompletedTools).toHaveLength(liveToolCount);
    expect(liveDoneSubs).toHaveLength(liveSubCount);

    const serialized = JSON.stringify(allEvents);
    expect(serialized).not.toContain("PRE_BATCH_SECRET_CMD_");
    expect(serialized).not.toContain("pre-batch-secret-");
    expect(serialized).not.toContain("PRE_BATCH_SECRET_SUB_TITLE_");
  });

  test("Claude parser preserves whitespace-only POSIX paths verbatim across filePath, touchedFiles, extraPaths, and cwd", () => {
    const outsideFile = join(otherWorkspaceDir, "outside-whitespace-target.txt");
    writeFileSync(outsideFile, "SYNTHETIC_OUTSIDE_WHITESPACE_CONTENT", "utf8");
    const spaceFileLink = join(workspaceDir, " ");
    const twoSpaceDirLink = join(workspaceDir, "  ");
    symlinkSync(outsideFile, spaceFileLink);
    symlinkSync(otherWorkspaceDir, twoSpaceDirLink);

    const canonicalRoot = realpathSync(workspaceDir);
    const parser = new ClaudeSessionParser();

    // 1. Read tool_use + tool_result with relative whitespace-only file_path (" ")
    const readStartEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "ws-read-start",
        cwd: workspaceDir,
        timestamp: 1000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "ws-read-1",
              name: "Read",
              input: { file_path: " " },
            },
          ],
        },
      }),
    );
    expect(readStartEvents).toHaveLength(1);
    const readStart = readStartEvents[0]!;
    expect(readStart.kind).toBe("tool_call");
    if (readStart.kind === "tool_call") {
      expect(readStart.filePath).toBe(spaceFileLink);
      expect(readStart.context?.extraPaths).toContain(spaceFileLink);
    }
    expect(verifyEventWorkspaceContainment(readStart, canonicalRoot)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: spaceFileLink,
    });

    const readDoneEvents = parser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "ws-read-done",
        cwd: workspaceDir,
        timestamp: 1001,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "ws-read-1",
              content: "SYNTHETIC_OUTSIDE_WHITESPACE_CONTENT",
            },
          ],
        },
      }),
    );
    expect(readDoneEvents).toHaveLength(1);
    const readDone = readDoneEvents[0]!;
    expect(readDone.kind).toBe("tool_call");
    if (readDone.kind === "tool_call") {
      expect(readDone.filePath).toBe(spaceFileLink);
      expect(readDone.context?.extraPaths).toContain(spaceFileLink);
    }
    expect(verifyEventWorkspaceContainment(readDone, canonicalRoot)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: spaceFileLink,
    });

    // 2. Write tool_use with whitespace-only file_path (" ") without record cwd
    const writeEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "ws-write-1",
        timestamp: 1002,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "ws-write-id",
              name: "Write",
              input: { file_path: " ", content: "synthetic" },
            },
          ],
        },
      }),
    );
    expect(writeEvents).toHaveLength(1);
    const writeEv = writeEvents[0]!;
    expect(writeEv.kind).toBe("file_change");
    if (writeEv.kind === "file_change") {
      expect(writeEv.filePath).toBe(" ");
      expect(writeEv.context?.extraPaths).toContain(" ");
    }
    expect(verifyEventWorkspaceContainment(writeEv, canonicalRoot)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: " ",
    });

    // 3. Sidechain tool_use with whitespace-only directory ("  ") and file (" ")
    const sidechainEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "ws-sidechain-1",
        isSidechain: true,
        agentId: "agent-ws",
        cwd: workspaceDir,
        timestamp: 1003,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "ws-sidechain-tool",
              name: "Read",
              input: { workdir: "  ", path: " " },
            },
          ],
        },
      }),
    );
    expect(sidechainEvents).toHaveLength(1);
    const sidechainEv = sidechainEvents[0]!;
    expect(sidechainEv.kind).toBe("subagent_event");
    if (sidechainEv.kind === "subagent_event") {
      expect(sidechainEv.touchedFiles).toContain(join(twoSpaceDirLink, " "));
      expect(sidechainEv.context?.extraPaths).toContain(twoSpaceDirLink);
      expect(sidechainEv.context?.extraPaths).toContain(join(twoSpaceDirLink, " "));
    }
    expect(verifyEventWorkspaceContainment(sidechainEv, canonicalRoot).allowed).toBe(false);

    // 4. Record-level whitespace-only cwd ("  ") is preserved on tool_use and completion
    const cwdStartEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "ws-cwd-start",
        cwd: "  ",
        timestamp: 1004,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "ws-cwd-tool",
              name: "Read",
              input: { file_path: "outside-whitespace-target.txt" },
            },
          ],
        },
      }),
    );
    expect(cwdStartEvents).toHaveLength(1);
    expect(cwdStartEvents[0]!.context?.repoPath).toBe("  ");
    if (cwdStartEvents[0]!.kind === "tool_call") {
      // Relative record cwd ("  ") is carried in context.repoPath; filePath stays un-prefixed so
      // drift-guard anchors it once (`workspace/  /outside-whitespace-target.txt`) instead of twice.
      expect(cwdStartEvents[0]!.filePath).toBe("outside-whitespace-target.txt");
    }
    expect(verifyEventWorkspaceContainment(cwdStartEvents[0]!, canonicalRoot).allowed).toBe(false);

    const cwdDoneEvents = parser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "ws-cwd-done",
        cwd: workspaceDir,
        timestamp: 1005,
        message: {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "ws-cwd-tool", content: "secret" }],
        },
      }),
    );
    expect(cwdDoneEvents).toHaveLength(1);
    if (cwdDoneEvents[0]!.kind === "tool_call") {
      // Completion changed cwd to workspaceDir, so the start-relative path is anchored once
      // against startCwd ("  ") with repoPath cleared for workspace-root resolution.
      expect(cwdDoneEvents[0]!.filePath).toBe(join("  ", "outside-whitespace-target.txt"));
    }
    expect(cwdDoneEvents[0]!.context?.extraPaths).toContain("  ");
    expect(cwdDoneEvents[0]!.context?.extraPaths).toContain(join("  ", "outside-whitespace-target.txt"));
    expect(verifyEventWorkspaceContainment(cwdDoneEvents[0]!, canonicalRoot).allowed).toBe(false);

    // 5. Full projection for ordinary in-workspace " " file vs " " symlink targeting blocked .env / outside
    const ordinaryWsDir = mkdtempSync(join(root, "ordinary-space-ws-"));
    const ordinaryCanonicalRoot = realpathSync(ordinaryWsDir);
    const ordinarySpaceFile = join(ordinaryWsDir, " ");
    writeFileSync(ordinarySpaceFile, "SYNTHETIC_ORDINARY_SPACE_FILE_BODY", "utf8");

    const ordinaryPipeline = new RedactionPipeline({ workspaceRoot: ordinaryWsDir });
    const ordinarySession = new SharedStreamSession({
      publisher: { kind: "claude" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      workspaceRoot: ordinaryWsDir,
    });
    const ordinaryGuest = ordinarySession.knock({ guestName: "Ordinary Space Viewer" });
    expect(ordinaryGuest.state).toBe("approved");

    try {
      // (a) Ordinary in-workspace " " file via Write (relative, no cwd), Read (with cwd), and sidechain touchedFiles
      const ordWriteEvs = parser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: "ord-ws-write",
          timestamp: 2001,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "ord-ws-write-id",
                name: "Write",
                input: { file_path: " ", content: "synthetic ordinary body" },
              },
            ],
          },
        }),
      );
      expect(ordWriteEvs).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(ordWriteEvs[0]!, ordinaryCanonicalRoot)).toEqual({ allowed: true });
      const ordWriteProjected = ordinaryPipeline.project(ordWriteEvs[0]!, 1, DEFAULT_DISCLOSURE_CONFIG);
      expect(ordWriteProjected.status).toBe("emitted");
      if (ordWriteProjected.status === "emitted" && ordWriteProjected.event.kind === "file_change") {
        expect(ordWriteProjected.event.payload.filePath).toBe(" ");
      }
      const ordWriteIngest = ordinarySession.ingest(ordWriteEvs[0]!);
      expect(ordWriteIngest.status).toBe("emitted");
      if (ordWriteIngest.status === "emitted" && ordWriteIngest.event.kind === "file_change") {
        expect(ordWriteIngest.event.payload.filePath).toBe(" ");
      }

      const ordReadEvs = parser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: "ord-ws-read",
          timestamp: 2002,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "ord-ws-read-id",
                name: "Read",
                input: { file_path: " " },
              },
            ],
          },
        }),
      );
      expect(ordReadEvs).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(ordReadEvs[0]!, ordinaryCanonicalRoot)).toEqual({ allowed: true });
      const ordReadProjected = ordinaryPipeline.project(ordReadEvs[0]!, 2, DEFAULT_DISCLOSURE_CONFIG);
      expect(ordReadProjected.status).toBe("emitted");
      if (ordReadProjected.status === "emitted" && ordReadProjected.event.kind === "activity") {
        expect(ordReadProjected.event.payload.filePath).toBe(" ");
      }

      const ordSidechainEvs = parser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: "ord-ws-sidechain",
          isSidechain: true,
          agentId: "agent-ord-ws",
          timestamp: 2003,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "ord-ws-sc-read",
                name: "Read",
                input: { file_path: " " },
              },
            ],
          },
        }),
      );
      expect(ordSidechainEvs).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(ordSidechainEvs[0]!, ordinaryCanonicalRoot)).toEqual({ allowed: true });
      const ordScProjected = ordinaryPipeline.project(ordSidechainEvs[0]!, 3, DEFAULT_DISCLOSURE_CONFIG);
      expect(ordScProjected.status).toBe("emitted");
      if (ordScProjected.status === "emitted" && ordScProjected.event.kind === "subagent_summary") {
        expect(ordScProjected.event.payload.touchedFiles).toContain(" ");
      }

      // (b) " " symlink pointing to a blocked .env target inside workspace MUST be blocked by projection
      const envLinkWsDir = mkdtempSync(join(root, "env-link-space-ws-"));
      const envTarget = join(envLinkWsDir, ".env");
      writeFileSync(envTarget, "SYNTHETIC_SPACE_SYMLINK_ENV_SECRET=1\n", "utf8");
      symlinkSync(envTarget, join(envLinkWsDir, " "));

      const envLinkPipeline = new RedactionPipeline({ workspaceRoot: envLinkWsDir });
      const envLinkSession = new SharedStreamSession({
        publisher: { kind: "claude" },
        scope: { kind: "session", cutoff: { mode: "all" } },
        admissionMode: "auto",
        workspaceRoot: envLinkWsDir,
      });
      try {
        const envWriteEvs = parser.parseLine(
          JSON.stringify({
            type: "assistant",
            uuid: "env-link-ws-write",
            timestamp: 2010,
            message: {
              role: "assistant",
              content: [
                {
                  type: "tool_use",
                  id: "env-link-ws-write-id",
                  name: "Write",
                  input: { file_path: " ", content: "overwrite attempt" },
                },
              ],
            },
          }),
        );
        expect(envWriteEvs).toHaveLength(1);
        expect(envLinkPipeline.project(envWriteEvs[0]!, 1, DEFAULT_DISCLOSURE_CONFIG)).toEqual({
          status: "dropped",
          reason: "blocked_path",
        });
        expect(envLinkSession.ingest(envWriteEvs[0]!)).toEqual({
          status: "dropped",
          reason: "blocked_path",
        });

        const envReadEvs = parser.parseLine(
          JSON.stringify({
            type: "assistant",
            uuid: "env-link-ws-read",
            cwd: envLinkWsDir,
            timestamp: 2011,
            message: {
              role: "assistant",
              content: [
                {
                  type: "tool_use",
                  id: "env-link-ws-read-id",
                  name: "Read",
                  input: { file_path: " " },
                },
              ],
            },
          }),
        );
        expect(envReadEvs).toHaveLength(1);
        expect(envLinkPipeline.project(envReadEvs[0]!, 2, DEFAULT_DISCLOSURE_CONFIG)).toEqual({
          status: "dropped",
          reason: "blocked_path",
        });
        expect(envLinkSession.ingest(envReadEvs[0]!)).toEqual({
          status: "dropped",
          reason: "blocked_path",
        });

        // Empty "" and NUL-byte paths must still fail closed as blocked_path.
        expect(
          envLinkPipeline.project(
            {
              id: "nul-path-ev",
              ts: 2012,
              kind: "file_change",
              filePath: " \0.env",
              changeType: "modify",
              diffSummary: "nul byte path",
            },
            3,
            DEFAULT_DISCLOSURE_CONFIG,
          ),
        ).toEqual({ status: "dropped", reason: "blocked_path" });
        expect(
          envLinkPipeline.project(
            {
              id: "empty-path-ev",
              ts: 2013,
              kind: "file_change",
              filePath: "",
              changeType: "modify",
              diffSummary: "empty path",
            },
            4,
            DEFAULT_DISCLOSURE_CONFIG,
          ),
        ).toEqual({ status: "dropped", reason: "blocked_path" });
      } finally {
        envLinkSession.stop();
      }

      // (c) " " symlink pointing to an outside-workspace .env target MUST be blocked by both containment and projection
      const outsideEnvDir = mkdtempSync(join(root, "outside-env-dir-"));
      const outsideEnvFile = join(outsideEnvDir, ".env");
      writeFileSync(outsideEnvFile, "SYNTHETIC_OUTSIDE_ENV_SECRET=1\n", "utf8");
      const outsideLinkWsDir = mkdtempSync(join(root, "outside-link-space-ws-"));
      symlinkSync(outsideEnvFile, join(outsideLinkWsDir, " "));
      const outsideLinkPipeline = new RedactionPipeline({ workspaceRoot: outsideLinkWsDir });
      const outsideLinkEvs = parser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: "outside-env-link-ws-write",
          timestamp: 2020,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "outside-env-link-id",
                name: "Write",
                input: { file_path: " ", content: "outside blocked" },
              },
            ],
          },
        }),
      );
      expect(outsideLinkEvs).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(outsideLinkEvs[0]!, realpathSync(outsideLinkWsDir)).allowed).toBe(false);
      expect(outsideLinkPipeline.project(outsideLinkEvs[0]!, 1, DEFAULT_DISCLOSURE_CONFIG)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });
    } finally {
      ordinarySession.stop();
    }
  });

  test("Launcher drift guard pauses before publishing a live Claude record or completion targeting a whitespace-only outside symlink", async () => {
    const now = Date.now();
    const outsideFile = join(otherWorkspaceDir, "outside-ws-secret.txt");
    writeFileSync(outsideFile, "SYNTHETIC_OUTSIDE_WHITESPACE_SECRET_VALUE", "utf8");
    symlinkSync(outsideFile, join(workspaceDir, " "));
    symlinkSync(otherWorkspaceDir, join(workspaceDir, "  "));

    // Scenario A: live tool_use + tool_result referencing whitespace-only file symlink " "
    const livePath = writeJsonl(
      join(claudeDir, "proj-ws-live", "claude-ws-live.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "ws-live-anchor",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "Safe initial anchor" },
      },
    );

    const startedA = await createLauncher().start();
    const { getHeaders: getHeadersA, postHeaders: postHeadersA } = await bootstrapLauncher(startedA);
    const { sessions: sessionsA } = (await (
      await fetch(`${startedA.localUrl}/api/launcher/sessions`, { headers: getHeadersA })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessA = sessionsA.find((s) => s.title.includes("claude-ws-live"));
    expect(sessA).toBeDefined();

    const startResA = await fetch(`${startedA.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeadersA,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessA!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startResA.status).toBe(200);
    const shareA = (await startResA.json()) as ActiveShareSummary;
    const guestTokenA = await knockGuest(shareA.localUrl);

    appendFileSync(
      livePath,
      [
        {
          type: "assistant",
          uuid: "ws-live-drift-tool",
          cwd: workspaceDir,
          timestamp: Date.now() + 100,
          message: {
            role: "assistant",
            content: [
              { type: "text", text: "LEAK_GUARD_SIBLING_TEXT_A" },
              {
                type: "tool_use",
                id: "ws-live-read-1",
                name: "Read",
                input: { file_path: " " },
              },
            ],
          },
        },
        {
          type: "user",
          uuid: "ws-live-drift-result",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "ws-live-read-1",
                content: "SYNTHETIC_OUTSIDE_WHITESPACE_SECRET_VALUE",
              },
            ],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(async () => {
      const active = (await (
        await fetch(`${startedA.localUrl}/api/launcher/active`, { headers: getHeadersA })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true;
    });

    const activeA = (await (
      await fetch(`${startedA.localUrl}/api/launcher/active`, { headers: getHeadersA })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(activeA.share.pauseReason).toBe("workspace_drift");

    const eventsA = await fetchGuestEvents(shareA.localUrl, guestTokenA);
    expect(eventsA).toHaveLength(0);
    expect(JSON.stringify(eventsA)).not.toContain("LEAK_GUARD_SIBLING_TEXT_A");
    expect(JSON.stringify(eventsA)).not.toContain("SYNTHETIC_OUTSIDE_WHITESPACE_SECRET_VALUE");
    await launcher!.close();
    launcher = undefined;

    // Scenario B: pre-cutoff Read targeting whitespace-only symlink " " + live tool_result completion
    const preCutoffPath = writeJsonl(
      join(claudeDir, "proj-ws-pre", "claude-ws-pre.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "ws-pre-anchor",
        cwd: workspaceDir,
        timestamp: now - 6_000,
        message: { role: "assistant", content: "Pre-cutoff anchor" },
      },
      {
        type: "assistant",
        uuid: "ws-pre-read-start",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "ws-pre-read-1",
              name: "Read",
              input: { file_path: " " },
            },
          ],
        },
      },
    );

    const startedB = await createLauncher().start();
    const { getHeaders: getHeadersB, postHeaders: postHeadersB } = await bootstrapLauncher(startedB);
    const { sessions: sessionsB } = (await (
      await fetch(`${startedB.localUrl}/api/launcher/sessions`, { headers: getHeadersB })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessB = sessionsB.find((s) => s.title.includes("claude-ws-pre"));
    expect(sessB).toBeDefined();

    const startResB = await fetch(`${startedB.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeadersB,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessB!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startResB.status).toBe(200);
    const shareB = (await startResB.json()) as ActiveShareSummary;
    const guestTokenB = await knockGuest(shareB.localUrl);

    appendFileSync(
      preCutoffPath,
      JSON.stringify({
        type: "user",
        uuid: "ws-pre-read-done",
        cwd: workspaceDir,
        timestamp: Date.now() + 200,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "ws-pre-read-1",
              content: "SYNTHETIC_PRE_CUTOFF_WHITESPACE_SECRET",
            },
          ],
        },
      }) + "\n",
      "utf8",
    );

    await waitFor(async () => {
      const active = (await (
        await fetch(`${startedB.localUrl}/api/launcher/active`, { headers: getHeadersB })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true;
    });

    const activeB = (await (
      await fetch(`${startedB.localUrl}/api/launcher/active`, { headers: getHeadersB })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(activeB.share.pauseReason).toBe("workspace_drift");

    const eventsB = await fetchGuestEvents(shareB.localUrl, guestTokenB);
    expect(eventsB).toHaveLength(0);
    expect(JSON.stringify(eventsB)).not.toContain("SYNTHETIC_PRE_CUTOFF_WHITESPACE_SECRET");
    await launcher!.close();
    launcher = undefined;

    // Scenario C: live Bash tool_use with whitespace-only directory symlink cwd ("  ")
    const dirPath = writeJsonl(
      join(claudeDir, "proj-ws-dir", "claude-ws-dir.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "ws-dir-anchor",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "Safe dir anchor" },
      },
    );

    const startedC = await createLauncher().start();
    const { getHeaders: getHeadersC, postHeaders: postHeadersC } = await bootstrapLauncher(startedC);
    const { sessions: sessionsC } = (await (
      await fetch(`${startedC.localUrl}/api/launcher/sessions`, { headers: getHeadersC })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessC = sessionsC.find((s) => s.title.includes("claude-ws-dir"));
    expect(sessC).toBeDefined();

    const startResC = await fetch(`${startedC.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeadersC,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessC!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startResC.status).toBe(200);
    const shareC = (await startResC.json()) as ActiveShareSummary;
    const guestTokenC = await knockGuest(shareC.localUrl);

    appendFileSync(
      dirPath,
      JSON.stringify({
        type: "assistant",
        uuid: "ws-dir-drift-bash",
        cwd: workspaceDir,
        timestamp: Date.now() + 200,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "ws-dir-bash-1",
              name: "Bash",
              input: { cwd: "  ", command: "cat outside-ws-secret.txt" },
            },
          ],
        },
      }) + "\n",
      "utf8",
    );

    await waitFor(async () => {
      const active = (await (
        await fetch(`${startedC.localUrl}/api/launcher/active`, { headers: getHeadersC })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true;
    });

    const activeC = (await (
      await fetch(`${startedC.localUrl}/api/launcher/active`, { headers: getHeadersC })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(activeC.share.pauseReason).toBe("workspace_drift");

    const eventsC = await fetchGuestEvents(shareC.localUrl, guestTokenC);
    expect(eventsC).toHaveLength(0);
    expect(JSON.stringify(eventsC)).not.toContain("outside-ws-secret.txt");
  });

  test("Malformed Claude cwd fails closed in drift guard while whitespace-only paths and absent cwd keep exact semantics", () => {
    const canonicalRoot = realpathSync(workspaceDir);
    const parser = new ClaudeSessionParser();

    // 1. Assistant messages with malformed supplied cwd (non-string, null, empty string) fail closed.
    for (const [label, badCwd] of [
      ["number", 42],
      ["object", {}],
      ["null", null],
      ["empty", ""],
    ] as const) {
      const evs = parser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: `malformed-asst-${label}`,
          cwd: badCwd,
          timestamp: 1000,
          message: { role: "assistant", content: `Malformed cwd message (${label})` },
        }),
      );
      expect(evs).toHaveLength(1);
      const check = verifyEventWorkspaceContainment(evs[0]!, canonicalRoot);
      expect(check.allowed).toBe(false);
      if (!check.allowed) {
        expect(check.reason).toBe("workspace_drift");
      }
    }

    // 2. Tool record with malformed cwd: 42 fails closed on start AND carries malformed cwd to completion.
    const badToolStart = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "malformed-tool-start",
        cwd: 42,
        timestamp: 1010,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "malformed-tool-1",
              name: "Read",
              input: { file_path: "README.md" },
            },
          ],
        },
      }),
    );
    expect(badToolStart).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(badToolStart[0]!, canonicalRoot)).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
    });

    const badToolDone = parser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "malformed-tool-done",
        cwd: workspaceDir,
        timestamp: 1020,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "malformed-tool-1",
              content: "SYNTHETIC_MALFORMED_CWD_TOOL_RESULT",
            },
          ],
        },
      }),
    );
    expect(badToolDone).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(badToolDone[0]!, canonicalRoot)).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
    });

    // 3. Valid tool start followed by tool_result with falsy malformed cwd ("", null) still fails closed.
    for (const [label, badCwd] of [
      ["empty", ""],
      ["null", null],
    ] as const) {
      const okStart = parser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: `valid-tool-start-${label}`,
          cwd: workspaceDir,
          timestamp: 1030,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: `valid-tool-${label}`,
                name: "Read",
                input: { file_path: "README.md" },
              },
            ],
          },
        }),
      );
      expect(okStart).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(okStart[0]!, canonicalRoot)).toEqual({ allowed: true });

      const badRes = parser.parseLine(
        JSON.stringify({
          type: "user",
          uuid: `bad-res-${label}`,
          cwd: badCwd,
          timestamp: 1040,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: `valid-tool-${label}`,
                content: "SYNTHETIC_BAD_RES_CONTENT",
              },
            ],
          },
        }),
      );
      expect(badRes).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(badRes[0]!, canonicalRoot)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
    }

    // 4. Absent cwd remains allowed.
    const absentCwdEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "absent-cwd-msg",
        timestamp: 1050,
        message: { role: "assistant", content: "No cwd property present" },
      }),
    );
    expect(absentCwdEvents).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(absentCwdEvents[0]!, canonicalRoot)).toEqual({
      allowed: true,
    });

    // 5. Whitespace-only cwd (" ") is still treated as a real POSIX path:
    //    allowed when inside workspace, rejected when symlinked outside workspace.
    const realSpaceDir = join(workspaceDir, " ");
    mkdirSync(realSpaceDir);
    const insideSpaceEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "space-inside-msg",
        cwd: " ",
        timestamp: 1060,
        message: { role: "assistant", content: "Inside whitespace-only dir" },
      }),
    );
    expect(insideSpaceEvents).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(insideSpaceEvents[0]!, canonicalRoot)).toEqual({
      allowed: true,
    });

    rmSync(realSpaceDir, { recursive: true, force: true });
    symlinkSync(otherWorkspaceDir, realSpaceDir);
    const outsideSpaceEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "space-outside-msg",
        cwd: " ",
        timestamp: 1070,
        message: { role: "assistant", content: "Escaped whitespace-only dir" },
      }),
    );
    expect(outsideSpaceEvents).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(outsideSpaceEvents[0]!, canonicalRoot)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: " ",
    });
  });

  test("Launcher pauses with workspace_drift on Claude records with malformed cwd: 42 before publication", async () => {
    const now = Date.now();

    // Scenario A: live assistant message with malformed cwd: 42
    const msgPath = writeJsonl(
      join(claudeDir, "proj-malformed-msg", "claude-malformed-msg.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "malformed-anchor-a",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "Safe anchor A" },
      },
    );

    const startedA = await createLauncher().start();
    const { getHeaders: getHeadersA, postHeaders: postHeadersA } = await bootstrapLauncher(startedA);
    const { sessions: sessionsA } = (await (
      await fetch(`${startedA.localUrl}/api/launcher/sessions`, { headers: getHeadersA })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessA = sessionsA.find((s) => s.title.includes("claude-malformed-msg"));
    expect(sessA).toBeDefined();

    const startResA = await fetch(`${startedA.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeadersA,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessA!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startResA.status).toBe(200);
    const shareA = (await startResA.json()) as ActiveShareSummary;
    const guestA = await knockGuest(shareA.localUrl);

    appendFileSync(
      msgPath,
      JSON.stringify({
        type: "assistant",
        uuid: "malformed-live-msg",
        cwd: 42,
        timestamp: Date.now() + 200,
        message: { role: "assistant", content: "SYNTHETIC_MALFORMED_CWD_MSG_MUST_NOT_PUBLISH" },
      }) + "\n",
      "utf8",
    );

    await waitFor(async () => {
      const active = (await (
        await fetch(`${startedA.localUrl}/api/launcher/active`, { headers: getHeadersA })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true;
    });

    const activeA = (await (
      await fetch(`${startedA.localUrl}/api/launcher/active`, { headers: getHeadersA })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(activeA.share.pauseReason).toBe("workspace_drift");

    const eventsA = await fetchGuestEvents(shareA.localUrl, guestA);
    expect(eventsA).toHaveLength(0);
    expect(JSON.stringify(eventsA)).not.toContain("SYNTHETIC_MALFORMED_CWD_MSG_MUST_NOT_PUBLISH");
    await launcher!.close();
    launcher = undefined;

    // Scenario B: live tool record with malformed cwd: 42
    const toolPath = writeJsonl(
      join(claudeDir, "proj-malformed-tool", "claude-malformed-tool.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "malformed-anchor-b",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "Safe anchor B" },
      },
    );

    const startedB = await createLauncher().start();
    const { getHeaders: getHeadersB, postHeaders: postHeadersB } = await bootstrapLauncher(startedB);
    const { sessions: sessionsB } = (await (
      await fetch(`${startedB.localUrl}/api/launcher/sessions`, { headers: getHeadersB })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessB = sessionsB.find((s) => s.title.includes("claude-malformed-tool"));
    expect(sessB).toBeDefined();

    const startResB = await fetch(`${startedB.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeadersB,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessB!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startResB.status).toBe(200);
    const shareB = (await startResB.json()) as ActiveShareSummary;
    const guestB = await knockGuest(shareB.localUrl);

    appendFileSync(
      toolPath,
      JSON.stringify({
        type: "assistant",
        uuid: "malformed-live-tool",
        cwd: 42,
        timestamp: Date.now() + 200,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "malformed-live-tool-1",
              name: "Bash",
              input: { command: "echo SYNTHETIC_MALFORMED_CWD_TOOL_MUST_NOT_PUBLISH" },
            },
          ],
        },
      }) + "\n",
      "utf8",
    );

    await waitFor(async () => {
      const active = (await (
        await fetch(`${startedB.localUrl}/api/launcher/active`, { headers: getHeadersB })
      ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
      return active.share?.paused === true;
    });

    const activeB = (await (
      await fetch(`${startedB.localUrl}/api/launcher/active`, { headers: getHeadersB })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(activeB.share.pauseReason).toBe("workspace_drift");

    const eventsB = await fetchGuestEvents(shareB.localUrl, guestB);
    expect(eventsB).toHaveLength(0);
    expect(JSON.stringify(eventsB)).not.toContain("SYNTHETIC_MALFORMED_CWD_TOOL_MUST_NOT_PUBLISH");
    await launcher!.close();
    launcher = undefined;

    // Scenario C: live assistant message with absent cwd remains allowed and publishes normally.
    const absentPath = writeJsonl(
      join(claudeDir, "proj-absent-cwd", "claude-absent-cwd.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "absent-anchor-c",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "Safe anchor C" },
      },
    );

    const startedC = await createLauncher().start();
    const { getHeaders: getHeadersC, postHeaders: postHeadersC } = await bootstrapLauncher(startedC);
    const { sessions: sessionsC } = (await (
      await fetch(`${startedC.localUrl}/api/launcher/sessions`, { headers: getHeadersC })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sessC = sessionsC.find((s) => s.title.includes("claude-absent-cwd"));
    expect(sessC).toBeDefined();

    const startResC = await fetch(`${startedC.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeadersC,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessC!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startResC.status).toBe(200);
    const shareC = (await startResC.json()) as ActiveShareSummary;
    const guestC = await knockGuest(shareC.localUrl);

    appendFileSync(
      absentPath,
      JSON.stringify({
        type: "assistant",
        uuid: "absent-live-msg",
        timestamp: Date.now() + 200,
        message: { role: "assistant", content: "SYNTHETIC_ABSENT_CWD_ALLOWED_MSG" },
      }) + "\n",
      "utf8",
    );

    let eventsC: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      eventsC = await fetchGuestEvents(shareC.localUrl, guestC);
      return eventsC.some(
        (ev) => ev.kind === "chat" && ev.payload.text.includes("SYNTHETIC_ABSENT_CWD_ALLOWED_MSG"),
      );
    });
    const activeC = (await (
      await fetch(`${startedC.localUrl}/api/launcher/active`, { headers: getHeadersC })
    ).json()) as { share: { paused: boolean; pauseReason: string | null } };
    expect(activeC.share.paused).toBe(false);
    expect(activeC.share.pauseReason).toBeNull();
  });

  test("Codex live spawn_agent reusing a pre-cutoff call_id preserves live title while keeping same-ID pending tool protected", async () => {
    const now = Date.now();
    const preToolFile = join(workspaceDir, "codex-same-id-pre-tool-secret.txt");
    const codexPath = writeJsonl(
      join(codexDir, "2026", "12", "07", "rollout-codex-subagent-same-id-reuse.jsonl"),
      now,
      {
        timestamp: now - 10_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
      // Pre-cutoff subagent with call_id "codex-reused-id" (same-kind live subagent reuse)
      {
        timestamp: now - 9_000,
        type: "response_item",
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: "codex-reused-id",
          arguments: JSON.stringify({ role: "SYNTHETIC_PRE_CUTOFF_SUBAGENT_TITLE" }),
        },
      },
      // Pre-cutoff subagent + tool colliding on "codex-colliding-id" -> must fail closed on live output
      {
        timestamp: now - 8_500,
        type: "response_item",
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: "codex-colliding-id",
          arguments: JSON.stringify({ role: "SYNTHETIC_PRE_CUTOFF_COLLIDING_SUBAGENT" }),
        },
      },
      {
        timestamp: now - 8_000,
        type: "response_item",
        payload: {
          type: "function_call",
          name: "shell",
          call_id: "codex-colliding-id",
          arguments: JSON.stringify({
            cmd: "echo SYNTHETIC_PRE_CUTOFF_SAME_ID_TOOL_CMD",
            path: preToolFile,
          }),
        },
      },
      // Pre-cutoff mirrored tool call to verify mirrored live starts stay sanitized
      {
        timestamp: now - 7_000,
        type: "response_item",
        payload: {
          type: "function_call",
          name: "exec_command",
          call_id: "codex-mirrored-tool-id",
          arguments: JSON.stringify({
            cmd: "echo SYNTHETIC_PRE_CUTOFF_MIRRORED_TOOL_CMD",
          }),
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const sess = sessions.find((s) => s.title.includes("rollout-codex-subagent-same-id-reuse"));
    expect(sess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    const subDir = join(workspaceDir, "subdir-mirrored");
    mkdirSync(subDir, { recursive: true });

    appendFileSync(
      codexPath,
      [
        // Live spawn_agent reuses pre-cutoff subagent's call_id "codex-reused-id" (same kind)
        {
          timestamp: Date.now() + 200,
          type: "response_item",
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "codex-reused-id",
            arguments: JSON.stringify({ role: "live title" }),
          },
        },
        // Completion of the live subagent MUST keep "live title"
        {
          timestamp: Date.now() + 300,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "codex-reused-id",
            output: "Live reused subagent finished cleanly",
          },
        },
        // Outputs for the pre-cutoff colliding subagent+tool ID MUST stay suppressed
        {
          timestamp: Date.now() + 400,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "codex-colliding-id",
            output: "SYNTHETIC_COLLIDING_PRE_CUTOFF_OUTPUT_SECRET",
          },
        },
        // Live mirrored start (new in-workspace workdir) + completion of pre-cutoff tool MUST stay sanitized
        {
          timestamp: Date.now() + 500,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "codex-mirrored-tool-id",
            workdir: subDir,
          },
        },
        {
          timestamp: Date.now() + 600,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "codex-mirrored-tool-id",
            stdout: "Mirrored tool finished",
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return (
        events.some((e) => e.kind === "subagent_summary" && e.payload.status === "done") &&
        events.some((e) => e.kind === "activity" && e.payload.summary === "exec_command (completed)")
      );
    });

    const subEvents = events.filter((e) => e.kind === "subagent_summary");
    const subStart = subEvents.find((e) => e.payload.status === "running");
    const subDone = subEvents.find((e) => e.payload.status === "done");
    expect(subStart?.payload.title).toBe("live title");
    expect(subDone?.payload.title).toBe("live title");

    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain("SYNTHETIC_PRE_CUTOFF_SUBAGENT_TITLE");
    expect(serialized).not.toContain("SYNTHETIC_PRE_CUTOFF_COLLIDING_SUBAGENT");
    expect(serialized).not.toContain("SYNTHETIC_COLLIDING_PRE_CUTOFF_OUTPUT_SECRET");
    expect(serialized).not.toContain("SYNTHETIC_PRE_CUTOFF_SAME_ID_TOOL_CMD");
    expect(serialized).not.toContain("codex-same-id-pre-tool-secret.txt");
    expect(serialized).not.toContain("SYNTHETIC_PRE_CUTOFF_MIRRORED_TOOL_CMD");
  });

  test("from_now neutralizes pre-cutoff custom tool names in both projected toolName and summary for Claude and Codex", async () => {
    const now = Date.now();
    const syntheticRedactionLiteral = "SYNTHETIC_TOOL_LITERAL_918273";
    const claudePrivateTool = `mcp__acme_private_proj_42__${syntheticRedactionLiteral}`;
    const claudePrivateErrTool = "custom_private_ops_runner";
    const codexPrivateTool = `mcp__codex_private_proj_88__${syntheticRedactionLiteral}`;

    // Write a synthetic .env literal inside the isolated test workspace to verify configured
    // redaction literals embedded in pre-cutoff custom tool names also never leak via toolName.
    writeFileSync(join(workspaceDir, ".env"), `SYNTHETIC_SECRET_TOKEN=${syntheticRedactionLiteral}\n`, "utf8");

    const claudePath = writeJsonl(
      join(claudeDir, "proj-alpha", "claude-pre-cutoff-custom-tool.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "pre-custom-tools",
        cwd: workspaceDir,
        timestamp: now - 10_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-pre-custom-ok",
              name: claudePrivateTool,
              input: { query: "SYNTHETIC_PRE_CUSTOM_INPUT_OK" },
            },
            {
              type: "tool_use",
              id: "tu-pre-custom-err",
              name: claudePrivateErrTool,
              input: { target: "SYNTHETIC_PRE_CUSTOM_INPUT_ERR" },
            },
            {
              type: "tool_use",
              id: "tu-pre-builtin-bash",
              name: "Bash",
              input: { command: "echo SYNTHETIC_PRE_BUILTIN_CMD" },
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const claudeSess = sessions.find((s) => s.agent === "claude");
    expect(claudeSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: claudeSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      claudePath,
      [
        {
          type: "user",
          uuid: "live-custom-results",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "tu-pre-custom-ok", content: "ok" },
              { type: "tool_result", tool_use_id: "tu-pre-custom-err", is_error: true, content: "failed" },
              { type: "tool_result", tool_use_id: "tu-pre-builtin-bash", content: "done" },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "live-post-cutoff-custom",
          cwd: workspaceDir,
          timestamp: Date.now() + 300,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "tu-live-custom",
                name: "mcp__live_visible__ping",
                input: { ok: true },
              },
            ],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let claudeEvents: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      claudeEvents = await fetchGuestEvents(share.localUrl, guestToken);
      return claudeEvents.some(
        (e) => e.kind === "activity" && e.payload.toolName === "mcp__live_visible__ping",
      );
    });

    const preCustomOk = claudeEvents.find(
      (e) => e.kind === "activity" && e.id === "live-custom-results:res:1",
    );
    const preCustomErr = claudeEvents.find(
      (e) => e.kind === "activity" && e.id === "live-custom-results:res:2",
    );
    const preBuiltinBash = claudeEvents.find(
      (e) => e.kind === "activity" && e.id === "live-custom-results:res:3",
    );
    expect(preCustomOk?.kind === "activity" && preCustomOk.payload.toolName).toBe("tool");
    expect(preCustomOk?.kind === "activity" && preCustomOk.payload.summary).toBe("tool (completed)");
    expect(preCustomErr?.kind === "activity" && preCustomErr.payload.toolName).toBe("tool");
    expect(preCustomErr?.kind === "activity" && preCustomErr.payload.summary).toBe("tool (error)");
    expect(preBuiltinBash?.kind === "activity" && preBuiltinBash.payload.toolName).toBe("Bash");
    expect(preBuiltinBash?.kind === "activity" && preBuiltinBash.payload.summary).toBe("Bash (completed)");

    const claudeSerialized = JSON.stringify(claudeEvents);
    expect(claudeSerialized).not.toContain("acme_private_proj_42");
    expect(claudeSerialized).not.toContain(syntheticRedactionLiteral);
    expect(claudeSerialized).not.toContain(claudePrivateErrTool);
    expect(claudeSerialized).not.toContain("SYNTHETIC_PRE_CUSTOM_INPUT_OK");
    expect(claudeSerialized).not.toContain("SYNTHETIC_PRE_CUSTOM_INPUT_ERR");
    expect(claudeSerialized).not.toContain("SYNTHETIC_PRE_BUILTIN_CMD");

    await launcher!.close();
    launcher = undefined;

    // Codex pre-cutoff custom_tool_call: both mirrored live start and live completion must neutralize toolName & summary
    const codexPath = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-pre-cutoff-custom-tool.jsonl"),
      Date.now(),
      {
        timestamp: Date.now() - 20_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
      {
        timestamp: Date.now() - 10_000,
        type: "response_item",
        payload: {
          type: "custom_tool_call",
          call_id: "codex-pre-custom-1",
          name: codexPrivateTool,
          input: JSON.stringify({ command: "echo SYNTHETIC_CODEX_PRE_CUSTOM_CMD" }),
        },
      },
    );

    const codexStarted = await createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty-custom"),
        codexSessionsDir: codexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const codexAuth = await bootstrapLauncher(codexStarted);
    const codexSessions = (await (
      await fetch(`${codexStarted.localUrl}/api/launcher/sessions`, { headers: codexAuth.getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = codexSessions.sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const codexStartRes = await fetch(`${codexStarted.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: codexAuth.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(codexStartRes.status).toBe(200);
    const codexShare = (await codexStartRes.json()) as ActiveShareSummary;
    const codexGuest = await knockGuest(codexShare.localUrl);

    appendFileSync(
      codexPath,
      [
        {
          timestamp: Date.now() + 200,
          type: "response_item",
          payload: {
            type: "custom_tool_call",
            call_id: "codex-pre-custom-1",
            name: codexPrivateTool,
            input: JSON.stringify({ workdir: join(workspaceDir, "sub") }),
          },
        },
        {
          timestamp: Date.now() + 300,
          type: "response_item",
          payload: {
            type: "custom_tool_call_output",
            call_id: "codex-pre-custom-1",
            output: "custom done",
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let codexEvents: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      codexEvents = await fetchGuestEvents(codexShare.localUrl, codexGuest);
      return codexEvents.some(
        (e) => e.kind === "activity" && e.payload.summary === "tool (completed)",
      );
    });

    const codexMirrored = codexEvents.find(
      (e) => e.kind === "activity" && e.payload.summary === "tool call",
    );
    const codexCompleted = codexEvents.find(
      (e) => e.kind === "activity" && e.payload.summary === "tool (completed)",
    );
    expect(codexMirrored?.kind === "activity" && codexMirrored.payload.toolName).toBe("tool");
    expect(codexCompleted?.kind === "activity" && codexCompleted.payload.toolName).toBe("tool");

    const codexSerialized = JSON.stringify(codexEvents);
    expect(codexSerialized).not.toContain("codex_private_proj_88");
    expect(codexSerialized).not.toContain(syntheticRedactionLiteral);
    expect(codexSerialized).not.toContain("SYNTHETIC_CODEX_PRE_CUSTOM_CMD");
  });

  test("ClaudeCodeAdapter.watch stops delivering remaining events from the same multi-block JSONL line when stop() is called inside onEvent", async () => {
    const sessPath = writeJsonl(
      join(claudeDir, "proj-alpha", "claude-stop-mid-batch.jsonl"),
      Date.now(),
      {
        type: "assistant",
        uuid: "hist-seed",
        cwd: workspaceDir,
        timestamp: Date.now() - 2000,
        message: { role: "assistant", content: "Initial seed message" },
      },
    );

    const adapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const desc = ClaudeCodeAdapter.descriptorForFile(sessPath);
    const history = await adapter.readHistory(desc);
    expect(history).toHaveLength(1);

    const received: RawAgentEvent[] = [];
    let stopWatch: (() => void) | undefined;
    stopWatch = await adapter.watch(desc, (ev) => {
      received.push(ev);
      stopWatch?.();
    });

    // Append a single JSONL record containing 3 content blocks that parse into 3 events,
    // followed by a second JSONL line. Calling stop() on block 1 must suppress blocks 2, 3, and line 2.
    appendFileSync(
      sessPath,
      [
        {
          type: "assistant",
          uuid: "live-multi-block",
          cwd: workspaceDir,
          timestamp: Date.now() + 100,
          message: {
            role: "assistant",
            content: [
              { type: "text", text: "First live block" },
              { type: "text", text: "Second live block that must not be delivered" },
              {
                type: "tool_use",
                id: "tu-suppressed",
                name: "Bash",
                input: { command: "echo suppressed" },
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "live-after-stop",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: { role: "assistant", content: "Subsequent line that must not be delivered" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(() => received.length >= 1);
    // Allow several poll intervals to confirm no extra events leak after stop().
    await new Promise((r) => setTimeout(r, 120));

    expect(received).toHaveLength(1);
    expect(received[0]?.kind).toBe("message");
    expect(received[0]?.kind === "message" ? received[0].text : "").toBe("First live block");
  });

  test("Codex shareAll=false (from_now) sanitizes mirrored live starts that omit call_id and collide with pending pre-cutoff codex-<seq> calls", async () => {
    const now = Date.now();
    const privateTool1 = "mcp__synthetic_private_deploy__push";
    const privateTool2 = "mcp__synthetic_private_exec__run";
    const secretCmd1 = "SYNTHETIC_OMITTED_CALL_ID_SECRET_1";
    const secretCmd2 = "SYNTHETIC_OMITTED_EXEC_SECRET_2";
    const secretCmd3 = "SYNTHETIC_OMITTED_LOCAL_SHELL_SECRET_3";

    const rolloutPath = writeJsonl(
      join(codexDir, "2026", "12", "07", "rollout-omitted-call-id-mirror.jsonl"),
      now,
      // seq 1: session_meta
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
      // seq 2: pending pre-cutoff custom_tool_call whose explicit call_id matches live seq 5
      {
        timestamp: now - 20_000,
        type: "response_item",
        payload: {
          type: "custom_tool_call",
          call_id: "codex-5",
          name: privateTool1,
          input: JSON.stringify({ command: `echo ${secretCmd1}` }),
        },
      },
      // seq 3: pending pre-cutoff function_call whose explicit call_id matches live seq 6
      {
        timestamp: now - 19_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "codex-6",
          name: privateTool2,
          arguments: JSON.stringify({ command: `echo ${secretCmd2}` }),
        },
      },
      // seq 4: pending pre-cutoff function_call whose explicit call_id matches live seq 7
      {
        timestamp: now - 18_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "codex-7",
          name: "shell",
          arguments: JSON.stringify({ command: `echo ${secretCmd3}` }),
        },
      },
    );

    const started = await createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty-omitted-call-id"),
        codexSessionsDir: codexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    }).start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Append live starts that omit call_id (and id) while supplying a new in-workspace directory,
    // so CodexSessionParser falls back to codex-5 / codex-6 / codex-7 and emits mirrored starts.
    appendFileSync(
      rolloutPath,
      [
        // seq 5 -> fallback callId "codex-5" (matches pre-cutoff custom_tool_call)
        {
          timestamp: Date.now() + 100,
          type: "response_item",
          payload: {
            type: "function_call",
            name: "shell",
            arguments: JSON.stringify({ workdir: join(workspaceDir, "sub") }),
          },
        },
        // seq 6 -> fallback callId "codex-6" (matches pre-cutoff function_call via exec_command_begin)
        {
          timestamp: Date.now() + 150,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            workdir: join(workspaceDir, "sub"),
          },
        },
        // seq 7 -> fallback callId "codex-7" (matches pre-cutoff shell via local_shell_call)
        {
          timestamp: Date.now() + 200,
          type: "response_item",
          payload: {
            type: "local_shell_call",
            action: { working_directory: join(workspaceDir, "sub") },
          },
        },
        // seq 8 -> live sentinel tool call
        {
          timestamp: Date.now() + 250,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "codex-live-sentinel",
            name: "read_file",
            arguments: JSON.stringify({ file_path: "sub/visible.ts" }),
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "activity" && e.id === "codex-8:call");
    });

    const mirroredCustom = events.find((e) => e.kind === "activity" && e.id === "codex-5:call");
    const mirroredExec = events.find((e) => e.kind === "activity" && e.id === "codex-6:call");
    const mirroredLocal = events.find((e) => e.kind === "activity" && e.id === "codex-7:call");
    expect(mirroredCustom).toBeDefined();
    expect(mirroredExec).toBeDefined();
    expect(mirroredLocal).toBeDefined();

    if (mirroredCustom?.kind === "activity") {
      expect(mirroredCustom.payload.toolName).toBe("tool");
      expect(mirroredCustom.payload.summary).toBe("tool call");
      expect(mirroredCustom.payload.command).toBeUndefined();
    }
    if (mirroredExec?.kind === "activity") {
      expect(mirroredExec.payload.toolName).toBe("tool");
      expect(mirroredExec.payload.summary).toBe("tool call");
      expect(mirroredExec.payload.command).toBeUndefined();
    }
    if (mirroredLocal?.kind === "activity") {
      expect(mirroredLocal.payload.toolName).toBe("shell");
      expect(mirroredLocal.payload.summary).toBe("shell call");
      expect(mirroredLocal.payload.command).toBeUndefined();
    }

    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(privateTool1);
    expect(serialized).not.toContain(privateTool2);
    expect(serialized).not.toContain(secretCmd1);
    expect(serialized).not.toContain(secretCmd2);
    expect(serialized).not.toContain(secretCmd3);
  });

  test("Claude shareAll=false (from_now) replaces historical assistant uuid in live subagent parentEventId and sidechain parentUuid with opaque share-local IDs", async () => {
    const now = Date.now();
    const privateHistUuidAlpha = "SYNTHETIC_PRIVATE_HIST_UUID_ALPHA_9012";
    const privateHistUuidBeta = "SYNTHETIC_PRIVATE_HIST_UUID_BETA_9013";

    const sessPath = writeJsonl(
      join(claudeDir, "proj-alpha", "claude-pre-cutoff-parent-id.jsonl"),
      now,
      {
        type: "assistant",
        uuid: privateHistUuidAlpha,
        cwd: workspaceDir,
        timestamp: now - 20_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-pre-sub-a1",
              name: "Task",
              input: { description: "Pre-cutoff hidden alpha 1" },
            },
            {
              type: "tool_use",
              id: "tu-pre-sub-a2",
              name: "Task",
              input: { description: "Pre-cutoff hidden alpha 2" },
            },
          ],
        },
      },
      {
        type: "assistant",
        uuid: privateHistUuidBeta,
        cwd: workspaceDir,
        timestamp: now - 15_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-pre-sub-b1",
              name: "Task",
              input: { description: "Pre-cutoff hidden beta 1" },
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const claudeSess = sessions.find((s) => s.agent === "claude");
    expect(claudeSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: claudeSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      sessPath,
      [
        // Live completion of all three pre-cutoff subagents
        {
          type: "user",
          uuid: "live-pre-sub-results",
          cwd: workspaceDir,
          timestamp: Date.now() + 100,
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "tu-pre-sub-a1", content: "alpha 1 finished" },
              { type: "tool_result", tool_use_id: "tu-pre-sub-a2", content: "alpha 2 finished" },
              { type: "tool_result", tool_use_id: "tu-pre-sub-b1", content: "beta 1 finished" },
            ],
          },
        },
        // Live sidechain record referencing pre-cutoff ALPHA uuid with NO agentId (childId falls back to parentUuid)
        {
          type: "assistant",
          uuid: "live-sidechain-alpha",
          parentUuid: privateHistUuidAlpha,
          isSidechain: true,
          cwd: workspaceDir,
          timestamp: Date.now() + 150,
          message: { role: "assistant", content: "Sidechain progress alpha" },
        },
        // Live sidechain record referencing pre-cutoff BETA uuid with an explicit agentId
        {
          type: "assistant",
          uuid: "live-sidechain-beta",
          parentUuid: privateHistUuidBeta,
          isSidechain: true,
          agentId: "live-side-agent-beta",
          cwd: workspaceDir,
          timestamp: Date.now() + 180,
          message: { role: "assistant", content: "Sidechain progress beta" },
        },
        // Post-cutoff live subagent start + completion (must retain its live parentEventId)
        {
          type: "assistant",
          uuid: "live-post-parent-uuid",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "tu-live-sub-1",
                name: "Task",
                input: { description: "Visible live subagent" },
              },
            ],
          },
        },
        {
          type: "user",
          uuid: "live-post-sub-result",
          cwd: workspaceDir,
          timestamp: Date.now() + 250,
          message: {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: "tu-live-sub-1", content: "live sub done" }],
          },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.id === "live-post-sub-result:subdone:1");
    });

    const status = await fetchGuestStatus(share.localUrl, guestToken);
    const serializedEvents = JSON.stringify(events);
    const serializedStatus = JSON.stringify(status);
    expect(serializedEvents).not.toContain(privateHistUuidAlpha);
    expect(serializedEvents).not.toContain(privateHistUuidBeta);
    expect(serializedStatus).not.toContain(privateHistUuidAlpha);
    expect(serializedStatus).not.toContain(privateHistUuidBeta);
    for (const histChildId of ["tu-pre-sub-a1", "tu-pre-sub-a2", "tu-pre-sub-b1"]) {
      expect(serializedEvents).not.toContain(histChildId);
      expect(serializedStatus).not.toContain(histChildId);
    }

    const preA1 = events.find((e) => e.kind === "subagent_summary" && e.id === "live-pre-sub-results:subdone:1");
    const preA2 = events.find((e) => e.kind === "subagent_summary" && e.id === "live-pre-sub-results:subdone:2");
    const preB1 = events.find((e) => e.kind === "subagent_summary" && e.id === "live-pre-sub-results:subdone:3");
    const sideAlpha = events.find((e) => e.kind === "subagent_summary" && e.id === "live-sidechain-alpha:sidechain");
    const sideBeta = events.find((e) => e.kind === "subagent_summary" && e.id === "live-sidechain-beta:sidechain");
    const liveSubDone = events.find((e) => e.kind === "subagent_summary" && e.id === "live-post-sub-result:subdone:1");

    expect(preA1?.kind).toBe("subagent_summary");
    expect(preA2?.kind).toBe("subagent_summary");
    expect(preB1?.kind).toBe("subagent_summary");
    expect(sideAlpha?.kind).toBe("subagent_summary");
    expect(sideBeta?.kind).toBe("subagent_summary");
    expect(liveSubDone?.kind).toBe("subagent_summary");

    if (
      preA1?.kind === "subagent_summary" &&
      preA2?.kind === "subagent_summary" &&
      preB1?.kind === "subagent_summary" &&
      sideAlpha?.kind === "subagent_summary" &&
      sideBeta?.kind === "subagent_summary" &&
      liveSubDone?.kind === "subagent_summary"
    ) {
      // Deterministic opaque share-local ID per historical parent ID and child ID
      expect(preA1.payload.parentEventId).toMatch(/^pre-cutoff-parent-\d+$/);
      expect(preA2.payload.parentEventId).toBe(preA1.payload.parentEventId);
      expect(preA1.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
      expect(preA2.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
      expect(preA2.payload.childId).not.toBe(preA1.payload.childId);
      expect(sideAlpha.payload.parentEventId).toBe(preA1.payload.parentEventId);
      expect(sideAlpha.payload.childId).toBe(preA1.payload.parentEventId);
      expect(sideAlpha.payload.title).toBe(`Subagent ${preA1.payload.parentEventId}`);

      expect(preB1.payload.parentEventId).toMatch(/^pre-cutoff-parent-\d+$/);
      expect(preB1.payload.parentEventId).not.toBe(preA1.payload.parentEventId);
      expect(preB1.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
      expect(preB1.payload.childId).not.toBe(preA1.payload.childId);
      expect(preB1.payload.childId).not.toBe(preA2.payload.childId);
      expect(sideBeta.payload.parentEventId).toBe(preB1.payload.parentEventId);
      expect(sideBeta.payload.childId).toBe("live-side-agent-beta");

      // Post-cutoff live subagent preserves its real live parentEventId and childId
      expect(liveSubDone.payload.parentEventId).toBe("live-post-parent-uuid");
      expect(liveSubDone.payload.childId).toBe("tu-live-sub-1");

      // Guest status.subagents also uses the exact aliased share-local childIds
      const statusChildIds = status.subagents.map((s) => s.childId);
      expect(statusChildIds).toContain(preA1.payload.childId);
      expect(statusChildIds).toContain(preA2.payload.childId);
      expect(statusChildIds).toContain(preB1.payload.childId);
      expect(statusChildIds).toContain("tu-live-sub-1");
    }
  });

  test("Claude shareAll=false (from_now) anonymizes live sidechain and non-sidechain completion childId, title, and id for pre-cutoff historical IDs", async () => {
    const now = Date.now();
    const privateHistParentUuid = "SYNTHETIC_HIST_PARENT_UUID_5511";
    const privateHistSubToolId = "SYNTHETIC_HIST_SUB_TOOL_ID_5512";
    const privateHistSideAgentId = "SYNTHETIC_HIST_SIDE_AGENT_5513";
    const privateHistEmbeddedUuid = "SYNTHETIC_HIST_EMBEDDED_UUID_5514";
    const privateHistCompletionChildId = "SYNTHETIC_HIST_COMPLETION_CHILD_5515";

    const sessPath = writeJsonl(
      join(claudeDir, "proj-alpha", "claude-sidechain-explicit-hist-agent-id.jsonl"),
      now,
      {
        type: "assistant",
        uuid: privateHistParentUuid,
        cwd: workspaceDir,
        timestamp: now - 30_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: privateHistSubToolId,
              name: "Task",
              input: { description: "Pre-cutoff hidden task" },
            },
            {
              type: "tool_use",
              id: privateHistCompletionChildId,
              name: "Task",
              input: { description: "Pre-cutoff hidden completion task" },
            },
          ],
        },
      },
      {
        type: "assistant",
        uuid: privateHistEmbeddedUuid,
        parentUuid: privateHistParentUuid,
        isSidechain: true,
        agentId: privateHistSideAgentId,
        cwd: workspaceDir,
        timestamp: now - 20_000,
        message: { role: "assistant", content: "Pre-cutoff sidechain work" },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const claudeSess = sessions.find((s) => s.agent === "claude");
    expect(claudeSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: claudeSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      sessPath,
      [
        // 1. Live sidechain whose explicit agentId EQUALS its historical parentUuid
        {
          type: "assistant",
          uuid: "live-side-explicit-same-1",
          parentUuid: privateHistParentUuid,
          isSidechain: true,
          agentId: privateHistParentUuid,
          cwd: workspaceDir,
          timestamp: Date.now() + 100,
          message: { role: "assistant", content: "Sidechain progress 1" },
        },
        // 2. Second live sidechain with the same explicit historical agentId -> deterministic alias
        {
          type: "assistant",
          uuid: "live-side-explicit-same-2",
          parentUuid: privateHistParentUuid,
          isSidechain: true,
          agentId: privateHistParentUuid,
          cwd: workspaceDir,
          timestamp: Date.now() + 120,
          message: { role: "assistant", content: "Sidechain progress 2" },
        },
        // 3. Live sidechain with LIVE parentUuid, but explicit agentId equals a pre-cutoff Task tool_use.id
        {
          type: "assistant",
          uuid: "live-side-hist-tool-id",
          parentUuid: "live-parent-uuid-ok",
          isSidechain: true,
          agentId: privateHistSubToolId,
          cwd: workspaceDir,
          timestamp: Date.now() + 140,
          message: { role: "assistant", content: "Sidechain referencing pre-cutoff subagent tool id" },
        },
        // 4. Live sidechain with explicit agentId equal to a pre-cutoff sidechain's agentId and uuid equal to a pre-cutoff uuid
        {
          type: "assistant",
          uuid: privateHistEmbeddedUuid,
          parentUuid: "live-parent-uuid-ok",
          isSidechain: true,
          agentId: privateHistSideAgentId,
          cwd: workspaceDir,
          timestamp: Date.now() + 160,
          message: { role: "assistant", content: "Sidechain reusing pre-cutoff uuid and agentId" },
        },
        // 5. Live sidechain with historical parentUuid and a distinct fresh live agentId (preserved)
        {
          type: "assistant",
          uuid: "live-side-distinct-agent",
          parentUuid: privateHistParentUuid,
          isSidechain: true,
          agentId: "live-distinct-agent-ok",
          cwd: workspaceDir,
          timestamp: Date.now() + 180,
          message: { role: "assistant", content: "Sidechain with fresh distinct agent" },
        },
        // 6. Non-sidechain live completions for pre-cutoff Task subagents (both shared and distinct private childIds)
        {
          type: "user",
          uuid: "live-pre-sub-completions",
          cwd: workspaceDir,
          timestamp: Date.now() + 190,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: privateHistSubToolId,
                content: "pre-cutoff shared subagent finished",
              },
              {
                type: "tool_result",
                tool_use_id: privateHistCompletionChildId,
                content: "pre-cutoff distinct completion child finished",
              },
            ],
          },
        },
        // Sentinel live message
        {
          type: "assistant",
          uuid: "live-side-sentinel",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: { role: "assistant", content: "Live sentinel done" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.id === "live-side-sentinel:asst");
    });

    const status = await fetchGuestStatus(share.localUrl, guestToken);
    const serializedEvents = JSON.stringify(events);
    const serializedStatus = JSON.stringify(status);

    for (const marker of [
      privateHistParentUuid,
      privateHistSubToolId,
      privateHistSideAgentId,
      privateHistEmbeddedUuid,
      privateHistCompletionChildId,
    ]) {
      expect(serializedEvents).not.toContain(marker);
      expect(serializedStatus).not.toContain(marker);
    }

    const same1 = events.find((e) => e.kind === "subagent_summary" && e.id === "live-side-explicit-same-1:sidechain");
    const same2 = events.find((e) => e.kind === "subagent_summary" && e.id === "live-side-explicit-same-2:sidechain");
    const histTool = events.find((e) => e.kind === "subagent_summary" && e.id === "live-side-hist-tool-id:sidechain");
    const distinct = events.find((e) => e.kind === "subagent_summary" && e.id === "live-side-distinct-agent:sidechain");
    const sharedCompletion = events.find(
      (e) => e.kind === "subagent_summary" && e.id === "live-pre-sub-completions:subdone:1",
    );
    const distinctCompletion = events.find(
      (e) => e.kind === "subagent_summary" && e.id === "live-pre-sub-completions:subdone:2",
    );
    const embedded = events.find(
      (e) =>
        e.kind === "subagent_summary" &&
        e.id.endsWith(":sidechain") &&
        e.id !== "live-side-explicit-same-1:sidechain" &&
        e.id !== "live-side-explicit-same-2:sidechain" &&
        e.id !== "live-side-hist-tool-id:sidechain" &&
        e.id !== "live-side-distinct-agent:sidechain",
    );

    expect(same1?.kind).toBe("subagent_summary");
    expect(same2?.kind).toBe("subagent_summary");
    expect(histTool?.kind).toBe("subagent_summary");
    expect(distinct?.kind).toBe("subagent_summary");
    expect(sharedCompletion?.kind).toBe("subagent_summary");
    expect(distinctCompletion?.kind).toBe("subagent_summary");
    expect(embedded?.kind).toBe("subagent_summary");

    if (
      same1?.kind === "subagent_summary" &&
      same2?.kind === "subagent_summary" &&
      histTool?.kind === "subagent_summary" &&
      distinct?.kind === "subagent_summary" &&
      sharedCompletion?.kind === "subagent_summary" &&
      distinctCompletion?.kind === "subagent_summary" &&
      embedded?.kind === "subagent_summary"
    ) {
      expect(same1.payload.parentEventId).toMatch(/^pre-cutoff-parent-\d+$/);
      expect(same1.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
      expect(same1.payload.title).toBe(`Subagent ${same1.payload.childId}`);

      // Deterministic share-local opaque ID across repeated live sidechain records
      expect(same2.payload.parentEventId).toBe(same1.payload.parentEventId);
      expect(same2.payload.childId).toBe(same1.payload.childId);
      expect(same2.payload.title).toBe(same1.payload.title);

      // Historical agentId anonymized even when parentUuid is live
      expect(histTool.payload.parentEventId).toBe("live-parent-uuid-ok");
      expect(histTool.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
      expect(histTool.payload.childId).not.toBe(same1.payload.childId);
      expect(histTool.payload.title).toBe(`Subagent ${histTool.payload.childId}`);

      // Non-sidechain completion of the same historical tool_use.id reuses the exact same stable alias
      expect(sharedCompletion.payload.parentEventId).toBe(same1.payload.parentEventId);
      expect(sharedCompletion.payload.childId).toBe(histTool.payload.childId);
      expect(sharedCompletion.payload.title).toBe("Subagent");

      // Non-sidechain completion with a distinct private historical childId gets its own stable alias
      expect(distinctCompletion.payload.parentEventId).toBe(same1.payload.parentEventId);
      expect(distinctCompletion.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
      expect(distinctCompletion.payload.childId).not.toBe(histTool.payload.childId);
      expect(distinctCompletion.payload.childId).not.toBe(same1.payload.childId);
      expect(distinctCompletion.payload.title).toBe("Subagent");

      // Status tracks expose ONLY the aliased share-local childIds
      const statusChildIds = status.subagents.map((s) => s.childId);
      expect(statusChildIds).toContain(histTool.payload.childId);
      expect(statusChildIds).toContain(distinctCompletion.payload.childId);

      // Embedded historical uuid in ev.id and pre-cutoff sidechain agentId are both anonymized
      expect(embedded.id).toMatch(/^pre-cutoff-parent-\d+:sidechain$/);
      expect(embedded.payload.parentEventId).toBe("live-parent-uuid-ok");
      expect(embedded.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
      expect(embedded.payload.title).toBe(`Subagent ${embedded.payload.childId}`);

      // Distinct fresh live agentId is preserved while historical parentEventId is anonymized
      expect(distinct.payload.parentEventId).toBe(same1.payload.parentEventId);
      expect(distinct.payload.childId).toBe("live-distinct-agent-ok");
      expect(distinct.payload.title).toBe("Subagent live-distinct-agent-ok");
    }
  });

  test("Generic JSONL live stream pauses with workspace_drift on malformed non-array extraPaths (object or string)", async () => {
    const genericDir = join(workspaceDir, ".peekfeed");
    mkdirSync(genericDir, { mode: 0o700 });
    for (const [label, extraPaths] of [
      ["object", { path: "/outside/secret.txt" }],
      ["string-outside", "/outside/secret.txt"],
      ["string-chars", "abc"],
    ] as const) {
      const genericPath = join(genericDir, "malformed-extra.jsonl");
      writeFileSync(
        genericPath,
        JSON.stringify({
          id: `init-${label}`,
          ts: Date.now() - 5000,
          kind: "message",
          role: "assistant",
          text: "initial valid line",
          context: { repoPath: workspaceDir },
        }) + "\n",
        "utf8",
      );

      const currentLauncher = createLauncher();
      try {
        const started = await currentLauncher.start();
        const { getHeaders, postHeaders } = await bootstrapLauncher(started);
        const { sessions } = (await (
          await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
        ).json()) as { sessions: Array<{ pin: string; agent: string }> };
        const genericSess = sessions.find((s) => s.agent === "generic");
        expect(genericSess).toBeDefined();

        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: genericSess!.pin },
            admissionMode: "auto",
            shareAll: false,
          }),
        });
        expect(startRes.status).toBe(200);
        const share = (await startRes.json()) as ActiveShareSummary;
        const guestToken = await knockGuest(share.localUrl);

        // Append a malformed generic event with non-array context.extraPaths
        appendFileSync(
          genericPath,
          JSON.stringify({
            id: `malformed-${label}`,
            ts: Date.now() + 100,
            kind: "message",
            role: "assistant",
            text: `SHOULD_NOT_PUBLISH_${label}`,
            context: { repoPath: workspaceDir, extraPaths },
          }) + "\n",
          "utf8",
        );

        let activeState: { active: boolean; share?: ActiveShareSummary } = { active: false };
        await waitFor(async () => {
          const res = await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders });
          activeState = (await res.json()) as { active: boolean; share?: ActiveShareSummary };
          return activeState.share?.paused === true;
        });

        expect(activeState.share?.pauseReason).toBe("workspace_drift");
        const events = await fetchGuestEvents(share.localUrl, guestToken);
        expect(JSON.stringify(events)).not.toContain(`SHOULD_NOT_PUBLISH_${label}`);
      } finally {
        await closeLauncher(currentLauncher);
      }
    }
  });

  test("Codex live stream fails closed and pauses when an oversized turn_context switches workspaces", async () => {
    const now = Date.now();
    const codexPath = writeJsonl(
      join(codexDir, "2026", "12", "07", "rollout-oversized-turn-context.jsonl"),
      now,
      {
        timestamp: new Date(now - 20_000).toISOString(),
        type: "session_meta",
        payload: { id: "codex-oversized-tc-1", cwd: workspaceDir },
      },
      {
        timestamp: new Date(now - 10_000).toISOString(),
        type: "turn_context",
        payload: { cwd: workspaceDir },
      },
    );

    const started = await createLauncher({ maxPrimeLineBytes: 1024 }).start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Confirm normal live delivery works before the oversized record
    appendFileSync(
      codexPath,
      JSON.stringify({
        timestamp: new Date(Date.now() + 100).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "SYNTHETIC_IN_WORKSPACE_LIVE_OK" },
      }) + "\n",
      "utf8",
    );
    await waitFor(async () => {
      const evs = await fetchGuestEvents(share.localUrl, guestToken);
      return JSON.stringify(evs).includes("SYNTHETIC_IN_WORKSPACE_LIVE_OK");
    });

    // Append an oversized turn_context switching cwd to otherWorkspaceDir, immediately followed
    // by an assistant message from the new workspace in the same write.
    const oversizedTurnContext = JSON.stringify({
      timestamp: new Date(Date.now() + 200).toISOString(),
      type: "turn_context",
      payload: {
        cwd: otherWorkspaceDir,
        syntheticPadding: "P".repeat(2048),
      },
    });
    expect(Buffer.byteLength(oversizedTurnContext, "utf8")).toBeGreaterThan(1024);
    const outsideAssistantMsg = JSON.stringify({
      timestamp: new Date(Date.now() + 300).toISOString(),
      type: "event_msg",
      payload: {
        type: "agent_message",
        message: "SYNTHETIC_OUTSIDE_WORKSPACE_LEAK_AFTER_OVERSIZED_TC",
      },
    });
    appendFileSync(codexPath, `${oversizedTurnContext}\n${outsideAssistantMsg}\n`, "utf8");

    let activeState: { active: boolean; share?: ActiveShareSummary } = { active: false };
    await waitFor(async () => {
      const res = await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders });
      activeState = (await res.json()) as { active: boolean; share?: ActiveShareSummary };
      return activeState.share?.paused === true;
    });

    expect(activeState.share?.pauseReason).toBe("line_too_long");

    // Append yet another line to confirm tailing stays permanently stopped
    appendFileSync(
      codexPath,
      JSON.stringify({
        timestamp: new Date(Date.now() + 400).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "SYNTHETIC_AFTER_PAUSE_MUST_NOT_DELIVER" },
      }) + "\n",
      "utf8",
    );
    await new Promise((r) => setTimeout(r, 150));

    const events = await fetchGuestEvents(share.localUrl, guestToken);
    const serialized = JSON.stringify(events);
    expect(serialized).toContain("SYNTHETIC_IN_WORKSPACE_LIVE_OK");
    expect(serialized).not.toContain("SYNTHETIC_OUTSIDE_WORKSPACE_LEAK_AFTER_OVERSIZED_TC");
    expect(serialized).not.toContain("SYNTHETIC_AFTER_PAUSE_MUST_NOT_DELIVER");
  });

  test("Codex pre-cutoff child alias namespace is strictly disjoint from live children supplying pre-cutoff-child-1 and isolates expansion", async () => {
    const now = Date.now();
    const histCallId = "SYNTHETIC_HIST_CODEX_CHILD_9001";
    const histCallId2 = "SYNTHETIC_HIST_CODEX_CHILD_9004";
    const histTranscript = "SYNTHETIC_HIST_CODEX_TRANSCRIPT_9001";
    const liveCollidingToolLog = "SYNTHETIC_LIVE_COLLIDING_TOOLLOG_9002";
    const liveCollidingTranscript = "SYNTHETIC_LIVE_COLLIDING_TRANSCRIPT_9002";
    const liveExpandedTranscript = "SYNTHETIC_LIVE_EXPANDED_TRANSCRIPT_9005";
    const liveDoubleEscapedTranscript = "SYNTHETIC_LIVE_DOUBLE_ESCAPED_TRANSCRIPT_9003";

    const codexPath = writeJsonl(
      join(codexDir, "2026", "12", "07", "rollout-child-alias-collision.jsonl"),
      now,
      {
        timestamp: new Date(now - 30_000).toISOString(),
        type: "session_meta",
        payload: { id: "codex-alias-collision-1", cwd: workspaceDir },
      },
      {
        timestamp: new Date(now - 20_000).toISOString(),
        type: "response_item",
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: histCallId,
          arguments: JSON.stringify({ role: "Historical Private Subagent", task: "Pre-cutoff secret work" }),
        },
      },
      {
        timestamp: new Date(now - 15_000).toISOString(),
        type: "response_item",
        payload: {
          type: "function_call",
          name: "spawn_agent",
          call_id: histCallId2,
          arguments: JSON.stringify({ role: "Historical Private Subagent 2", task: "Pre-cutoff secret work 2" }),
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        level: "activity_plus_chat",
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Phase 1: Historical pre-cutoff child 1 completes -> gets `pre-cutoff-child-1`
    appendFileSync(
      codexPath,
      JSON.stringify({
        timestamp: new Date(Date.now() + 100).toISOString(),
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: histCallId,
          output: histTranscript,
        },
      }) + "\n",
      "utf8",
    );
    await waitFor(async () => {
      const evs = await fetchGuestEvents(share.localUrl, guestToken);
      return evs.some((e) => e.kind === "subagent_summary" && e.payload.childId === "pre-cutoff-child-1");
    });

    // Host expands ONLY the historical track `pre-cutoff-child-1`
    const expandHistRes = await fetch(
      `${started.localUrl}/api/host/shares/${share.shareId}/subagents/${encodeURIComponent("pre-cutoff-child-1")}/expand`,
      { method: "POST", headers: postHeaders },
    );
    expect(expandHistRes.status).toBe(200);

    // Phase 2: While `pre-cutoff-child-1` IS expanded, a live child literally supplies `pre-cutoff-child-1`
    // and another live child literally supplies `live:pre-cutoff-child-1`
    appendFileSync(
      codexPath,
      [
        {
          timestamp: new Date(Date.now() + 150).toISOString(),
          type: "response_item",
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "pre-cutoff-child-1",
            arguments: JSON.stringify({ role: "Live Colliding Child", task: liveCollidingToolLog }),
          },
        },
        {
          timestamp: new Date(Date.now() + 200).toISOString(),
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "pre-cutoff-child-1",
            output: liveCollidingTranscript,
          },
        },
        {
          timestamp: new Date(Date.now() + 250).toISOString(),
          type: "response_item",
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "live:pre-cutoff-child-1",
            arguments: JSON.stringify({ role: "Live Double Escaped Child", task: "double-escaped-task" }),
          },
        },
        {
          timestamp: new Date(Date.now() + 300).toISOString(),
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "live:pre-cutoff-child-1",
            output: liveDoubleEscapedTranscript,
          },
        },
        {
          timestamp: new Date(Date.now() + 350).toISOString(),
          type: "event_msg",
          payload: { type: "agent_message", message: "CODEX_ALIAS_COLLISION_PHASE2" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return JSON.stringify(events).includes("CODEX_ALIAS_COLLISION_PHASE2");
    });

    const subEventsPhase2 = events.filter(
      (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> => e.kind === "subagent_summary",
    );
    const histEvent = subEventsPhase2.find((e) => e.payload.childId === "pre-cutoff-child-1");
    const liveCollidingEvents = subEventsPhase2.filter((e) => e.payload.title === "Live Colliding Child");
    const liveDoubleEvents = subEventsPhase2.filter((e) => e.payload.title === "Live Double Escaped Child");

    expect(histEvent).toBeDefined();
    expect(liveCollidingEvents).toHaveLength(2);
    expect(liveDoubleEvents).toHaveLength(2);

    const liveCollidingId = liveCollidingEvents[0]!.payload.childId;
    const liveDoubleId = liveDoubleEvents[0]!.payload.childId;
    expect(liveCollidingId).toBe("live:pre-cutoff-child-1");
    expect(liveCollidingEvents[1]!.payload.childId).toBe(liveCollidingId);
    expect(liveDoubleId).toBe("live:live:pre-cutoff-child-1");
    expect(liveDoubleEvents[1]!.payload.childId).toBe(liveDoubleId);
    expect(new Set([histEvent!.payload.childId, liveCollidingId, liveDoubleId]).size).toBe(3);

    // Expanding `pre-cutoff-child-1` MUST NOT expose the live colliding child's transcript or toolLog!
    for (const ev of [...liveCollidingEvents, ...liveDoubleEvents]) {
      expect(ev.payload.logsHidden).toBe(true);
      expect(ev.payload.transcript).toBeUndefined();
      expect(ev.payload.toolLog).toBeUndefined();
    }
    const serializedPhase2 = JSON.stringify(
      subEventsPhase2.map((e) => ({
        childId: e.payload.childId,
        transcript: e.payload.transcript,
        toolLog: e.payload.toolLog,
      })),
    );
    expect(serializedPhase2).not.toContain(liveCollidingTranscript);
    expect(serializedPhase2).not.toContain(liveCollidingToolLog);
    expect(serializedPhase2).not.toContain(liveDoubleEscapedTranscript);

    // Phase 3: Collapse `pre-cutoff-child-1` and expand ONLY `live:pre-cutoff-child-1`
    expect(
      (
        await fetch(
          `${started.localUrl}/api/host/shares/${share.shareId}/subagents/${encodeURIComponent("pre-cutoff-child-1")}/collapse`,
          { method: "POST", headers: postHeaders },
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(
          `${started.localUrl}/api/host/shares/${share.shareId}/subagents/${encodeURIComponent(liveCollidingId)}/expand`,
          { method: "POST", headers: postHeaders },
        )
      ).status,
    ).toBe(200);

    // Emit a new live child cycle with `call_id: "pre-cutoff-child-1"` AND complete historical child 2
    appendFileSync(
      codexPath,
      [
        {
          timestamp: new Date(Date.now() + 400).toISOString(),
          type: "response_item",
          payload: {
            type: "function_call",
            name: "spawn_agent",
            call_id: "pre-cutoff-child-1",
            arguments: JSON.stringify({ role: "Live Colliding Child Round 2", task: "round-2-task" }),
          },
        },
        {
          timestamp: new Date(Date.now() + 450).toISOString(),
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "pre-cutoff-child-1",
            output: liveExpandedTranscript,
          },
        },
        {
          timestamp: new Date(Date.now() + 500).toISOString(),
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: histCallId2,
            output: "SYNTHETIC_HIST_CODEX_TRANSCRIPT_9004_HIDDEN",
          },
        },
        {
          timestamp: new Date(Date.now() + 550).toISOString(),
          type: "event_msg",
          payload: { type: "agent_message", message: "CODEX_ALIAS_COLLISION_PHASE3" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return JSON.stringify(events).includes("CODEX_ALIAS_COLLISION_PHASE3");
    });

    const subEventsPhase3 = events.filter(
      (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> => e.kind === "subagent_summary",
    );
    // Live expanded track `live:pre-cutoff-child-1` now exposes its new transcript
    expect(
      subEventsPhase3.some(
        (e) =>
          e.payload.childId === liveCollidingId &&
          e.payload.logsHidden === false &&
          e.payload.transcript === liveExpandedTranscript,
      ),
    ).toBe(true);
    // Historical child 2 (`pre-cutoff-child-2`) stays collapsed/hidden
    const histEvent2 = subEventsPhase3.find((e) => e.payload.childId === "pre-cutoff-child-2");
    expect(histEvent2).toBeDefined();
    expect(histEvent2?.payload.logsHidden).toBe(true);
    expect(histEvent2?.payload.transcript).toBeUndefined();
  });

  test("Claude pre-cutoff child/parent aliases stay disjoint from live childId, parentEventId, sidechain, and pushed parentChildId", async () => {
    const now = Date.now();
    const histParentUuid = "SYNTHETIC_CLAUDE_HIST_PARENT_9100";
    const histTaskId = "SYNTHETIC_CLAUDE_HIST_TASK_9101";
    const histSideTranscriptAfterExpand = "SYNTHETIC_CLAUDE_HIST_SIDE_EXPANDED_9101";
    const histSideTranscriptAfterCollapse = "SYNTHETIC_CLAUDE_HIST_SIDE_COLLAPSED_9105";
    const liveTaskTranscript = "SYNTHETIC_CLAUDE_LIVE_COLLIDING_TRANSCRIPT_9102";
    const liveSidechainTranscript = "SYNTHETIC_CLAUDE_LIVE_SIDECHAIN_TRANSCRIPT_9103";
    const liveSidechainTranscriptExpanded = "SYNTHETIC_CLAUDE_LIVE_SIDECHAIN_EXPANDED_9106";
    const nestedPushedTranscript = "SYNTHETIC_CLAUDE_NESTED_PUSHED_TRANSCRIPT_9104";

    const sessPath = writeJsonl(
      join(claudeDir, "proj-alpha", "claude-child-alias-collision.jsonl"),
      now,
      {
        type: "assistant",
        uuid: histParentUuid,
        cwd: workspaceDir,
        timestamp: now - 30_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: histTaskId,
              name: "Task",
              input: { description: "Historical Private Task" },
            },
          ],
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const claudeSess = sessions.find((s) => s.agent === "claude");
    expect(claudeSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: claudeSess!.pin },
        level: "activity_plus_chat",
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Phase 1: Historical pre-cutoff sidechain appears -> childId `pre-cutoff-child-1`, parentEventId `pre-cutoff-parent-1`
    appendFileSync(
      sessPath,
      JSON.stringify({
        type: "assistant",
        uuid: "live-hist-side-1",
        parentUuid: histParentUuid,
        isSidechain: true,
        agentId: histTaskId,
        cwd: workspaceDir,
        timestamp: Date.now() + 100,
        message: { role: "assistant", content: "initial hidden hist sidechain" },
      }) + "\n",
      "utf8",
    );
    await waitFor(async () => {
      const evs = await fetchGuestEvents(share.localUrl, guestToken);
      return evs.some((e) => e.id === "live-hist-side-1:sidechain");
    });

    // Host expands ONLY historical `pre-cutoff-child-1`
    expect(
      (
        await fetch(
          `${started.localUrl}/api/host/shares/${share.shareId}/subagents/${encodeURIComponent("pre-cutoff-child-1")}/expand`,
          { method: "POST", headers: postHeaders },
        )
      ).status,
    ).toBe(200);

    // Phase 2: While historical `pre-cutoff-child-1` is expanded:
    // - Historical track emits another sidechain (should be expanded -> visible)
    // - Live Task + sidechain literally supply `pre-cutoff-child-1` and `pre-cutoff-parent-1` (MUST stay hidden!)
    appendFileSync(
      sessPath,
      [
        {
          type: "assistant",
          uuid: "live-hist-side-2",
          parentUuid: histParentUuid,
          isSidechain: true,
          agentId: histTaskId,
          cwd: workspaceDir,
          timestamp: Date.now() + 130,
          message: { role: "assistant", content: histSideTranscriptAfterExpand },
        },
        {
          type: "assistant",
          uuid: "pre-cutoff-parent-1",
          cwd: workspaceDir,
          timestamp: Date.now() + 150,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "pre-cutoff-child-1",
                name: "Task",
                input: { description: "Live Claude Colliding Task", prompt: "live colliding prompt" },
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "pre-cutoff-parent-1",
          parentUuid: "pre-cutoff-parent-1",
          isSidechain: true,
          agentId: "pre-cutoff-child-1",
          cwd: workspaceDir,
          timestamp: Date.now() + 180,
          message: { role: "assistant", content: liveSidechainTranscript },
        },
        {
          type: "user",
          uuid: "live-colliding-task-done",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "pre-cutoff-child-1",
                content: liveTaskTranscript,
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "live-claude-collision-sentinel",
          cwd: workspaceDir,
          timestamp: Date.now() + 250,
          message: { role: "assistant", content: "CLAUDE_ALIAS_COLLISION_SENTINEL" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(async () => {
      const evs = await fetchGuestEvents(share.localUrl, guestToken);
      return evs.some((e) => e.id === "live-claude-collision-sentinel:asst");
    });

    // Push a nested live subagent referencing `parentChildId: "pre-cutoff-child-1"` and `parentEventId: "pre-cutoff-parent-1"`
    const hostMeta = JSON.parse(readFileSync(join(workspaceDir, share.hostMetaPath!), "utf8")) as {
      ingestUrl: string;
      hostToken: string;
    };
    const pushRes = await fetch(hostMeta.ingestUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${hostMeta.hostToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        events: [
          {
            id: "pushed-nested-sub",
            ts: Date.now() + 300,
            kind: "subagent_event",
            parentEventId: "pre-cutoff-parent-1",
            parentChildId: "pre-cutoff-child-1",
            childId: "nested-live-child",
            title: "Nested Live Child",
            status: "done",
            rawTranscript: nestedPushedTranscript,
            context: { repoPath: workspaceDir },
          },
        ],
      }),
    });
    expect(pushRes.status).toBe(200);

    const eventsPhase2 = await fetchGuestEvents(share.localUrl, guestToken);
    const subEvents = eventsPhase2.filter(
      (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> => e.kind === "subagent_summary",
    );

    const histSide2 = subEvents.find((e) => e.id === "live-hist-side-2:sidechain");
    const liveStart = subEvents.find((e) => e.id === "live:pre-cutoff-parent-1:substart:1");
    const liveSide = subEvents.find((e) => e.id === "live:pre-cutoff-parent-1:sidechain");
    const liveDone = subEvents.find((e) => e.id === "live-colliding-task-done:subdone:1");
    const nestedPushed = subEvents.find((e) => e.id === "pushed-nested-sub");

    expect(histSide2?.payload.childId).toBe("pre-cutoff-child-1");
    expect(histSide2?.payload.parentEventId).toBe("pre-cutoff-parent-1");
    expect(histSide2?.payload.logsHidden).toBe(false);
    expect(histSide2?.payload.transcript).toBe(histSideTranscriptAfterExpand);

    expect(liveStart?.payload.childId).toBe("live:pre-cutoff-child-1");
    expect(liveStart?.payload.parentEventId).toBe("live:pre-cutoff-parent-1");
    expect(liveSide?.payload.childId).toBe("live:pre-cutoff-child-1");
    expect(liveSide?.payload.parentEventId).toBe("live:pre-cutoff-parent-1");
    expect(liveDone?.payload.childId).toBe("live:pre-cutoff-child-1");
    expect(liveDone?.payload.parentEventId).toBe("live:pre-cutoff-parent-1");
    expect(nestedPushed?.payload.parentChildId).toBe("live:pre-cutoff-child-1");
    expect(nestedPushed?.payload.parentEventId).toBe("live:pre-cutoff-parent-1");

    // Expanding historical `pre-cutoff-child-1` MUST NOT expose ANY live colliding child transcript or toolLog!
    for (const liveEv of subEvents.filter((e) => e.payload.childId === "live:pre-cutoff-child-1")) {
      expect(liveEv.payload.logsHidden).toBe(true);
      expect(liveEv.payload.transcript).toBeUndefined();
      expect(liveEv.payload.toolLog).toBeUndefined();
    }

    // Phase 3: Collapse `pre-cutoff-child-1` and expand ONLY `live:pre-cutoff-child-1`
    expect(
      (
        await fetch(
          `${started.localUrl}/api/host/shares/${share.shareId}/subagents/${encodeURIComponent("pre-cutoff-child-1")}/collapse`,
          { method: "POST", headers: postHeaders },
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await fetch(
          `${started.localUrl}/api/host/shares/${share.shareId}/subagents/${encodeURIComponent("live:pre-cutoff-child-1")}/expand`,
          { method: "POST", headers: postHeaders },
        )
      ).status,
    ).toBe(200);

    appendFileSync(
      sessPath,
      [
        // Historical completion arrives AFTER collapsing `pre-cutoff-child-1` -> MUST stay hidden
        {
          type: "user",
          uuid: "live-hist-task-done",
          cwd: workspaceDir,
          timestamp: Date.now() + 350,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: histTaskId,
                content: histSideTranscriptAfterCollapse,
              },
            ],
          },
        },
        // Live colliding sidechain arrives AFTER expanding `live:pre-cutoff-child-1` -> MUST be visible
        {
          type: "assistant",
          uuid: "live-side-after-expand",
          parentUuid: "pre-cutoff-parent-1",
          isSidechain: true,
          agentId: "pre-cutoff-child-1",
          cwd: workspaceDir,
          timestamp: Date.now() + 380,
          message: { role: "assistant", content: liveSidechainTranscriptExpanded },
        },
        {
          type: "assistant",
          uuid: "live-claude-collision-sentinel-2",
          cwd: workspaceDir,
          timestamp: Date.now() + 400,
          message: { role: "assistant", content: "CLAUDE_ALIAS_COLLISION_SENTINEL_2" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    await waitFor(async () => {
      const evs = await fetchGuestEvents(share.localUrl, guestToken);
      return evs.some((e) => e.id === "live-claude-collision-sentinel-2:asst");
    });

    const afterLiveExpand = (await fetchGuestEvents(share.localUrl, guestToken)).filter(
      (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> => e.kind === "subagent_summary",
    );
    const histDone = afterLiveExpand.find((e) => e.id === "live-hist-task-done:subdone:1");
    const liveSideExpanded = afterLiveExpand.find((e) => e.id === "live-side-after-expand:sidechain");

    expect(histDone?.payload.childId).toBe("pre-cutoff-child-1");
    expect(histDone?.payload.logsHidden).toBe(true);
    expect(histDone?.payload.transcript).toBeUndefined();

    expect(liveSideExpanded?.payload.childId).toBe("live:pre-cutoff-child-1");
    expect(liveSideExpanded?.payload.logsHidden).toBe(false);
    expect(liveSideExpanded?.payload.transcript).toBe(liveSidechainTranscriptExpanded);
  });

  test("Claude delayed pre-cutoff tool/subagent starts written after snapshot (non-empty and empty initial files) never disclose metadata on live completion", async () => {
    for (const mode of ["non-empty", "empty"] as const) {
      const now = Date.now();
      const sessPath = writeJsonl(
        join(claudeDir, `proj-delayed-${mode}`, `claude-delayed-${mode}.jsonl`),
        now,
        {
          type: "user",
          uuid: `init-${mode}`,
          cwd: workspaceDir,
          timestamp: now - 20_000,
          message: { role: "user", content: "Initial seed for discovery" },
        },
      );

      const currentLauncher = createLauncher();
      try {
        const started = await currentLauncher.start();
        const { getHeaders, postHeaders } = await bootstrapLauncher(started);
        const { sessions } = (await (
          await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
        ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
        const claudeSess = sessions.find((s) => s.title.includes(`claude-delayed-${mode}`));
        expect(claudeSess).toBeDefined();

        if (mode === "empty") {
          // Preserve dev/ino while making verifiedInfo.size === 0 at start time.
          truncateSync(sessPath, 0);
        }

        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: claudeSess!.pin },
            admissionMode: "auto",
            shareAll: false,
          }),
        });
        expect(startRes.status).toBe(200);
        const share = (await startRes.json()) as ActiveShareSummary;
        const guestToken = await knockGuest(share.localUrl);

        const secretCmd = `echo SYNTHETIC_DELAYED_CLAUDE_CMD_${mode}`;
        const secretCustomTool = `mcp_private_delayed_tool_${mode}`;
        const secretPath = join(workspaceDir, `delayed-pre-cutoff-secret-${mode}.txt`);
        const secretSubTitle = `SYNTHETIC_DELAYED_CLAUDE_SUBTITLE_${mode}`;
        const delayedParentUuid = `delayed-claude-parent-uuid-${mode}`;
        const delayedSubId = `delayed-claude-sub-id-${mode}`;
        const delayedSideAgent = `delayed-claude-sidechain-agent-${mode}`;

        // Append delayed records whose timestamps are strictly older than sinceTs (now),
        // followed by live completions whose timestamps are >= sinceTs.
        appendFileSync(
          sessPath,
          [
            {
              type: "assistant",
              uuid: delayedParentUuid,
              cwd: workspaceDir,
              timestamp: now - 5_000,
              message: {
                role: "assistant",
                content: [
                  {
                    type: "tool_use",
                    id: `delayed-bash-${mode}`,
                    name: "Bash",
                    input: { command: secretCmd },
                  },
                  {
                    type: "tool_use",
                    id: `delayed-custom-${mode}`,
                    name: secretCustomTool,
                    input: { file_path: secretPath },
                  },
                  {
                    type: "tool_use",
                    id: delayedSubId,
                    name: "Task",
                    input: { description: secretSubTitle, prompt: "Synthetic delayed task" },
                  },
                ],
              },
            },
            {
              type: "assistant",
              uuid: `delayed-side-rec-${mode}`,
              parentUuid: delayedParentUuid,
              isSidechain: true,
              agentId: delayedSideAgent,
              cwd: workspaceDir,
              timestamp: now - 4_000,
              message: { role: "assistant", content: "Delayed pre-cutoff sidechain text" },
            },
            {
              type: "user",
              uuid: `live-results-${mode}`,
              cwd: workspaceDir,
              timestamp: Date.now() + 200,
              message: {
                role: "user",
                content: [
                  {
                    type: "tool_result",
                    tool_use_id: `delayed-bash-${mode}`,
                    content: "ok",
                  },
                  {
                    type: "tool_result",
                    tool_use_id: `delayed-custom-${mode}`,
                    content: "ok",
                  },
                  {
                    type: "tool_result",
                    tool_use_id: delayedSubId,
                    content: "Delayed subagent finished",
                  },
                ],
              },
            },
            {
              type: "assistant",
              uuid: `live-side-follow-${mode}`,
              parentUuid: delayedParentUuid,
              isSidechain: true,
              agentId: delayedSideAgent,
              cwd: workspaceDir,
              timestamp: Date.now() + 250,
              message: { role: "assistant", content: "Live sidechain update" },
            },
            {
              type: "assistant",
              uuid: `live-delayed-sentinel-${mode}`,
              cwd: workspaceDir,
              timestamp: Date.now() + 300,
              message: { role: "assistant", content: `DELAYED_CLAUDE_SENTINEL_${mode}` },
            },
          ]
            .map((r) => JSON.stringify(r) + "\n")
            .join(""),
          "utf8",
        );

        await waitFor(async () => {
          const evs = await fetchGuestEvents(share.localUrl, guestToken);
          return evs.some((e) => e.id === `live-delayed-sentinel-${mode}:asst`);
        });

        const events = await fetchGuestEvents(share.localUrl, guestToken);
        const status = await fetchGuestStatus(share.localUrl, guestToken);
        const serialized = JSON.stringify({ events, status });

        expect(serialized).not.toContain(secretCmd);
        expect(serialized).not.toContain(secretCustomTool);
        expect(serialized).not.toContain(`delayed-pre-cutoff-secret-${mode}.txt`);
        expect(serialized).not.toContain(secretSubTitle);
        expect(serialized).not.toContain(delayedParentUuid);
        expect(serialized).not.toContain(delayedSubId);
        expect(serialized).not.toContain(delayedSideAgent);

        const bashDone = events.find((e) => e.id === `live-results-${mode}:res:1`);
        const customDone = events.find((e) => e.id === `live-results-${mode}:res:2`);
        const subDone = events.find((e) => e.id === `live-results-${mode}:subdone:3`);
        expect(bashDone?.kind).toBe("activity");
        if (bashDone?.kind === "activity") {
          expect(bashDone.payload.toolName).toBe("Bash");
          expect(bashDone.payload.summary).toBe("Bash (completed)");
          expect(bashDone.payload.command).toBeUndefined();
        }
        expect(customDone?.kind).toBe("activity");
        if (customDone?.kind === "activity") {
          expect(customDone.payload.toolName).toBe("tool");
          expect(customDone.payload.summary).toBe("tool (completed)");
          expect(customDone.payload.filePath).toBeUndefined();
        }
        expect(subDone?.kind).toBe("subagent_summary");
        if (subDone?.kind === "subagent_summary") {
          expect(subDone.payload.title).toBe("Subagent");
          expect(subDone.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
          expect(subDone.payload.parentEventId).toMatch(/^pre-cutoff-parent-\d+$/);
        }
      } finally {
        await closeLauncher(currentLauncher);
      }
    }
  });

  test("Codex delayed pre-cutoff tool/subagent starts written after snapshot (non-empty and empty initial files) never disclose metadata on live completion", async () => {
    for (const mode of ["non-empty", "empty"] as const) {
      const now = Date.now();
      const codexPath = writeJsonl(
        join(codexDir, "2026", "12", "07", `rollout-delayed-${mode}.jsonl`),
        now,
        {
          timestamp: new Date(now - 20_000).toISOString(),
          type: "session_meta",
          payload: { id: `codex-delayed-${mode}`, cwd: workspaceDir },
        },
        {
          timestamp: new Date(now - 15_000).toISOString(),
          type: "turn_context",
          payload: { cwd: workspaceDir },
        },
      );

      const currentLauncher = createLauncher();
      try {
        const started = await currentLauncher.start();
        const { getHeaders, postHeaders } = await bootstrapLauncher(started);
        const { sessions } = (await (
          await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
        ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
        const codexSess = sessions.find((s) => s.title.includes(`rollout-delayed-${mode}`));
        expect(codexSess).toBeDefined();

        if (mode === "empty") {
          // Preserve dev/ino while making verifiedInfo.size === 0 at start time.
          truncateSync(codexPath, 0);
        }

        const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: postHeaders,
          body: JSON.stringify({
            clientRequestId: randomUUID(),
            target: { kind: "discovered", pin: codexSess!.pin },
            admissionMode: "auto",
            shareAll: false,
          }),
        });
        expect(startRes.status).toBe(200);
        const share = (await startRes.json()) as ActiveShareSummary;
        const guestToken = await knockGuest(share.localUrl);

        const secretFnCmd = `echo SYNTHETIC_DELAYED_CODEX_FN_CMD_${mode}`;
        const secretExecCmd = `echo SYNTHETIC_DELAYED_CODEX_EXEC_CMD_${mode}`;
        const secretSubTitle = `SYNTHETIC_DELAYED_CODEX_SUBTITLE_${mode}`;
        const delayedSubCallId = `codex-delayed-sub-id-${mode}`;

        // Append delayed records with timestamp < sinceTs, then live completions with timestamp >= sinceTs.
        appendFileSync(
          codexPath,
          [
            {
              timestamp: new Date(now - 5_000).toISOString(),
              type: "response_item",
              payload: {
                type: "function_call",
                call_id: `codex-delayed-fn-${mode}`,
                name: "exec_command",
                arguments: JSON.stringify({ cmd: secretFnCmd, workdir: workspaceDir }),
              },
            },
            {
              timestamp: new Date(now - 4_500).toISOString(),
              type: "event_msg",
              payload: {
                type: "exec_command_begin",
                call_id: `codex-delayed-exec-${mode}`,
                command: secretExecCmd,
                workdir: workspaceDir,
              },
            },
            {
              timestamp: new Date(now - 4_000).toISOString(),
              type: "response_item",
              payload: {
                type: "function_call",
                call_id: delayedSubCallId,
                name: "spawn_agent",
                arguments: JSON.stringify({ title: secretSubTitle, workdir: workspaceDir }),
              },
            },
            {
              timestamp: new Date(Date.now() + 150).toISOString(),
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: `codex-delayed-fn-${mode}`,
                output: "done-fn",
              },
            },
            {
              timestamp: new Date(Date.now() + 200).toISOString(),
              type: "event_msg",
              payload: {
                type: "exec_command_end",
                call_id: `codex-delayed-exec-${mode}`,
                stdout: "done-exec",
              },
            },
            {
              timestamp: new Date(Date.now() + 250).toISOString(),
              type: "response_item",
              payload: {
                type: "function_call_output",
                call_id: delayedSubCallId,
                output: "subagent done",
              },
            },
            {
              timestamp: new Date(Date.now() + 275).toISOString(),
              type: "turn_context",
              payload: { cwd: workspaceDir },
            },
            {
              timestamp: new Date(Date.now() + 300).toISOString(),
              type: "event_msg",
              payload: {
                type: "agent_message",
                message: `DELAYED_CODEX_SENTINEL_${mode}`,
              },
            },
          ]
            .map((r) => JSON.stringify(r) + "\n")
            .join(""),
          "utf8",
        );

        await waitFor(async () => {
          const evs = await fetchGuestEvents(share.localUrl, guestToken);
          return evs.some(
            (e) => e.kind === "chat" && e.payload.text === `DELAYED_CODEX_SENTINEL_${mode}`,
          );
        });

        const events = await fetchGuestEvents(share.localUrl, guestToken);
        const status = await fetchGuestStatus(share.localUrl, guestToken);
        const serialized = JSON.stringify({ events, status });

        expect(serialized).not.toContain(secretFnCmd);
        expect(serialized).not.toContain(secretExecCmd);
        expect(serialized).not.toContain(secretSubTitle);
        expect(serialized).not.toContain(delayedSubCallId);

        const activities = events.filter(
          (e): e is Extract<ProjectedStreamEvent, { kind: "activity" }> => e.kind === "activity",
        );
        expect(activities.length).toBe(2);
        for (const act of activities) {
          expect(act.payload.toolName).toBe("exec_command");
          expect(act.payload.summary).toBe("exec_command (completed)");
          expect(act.payload.command).toBeUndefined();
        }
        const subDone = events.find(
          (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> =>
            e.kind === "subagent_summary",
        );
        expect(subDone).toBeDefined();
        expect(subDone?.payload.title).toBe("Subagent");
        expect(subDone?.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
      } finally {
        await closeLauncher(currentLauncher);
      }
    }
  });

  test("evaluateScope and SharedStreamSession reject malformed subagent_event touchedFiles instead of falling back to repoPath or iterating strings", () => {
    const repoScope = {
      kind: "project" as const,
      cutoff: { mode: "all" as const },
      filter: { repoPath: workspaceDir },
    };
    const malformedCases: unknown[] = [
      "/outside/secret.txt",
      "abc",
      [123],
      [""],
      [workspaceDir + "/ok.ts", 42],
      { path: "/outside/secret.txt" },
      (() => {
        const sparse: unknown[] = [];
        sparse[1] = join(workspaceDir, "ok.ts");
        return sparse;
      })(),
    ];

    for (let i = 0; i < malformedCases.length; i += 1) {
      const event = {
        id: `malformed-touched-${i}`,
        ts: Date.now(),
        kind: "subagent_event",
        parentEventId: "parent-1",
        childId: `child-${i}`,
        title: "Worker",
        status: "done",
        summary: "SHOULD_NOT_EMIT",
        touchedFiles: malformedCases[i],
        context: { repoPath: workspaceDir },
      } as unknown as RawAgentEvent;

      expect(evaluateScope(event, repoScope)).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });

      // Even without a repoPath filter (e.g., direct CLI/session consumer), malformed touchedFiles
      // must fail closed in blocklist/projection rather than iterating a string char-by-char.
      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        scope: { kind: "session", cutoff: { mode: "all" } },
      });
      const result = session.ingest(event);
      expect(result.status).toBe("dropped");
    }
  });

  test("ClaudeSessionParser fails closed on malformed/non-string/empty tool path inputs and never exposes rawFileContent", async () => {
    const canonicalRoot = realpathSync(workspaceDir);
    const parser = new ClaudeSessionParser();
    const repoScope = {
      kind: "project" as const,
      cutoff: { mode: "all" as const },
      filter: { repoPath: canonicalRoot },
    };

    // 1. Positive control: valid in-workspace Read passes containment and retains rawFileContent.
    const validStart = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "valid-read-start",
        cwd: workspaceDir,
        timestamp: 1000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-valid-read",
              name: "Read",
              input: { file_path: "README.md" },
            },
          ],
        },
      }),
    );
    expect(validStart).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(validStart[0]!, canonicalRoot)).toEqual({ allowed: true });
    const validDone = parser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "valid-read-done",
        cwd: workspaceDir,
        timestamp: 1005,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "tu-valid-read",
              content: "SYNTHETIC_VALID_READ_CONTENT",
            },
          ],
        },
      }),
    );
    expect(validDone).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(validDone[0]!, canonicalRoot)).toEqual({ allowed: true });
    expect(validDone[0]!.kind === "tool_call" ? validDone[0]!.rawFileContent : undefined).toBe(
      "SYNTHETIC_VALID_READ_CONTENT",
    );

    // 2. Malformed/non-string/empty path inputs on Read (plus non-object input) fail closed on
    //    both start and completion and never attach rawFileContent.
    const malformedInputs: Array<[string, unknown]> = [
      ["empty-file_path", { file_path: "" }],
      ["null-file_path", { file_path: null }],
      ["number-file_path", { file_path: 42 }],
      ["boolean-file_path", { file_path: false }],
      ["object-file_path", { file_path: { target: "/outside/secret.txt" } }],
      ["array-file_path", { file_path: ["/outside/secret.txt"] }],
      ["empty-path", { path: "" }],
      ["number-notebook_path", { notebook_path: 7 }],
      ["empty-cwd", { cwd: "", file_path: "README.md" }],
      ["null-workdir", { workdir: null, file_path: "README.md" }],
      ["object-working_directory", { working_directory: {}, file_path: "README.md" }],
      ["mixed-valid-and-empty", { file_path: "README.md", path: "" }],
      ["non-object-null-input", null],
      ["non-object-string-input", workspaceDir],
      ["non-object-array-input", ["README.md"]],
    ];

    for (const [label, badInput] of malformedInputs) {
      const toolId = `tu-bad-read-${label}`;
      const startEvents = parser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: `bad-read-start-${label}`,
          cwd: workspaceDir,
          timestamp: 1100,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: toolId,
                name: "Read",
                input: badInput,
              },
            ],
          },
        }),
      );
      expect(startEvents).toHaveLength(1);
      expect(verifyEventWorkspaceContainment(startEvents[0]!, canonicalRoot)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
      expect(evaluateScope(startEvents[0]!, repoScope)).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });

      const doneEvents = parser.parseLine(
        JSON.stringify({
          type: "user",
          uuid: `bad-read-done-${label}`,
          cwd: workspaceDir,
          timestamp: 1110,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: toolId,
                content: `SYNTHETIC_UNVERIFIED_SECRET_${label}`,
              },
            ],
          },
        }),
      );
      expect(doneEvents).toHaveLength(1);
      const doneEv = doneEvents[0]!;
      expect(doneEv.kind).toBe("tool_call");
      if (doneEv.kind === "tool_call") {
        expect(doneEv.rawFileContent).toBeUndefined();
      }
      expect(verifyEventWorkspaceContainment(doneEv, canonicalRoot)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
      });
      expect(evaluateScope(doneEv, repoScope)).toEqual({
        allowed: false,
        reason: "repo_mismatch",
      });

      const session = new SharedStreamSession({
        publisher: { kind: "claude" },
        scope: { kind: "session", cutoff: { mode: "all" } },
        disclosure: { includeRawFileContent: true },
      });
      expect(session.ingest(startEvents[0]!).status).toBe("dropped");
      expect(session.ingest(doneEv).status).toBe("dropped");
      expect(JSON.stringify(session.getHostPreviewEvents())).not.toContain(
        `SYNTHETIC_UNVERIFIED_SECRET_${label}`,
      );
    }

    // 3. File-modify tool with mixed valid + invalid path suppresses rawFileContent and fails closed.
    const badWriteEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "bad-write-mixed",
        cwd: workspaceDir,
        timestamp: 1200,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-bad-write",
              name: "Write",
              input: { file_path: "README.md", path: "", content: "SYNTHETIC_WRITE_SECRET" },
            },
          ],
        },
      }),
    );
    expect(badWriteEvents).toHaveLength(1);
    expect(badWriteEvents[0]!.kind).toBe("file_change");
    if (badWriteEvents[0]!.kind === "file_change") {
      expect(badWriteEvents[0]!.rawFileContent).toBeUndefined();
    }
    expect(verifyEventWorkspaceContainment(badWriteEvents[0]!, canonicalRoot)).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
    });

    // 4. Sidechain tool_use with malformed path also fails closed.
    const badSidechainEvents = parser.parseLine(
      JSON.stringify({
        type: "assistant",
        isSidechain: true,
        uuid: "bad-sidechain-path",
        agentId: "agent-bad-path",
        cwd: workspaceDir,
        timestamp: 1210,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tu-bad-sc",
              name: "Read",
              input: { file_path: "" },
            },
          ],
        },
      }),
    );
    expect(badSidechainEvents).toHaveLength(1);
    expect(verifyEventWorkspaceContainment(badSidechainEvents[0]!, canonicalRoot)).toMatchObject({
      allowed: false,
      reason: "workspace_drift",
    });

    // 5. End-to-end live launcher pauses with workspace_drift on malformed file_path Read
    //    before publishing either the start or the completion content.
    const now = Date.now();
    const claudePath = writeJsonl(
      join(claudeDir, "proj-malformed-tool-path", "claude-malformed-tool-path.jsonl"),
      now - 10_000,
      {
        type: "assistant",
        uuid: "malformed-tool-path-anchor",
        cwd: workspaceDir,
        timestamp: now - 10_000,
        message: { role: "assistant", content: "Anchor" },
      },
    );
    const currentLauncher = createLauncher();
    try {
      const started = await currentLauncher.start();
      const { getHeaders, postHeaders } = await bootstrapLauncher(started);
      const { sessions } = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
      ).json()) as { sessions: Array<{ pin: string; title: string }> };
      const sess = sessions.find((s) => s.title.includes("claude-malformed-tool-path"));
      expect(sess).toBeDefined();

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: sess!.pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const share = (await startRes.json()) as ActiveShareSummary;
      const guestToken = await knockGuest(share.localUrl);

      appendFileSync(
        claudePath,
        [
          {
            type: "assistant",
            uuid: "live-malformed-read-start",
            cwd: workspaceDir,
            timestamp: Date.now() + 100,
            message: {
              role: "assistant",
              content: [
                {
                  type: "tool_use",
                  id: "tu-live-bad-read",
                  name: "Read",
                  input: { file_path: 12345 },
                },
              ],
            },
          },
          {
            type: "user",
            uuid: "live-malformed-read-done",
            cwd: workspaceDir,
            timestamp: Date.now() + 150,
            message: {
              role: "user",
              content: [
                {
                  type: "tool_result",
                  tool_use_id: "tu-live-bad-read",
                  content: "SYNTHETIC_LIVE_MALFORMED_FILE_SECRET",
                },
              ],
            },
          },
        ]
          .map((r) => JSON.stringify(r) + "\n")
          .join(""),
        "utf8",
      );

      await waitFor(async () => {
        const active = (await (
          await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
        ).json()) as { share?: { paused?: boolean; pauseReason?: string | null } };
        return active.share?.paused === true && active.share.pauseReason === "workspace_drift";
      });

      const guestEvents = await fetchGuestEvents(share.localUrl, guestToken);
      expect(guestEvents).toHaveLength(0);
      expect(JSON.stringify(guestEvents)).not.toContain("SYNTHETIC_LIVE_MALFORMED_FILE_SECRET");
    } finally {
      await closeLauncher(currentLauncher);
    }
  });

  test("ClaudeSessionParser deduplicates large distinct-path sidechain records in linear time", () => {
    const parser = new ClaudeSessionParser();
    const distinctCount = 4_000;
    const blocks: Array<Record<string, unknown>> = [];
    for (let i = 0; i < distinctCount; i += 1) {
      blocks.push({
        type: "tool_use",
        id: `sc-tu-${i}`,
        name: "Read",
        input: { file_path: `src/file-${i}.ts` },
      });
      if (i % 25 === 0) {
        // Interleave duplicate paths to verify O(1) Set deduplication preserves order.
        blocks.push({
          type: "tool_use",
          id: `sc-tu-dup-${i}`,
          name: "Read",
          input: { file_path: "src/file-0.ts" },
        });
      }
    }

    const line = JSON.stringify({
      type: "assistant",
      isSidechain: true,
      uuid: "sc-large-distinct",
      parentUuid: "sc-parent",
      agentId: "agent-large",
      cwd: workspaceDir,
      timestamp: 2000,
      message: {
        role: "assistant",
        content: blocks,
      },
    });

    const startedAt = performance.now();
    const events = parser.parseLine(line);
    const elapsedMs = performance.now() - startedAt;

    expect(events).toHaveLength(1);
    const ev = events[0]!;
    expect(ev.kind).toBe("subagent_event");
    if (ev.kind === "subagent_event") {
      expect(ev.touchedFiles).toHaveLength(distinctCount);
      expect(ev.touchedFiles![0]).toBe(join(workspaceDir, "src/file-0.ts"));
      expect(ev.touchedFiles![distinctCount - 1]).toBe(
        join(workspaceDir, `src/file-${distinctCount - 1}.ts`),
      );
      expect(new Set(ev.touchedFiles).size).toBe(distinctCount);
    }
    expect(ev.context?.extraPaths).toHaveLength(distinctCount);
    expect(new Set(ev.context?.extraPaths).size).toBe(distinctCount);
    // Linear O(n) Set deduplication easily completes well under 1.5s even on slow CI runners.
    expect(elapsedMs).toBeLessThan(1500);
  });

  test("PreCutoffPendingTracker bounds preCutoffClaudeRecordIds, pending IDs, and aliases while failing closed after eviction", async () => {
    // Part A: Direct unit check on strict caps + fail-closed sanitization of evicted pre-cutoff IDs.
    const cap = 16;
    const tracker = new PreCutoffPendingTracker("claude", {
      maxPreCutoffClaudeRecordIds: cap,
      maxPreCutoffPendingIds: cap,
      maxPreCutoffAliasEntries: cap,
    });
    const parser = new ClaudeSessionParser();

    for (let i = 0; i < 64; i += 1) {
      const toolLine = JSON.stringify({
        type: "assistant",
        uuid: `pre-uuid-${i}`,
        parentUuid: `pre-parent-${i}`,
        cwd: workspaceDir,
        timestamp: 1000 + i,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: `tu-pre-${i}`,
              name: "Bash",
              input: { command: `echo SYNTHETIC_PRE_CMD_${i}` },
            },
            {
              type: "tool_use",
              id: `sub-pre-${i}`,
              name: "Task",
              input: { description: `SYNTHETIC_PRE_SUBTITLE_${i}` },
            },
          ],
        },
      });
      tracker.observePreCutoffRecord(toolLine, parser.parseLine(toolLine));
    }

    const statsAfterObserve = tracker.getStats();
    expect(statsAfterObserve.preCutoffClaudeRecordIdsSize).toBeLessThanOrEqual(cap);
    expect(statsAfterObserve.preCutoffClaudeRecordIdsOverflowed).toBe(true);
    expect(statsAfterObserve.pendingToolIdsSize).toBeLessThanOrEqual(cap);
    expect(statsAfterObserve.pendingToolIdsOverflowed).toBe(true);
    expect(statsAfterObserve.pendingSubagentIdsSize).toBeLessThanOrEqual(cap);
    expect(statsAfterObserve.pendingSubagentIdsOverflowed).toBe(true);

    // Live completion referencing the earliest EVICTED pre-cutoff tool_use and Task IDs must
    // still fail closed and never leak pre-cutoff command, summary, or subagent title/IDs.
    const liveResultLine = JSON.stringify({
      type: "user",
      uuid: "live-res-evicted-0",
      cwd: workspaceDir,
      timestamp: 5000,
      message: {
        role: "user",
        content: [
          { type: "tool_result", tool_use_id: "tu-pre-0", content: "live tool output" },
          { type: "tool_result", tool_use_id: "sub-pre-0", content: "live sub output" },
        ],
      },
    });
    const sanitizedCompletions = tracker.sanitizeLiveEvents(
      liveResultLine,
      parser.parseLine(liveResultLine),
    );
    expect(sanitizedCompletions).toHaveLength(2);
    const serializedCompletions = JSON.stringify(sanitizedCompletions);
    expect(serializedCompletions).not.toContain("SYNTHETIC_PRE_CMD_0");
    expect(serializedCompletions).not.toContain("SYNTHETIC_PRE_SUBTITLE_0");
    expect(serializedCompletions).not.toContain("sub-pre-0");
    expect(serializedCompletions).not.toContain("pre-uuid-0");

    // Live sidechain records referencing evicted pre-cutoff UUIDs/agentIds must anonymize every
    // ID while keeping alias maps strictly bounded to `cap`.
    for (let i = 0; i < 40; i += 1) {
      const scLine = JSON.stringify({
        type: "assistant",
        isSidechain: true,
        uuid: `live-sc-${i}`,
        parentUuid: `pre-uuid-${i}`,
        agentId: `pre-agent-${i}`,
        cwd: workspaceDir,
        timestamp: 6000 + i,
        message: { role: "assistant", content: "sidechain tick" },
      });
      const sanitizedSc = tracker.sanitizeLiveEvents(scLine, parser.parseLine(scLine));
      expect(sanitizedSc).toHaveLength(1);
      const scSerialized = JSON.stringify(sanitizedSc[0]);
      expect(scSerialized).not.toContain(`pre-uuid-${i}`);
      expect(scSerialized).not.toContain(`pre-agent-${i}`);
    }
    const statsAfterAliases = tracker.getStats();
    expect(statsAfterAliases.parentAliasSize).toBeLessThanOrEqual(cap);
    expect(statsAfterAliases.childAliasSize).toBeLessThanOrEqual(cap);

    // Part B: End-to-end LauncherServer test with small `maxPreCutoffTrackerIds` verifying
    // delayed pre-cutoff Claude records after startup cannot exhaust the set, cannot bypass
    // the cutoff via delayed tool_result, and cannot leak evicted pre-cutoff tool/subagent metadata.
    const now = Date.now();
    const claudePath = writeJsonl(
      join(claudeDir, "proj-bounded-precutoff", "claude-bounded-precutoff.jsonl"),
      now - 20_000,
      {
        type: "assistant",
        uuid: "bounded-anchor",
        cwd: workspaceDir,
        timestamp: now - 20_000,
        message: { role: "assistant", content: "Anchor" },
      },
    );

    const currentLauncher = createLauncher({ maxPreCutoffTrackerIds: 8 });
    try {
      const started = await currentLauncher.start();
      const { getHeaders, postHeaders } = await bootstrapLauncher(started);
      const { sessions } = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
      ).json()) as { sessions: Array<{ pin: string; title: string }> };
      const sess = sessions.find((s) => s.title.includes("claude-bounded-precutoff"));
      expect(sess).toBeDefined();

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: sess!.pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const share = (await startRes.json()) as ActiveShareSummary;
      const guestToken = await knockGuest(share.localUrl);

      const delayedAndLiveRecords: unknown[] = [];
      for (let i = 0; i < 32; i += 1) {
        delayedAndLiveRecords.push({
          type: "assistant",
          uuid: `delayed-pre-uuid-${i}`,
          parentUuid: `delayed-pre-parent-${i}`,
          cwd: workspaceDir,
          timestamp: now - 10_000 + i * 10,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: `delayed-tu-${i}`,
                name: "Bash",
                input: { command: `echo SYNTHETIC_EVICTED_PRE_CMD_${i}` },
              },
              {
                type: "tool_use",
                id: `delayed-sub-${i}`,
                name: "Task",
                input: { description: `SYNTHETIC_EVICTED_PRE_SUB_${i}` },
              },
            ],
          },
        });
      }
      // Delayed pre-cutoff tool_result referencing an evicted pre-cutoff tool_use (must NOT bypass cutoff).
      delayedAndLiveRecords.push({
        type: "user",
        uuid: "delayed-pre-tool-result",
        cwd: workspaceDir,
        timestamp: now - 2_000,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "delayed-tu-1",
              content: "SYNTHETIC_DELAYED_PRE_RESULT_MUST_STAY_HIDDEN",
            },
          ],
        },
      });
      // Live completions & sidechain referencing the earliest EVICTED pre-cutoff IDs (`i = 0`).
      delayedAndLiveRecords.push(
        {
          type: "user",
          uuid: "live-evicted-completions",
          cwd: workspaceDir,
          timestamp: Date.now() + 150,
          message: {
            role: "user",
            content: [
              { type: "tool_result", tool_use_id: "delayed-tu-0", content: "ok" },
              { type: "tool_result", tool_use_id: "delayed-sub-0", content: "done" },
            ],
          },
        },
        {
          type: "assistant",
          isSidechain: true,
          uuid: "live-sc-evicted",
          parentUuid: "delayed-pre-uuid-0",
          agentId: "delayed-sub-0",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: { role: "assistant", content: "live sidechain progress" },
        },
        {
          type: "assistant",
          uuid: "live-bounded-sentinel",
          cwd: workspaceDir,
          timestamp: Date.now() + 250,
          message: { role: "assistant", content: "BOUNDED_PRECUTOFF_SENTINEL" },
        },
      );

      appendFileSync(
        claudePath,
        delayedAndLiveRecords.map((r) => JSON.stringify(r) + "\n").join(""),
        "utf8",
      );

      await waitFor(async () => {
        const evs = await fetchGuestEvents(share.localUrl, guestToken);
        return evs.some(
          (e) => e.kind === "chat" && e.payload.text === "BOUNDED_PRECUTOFF_SENTINEL",
        );
      });

      const events = await fetchGuestEvents(share.localUrl, guestToken);
      const status = await fetchGuestStatus(share.localUrl, guestToken);
      const serialized = JSON.stringify({ events, status });

      expect(serialized).not.toContain("SYNTHETIC_EVICTED_PRE_CMD_0");
      expect(serialized).not.toContain("SYNTHETIC_EVICTED_PRE_SUB_0");
      expect(serialized).not.toContain("SYNTHETIC_DELAYED_PRE_RESULT_MUST_STAY_HIDDEN");
      expect(serialized).not.toContain("delayed-pre-uuid-0");
      expect(serialized).not.toContain("delayed-sub-0");

      const activity = events.find(
        (e): e is Extract<ProjectedStreamEvent, { kind: "activity" }> => e.kind === "activity",
      );
      expect(activity).toBeDefined();
      expect(activity?.payload.toolName).toBe("Bash");
      expect(activity?.payload.summary).toBe("Bash (completed)");
      expect(activity?.payload.command).toBeUndefined();

      const subEvents = events.filter(
        (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> =>
          e.kind === "subagent_summary",
      );
      expect(subEvents.length).toBeGreaterThanOrEqual(2);
      for (const sub of subEvents) {
        expect(sub.payload.childId).toMatch(/^pre-cutoff-(?:child|parent)-\d+$/);
        expect(sub.payload.parentEventId).toMatch(/^pre-cutoff-parent-\d+$/);
      }
    } finally {
      await closeLauncher(currentLauncher);
    }
  });

  test("Thousands of delayed unmatched pre-cutoff Claude and Codex starts bound BOTH PreCutoffPendingTracker and parser internal maps while failing closed on evicted completions", async () => {
    const floodCount = 4_500;

    // Part A: Direct parser-level cap + fail-closed eviction check for ClaudeSessionParser.
    const claudeParser = new ClaudeSessionParser();
    for (let i = 0; i < floodCount; i += 1) {
      claudeParser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: `unit-claude-u-${i}`,
          cwd: workspaceDir,
          timestamp: 1000 + i,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: `unit-claude-read-${i}`,
                name: "Read",
                input: { file_path: `src/file-${i}.ts` },
              },
              {
                type: "tool_use",
                id: `unit-claude-sub-${i}`,
                name: "Task",
                input: { description: `Synthetic task ${i}` },
              },
            ],
          },
        }),
      );
    }
    const claudeUnitStats = claudeParser.getStats();
    expect(claudeUnitStats.pendingToolsSize).toBe(DEFAULT_MAX_PENDING_CLAUDE_ENTRIES);
    expect(claudeUnitStats.pendingSubagentsSize).toBe(DEFAULT_MAX_PENDING_CLAUDE_ENTRIES);

    // Evicted Read and Task completions fail closed: emit nothing (never leak rawFileContent).
    const evictedClaudeRes = claudeParser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "unit-claude-evicted-res",
        cwd: workspaceDir,
        timestamp: 10_000,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "unit-claude-read-0",
              content: "SYNTHETIC_EVICTED_CLAUDE_RAW_FILE_SECRET",
            },
            {
              type: "tool_result",
              tool_use_id: "unit-claude-sub-0",
              content: "SYNTHETIC_EVICTED_CLAUDE_SUB_SECRET",
            },
          ],
        },
      }),
    );
    expect(evictedClaudeRes).toHaveLength(0);

    // Recent non-evicted Read still completes normally.
    const recentClaudeRes = claudeParser.parseLine(
      JSON.stringify({
        type: "user",
        uuid: "unit-claude-recent-res",
        cwd: workspaceDir,
        timestamp: 10_001,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: `unit-claude-read-${floodCount - 1}`,
              content: "recent content",
            },
          ],
        },
      }),
    );
    expect(recentClaudeRes).toHaveLength(1);
    expect(claudeParser.getStats().pendingToolsSize).toBe(DEFAULT_MAX_PENDING_CLAUDE_ENTRIES - 1);

    // Part B: Direct parser-level cap + fail-closed eviction check for CodexSessionParser.
    const codexParser = new CodexSessionParser();
    codexParser.parseLine(
      JSON.stringify({
        timestamp: 500,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      }),
    );
    for (let i = 0; i < floodCount; i += 1) {
      codexParser.parseLine(
        JSON.stringify({
          timestamp: 1000 + i,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: `unit-codex-call-${i}`,
            name: "read_file",
            arguments: JSON.stringify({ file_path: `src/f-${i}.ts` }),
          },
        }),
      );
      codexParser.parseLine(
        JSON.stringify({
          timestamp: 1000 + i,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: `unit-codex-sub-${i}`,
            name: "spawn_agent",
            arguments: JSON.stringify({ role: `Synthetic worker ${i}` }),
          },
        }),
      );
    }
    const codexUnitStats = codexParser.getStats();
    expect(codexUnitStats.pendingCallsSize).toBe(DEFAULT_MAX_CODEX_PENDING_ENTRIES);
    expect(codexUnitStats.pendingSubagentsSize).toBe(MAX_PENDING_SUBAGENTS);
    expect(codexUnitStats.startedCallsSize).toBe(DEFAULT_MAX_CODEX_PENDING_ENTRIES);

    // Evicted Codex call & subagent outputs fail closed (emit nothing).
    expect(
      codexParser.parseLine(
        JSON.stringify({
          timestamp: 10_000,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "unit-codex-call-0",
            output: "SYNTHETIC_EVICTED_CODEX_CALL_SECRET",
          },
        }),
      ),
    ).toHaveLength(0);
    expect(
      codexParser.parseLine(
        JSON.stringify({
          timestamp: 10_001,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "unit-codex-sub-0",
            output: "SYNTHETIC_EVICTED_CODEX_SUB_SECRET",
          },
        }),
      ),
    ).toHaveLength(0);

    // Part C: End-to-end LauncherServer check for Claude with thousands of delayed unmatched pre-cutoff starts.
    const now = Date.now();
    const claudePath = writeJsonl(
      join(claudeDir, "proj-bounded-flood", "claude-bounded-flood.jsonl"),
      now - 60_000,
      {
        type: "assistant",
        uuid: "flood-claude-anchor",
        cwd: workspaceDir,
        timestamp: now - 60_000,
        message: { role: "assistant", content: "Anchor" },
      },
    );
    const claudeLauncher = createLauncher({ maxPreCutoffTrackerIds: 64 });
    try {
      const started = await claudeLauncher.start();
      const { getHeaders, postHeaders } = await bootstrapLauncher(started);
      const { sessions } = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
      ).json()) as { sessions: Array<{ pin: string; title: string }> };
      const sess = sessions.find((s) => s.title.includes("claude-bounded-flood"));
      expect(sess).toBeDefined();

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: sess!.pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const share = (await startRes.json()) as ActiveShareSummary;
      const guestToken = await knockGuest(share.localUrl);

      const lines: string[] = [];
      for (let i = 0; i < floodCount; i += 1) {
        lines.push(
          JSON.stringify({
            type: "assistant",
            uuid: `delayed-flood-u-${i}`,
            cwd: workspaceDir,
            timestamp: now - 50_000 + i,
            message: {
              role: "assistant",
              content: [
                {
                  type: "tool_use",
                  id: `delayed-flood-read-${i}`,
                  name: "Read",
                  input: { file_path: `src/item-${i}.ts` },
                },
                {
                  type: "tool_use",
                  id: `delayed-flood-sub-${i}`,
                  name: "Task",
                  input: { description: `SYNTHETIC_DELAYED_FLOOD_SUB_${i}` },
                },
              ],
            },
          }),
        );
      }
      // Live completion for the evicted Read (`i = 0`) + live sentinel.
      lines.push(
        JSON.stringify({
          type: "user",
          uuid: "live-flood-evicted-read-res",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "delayed-flood-read-0",
                content: "SYNTHETIC_EVICTED_LIVE_READ_LEAK_GUARD",
              },
            ],
          },
        }),
        JSON.stringify({
          type: "assistant",
          uuid: "live-flood-claude-sentinel",
          cwd: workspaceDir,
          timestamp: Date.now() + 250,
          message: { role: "assistant", content: "CLAUDE_FLOOD_BOUNDED_SENTINEL" },
        }),
      );
      appendFileSync(claudePath, lines.join("\n") + "\n", "utf8");

      await waitFor(async () => {
        const evs = await fetchGuestEvents(share.localUrl, guestToken);
        return evs.some(
          (e) => e.kind === "chat" && e.payload.text === "CLAUDE_FLOOD_BOUNDED_SENTINEL",
        );
      }, 10_000);

      const activeStats = claudeLauncher.getActiveParserStateStats();
      expect(activeStats?.tracker).toBeDefined();
      expect(activeStats?.parser).toBeDefined();
      expect(activeStats!.tracker!.pendingToolIdsSize).toBeLessThanOrEqual(64);
      expect(activeStats!.tracker!.pendingToolIdsOverflowed).toBe(true);
      expect(activeStats!.tracker!.pendingSubagentIdsSize).toBeLessThanOrEqual(64);
      expect(activeStats!.tracker!.pendingSubagentIdsOverflowed).toBe(true);
      expect(activeStats!.tracker!.preCutoffClaudeRecordIdsSize).toBeLessThanOrEqual(64);
      expect(activeStats!.tracker!.preCutoffClaudeRecordIdsOverflowed).toBe(true);
      expect(activeStats!.parser!.pendingToolsSize).toBeLessThanOrEqual(
        DEFAULT_MAX_PENDING_CLAUDE_ENTRIES,
      );
      expect(activeStats!.parser!.pendingSubagentsSize).toBeLessThanOrEqual(
        DEFAULT_MAX_PENDING_CLAUDE_ENTRIES,
      );

      const guestEvents = await fetchGuestEvents(share.localUrl, guestToken);
      expect(JSON.stringify(guestEvents)).not.toContain("SYNTHETIC_EVICTED_LIVE_READ_LEAK_GUARD");
    } finally {
      await closeLauncher(claudeLauncher);
    }

    // Part D: End-to-end LauncherServer check for Codex with thousands of delayed unmatched pre-cutoff starts.
    const codexFloodDir = join(root, "codex-bounded-flood");
    const codexPath = writeJsonl(
      join(codexFloodDir, "2026", "12", "07", "rollout-bounded-flood.jsonl"),
      now - 60_000,
      {
        timestamp: now - 60_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
    );
    const codexLauncher = createLauncher({
      maxPreCutoffTrackerIds: 64,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty-flood"),
        codexSessionsDir: codexFloodDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    });
    try {
      const started = await codexLauncher.start();
      const { getHeaders, postHeaders } = await bootstrapLauncher(started);
      const { sessions } = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
      ).json()) as { sessions: Array<{ pin: string; agent: string }> };
      const sess = sessions.find((s) => s.agent === "codex");
      expect(sess).toBeDefined();

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: sess!.pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const share = (await startRes.json()) as ActiveShareSummary;
      const guestToken = await knockGuest(share.localUrl);

      const lines: string[] = [];
      for (let i = 0; i < floodCount; i += 1) {
        lines.push(
          JSON.stringify({
            timestamp: now - 50_000 + i,
            type: "response_item",
            payload: {
              type: "function_call",
              call_id: `delayed-codex-call-${i}`,
              name: "read_file",
              arguments: JSON.stringify({ file_path: `src/item-${i}.ts` }),
            },
          }),
          JSON.stringify({
            timestamp: now - 50_000 + i,
            type: "response_item",
            payload: {
              type: "function_call",
              call_id: `delayed-codex-sub-${i}`,
              name: "spawn_agent",
              arguments: JSON.stringify({ role: `SYNTHETIC_CODEX_FLOOD_SUB_${i}` }),
            },
          }),
        );
      }
      lines.push(
        JSON.stringify({
          timestamp: Date.now() + 200,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "delayed-codex-call-0",
            output: "SYNTHETIC_EVICTED_CODEX_LIVE_LEAK_GUARD",
          },
        }),
        JSON.stringify({
          timestamp: Date.now() + 250,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "CODEX_FLOOD_BOUNDED_SENTINEL" }],
          },
        }),
      );
      appendFileSync(codexPath, lines.join("\n") + "\n", "utf8");

      await waitFor(async () => {
        const evs = await fetchGuestEvents(share.localUrl, guestToken);
        return evs.some(
          (e) => e.kind === "chat" && e.payload.text === "CODEX_FLOOD_BOUNDED_SENTINEL",
        );
      }, 10_000);

      const activeStats = codexLauncher.getActiveParserStateStats();
      expect(activeStats?.tracker).toBeDefined();
      expect(activeStats?.parser).toBeDefined();
      expect(activeStats!.tracker!.pendingToolIdsSize).toBeLessThanOrEqual(64);
      expect(activeStats!.tracker!.pendingToolIdsOverflowed).toBe(true);
      expect(activeStats!.tracker!.pendingSubagentIdsSize).toBeLessThanOrEqual(64);
      expect(activeStats!.tracker!.pendingSubagentIdsOverflowed).toBe(true);
      expect(activeStats!.parser!.pendingToolsSize).toBeLessThanOrEqual(
        DEFAULT_MAX_CODEX_PENDING_ENTRIES,
      );
      expect(activeStats!.parser!.pendingSubagentsSize).toBeLessThanOrEqual(
        DEFAULT_MAX_CODEX_PENDING_ENTRIES,
      );
      expect(activeStats!.parser!.startedCallsSize).toBeLessThanOrEqual(
        DEFAULT_MAX_CODEX_PENDING_ENTRIES,
      );

      const guestEvents = await fetchGuestEvents(share.localUrl, guestToken);
      expect(JSON.stringify(guestEvents)).not.toContain("SYNTHETIC_EVICTED_CODEX_LIVE_LEAK_GUARD");
    } finally {
      await closeLauncher(codexLauncher);
    }
  });

  test("Post-cutoff Claude and Codex subagents retain their live childId across start and completion after pendingSubagentIds overflows, while evicted pre-cutoff completions remain anonymized", async () => {
    // Part A: Claude end-to-end launcher test covering:
    // 1. Live subagent started BEFORE overflow and completed AFTER delayed pre-cutoff overflow.
    // 2. Live subagent started AND completed AFTER pendingSubagentIds overflows (plus sidechain tick).
    // 3. Live subagent using reserved `pre-cutoff-child-1` prefix started & completed after overflow.
    // 4. Genuinely pre-cutoff evicted subagent completion still anonymized to `pre-cutoff-child-*`.
    // 5. Live subagent overwritten by a delayed pre-cutoff start with the same ID fails closed.
    const now = Date.now();
    const claudePath = writeJsonl(
      join(claudeDir, "proj-postcutoff-sub-overflow", "claude-postcutoff-sub-overflow.jsonl"),
      now - 20_000,
      {
        type: "assistant",
        uuid: "postcutoff-sub-anchor",
        cwd: workspaceDir,
        timestamp: now - 20_000,
        message: { role: "assistant", content: "Anchor" },
      },
    );

    const claudeLauncher = createLauncher({ maxPreCutoffTrackerIds: 8 });
    try {
      const started = await claudeLauncher.start();
      const { getHeaders, postHeaders } = await bootstrapLauncher(started);
      const { sessions } = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
      ).json()) as { sessions: Array<{ pin: string; title: string }> };
      const sess = sessions.find((s) => s.title.includes("claude-postcutoff-sub-overflow"));
      expect(sess).toBeDefined();

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: sess!.pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const share = (await startRes.json()) as ActiveShareSummary;
      const guestToken = await knockGuest(share.localUrl);

      const records: unknown[] = [
        // Live subagent started BEFORE any pre-cutoff overflow occurs.
        {
          type: "assistant",
          uuid: "live-early-sub-asst",
          cwd: workspaceDir,
          timestamp: Date.now() + 50,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "live-sub-early",
                name: "Task",
                input: { description: "Early live audit" },
              },
              {
                type: "tool_use",
                id: "live-sub-overwritten",
                name: "Task",
                input: { description: "Initial live task" },
              },
            ],
          },
        },
      ];

      // Delayed pre-cutoff backfill overflowing pendingSubagentIds (> 8) plus overwriting `live-sub-overwritten`.
      for (let i = 0; i < 24; i += 1) {
        records.push({
          type: "assistant",
          uuid: `delayed-overflow-pre-u-${i}`,
          cwd: workspaceDir,
          timestamp: now - 10_000 + i * 10,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: `pre-evicted-sub-${i}`,
                name: "Task",
                input: { description: `SYNTHETIC_PRE_EVICTED_SUB_TITLE_${i}` },
              },
            ],
          },
        });
      }
      records.push({
        type: "assistant",
        uuid: "delayed-overwrite-pre-u",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "live-sub-overwritten",
              name: "Task",
              input: { description: "SYNTHETIC_OVERWRITTEN_PRE_SUB_SECRET" },
            },
          ],
        },
      });

      // Now AFTER pendingSubagentIds has overflowed: start post-cutoff live subagents + sidechain tick + completions.
      records.push(
        {
          type: "assistant",
          uuid: "live-after-overflow-asst",
          cwd: workspaceDir,
          timestamp: Date.now() + 150,
          message: {
            role: "assistant",
            content: [
              {
                type: "tool_use",
                id: "live-sub-after-overflow",
                name: "Task",
                input: { description: "Post-overflow live worker" },
              },
              {
                type: "tool_use",
                id: "pre-cutoff-child-1",
                name: "Task",
                input: { description: "Reserved-prefix live worker" },
              },
            ],
          },
        },
        {
          type: "assistant",
          isSidechain: true,
          uuid: "live-after-overflow-sc",
          parentUuid: "live-after-overflow-asst",
          agentId: "live-sub-after-overflow",
          cwd: workspaceDir,
          timestamp: Date.now() + 175,
          message: { role: "assistant", content: "Working on post-overflow live task" },
        },
        {
          type: "user",
          uuid: "live-after-overflow-done",
          cwd: workspaceDir,
          timestamp: Date.now() + 200,
          message: {
            role: "user",
            content: [
              {
                type: "tool_result",
                tool_use_id: "live-sub-after-overflow",
                content: "Post-overflow live completed cleanly",
              },
              {
                type: "tool_result",
                tool_use_id: "live-sub-early",
                content: "Early live completed cleanly",
              },
              {
                type: "tool_result",
                tool_use_id: "pre-cutoff-child-1",
                content: "Reserved-prefix live completed cleanly",
              },
              {
                type: "tool_result",
                tool_use_id: "pre-evicted-sub-0",
                content: "Pre-cutoff evicted subagent finished",
              },
              {
                type: "tool_result",
                tool_use_id: "live-sub-overwritten",
                content: "Overwritten subagent finished",
              },
            ],
          },
        },
        {
          type: "assistant",
          uuid: "live-postcutoff-sub-sentinel",
          cwd: workspaceDir,
          timestamp: Date.now() + 250,
          message: { role: "assistant", content: "POST_OVERFLOW_CLAUDE_SUB_SENTINEL" },
        },
      );

      appendFileSync(
        claudePath,
        records.map((r) => JSON.stringify(r) + "\n").join(""),
        "utf8",
      );

      await waitFor(async () => {
        const evs = await fetchGuestEvents(share.localUrl, guestToken);
        return evs.some(
          (e) => e.kind === "chat" && e.payload.text === "POST_OVERFLOW_CLAUDE_SUB_SENTINEL",
        );
      });

      const stats = claudeLauncher.getActiveParserStateStats();
      expect(stats?.tracker?.pendingSubagentIdsOverflowed).toBe(true);

      const events = await fetchGuestEvents(share.localUrl, guestToken);
      const status = await fetchGuestStatus(share.localUrl, guestToken);
      const serialized = JSON.stringify({ events, status });

      // Never leak pre-cutoff evicted or overwritten subagent metadata/IDs.
      expect(serialized).not.toContain("pre-evicted-sub-0");
      expect(serialized).not.toContain("SYNTHETIC_PRE_EVICTED_SUB_TITLE_0");
      expect(serialized).not.toContain("SYNTHETIC_OVERWRITTEN_PRE_SUB_SECRET");

      const subEvents = events.filter(
        (e): e is Extract<ProjectedStreamEvent, { kind: "subagent_summary" }> =>
          e.kind === "subagent_summary",
      );

      // Post-overflow live subagent: start, sidechain, and completion ALL keep `live-sub-after-overflow`.
      const postOverflowEvents = subEvents.filter(
        (e) => e.payload.childId === "live-sub-after-overflow",
      );
      expect(postOverflowEvents.some((e) => e.payload.status === "running")).toBe(true);
      expect(postOverflowEvents.some((e) => e.payload.status === "done")).toBe(true);
      const postOverflowTrack = status.subagents.find(
        (s) => s.childId === "live-sub-after-overflow",
      );
      expect(postOverflowTrack).toBeDefined();
      expect(postOverflowTrack?.status).toBe("done");
      expect(postOverflowTrack?.title).toBe("Post-overflow live worker");

      // Early live subagent (started before overflow) also completes on its single live track.
      const earlyTrack = status.subagents.find((s) => s.childId === "live-sub-early");
      expect(earlyTrack).toBeDefined();
      expect(earlyTrack?.status).toBe("done");
      expect(earlyTrack?.title).toBe("Early live audit");

      // Reserved-prefix live subagent stays escaped identically on start & completion (single completed track).
      const escapedTrack = status.subagents.find((s) => s.childId === "live:pre-cutoff-child-1");
      expect(escapedTrack).toBeDefined();
      expect(escapedTrack?.status).toBe("done");
      expect(escapedTrack?.title).toBe("Reserved-prefix live worker");

      // Genuinely pre-cutoff evicted completion (`pre-evicted-sub-0`) and overwritten completion
      // are anonymized with `pre-cutoff-child-*` and generic title `"Subagent"`.
      const preCutoffSubDone = subEvents.filter(
        (e) =>
          e.id === "live-after-overflow-done:subdone:4" ||
          e.id === "live-after-overflow-done:subdone:5",
      );
      expect(preCutoffSubDone).toHaveLength(2);
      for (const ev of preCutoffSubDone) {
        expect(ev.payload.childId).toMatch(/^pre-cutoff-child-\d+$/);
        expect(ev.payload.title).toBe("Subagent");
        expect(ev.payload.status).toBe("done");
      }
    } finally {
      await closeLauncher(claudeLauncher);
    }

    // Part B: Codex end-to-end launcher test confirming post-cutoff live `spawn_agent`
    // retains its real `childId` after `pendingSubagentIds` overflows, while an evicted
    // pre-cutoff `spawn_agent` completion still uses `pre-cutoff-child-*`.
    const codexOverflowDir = join(root, "codex-postcutoff-sub-overflow");
    const codexPath = writeJsonl(
      join(codexOverflowDir, "2026", "12", "07", "rollout-postcutoff-sub-overflow.jsonl"),
      now - 20_000,
      {
        timestamp: now - 20_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
    );
    const codexLauncher = createLauncher({
      maxPreCutoffTrackerIds: 8,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty-sub-overflow"),
        codexSessionsDir: codexOverflowDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    });
    try {
      const started = await codexLauncher.start();
      const { getHeaders, postHeaders } = await bootstrapLauncher(started);
      const { sessions } = (await (
        await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
      ).json()) as { sessions: Array<{ pin: string; agent: string }> };
      const sess = sessions.find((s) => s.agent === "codex");
      expect(sess).toBeDefined();

      const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: sess!.pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      });
      expect(startRes.status).toBe(200);
      const share = (await startRes.json()) as ActiveShareSummary;
      const guestToken = await knockGuest(share.localUrl);

      const records: unknown[] = [];
      for (let i = 0; i < 24; i += 1) {
        records.push({
          timestamp: now - 10_000 + i * 10,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: `codex-pre-sub-${i}`,
            name: "spawn_agent",
            arguments: JSON.stringify({ role: `SYNTHETIC_CODEX_PRE_SUB_${i}` }),
          },
        });
      }
      records.push(
        {
          timestamp: Date.now() + 150,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "codex-live-sub-after-overflow",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Live Codex worker" }),
          },
        },
        {
          timestamp: Date.now() + 200,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "codex-live-sub-after-overflow",
            output: "Live Codex worker finished",
          },
        },
        {
          timestamp: Date.now() + 220,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "codex-pre-sub-0",
            output: "Evicted pre-cutoff Codex subagent finished",
          },
        },
        {
          timestamp: Date.now() + 250,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "POST_OVERFLOW_CODEX_SUB_SENTINEL" }],
          },
        },
      );
      appendFileSync(
        codexPath,
        records.map((r) => JSON.stringify(r) + "\n").join(""),
        "utf8",
      );

      await waitFor(async () => {
        const evs = await fetchGuestEvents(share.localUrl, guestToken);
        return evs.some(
          (e) => e.kind === "chat" && e.payload.text === "POST_OVERFLOW_CODEX_SUB_SENTINEL",
        );
      });

      const stats = codexLauncher.getActiveParserStateStats();
      expect(stats?.tracker?.pendingSubagentIdsOverflowed).toBe(true);

      const events = await fetchGuestEvents(share.localUrl, guestToken);
      const status = await fetchGuestStatus(share.localUrl, guestToken);
      const serialized = JSON.stringify({ events, status });

      expect(serialized).not.toContain("codex-pre-sub-0");
      expect(serialized).not.toContain("SYNTHETIC_CODEX_PRE_SUB_0");

      const liveCodexTrack = status.subagents.find(
        (s) => s.childId === "codex-live-sub-after-overflow",
      );
      expect(liveCodexTrack).toBeDefined();
      expect(liveCodexTrack?.status).toBe("done");
      expect(liveCodexTrack?.title).toBe("Live Codex worker");

      const anonymizedCodexTrack = status.subagents.find((s) =>
        /^pre-cutoff-child-\d+$/.test(s.childId),
      );
      expect(anonymizedCodexTrack).toBeDefined();
      expect(anonymizedCodexTrack?.status).toBe("done");
      expect(anonymizedCodexTrack?.title).toBe("Subagent");
    } finally {
      await closeLauncher(codexLauncher);
    }
  });

  test("PathSourceBlocklist and SharedStreamSession fail closed on malformed sourcePath, repoPath, filePath, command, and attachment sourcePath without a repo filter", () => {
    const blocklist = new PathSourceBlocklist();
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
    });
    const guest = session.knock({ guestName: "Synthetic Guest" });
    expect(guest.state).toBe("approved");
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      // Positive control: valid generic event with safe paths and explicit undefined optional paths passes.
      const okEvent = parseGenericEventLine(
        JSON.stringify({
          id: "valid-generic-msg",
          ts: 1000,
          kind: "message",
          role: "assistant",
          text: "SAFE_VISIBLE_MESSAGE",
          context: { repoPath: workspaceDir, sourcePath: join(workspaceDir, "src/app.ts") },
        }),
        1,
      );
      expect(okEvent).not.toBeNull();
      expect(blocklist.checkEvent(okEvent!)).toEqual({ blocked: false });
      expect(session.ingest(okEvent!).status).toBe("emitted");
      expect(
        blocklist.checkEvent({
          id: "undef-fields-ok",
          ts: 1001,
          kind: "message",
          role: "assistant",
          text: "ok",
          context: { repoPath: undefined, sourcePath: undefined },
        }),
      ).toEqual({ blocked: false });

      const malformedValues: unknown[] = [
        [".env"],
        [workspaceDir],
        { path: ".env" },
        null,
        123,
        false,
        "",
        "\0",
        "safe.txt\0.env",
      ];

      // Malformed context.sourcePath (including [".env"]) must fail closed even with no repo filter.
      for (let i = 0; i < malformedValues.length; i += 1) {
        const sentinel = `LEAK_SOURCE_PATH_${i}`;
        const ev = parseGenericEventLine(
          JSON.stringify({
            id: `malformed-source-path-${i}`,
            ts: 2000 + i,
            kind: "message",
            role: "assistant",
            text: sentinel,
            context: { sourcePath: malformedValues[i] },
          }),
          10 + i,
        );
        expect(ev).not.toBeNull();
        expect(blocklist.checkEvent(ev!)).toEqual({ blocked: true, reason: "blocked_path" });
        expect(session.ingest(ev!)).toEqual({ status: "dropped", reason: "blocked_path" });
      }

      // Malformed context.repoPath must also fail closed even with no repo filter.
      for (let i = 0; i < malformedValues.length; i += 1) {
        const sentinel = `LEAK_REPO_PATH_${i}`;
        const ev = parseGenericEventLine(
          JSON.stringify({
            id: `malformed-repo-path-${i}`,
            ts: 3000 + i,
            kind: "message",
            role: "assistant",
            text: sentinel,
            context: { repoPath: malformedValues[i] },
          }),
          30 + i,
        );
        expect(ev).not.toBeNull();
        expect(blocklist.checkEvent(ev!)).toEqual({ blocked: true, reason: "blocked_path" });
        expect(session.ingest(ev!)).toEqual({ status: "dropped", reason: "blocked_path" });
      }

      // Malformed file_change.filePath, tool_call.filePath, and tool_call.command must fail closed.
      for (let i = 0; i < malformedValues.length; i += 1) {
        const badFileChange = parseGenericEventLine(
          JSON.stringify({
            id: `malformed-fc-${i}`,
            ts: 4000 + i,
            kind: "file_change",
            filePath: malformedValues[i],
            changeType: "modify",
            diffSummary: `LEAK_FC_${i}`,
          }),
          50 + i,
        );
        expect(badFileChange).not.toBeNull();
        expect(blocklist.checkEvent(badFileChange!)).toEqual({ blocked: true, reason: "blocked_path" });
        expect(session.ingest(badFileChange!)).toEqual({ status: "dropped", reason: "blocked_path" });

        const badToolFilePath = parseGenericEventLine(
          JSON.stringify({
            id: `malformed-tool-fp-${i}`,
            ts: 5000 + i,
            kind: "tool_call",
            toolName: "Read",
            summary: `LEAK_TOOL_FP_${i}`,
            filePath: malformedValues[i],
          }),
          70 + i,
        );
        expect(badToolFilePath).not.toBeNull();
        expect(blocklist.checkEvent(badToolFilePath!)).toEqual({ blocked: true, reason: "blocked_path" });
        expect(session.ingest(badToolFilePath!)).toEqual({ status: "dropped", reason: "blocked_path" });
      }

      for (const [i, badCmd] of [
        ["cat", ".env"],
        { cmd: "cat .env" },
        null,
        42,
        false,
      ].entries()) {
        const badToolCmd = parseGenericEventLine(
          JSON.stringify({
            id: `malformed-tool-cmd-${i}`,
            ts: 6000 + i,
            kind: "tool_call",
            toolName: "Bash",
            summary: `LEAK_TOOL_CMD_${i}`,
            command: badCmd,
          }),
          90 + i,
        );
        expect(badToolCmd).not.toBeNull();
        expect(blocklist.checkEvent(badToolCmd!)).toEqual({ blocked: true, reason: "blocked_path" });
        expect(session.ingest(badToolCmd!)).toEqual({ status: "dropped", reason: "blocked_path" });
      }

      // Malformed attachment sourcePath and blank/whitespace attachment names must fail closed under auto_share.
      const autoShareSession = new SharedStreamSession({
        publisher: { kind: "custom" },
        scope: { kind: "session", cutoff: { mode: "all" } },
        admissionMode: "auto",
        disclosure: { attachmentPolicy: "auto_share" },
      });
      const autoShareGuest = autoShareSession.knock({ guestName: "Synthetic AutoShare Guest" });
      expect(autoShareGuest.state).toBe("approved");
      const autoShareDelivered: ProjectedStreamEvent[] = [];
      const unsubscribeAutoShare = autoShareSession.subscribeGuest(autoShareGuest.guestId, (ev) =>
        autoShareDelivered.push(ev),
      );
      try {
        const syntheticPayloadB64 = Buffer.from("SYNTHETIC_BLANK_NAME_ATTACHMENT_BYTES", "utf8").toString("base64");
        const attEv = parseGenericEventLine(
          JSON.stringify({
            id: "malformed-att-source",
            ts: 7000,
            kind: "message",
            role: "assistant",
            text: "Message with blocked malformed attachment",
            attachments: [
              {
                id: "att-bad-1",
                name: "innocent.txt",
                mimeType: "text/plain",
                kind: "file",
                sourcePath: [".env"],
                dataBase64: syntheticPayloadB64,
              },
              {
                id: "att-bad-2",
                name: "innocent2.txt",
                mimeType: "text/plain",
                kind: "file",
                sourcePath: "",
                dataBase64: syntheticPayloadB64,
              },
              {
                id: "att-bad-3",
                name: "innocent3.txt",
                mimeType: "text/plain",
                kind: "file",
                sourcePath: "safe.txt\0.env",
                dataBase64: syntheticPayloadB64,
              },
              {
                id: "att-bad-4",
                name: "",
                mimeType: "text/plain",
                kind: "file",
                dataBase64: syntheticPayloadB64,
              },
              {
                id: "att-bad-5",
                name: "   ",
                mimeType: "text/plain",
                kind: "file",
                dataBase64: syntheticPayloadB64,
              },
            ],
          }),
          110,
        );
        expect(attEv).not.toBeNull();
        const attResult = session.ingest(attEv!);
        expect(attResult.status).toBe("emitted");
        if (attResult.status === "emitted" && attResult.event.kind === "chat") {
          expect(attResult.event.payload.attachments).toBeUndefined();
          expect(attResult.event.redactions.categories).toContain("blocked_path");
        }

        const autoShareResult = autoShareSession.ingest(attEv!);
        expect(autoShareResult.status).toBe("emitted");
        if (autoShareResult.status === "emitted" && autoShareResult.event.kind === "chat") {
          expect(autoShareResult.event.payload.attachments).toBeUndefined();
          expect(autoShareResult.event.redactions.categories).toContain("blocked_path");
        }
        expect(JSON.stringify({ autoShareDelivered, history: autoShareSession.getRecentEventsForGuest(autoShareGuest.guestId) }))
          .not.toContain("/api/stream/attachments/");

        // Direct RedactionPipeline check confirms onAttachment is never called for blank names or blank sourcePaths,
        // while a valid attachment under auto_share still passes.
        const pipeline = new RedactionPipeline();
        let acceptedAttachments = 0;
        const projRejected = pipeline.project(
          attEv!,
          1,
          {
            level: "activity_plus_chat",
            includeRawStdout: false,
            includeRawFileContent: false,
            includeSubagentLogs: false,
            redactPii: false,
            attachmentPolicy: "auto_share",
          },
          {
            onAttachment: () => {
              acceptedAttachments += 1;
            },
          },
        );
        expect(projRejected.status).toBe("emitted");
        expect(acceptedAttachments).toBe(0);
        if (projRejected.status === "emitted" && projRejected.event.kind === "chat") {
          expect(projRejected.event.payload.attachments).toBeUndefined();
          expect(projRejected.event.redactions.categories).toContain("blocked_path");
        }

        const validAttEv = parseGenericEventLine(
          JSON.stringify({
            id: "valid-att-auto-share",
            ts: 7001,
            kind: "message",
            role: "assistant",
            text: "Message with valid attachment",
            attachments: [
              {
                id: "att-ok-1",
                name: "diagram.txt",
                mimeType: "text/plain",
                kind: "file",
                dataBase64: syntheticPayloadB64,
              },
            ],
          }),
          111,
        );
        expect(validAttEv).not.toBeNull();
        const projAccepted = pipeline.project(
          validAttEv!,
          2,
          {
            level: "activity_plus_chat",
            includeRawStdout: false,
            includeRawFileContent: false,
            includeSubagentLogs: false,
            redactPii: false,
            attachmentPolicy: "auto_share",
          },
          {
            onAttachment: () => {
              acceptedAttachments += 1;
            },
          },
        );
        expect(projAccepted.status).toBe("emitted");
        expect(acceptedAttachments).toBe(1);
        if (projAccepted.status === "emitted" && projAccepted.event.kind === "chat") {
          expect(projAccepted.event.payload.attachments).toHaveLength(1);
          expect(projAccepted.event.payload.attachments![0]!.shared).toBe(true);
        }
      } finally {
        unsubscribeAutoShare();
        autoShareSession.stop();
      }

      // Empty and NUL-byte context.extraPaths and subagent_event.touchedFiles must also fail closed.
      for (const [i, invalidVal] of ["", "\0", "a\0b"].entries()) {
        expect(
          blocklist.checkEvent({
            id: `blank-extra-${i}`,
            ts: 7100 + i,
            kind: "message",
            role: "assistant",
            text: `LEAK_EXTRA_${i}`,
            context: { extraPaths: [invalidVal] },
          }),
        ).toEqual({ blocked: true, reason: "blocked_path" });
        expect(
          blocklist.checkEvent({
            id: `blank-touched-${i}`,
            ts: 7200 + i,
            kind: "subagent_event",
            parentEventId: "parent-1",
            childId: "child-1",
            title: "Worker",
            status: "running",
            touchedFiles: [invalidVal],
          }),
        ).toEqual({ blocked: true, reason: "blocked_path" });
      }

      const guestHistory = session.getRecentEventsForGuest(guest.guestId);
      const serialized = JSON.stringify({ delivered, guestHistory });
      expect(serialized).toContain("SAFE_VISIBLE_MESSAGE");
      expect(serialized).not.toContain("LEAK_SOURCE_PATH_");
      expect(serialized).not.toContain("LEAK_REPO_PATH_");
      expect(serialized).not.toContain("LEAK_FC_");
      expect(serialized).not.toContain("LEAK_TOOL_FP_");
      expect(serialized).not.toContain("LEAK_TOOL_CMD_");
      expect(serialized).not.toContain("innocent.txt");
      expect(serialized).not.toContain("innocent2.txt");
      expect(serialized).not.toContain("innocent3.txt");
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("CodexCliAdapter preserves minObservedSize across readHistory() -> watch() and rejects same-inode partial-record shrink, early EOF, and shrink-during-open", async () => {
    const metaLine =
      JSON.stringify({
        timestamp: "2026-12-07T02:00:00.000Z",
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/codex-shrink" } },
      }) + "\n";
    const callLine =
      JSON.stringify({
        timestamp: "2026-12-07T02:00:01.000Z",
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-before-partial",
          name: "shell",
          arguments: JSON.stringify({ command: ["bun", "test"], workdir: join(workspaceDir, "pkg") }),
        },
      }) + "\n";
    const unfinishedTrailingRecord =
      '{"timestamp":"2026-12-07T02:00:02.000Z","type":"event_msg","payload":{"type":"agent_message","message":"unfinished trailing payload that is long enough to remain larger than consumedOffset after truncation';

    // 1. Same-inode truncation of part of the unfinished record between readHistory() and watch()
    //    where truncated size is STILL strictly larger than saved record-start offset (consumedOffset),
    //    but smaller than the full observed snapshot size (minObservedSize).
    const codexPartialPath = join(root, "codex-partial-shrink-in-place.jsonl");
    writeFileSync(codexPartialPath, metaLine + callLine + unfinishedTrailingRecord, "utf8");
    const consumedOffset = Buffer.byteLength(metaLine + callLine, "utf8");
    const fullObservedSize = Buffer.byteLength(metaLine + callLine + unfinishedTrailingRecord, "utf8");
    expect(fullObservedSize).toBeGreaterThan(consumedOffset + 80);

    const beforeStat = lstatSync(codexPartialPath);
    const adapter1 = new CodexCliAdapter({ pollIntervalMs: 25 });
    const desc1 = CodexCliAdapter.descriptorForFile(codexPartialPath);
    const hist1 = await adapter1.readHistory(desc1);
    expect(hist1).toHaveLength(1);
    expect(hist1[0]!.id).toBe("codex-2:call");

    // Truncate in-place inside the unfinished record so consumedOffset < size < fullObservedSize on the same inode.
    truncateSync(codexPartialPath, consumedOffset + 32);
    const afterTruncStat = lstatSync(codexPartialPath);
    expect(afterTruncStat.dev).toBe(beforeStat.dev);
    expect(afterTruncStat.ino).toBe(beforeStat.ino);
    expect(afterTruncStat.size).toBeGreaterThan(consumedOffset);
    expect(afterTruncStat.size).toBeLessThan(fullObservedSize);

    const emitted1: RawAgentEvent[] = [];
    await expect(adapter1.watch(desc1, (ev) => emitted1.push(ev))).rejects.toThrow(SourceLostError);
    expect(emitted1).toEqual([]);

    // 2. Same-inode truncation to consumedOffset followed by a shorter complete completion line
    //    (still consumedOffset < size < fullObservedSize) must NOT silently resume with stale parser state.
    const codexRewritePath = join(root, "codex-partial-shrink-rewrite.jsonl");
    writeFileSync(codexRewritePath, metaLine + callLine + unfinishedTrailingRecord, "utf8");
    const beforeRewriteStat = lstatSync(codexRewritePath);
    const adapter2 = new CodexCliAdapter({ pollIntervalMs: 25 });
    const desc2 = CodexCliAdapter.descriptorForFile(codexRewritePath);
    const hist2 = await adapter2.readHistory(desc2);
    expect(hist2).toHaveLength(1);

    const shorterCompletion =
      JSON.stringify({
        timestamp: "2026-12-07T02:00:03.000Z",
        type: "response_item",
        payload: { type: "function_call_output", call_id: "call-before-partial", output: "ok" },
      }) + "\n";
    truncateSync(codexRewritePath, consumedOffset);
    appendFileSync(codexRewritePath, shorterCompletion, "utf8");
    const afterRewriteStat = lstatSync(codexRewritePath);
    expect(afterRewriteStat.dev).toBe(beforeRewriteStat.dev);
    expect(afterRewriteStat.ino).toBe(beforeRewriteStat.ino);
    expect(afterRewriteStat.size).toBeGreaterThan(consumedOffset);
    expect(afterRewriteStat.size).toBeLessThan(fullObservedSize);

    const emitted2: RawAgentEvent[] = [];
    await expect(adapter2.watch(desc2, (ev) => emitted2.push(ev))).rejects.toThrow(SourceLostError);
    expect(emitted2).toEqual([]);

    // 3. Early EOF during readHistory() (file shrinks after fstat before read finishes) must fail closed.
    const codexEarlyEofPath = join(root, "codex-early-eof.jsonl");
    writeFileSync(codexEarlyEofPath, metaLine + callLine, "utf8");
    let readCalls = 0;
    const earlyEofAdapter = new CodexCliAdapter({
      pollIntervalMs: 25,
      historyReadChunk: (fd, buf, off, len, pos) => {
        readCalls += 1;
        if (readCalls === 1) {
          // Return a short prefix, then truncate the file so the next read hits EOF early.
          const partialLen = Math.min(16, len);
          const n = readSync(fd, buf, off, partialLen, pos);
          truncateSync(codexEarlyEofPath, partialLen);
          return n;
        }
        return readSync(fd, buf, off, len, pos);
      },
    });
    const earlyEofDesc = CodexCliAdapter.descriptorForFile(codexEarlyEofPath);
    await expect(earlyEofAdapter.readHistory(earlyEofDesc)).rejects.toThrow(SourceLostError);

    // 4. Shrink during open (between lstat and fstat) in readHistory() must fail closed.
    const codexShrinkOpenPath = join(root, "codex-shrink-open.jsonl");
    writeFileSync(codexShrinkOpenPath, metaLine + callLine, "utf8");
    let shrankDuringOpen = false;
    const shrinkOpenAdapter = new CodexCliAdapter({
      pollIntervalMs: 25,
      historyFstatSync: (fd) => {
        if (!shrankDuringOpen) {
          shrankDuringOpen = true;
          truncateSync(codexShrinkOpenPath, 10);
        }
        return fstatSync(fd);
      },
    });
    const shrinkOpenDesc = CodexCliAdapter.descriptorForFile(codexShrinkOpenPath);
    await expect(shrinkOpenAdapter.readHistory(shrinkOpenDesc)).rejects.toThrow(SourceLostError);
  });

  test("Codex, Claude, and Generic history-to-live handoffs reject same-length in-place prefix rewrites preserving dev/ino/size without re-hashing on live appends", async () => {
    const publicWs = join(root, "ws-public-a");
    const privateWs = join(root, "ws-privat-b");
    expect(Buffer.byteLength(publicWs, "utf8")).toBe(Buffer.byteLength(privateWs, "utf8"));

    // 1. CodexCliAdapter: same-length in-place rewrite of consumed session_meta prefix
    //    preserving exact (dev, ino, size) — and also when followed by a live appended message —
    //    must reject with SourceLostError and never emit live messages attributed to publicWs.
    const codexSameLenPath = join(root, "codex-same-len-prefix-rewrite.jsonl");
    const codexPublicMeta =
      JSON.stringify({
        timestamp: "2026-12-07T03:00:00.000Z",
        type: "session_meta",
        payload: { cwd: publicWs, git: { branch: "feat/public" } },
      }) + "\n";
    const codexPrivateMeta =
      JSON.stringify({
        timestamp: "2026-12-07T03:00:00.000Z",
        type: "session_meta",
        payload: { cwd: privateWs, git: { branch: "feat/public" } },
      }) + "\n";
    expect(Buffer.byteLength(codexPrivateMeta, "utf8")).toBe(Buffer.byteLength(codexPublicMeta, "utf8"));
    const codexHistMsg =
      JSON.stringify({
        timestamp: "2026-12-07T03:00:01.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: "Initial public history message" },
      }) + "\n";
    const codexLivePrivateMsg =
      JSON.stringify({
        timestamp: "2026-12-07T03:00:02.000Z",
        type: "event_msg",
        payload: { type: "agent_message", message: "SYNTHETIC_PRIVATE_LIVE_MESSAGE" },
      }) + "\n";

    writeFileSync(codexSameLenPath, codexPublicMeta + codexHistMsg, "utf8");
    const beforeCodexStat = lstatSync(codexSameLenPath);
    const codexAdapter = new CodexCliAdapter({ pollIntervalMs: 25 });
    const codexDesc = CodexCliAdapter.descriptorForFile(codexSameLenPath);
    const codexHist = await codexAdapter.readHistory(codexDesc);
    expect(codexHist).toHaveLength(1);
    expect(codexHist[0]!.context?.repoPath).toBe(publicWs);

    // Overwrite byte 0 in-place with same-length private session_meta (preserving dev, ino, size).
    const rwCodexFd = openSync(codexSameLenPath, "r+");
    try {
      const buf = Buffer.from(codexPrivateMeta, "utf8");
      writeSync(rwCodexFd, buf, 0, buf.length, 0);
    } finally {
      closeSync(rwCodexFd);
    }
    const afterCodexSameSizeStat = lstatSync(codexSameLenPath);
    expect(afterCodexSameSizeStat.dev).toBe(beforeCodexStat.dev);
    expect(afterCodexSameSizeStat.ino).toBe(beforeCodexStat.ino);
    expect(afterCodexSameSizeStat.size).toBe(beforeCodexStat.size);

    const codexEmitted: RawAgentEvent[] = [];
    await expect(codexAdapter.watch(codexDesc, (ev) => codexEmitted.push(ev))).rejects.toThrow(SourceLostError);
    expect(codexEmitted).toEqual([]);

    // Even after appending a live message (size > beforeCodexStat.size on same dev/ino) and retrying
    // watch() on the same descriptor, the stale handoff must STILL reject and emit nothing.
    appendFileSync(codexSameLenPath, codexLivePrivateMsg, "utf8");
    const afterCodexAppendStat = lstatSync(codexSameLenPath);
    expect(afterCodexAppendStat.dev).toBe(beforeCodexStat.dev);
    expect(afterCodexAppendStat.ino).toBe(beforeCodexStat.ino);
    expect(afterCodexAppendStat.size).toBeGreaterThan(beforeCodexStat.size);
    await expect(codexAdapter.watch(codexDesc, (ev) => codexEmitted.push(ev))).rejects.toThrow(SourceLostError);
    expect(codexEmitted).toEqual([]);

    // Positive control: untouched prefix resumes cleanly and preserves publicWs context.
    const codexOkPath = join(root, "codex-same-len-prefix-ok.jsonl");
    writeFileSync(codexOkPath, codexPublicMeta + codexHistMsg, "utf8");
    const codexOkAdapter = new CodexCliAdapter({ pollIntervalMs: 25 });
    const codexOkDesc = CodexCliAdapter.descriptorForFile(codexOkPath);
    expect(await codexOkAdapter.readHistory(codexOkDesc)).toHaveLength(1);
    const codexOkLive: RawAgentEvent[] = [];
    const stopCodexOk = await codexOkAdapter.watch(codexOkDesc, (ev) => codexOkLive.push(ev));
    try {
      appendFileSync(
        codexOkPath,
        JSON.stringify({
          timestamp: "2026-12-07T03:00:03.000Z",
          type: "event_msg",
          payload: { type: "agent_message", message: "SYNTHETIC_PUBLIC_LIVE_OK" },
        }) + "\n",
        "utf8",
      );
      await waitFor(() => codexOkLive.length === 1);
      expect(codexOkLive[0]!.context?.repoPath).toBe(publicWs);
    } finally {
      await stopCodexOk();
    }

    // 2. ClaudeCodeAdapter: same-length in-place rewrite of consumed cwd prefix preserving dev/ino/size.
    const claudeSameLenPath = join(root, "claude-same-len-prefix-rewrite.jsonl");
    const claudePublicLine =
      JSON.stringify({
        type: "assistant",
        uuid: "claude-prefix-1",
        cwd: publicWs,
        timestamp: 1000,
        message: { role: "assistant", content: "Initial Claude public message" },
      }) + "\n";
    const claudePrivateLine =
      JSON.stringify({
        type: "assistant",
        uuid: "claude-prefix-1",
        cwd: privateWs,
        timestamp: 1000,
        message: { role: "assistant", content: "Initial Claude public message" },
      }) + "\n";
    expect(Buffer.byteLength(claudePrivateLine, "utf8")).toBe(Buffer.byteLength(claudePublicLine, "utf8"));
    writeFileSync(claudeSameLenPath, claudePublicLine, "utf8");
    const beforeClaudeStat = lstatSync(claudeSameLenPath);
    const claudeAdapter = new ClaudeCodeAdapter({ pollIntervalMs: 25 });
    const claudeDesc = ClaudeCodeAdapter.descriptorForFile(claudeSameLenPath);
    const claudeHist = await claudeAdapter.readHistory(claudeDesc);
    expect(claudeHist).toHaveLength(1);
    expect(claudeHist[0]!.context?.repoPath).toBe(publicWs);

    const rwClaudeFd = openSync(claudeSameLenPath, "r+");
    try {
      const buf = Buffer.from(claudePrivateLine, "utf8");
      writeSync(rwClaudeFd, buf, 0, buf.length, 0);
    } finally {
      closeSync(rwClaudeFd);
    }
    const afterClaudeStat = lstatSync(claudeSameLenPath);
    expect(afterClaudeStat.dev).toBe(beforeClaudeStat.dev);
    expect(afterClaudeStat.ino).toBe(beforeClaudeStat.ino);
    expect(afterClaudeStat.size).toBe(beforeClaudeStat.size);

    const claudeEmitted: RawAgentEvent[] = [];
    await expect(claudeAdapter.watch(claudeDesc, (ev) => claudeEmitted.push(ev))).rejects.toThrow(SourceLostError);
    expect(claudeEmitted).toEqual([]);

    // 3. GenericJsonlAdapter: same-length in-place rewrite preserving dev/ino/size.
    const genericSameLenPath = join(root, "generic-same-len-prefix-rewrite.jsonl");
    const genericOrig = JSON.stringify({ ts: 1000, kind: "message", role: "assistant", text: "AAAA" }) + "\n";
    const genericTampered = JSON.stringify({ ts: 1000, kind: "message", role: "assistant", text: "BBBB" }) + "\n";
    expect(Buffer.byteLength(genericTampered, "utf8")).toBe(Buffer.byteLength(genericOrig, "utf8"));
    writeFileSync(genericSameLenPath, genericOrig, "utf8");
    const beforeGenericStat = lstatSync(genericSameLenPath);
    const genericAdapter = new GenericJsonlAdapter({ pollIntervalMs: 25 });
    const genericDesc = GenericJsonlAdapter.descriptorForFile(genericSameLenPath);
    expect(await genericAdapter.readHistory(genericDesc)).toHaveLength(1);

    const rwGenericFd = openSync(genericSameLenPath, "r+");
    try {
      const buf = Buffer.from(genericTampered, "utf8");
      writeSync(rwGenericFd, buf, 0, buf.length, 0);
    } finally {
      closeSync(rwGenericFd);
    }
    const afterGenericStat = lstatSync(genericSameLenPath);
    expect(afterGenericStat.dev).toBe(beforeGenericStat.dev);
    expect(afterGenericStat.ino).toBe(beforeGenericStat.ino);
    expect(afterGenericStat.size).toBe(beforeGenericStat.size);

    const genericEmitted: RawAgentEvent[] = [];
    await expect(genericAdapter.watch(genericDesc, (ev) => genericEmitted.push(ev))).rejects.toThrow(SourceLostError);
    expect(genericEmitted).toEqual([]);

    // 4. JsonlFileTailer direct checks: malformed digest, unreadable prefix during open, and
    //    verifying prefix ONCE on open (no re-read of offset 0 on subsequent live appends).
    const directPath = join(root, "tailer-prefix-digest-once.jsonl");
    const prefixContent = JSON.stringify({ step: 1, tag: "prefix" }) + "\n";
    writeFileSync(directPath, prefixContent, "utf8");
    const directStat = lstatSync(directPath);
    const prefixLen = Buffer.byteLength(prefixContent, "utf8");
    const prefixSha = createHash("sha256").update(prefixContent, "utf8").digest("hex");

    expect(
      () =>
        new JsonlFileTailer(directPath, {
          pinnedDev: directStat.dev,
          pinnedIno: directStat.ino,
          startOffset: prefixLen,
          expectedPrefixSha256: "not-a-valid-sha256",
          expectedPrefixBytes: prefixLen,
        }),
    ).toThrow(SourceLostError);

    expect(
      () =>
        new JsonlFileTailer(directPath, {
          pinnedDev: directStat.dev,
          pinnedIno: directStat.ino,
          startOffset: prefixLen,
          expectedPrefixSha256: prefixSha,
          expectedPrefixBytes: prefixLen,
          readSync: () => {
            throw Object.assign(new Error("Synthetic I/O error"), { code: "EIO" });
          },
        }),
    ).toThrow(SourceLostError);

    const readPositions: Array<number | null> = [];
    const verifiedTailer = new JsonlFileTailer(directPath, {
      pollIntervalMs: 25,
      pinnedDev: directStat.dev,
      pinnedIno: directStat.ino,
      startOffset: prefixLen,
      expectedPrefixSha256: prefixSha,
      expectedPrefixBytes: prefixLen,
      verifyPrefixContinuity: false,
      readSync: (fd, buf, off, len, pos) => {
        readPositions.push(pos);
        return readSync(fd, buf, off, len, pos);
      },
    });
    // Prefix verification read offset 0 exactly once during constructor/open.
    expect(readPositions).toEqual([0]);
    const liveLines: string[] = [];
    const stopVerified = verifiedTailer.start((line) => liveLines.push(line));
    try {
      appendFileSync(directPath, JSON.stringify({ step: 2 }) + "\n", "utf8");
      await waitFor(() => liveLines.length === 1);
      appendFileSync(directPath, JSON.stringify({ step: 3 }) + "\n", "utf8");
      await waitFor(() => liveLines.length === 2);
      // Subsequent live appends must NOT re-read offset 0 (no quadratic prefix hashing).
      expect(readPositions.filter((pos) => pos === 0)).toHaveLength(1);
      expect(readPositions.slice(1).every((pos) => typeof pos === "number" && pos >= prefixLen)).toBe(true);
    } finally {
      stopVerified();
    }
  });

  test("CodexSessionParser suppresses mirrored exec_command_begin and its completion after call eviction forgets a blocked path", () => {
    const parser = new CodexSessionParser({
      maxPendingCalls: 1,
      maxTrackedCallIds: 1,
    });
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { includeRawStdout: true },
    });
    const guest = session.knock({ guestName: "Synthetic Codex Viewer" });
    expect(guest.state).toBe("approved");
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      const feedLine = (record: unknown): RawAgentEvent[] => {
        const events = parser.parseLine(JSON.stringify(record));
        for (const ev of events) {
          session.ingest(ev);
        }
        return events;
      };

      feedLine({
        timestamp: 1000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });

      // 1. Original function_call names a blocked `.env` file.
      const blockedStart = feedLine({
        timestamp: 1001,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-blocked-1",
          name: "read_file",
          arguments: JSON.stringify({ file_path: ".env" }),
        },
      });
      expect(blockedStart).toHaveLength(1);
      expect(parser.getStats().hasEvictedCalls).toBe(false);

      // 2. A second call overflows capacity-1 `pendingCalls` and `startedCalls`, evicting `call-blocked-1`.
      const evictingStart = feedLine({
        timestamp: 1002,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-evictor-2",
          name: "read_file",
          arguments: JSON.stringify({ file_path: "src/safe.ts" }),
        },
      });
      expect(evictingStart).toHaveLength(1);
      expect(parser.getStats().hasEvictedCalls).toBe(true);

      // 3. A mirrored `exec_command_begin` for `call-blocked-1` omits `.env` — must fail closed (suppressed).
      const mirroredBegin = feedLine({
        timestamp: 1003,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "call-blocked-1",
          command: ["sh", "-c", "true"],
          cwd: workspaceDir,
        },
      });
      expect(mirroredBegin).toHaveLength(0);

      // 4. Both `exec_command_end` and `function_call_output` with raw stdout must be suppressed.
      const blockedEnd = feedLine({
        timestamp: 1004,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "call-blocked-1",
          stdout: "SYNTHETIC_BLOCKED_ENV_STDOUT_SECRET_1",
        },
      });
      expect(blockedEnd).toHaveLength(0);

      const blockedOutput = feedLine({
        timestamp: 1005,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-blocked-1",
          output: "SYNTHETIC_BLOCKED_ENV_STDOUT_SECRET_2",
        },
      });
      expect(blockedOutput).toHaveLength(0);

      // 5. Positive control: a genuinely new non-mirrored `function_call` after overflow still works cleanly,
      //    and its tracked mirror + completion work while it remains in `pendingCalls`.
      const freshStart = feedLine({
        timestamp: 1006,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-fresh-3",
          name: "shell",
          arguments: JSON.stringify({ command: "echo fresh-ok" }),
        },
      });
      expect(freshStart).toHaveLength(1);
      const freshMirror = feedLine({
        timestamp: 1007,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "call-fresh-3",
          command: ["echo", "fresh-ok"],
          cwd: workspaceDir,
        },
      });
      expect(freshMirror).toHaveLength(0);
      const freshDone = feedLine({
        timestamp: 1008,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-fresh-3",
          output: "SYNTHETIC_FRESH_VISIBLE_STDOUT",
        },
      });
      expect(freshDone).toHaveLength(1);

      const serialized = JSON.stringify({
        delivered,
        history: session.getRecentEventsForGuest(guest.guestId),
      });
      expect(serialized).not.toContain("SYNTHETIC_BLOCKED_ENV_STDOUT_SECRET_1");
      expect(serialized).not.toContain("SYNTHETIC_BLOCKED_ENV_STDOUT_SECRET_2");
      expect(serialized).toContain("SYNTHETIC_FRESH_VISIBLE_STDOUT");
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("ClaudeSessionParser and CodexSessionParser invalidate colliding pending tool entries when a subagent is evicted", () => {
    // Part A: Claude capacity-1 subagent eviction must not route evicted Task's tool_result to a same-ID Read.
    const claudeParser = new ClaudeSessionParser({ maxPendingSubagents: 1 });
    const claudeSession = new SharedStreamSession({
      publisher: { kind: "claude" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { includeRawFileContent: true, includeRawStdout: true },
    });
    const claudeGuest = claudeSession.knock({ guestName: "Synthetic Claude Viewer" });
    expect(claudeGuest.state).toBe("approved");
    const claudeDelivered: ProjectedStreamEvent[] = [];
    const unsubscribeClaude = claudeSession.subscribeGuest(claudeGuest.guestId, (ev) =>
      claudeDelivered.push(ev),
    );

    try {
      const feedClaude = (record: unknown): RawAgentEvent[] => {
        const events = claudeParser.parseLine(JSON.stringify(record));
        for (const ev of events) {
          claudeSession.ingest(ev);
        }
        return events;
      };

      // Start Read and Task #1 under the exact same ID, then start Task #2 to evict Task #1.
      feedClaude({
        type: "assistant",
        uuid: "cl-evict-start-1",
        cwd: workspaceDir,
        timestamp: 2000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "colliding-claude-id",
              name: "Read",
              input: { file_path: "src/safe.ts" },
            },
            {
              type: "tool_use",
              id: "colliding-claude-id",
              name: "Task",
              input: { description: "First colliding subagent" },
            },
          ],
        },
      });
      feedClaude({
        type: "assistant",
        uuid: "cl-evict-start-2",
        cwd: workspaceDir,
        timestamp: 2001,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "claude-sub-2",
              name: "Task",
              input: { description: "Second subagent evicts first" },
            },
          ],
        },
      });

      // Evicted Task #1's tool_result arrives -> must emit nothing and NEVER route to Read's rawFileContent.
      const evictedClaudeRes = feedClaude({
        type: "user",
        uuid: "cl-evict-res-1",
        cwd: workspaceDir,
        timestamp: 2002,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "colliding-claude-id",
              content: "SYNTHETIC_EVICTED_CLAUDE_SUBAGENT_SECRET",
            },
          ],
        },
      });
      expect(evictedClaudeRes).toHaveLength(0);

      // Surviving Task #2 still completes cleanly.
      const survivingClaudeRes = feedClaude({
        type: "user",
        uuid: "cl-evict-res-2",
        cwd: workspaceDir,
        timestamp: 2003,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "claude-sub-2",
              content: "Second Claude task completed cleanly",
            },
          ],
        },
      });
      expect(survivingClaudeRes).toHaveLength(1);
      expect(survivingClaudeRes[0]!.kind).toBe("subagent_event");

      const claudeSerialized = JSON.stringify({
        delivered: claudeDelivered,
        history: claudeSession.getRecentEventsForGuest(claudeGuest.guestId),
      });
      expect(claudeSerialized).not.toContain("SYNTHETIC_EVICTED_CLAUDE_SUBAGENT_SECRET");
      expect(claudeSerialized).toContain("Second Claude task completed cleanly");
    } finally {
      unsubscribeClaude();
      claudeSession.stop();
    }

    // Symmetric Claude check: maxPendingTools: 1 evicting a tool invalidates any colliding pending subagent.
    const claudeToolEvictParser = new ClaudeSessionParser({ maxPendingTools: 1 });
    claudeToolEvictParser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "cl-sym-1",
        cwd: workspaceDir,
        timestamp: 2100,
        message: {
          role: "assistant",
          content: [
            { type: "tool_use", id: "sym-id", name: "Task", input: { description: "Colliding task" } },
            { type: "tool_use", id: "sym-id", name: "Read", input: { file_path: "src/a.ts" } },
            { type: "tool_use", id: "sym-other", name: "Read", input: { file_path: "src/b.ts" } },
          ],
        },
      }),
    );
    expect(
      claudeToolEvictParser.parseLine(
        JSON.stringify({
          type: "user",
          uuid: "cl-sym-res",
          cwd: workspaceDir,
          timestamp: 2101,
          message: {
            role: "user",
            content: [{ type: "tool_result", tool_use_id: "sym-id", content: "SYNTHETIC_SYM_SECRET" }],
          },
        }),
      ),
    ).toHaveLength(0);

    // Part B: Codex capacity-1 subagent eviction must invalidate a colliding pendingCalls entry
    // and suppress function_call_output (and late mirrored exec_command_begin/end).
    const codexParser = new CodexSessionParser({ maxPendingSubagents: 1 });
    const codexSession = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { includeRawStdout: true, includeRawFileContent: true },
    });
    const codexGuest = codexSession.knock({ guestName: "Synthetic Codex Collide Viewer" });
    expect(codexGuest.state).toBe("approved");
    const codexDelivered: ProjectedStreamEvent[] = [];
    const unsubscribeCodex = codexSession.subscribeGuest(codexGuest.guestId, (ev) =>
      codexDelivered.push(ev),
    );

    try {
      const feedCodex = (record: unknown): RawAgentEvent[] => {
        const events = codexParser.parseLine(JSON.stringify(record));
        for (const ev of events) {
          codexSession.ingest(ev);
        }
        return events;
      };

      feedCodex({
        timestamp: 3000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });
      feedCodex({
        timestamp: 3001,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "colliding-codex-id",
          name: "read_file",
          arguments: JSON.stringify({ file_path: "src/safe.ts" }),
        },
      });
      feedCodex({
        timestamp: 3002,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "colliding-codex-id",
          name: "spawn_agent",
          arguments: JSON.stringify({ role: "First colliding Codex worker" }),
        },
      });
      // Second spawn_agent evicts `colliding-codex-id` from pendingSubagents AND deletes it from pendingCalls.
      feedCodex({
        timestamp: 3003,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "codex-sub-2",
          name: "spawn_agent",
          arguments: JSON.stringify({ role: "Second Codex worker" }),
        },
      });

      // First subagent's function_call_output must be suppressed (NOT routed to surviving read_file).
      const evictedCodexOut = feedCodex({
        timestamp: 3004,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "colliding-codex-id",
          output: "SYNTHETIC_EVICTED_CODEX_SUBAGENT_SECRET",
        },
      });
      expect(evictedCodexOut).toHaveLength(0);

      // Late mirrored exec_command_begin + exec_command_end must not reopen the invalidated call either.
      feedCodex({
        timestamp: 3005,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "colliding-codex-id",
          command: ["echo", "mirror"],
          cwd: workspaceDir,
        },
      });
      const lateCodexEnd = feedCodex({
        timestamp: 3006,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "colliding-codex-id",
          stdout: "SYNTHETIC_EVICTED_CODEX_LATE_SECRET",
        },
      });
      expect(lateCodexEnd).toHaveLength(0);

      // Surviving subagent still completes cleanly.
      const survivingCodexOut = feedCodex({
        timestamp: 3007,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "codex-sub-2",
          output: "Second Codex worker finished cleanly",
        },
      });
      expect(survivingCodexOut).toHaveLength(1);
      expect(survivingCodexOut[0]!.kind).toBe("subagent_event");

      const codexSerialized = JSON.stringify({
        delivered: codexDelivered,
        history: codexSession.getRecentEventsForGuest(codexGuest.guestId),
      });
      expect(codexSerialized).not.toContain("SYNTHETIC_EVICTED_CODEX_SUBAGENT_SECRET");
      expect(codexSerialized).not.toContain("SYNTHETIC_EVICTED_CODEX_LATE_SECRET");
      expect(codexSerialized).toContain("Second Codex worker finished cleanly");
    } finally {
      unsubscribeCodex();
      codexSession.stop();
    }
  });

  test("CodexSessionParser keeps emitting fresh exec_command_begin/end pairs across completed-call tracking rollover", () => {
    const parser = new CodexSessionParser({
      maxPendingCalls: 1,
      maxTrackedCallIds: 1,
    });

    const parse = (record: unknown): RawAgentEvent[] => parser.parseLine(JSON.stringify(record));

    parse({
      timestamp: 4000,
      type: "session_meta",
      payload: { cwd: workspaceDir, git: { branch: "main" } },
    });

    // Sequential exec_command_begin/exec_command_end pairs beyond capacity=1 must all emit cleanly
    // because each prior call finished cleanly before rolling out of `startedCalls`.
    for (let i = 1; i <= 4; i += 1) {
      const callId = `seq-exec-${i}`;
      const start = parse({
        timestamp: 4000 + i * 2,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: callId,
          command: ["echo", `step-${i}`],
          cwd: workspaceDir,
        },
      });
      expect(start).toHaveLength(1);
      expect(start[0]!.kind).toBe("tool_call");
      expect(parser.getStats().hasEvictedCalls).toBe(false);

      const end = parse({
        timestamp: 4001 + i * 2,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: callId,
          stdout: `SYNTHETIC_SEQ_OUT_${i}`,
        },
      });
      expect(end).toHaveLength(1);
      expect(end[0]!.kind).toBe("tool_call");
      if (end[0]!.kind === "tool_call") {
        expect(end[0]!.rawStdout).toBe(`SYNTHETIC_SEQ_OUT_${i}`);
      }
      expect(parser.getStats().hasEvictedCalls).toBe(false);
    }

    // A completed function_call followed by fresh exec_command_begin/end pairs also continues to emit.
    const completedFnStart = parse({
      timestamp: 4020,
      type: "response_item",
      payload: {
        type: "function_call",
        call_id: "completed-fn-1",
        name: "read_file",
        arguments: JSON.stringify({ file_path: "src/safe.ts" }),
      },
    });
    expect(completedFnStart).toHaveLength(1);
    const completedFnOut = parse({
      timestamp: 4021,
      type: "response_item",
      payload: {
        type: "function_call_output",
        call_id: "completed-fn-1",
        output: "safe file contents",
      },
    });
    expect(completedFnOut).toHaveLength(1);
    expect(parser.getStats().hasEvictedCalls).toBe(false);

    const postFnExecBegin = parse({
      timestamp: 4022,
      type: "event_msg",
      payload: {
        type: "exec_command_begin",
        call_id: "seq-exec-post-fn",
        command: ["echo", "post-fn"],
        cwd: workspaceDir,
      },
    });
    expect(postFnExecBegin).toHaveLength(1);
    const postFnExecEnd = parse({
      timestamp: 4023,
      type: "event_msg",
      payload: {
        type: "exec_command_end",
        call_id: "seq-exec-post-fn",
        stdout: "SYNTHETIC_POST_FN_OUT",
      },
    });
    expect(postFnExecEnd).toHaveLength(1);
    if (postFnExecEnd[0]!.kind === "tool_call") {
      expect(postFnExecEnd[0]!.rawStdout).toBe("SYNTHETIC_POST_FN_OUT");
    }
    expect(parser.getStats().hasEvictedCalls).toBe(false);

    // Once an INCOMPLETE pending call IS evicted before finishing, fail-closed suppression engages.
    expect(
      parse({
        timestamp: 4030,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "incomplete-blocked-1",
          name: "read_file",
          arguments: JSON.stringify({ file_path: ".env" }),
        },
      }),
    ).toHaveLength(1);
    expect(
      parse({
        timestamp: 4031,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "evictor-2",
          name: "read_file",
          arguments: JSON.stringify({ file_path: "src/safe.ts" }),
        },
      }),
    ).toHaveLength(1);
    expect(parser.getStats().hasEvictedCalls).toBe(true);

    expect(
      parse({
        timestamp: 4032,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "incomplete-blocked-1",
          command: ["sh", "-c", "true"],
          cwd: workspaceDir,
        },
      }),
    ).toHaveLength(0);
    expect(
      parse({
        timestamp: 4033,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "incomplete-blocked-1",
          stdout: "SYNTHETIC_EVICTED_INCOMPLETE_SECRET",
        },
      }),
    ).toHaveLength(0);
  });

  test("CodexSessionParser suppresses reverse-order function_call mirror and completion after exec_command_begin eviction", () => {
    const parser = new CodexSessionParser({
      maxPendingCalls: 1,
      maxTrackedCallIds: 1,
    });
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { includeRawStdout: true },
    });
    const guest = session.knock({ guestName: "Synthetic Reverse Mirror Viewer" });
    expect(guest.state).toBe("approved");
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      const feedLine = (record: unknown): RawAgentEvent[] => {
        const events = parser.parseLine(JSON.stringify(record));
        for (const ev of events) {
          session.ingest(ev);
        }
        return events;
      };

      feedLine({
        timestamp: 5000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });

      // 1. Start call A via exec_command_begin naming a blocked key file.
      const startA = feedLine({
        timestamp: 5001,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "call-rev-a",
          command: ["cat", "fake.key"],
          cwd: workspaceDir,
        },
      });
      expect(startA).toHaveLength(1);
      expect(parser.getStats().hasEvictedCalls).toBe(false);
      expect(parser.getStats().evictedCallIdsSize).toBe(0);

      // 2. Start call B, evicting incomplete call A from both pendingCalls and startedCalls.
      const startB = feedLine({
        timestamp: 5002,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "call-rev-b",
          command: ["echo", "safe-b"],
          cwd: workspaceDir,
        },
      });
      expect(startB).toHaveLength(1);
      expect(parser.getStats().hasEvictedCalls).toBe(true);
      expect(parser.getStats().evictedCallIdsSize).toBe(1);

      // 3. Deliver call A's late function_call mirror omitting `cat fake.key` (workspace only),
      //    plus custom_tool_call and local_shell_call variants — all must fail closed.
      expect(
        feedLine({
          timestamp: 5003,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-rev-a",
            name: "shell",
            arguments: JSON.stringify({ workdir: workspaceDir }),
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 5004,
          type: "response_item",
          payload: {
            type: "local_shell_call",
            call_id: "call-rev-a",
            action: { working_directory: workspaceDir },
          },
        }),
      ).toHaveLength(0);

      // 4. Deliver call A's exec_command_end and function_call_output — neither may leak stdout.
      expect(
        feedLine({
          timestamp: 5005,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-rev-a",
            stdout: "SYNTHETIC_REVERSE_ORDER_KEY_STDOUT_1",
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 5006,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-rev-a",
            output: "SYNTHETIC_REVERSE_ORDER_KEY_STDOUT_2",
          },
        }),
      ).toHaveLength(0);

      // 5. Call B and a fresh call C both continue emitting cleanly.
      const endB = feedLine({
        timestamp: 5007,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "call-rev-b",
          stdout: "SYNTHETIC_REV_SAFE_B_OUT",
        },
      });
      expect(endB).toHaveLength(1);

      const startC = feedLine({
        timestamp: 5008,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "call-rev-c",
          command: ["echo", "fresh-c"],
          cwd: workspaceDir,
        },
      });
      expect(startC).toHaveLength(1);
      const endC = feedLine({
        timestamp: 5009,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "call-rev-c",
          stdout: "SYNTHETIC_REV_FRESH_C_OUT",
        },
      });
      expect(endC).toHaveLength(1);

      const serialized = JSON.stringify({
        delivered,
        history: session.getRecentEventsForGuest(guest.guestId),
      });
      expect(serialized).not.toContain("SYNTHETIC_REVERSE_ORDER_KEY_STDOUT_1");
      expect(serialized).not.toContain("SYNTHETIC_REVERSE_ORDER_KEY_STDOUT_2");
      expect(serialized).toContain("SYNTHETIC_REV_SAFE_B_OUT");
      expect(serialized).toContain("SYNTHETIC_REV_FRESH_C_OUT");
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("CodexSessionParser suppresses late mirrors after completed-call rollover while fresh calls still emit", () => {
    const parser = new CodexSessionParser({
      maxPendingCalls: 1,
      maxTrackedCallIds: 1,
    });
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      disclosure: { includeRawStdout: true },
    });
    const guest = session.knock({ guestName: "Synthetic Rollover Mirror Viewer" });
    expect(guest.state).toBe("approved");
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      const feedLine = (record: unknown): RawAgentEvent[] => {
        const events = parser.parseLine(JSON.stringify(record));
        for (const ev of events) {
          session.ingest(ev);
        }
        return events;
      };

      feedLine({
        timestamp: 6000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });

      // 1. Complete call A (`function_call` `cat fake.key` + `function_call_output`).
      //    Downstream blocklist suppresses its stdout because `fake.key` is present on the completion.
      expect(
        feedLine({
          timestamp: 6001,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-rollover-a",
            name: "shell",
            arguments: JSON.stringify({ command: "cat fake.key" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 6002,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-rollover-a",
            output: "SYNTHETIC_COMPLETED_KEY_SECRET_PRIMARY",
          },
        }),
      ).toHaveLength(1);
      expect(parser.getStats().hasEvictedCalls).toBe(false);

      // 2. Start & complete call B, rolling completed call A out of `startedCalls` into `evictedCallIds`.
      expect(
        feedLine({
          timestamp: 6003,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-rollover-b",
            name: "shell",
            arguments: JSON.stringify({ command: "echo safe-b" }),
          },
        }),
      ).toHaveLength(1);
      expect(parser.getStats().hasEvictedCalls).toBe(false);
      expect(parser.getStats().evictedCallIdsSize).toBe(1);
      expect(
        feedLine({
          timestamp: 6004,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-rollover-b",
            output: "SYNTHETIC_ROLLOVER_B_OUT",
          },
        }),
      ).toHaveLength(1);

      // 3. Deliver call A's late `exec_command_begin` (omitting `fake.key`) and `exec_command_end`
      //    — must fail closed and NEVER reopen call A or emit its stdout.
      expect(
        feedLine({
          timestamp: 6005,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-rollover-a",
            command: ["sh", "-c", "true"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 6006,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-rollover-a",
            stdout: "SYNTHETIC_COMPLETED_KEY_SECRET_LATE_MIRROR",
          },
        }),
      ).toHaveLength(0);

      // 4. Fresh call C (`exec_command_begin` + `exec_command_end`) succeeds cleanly across the same rollover.
      expect(
        feedLine({
          timestamp: 6007,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-rollover-c",
            command: ["echo", "fresh-c"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(1);
      const endC = feedLine({
        timestamp: 6008,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "call-rollover-c",
          stdout: "SYNTHETIC_ROLLOVER_FRESH_C_OUT",
        },
      });
      expect(endC).toHaveLength(1);

      // 5. Reverse completed-call rollover: complete D via `exec_command_begin`/`exec_command_end`
      //    (`cat fake.key`), roll D out with fresh call E, then deliver D's late `function_call` +
      //    `function_call_output` omitting `fake.key` — must also fail closed.
      expect(
        feedLine({
          timestamp: 6009,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-rollover-d",
            command: ["cat", "fake.key"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 6010,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-rollover-d",
            stdout: "SYNTHETIC_COMPLETED_D_KEY_PRIMARY",
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 6011,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-rollover-e",
            command: ["echo", "fresh-e"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 6012,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-rollover-e",
            stdout: "SYNTHETIC_ROLLOVER_FRESH_E_OUT",
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 6013,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-rollover-d",
            name: "shell",
            arguments: JSON.stringify({ workdir: workspaceDir }),
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 6014,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-rollover-d",
            output: "SYNTHETIC_COMPLETED_D_KEY_LATE_MIRROR",
          },
        }),
      ).toHaveLength(0);

      const serialized = JSON.stringify({
        delivered,
        history: session.getRecentEventsForGuest(guest.guestId),
      });
      expect(serialized).not.toContain("SYNTHETIC_COMPLETED_KEY_SECRET_PRIMARY");
      expect(serialized).not.toContain("SYNTHETIC_COMPLETED_KEY_SECRET_LATE_MIRROR");
      expect(serialized).not.toContain("SYNTHETIC_COMPLETED_D_KEY_PRIMARY");
      expect(serialized).not.toContain("SYNTHETIC_COMPLETED_D_KEY_LATE_MIRROR");
      expect(serialized).toContain("SYNTHETIC_ROLLOVER_B_OUT");
      expect(serialized).toContain("SYNTHETIC_ROLLOVER_FRESH_C_OUT");
      expect(serialized).toContain("SYNTHETIC_ROLLOVER_FRESH_E_OUT");
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("CodexSessionParser fails closed on both start forms once maxEvictedCallIds overflows", () => {
    const parser = new CodexSessionParser({
      maxPendingCalls: 1,
      maxTrackedCallIds: 1,
      maxEvictedCallIds: 1,
    });
    const parse = (record: unknown): RawAgentEvent[] => parser.parseLine(JSON.stringify(record));

    parse({
      timestamp: 7000,
      type: "session_meta",
      payload: { cwd: workspaceDir, git: { branch: "main" } },
    });

    // Call 1 completes and stays in startedCalls (no evictions yet).
    expect(
      parse({
        timestamp: 7001,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "ovf-1",
          command: ["echo", "1"],
          cwd: workspaceDir,
        },
      }),
    ).toHaveLength(1);
    expect(
      parse({
        timestamp: 7002,
        type: "event_msg",
        payload: { type: "exec_command_end", call_id: "ovf-1", stdout: "out-1" },
      }),
    ).toHaveLength(1);
    expect(parser.getStats().evictedCallIdsSize).toBe(0);
    expect(parser.getStats().hasEvictedCallIdOverflow).toBe(false);

    // Call 2 evicts completed ovf-1 -> evictedCallIds reaches cap=1 without overflowing yet.
    expect(
      parse({
        timestamp: 7003,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "ovf-2",
          name: "shell",
          arguments: JSON.stringify({ command: "cat fake.key" }),
        },
      }),
    ).toHaveLength(1);
    expect(
      parse({
        timestamp: 7004,
        type: "response_item",
        payload: { type: "function_call_output", call_id: "ovf-2", output: "SYNTHETIC_OVF_2_SECRET" },
      }),
    ).toHaveLength(1);
    expect(parser.getStats().evictedCallIdsSize).toBe(1);
    expect(parser.getStats().hasEvictedCallIdOverflow).toBe(false);

    // Call 3 evicts completed ovf-2 -> evictedCallIds is already at cap=1, tripping overflow!
    expect(
      parse({
        timestamp: 7005,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "ovf-3",
          command: ["echo", "3"],
          cwd: workspaceDir,
        },
      }),
    ).toHaveLength(1);
    expect(parser.getStats().evictedCallIdsSize).toBe(1);
    expect(parser.getStats().hasEvictedCallIdOverflow).toBe(true);

    // Call 3 itself was tracked before overflow, so it finishes cleanly.
    expect(
      parse({
        timestamp: 7006,
        type: "event_msg",
        payload: { type: "exec_command_end", call_id: "ovf-3", stdout: "out-3" },
      }),
    ).toHaveLength(1);

    // After evictedCallIds overflow, BOTH start forms fail closed for untracked IDs
    // (including the overflowed evicted call `ovf-2` AND any subsequent untracked ID).
    expect(
      parse({
        timestamp: 7007,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "ovf-2",
          command: ["sh", "-c", "true"],
          cwd: workspaceDir,
        },
      }),
    ).toHaveLength(0);
    expect(
      parse({
        timestamp: 7008,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "ovf-2",
          stdout: "SYNTHETIC_OVF_2_LEAK_EXEC",
        },
      }),
    ).toHaveLength(0);

    expect(
      parse({
        timestamp: 7009,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "ovf-2",
          name: "shell",
          arguments: JSON.stringify({ workdir: workspaceDir }),
        },
      }),
    ).toHaveLength(0);
    expect(
      parse({
        timestamp: 7010,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "ovf-2",
          output: "SYNTHETIC_OVF_2_LEAK_FN",
        },
      }),
    ).toHaveLength(0);

    expect(
      parse({
        timestamp: 7011,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "ovf-4-exec",
          command: ["echo", "blocked-after-overflow"],
          cwd: workspaceDir,
        },
      }),
    ).toHaveLength(0);
    expect(
      parse({
        timestamp: 7012,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "ovf-4-fn",
          name: "shell",
          arguments: JSON.stringify({ command: "echo blocked-after-overflow" }),
        },
      }),
    ).toHaveLength(0);
    expect(
      parse({
        timestamp: 7013,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "ovf-4-sub",
          name: "spawn_agent",
          arguments: JSON.stringify({ role: "Blocked after overflow" }),
        },
      }),
    ).toHaveLength(0);
    expect(parser.getStats().evictedCallIdsSize).toBe(1);
  });

  test("CodexSessionParser merges missing command on deduplicated mirrors before projection drops blocked stdout (both orders)", () => {
    const pipeline = new RedactionPipeline({ workspaceRoot: workspaceDir });
    const stdoutDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    };

    // --- Order A (exact 3-record reproduction): empty function_call -> exec_command_begin (blocked) -> exec_command_end ---
    const parserA = new CodexSessionParser();
    const sessionA = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { includeRawStdout: true },
      redaction: { workspaceRoot: workspaceDir },
    });
    const guestA = sessionA.knock({ guestName: "Viewer A" });
    sessionA.approveGuest(guestA.guestId);
    const deliveredA: ProjectedStreamEvent[] = [];
    const unsubscribeA = sessionA.subscribeGuest(guestA.guestId, (ev) => deliveredA.push(ev));

    try {
      const feedA = (record: unknown): RawAgentEvent[] => {
        const events = parserA.parseLine(JSON.stringify(record));
        for (const ev of events) sessionA.ingest(ev);
        return events;
      };

      feedA({
        timestamp: 8000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });

      // 1) function_call with empty arguments creates pending call (`command: undefined`).
      const startEnv = feedA({
        timestamp: 8001,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "merge-env-1",
          name: "shell",
          arguments: "{}",
        },
      });
      expect(startEnv).toHaveLength(1);
      expect(startEnv[0]!.kind).toBe("tool_call");
      expect(startEnv[0]!.kind === "tool_call" && startEnv[0]!.command).toBeUndefined();

      // 2) exec_command_begin mirror supplies blocked command with same cwd & no filePath.
      const mirrorEnv = feedA({
        timestamp: 8002,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "merge-env-1",
          command: ["cat", ".env"],
          cwd: workspaceDir,
        },
      });
      expect(mirrorEnv).toHaveLength(0);

      // 3) exec_command_end emits synthetic stdout: parser MUST attach merged command so projection drops it!
      const endEnv = feedA({
        timestamp: 8003,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "merge-env-1",
          stdout: "SYNTHETIC_DUMMY_ENV_STDOUT_LEAK_GUARD",
        },
      });
      expect(endEnv).toHaveLength(1);
      expect(endEnv[0]!.kind).toBe("tool_call");
      expect(endEnv[0]!.kind === "tool_call" && endEnv[0]!.command).toBe("cat .env");
      expect(pipeline.project(endEnv[0]!, 1, stdoutDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      // Same 3-record pattern with `cat fake.key` and omitted `cwd` (inherits session cwd).
      expect(
        feedA({
          timestamp: 8004,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "merge-key-1",
            arguments: "",
          },
        }),
      ).toHaveLength(1);
      expect(
        feedA({
          timestamp: 8005,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "merge-key-1",
            command: ["cat", "fake.key"],
          },
        }),
      ).toHaveLength(0);
      const endKey = feedA({
        timestamp: 8006,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "merge-key-1",
          stdout: "SYNTHETIC_DUMMY_KEY_STDOUT_LEAK_GUARD",
        },
      });
      expect(endKey).toHaveLength(1);
      expect(endKey[0]!.kind === "tool_call" && endKey[0]!.toolName).toBe("exec_command");
      expect(endKey[0]!.kind === "tool_call" && endKey[0]!.command).toBe("cat fake.key");
      expect(pipeline.project(endKey[0]!, 2, stdoutDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      // Benign merged mirror still completes and exposes its stdout when stdout sharing is enabled.
      expect(
        feedA({
          timestamp: 8007,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "merge-benign-1",
            name: "shell",
            arguments: "{}",
          },
        }),
      ).toHaveLength(1);
      expect(
        feedA({
          timestamp: 8008,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "merge-benign-1",
            command: ["echo", "hello"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(0);
      const endBenign = feedA({
        timestamp: 8009,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "merge-benign-1",
          stdout: "SYNTHETIC_BENIGN_MERGED_OUT",
        },
      });
      expect(endBenign).toHaveLength(1);
      expect(endBenign[0]!.kind === "tool_call" && endBenign[0]!.command).toBe("echo hello");
      const benignProjected = pipeline.project(endBenign[0]!, 3, stdoutDisclosure);
      expect(benignProjected.status).toBe("emitted");

      const serializedA = JSON.stringify({
        delivered: deliveredA,
        history: sessionA.getRecentEventsForGuest(guestA.guestId),
      });
      expect(serializedA).not.toContain("SYNTHETIC_DUMMY_ENV_STDOUT_LEAK_GUARD");
      expect(serializedA).not.toContain("SYNTHETIC_DUMMY_KEY_STDOUT_LEAK_GUARD");
      expect(serializedA).not.toContain("cat .env");
      expect(serializedA).not.toContain("cat fake.key");
      expect(serializedA).toContain("SYNTHETIC_BENIGN_MERGED_OUT");
    } finally {
      unsubscribeA();
      sessionA.stop();
    }

    // --- Order B (reverse): empty exec_command_begin -> function_call / local_shell_call (blocked) -> completion ---
    const parserB = new CodexSessionParser();
    const parseB = (record: unknown): RawAgentEvent[] => parserB.parseLine(JSON.stringify(record));
    parseB({
      timestamp: 8100,
      type: "session_meta",
      payload: { cwd: workspaceDir, git: { branch: "main" } },
    });

    // Empty argv array on exec_command_begin -> function_call supplies `cat fake.key`
    expect(
      parseB({
        timestamp: 8101,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "rev-fn-1",
          command: [],
          cwd: workspaceDir,
        },
      }),
    ).toHaveLength(1);
    expect(
      parseB({
        timestamp: 8102,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "rev-fn-1",
          name: "exec_command",
          arguments: JSON.stringify({ cmd: "cat fake.key" }),
        },
      }),
    ).toHaveLength(0);
    const revFnOut = parseB({
      timestamp: 8103,
      type: "response_item",
      payload: {
        type: "function_call_output",
        call_id: "rev-fn-1",
        output: "SYNTHETIC_REV_FN_SECRET_STDOUT",
      },
    });
    expect(revFnOut).toHaveLength(1);
    expect(revFnOut[0]!.kind === "tool_call" && revFnOut[0]!.command).toBe("cat fake.key");
    expect(pipeline.project(revFnOut[0]!, 4, stdoutDisclosure)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });

    // Whitespace-only command on exec_command_begin -> local_shell_call supplies `cat .env`
    expect(
      parseB({
        timestamp: 8104,
        type: "event_msg",
        payload: {
          type: "exec_command_begin",
          call_id: "rev-local-1",
          command: "   ",
          cwd: workspaceDir,
        },
      }),
    ).toHaveLength(1);
    expect(
      parseB({
        timestamp: 8105,
        type: "response_item",
        payload: {
          type: "local_shell_call",
          call_id: "rev-local-1",
          action: { type: "exec", command: ["cat", ".env"], working_directory: workspaceDir },
        },
      }),
    ).toHaveLength(0);
    const revLocalOut = parseB({
      timestamp: 8106,
      type: "event_msg",
      payload: {
        type: "exec_command_end",
        call_id: "rev-local-1",
        stdout: "SYNTHETIC_REV_LOCAL_SECRET_STDOUT",
      },
    });
    expect(revLocalOut).toHaveLength(1);
    expect(revLocalOut[0]!.kind === "tool_call" && revLocalOut[0]!.command).toBe("cat .env");
    expect(pipeline.project(revLocalOut[0]!, 5, stdoutDisclosure)).toEqual({
      status: "dropped",
      reason: "blocked_path",
    });
  });

  test("CodexSessionParser fails closed when mirrored starts supply conflicting non-empty commands or conflicting dual fields", () => {
    const parser = new CodexSessionParser({ maxTrackedCallIds: 2 });
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { includeRawStdout: true },
      redaction: { workspaceRoot: workspaceDir },
    });
    const guest = session.knock({ guestName: "Conflict Viewer" });
    session.approveGuest(guest.guestId);
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      const feedLine = (record: unknown): RawAgentEvent[] => {
        const events = parser.parseLine(JSON.stringify(record));
        for (const ev of events) session.ingest(ev);
        return events;
      };

      feedLine({
        timestamp: 9000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });

      // 1) Benign function_call followed by conflicting blocked exec_command_begin -> fail closed (suppress completion).
      expect(
        feedLine({
          timestamp: 9001,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "conflict-1",
            name: "shell",
            arguments: JSON.stringify({ command: "echo benign" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9002,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "conflict-1",
            command: ["cat", ".env"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(0);
      // Even a 3rd start with a new subdir or completion in either form MUST be suppressed.
      expect(
        feedLine({
          timestamp: 9003,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "conflict-1",
            command: ["echo", "benign"],
            cwd: join(workspaceDir, "sub"),
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9004,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "conflict-1",
            stdout: "SYNTHETIC_CONFLICT_1_EXEC_SECRET",
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9005,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "conflict-1",
            output: "SYNTHETIC_CONFLICT_1_FN_SECRET",
          },
        }),
      ).toHaveLength(0);

      // 2) Reverse conflict: blocked exec_command_begin followed by benign local_shell_call -> fail closed.
      expect(
        feedLine({
          timestamp: 9006,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "conflict-2",
            command: ["cat", "fake.key"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9007,
          type: "response_item",
          payload: {
            type: "local_shell_call",
            call_id: "conflict-2",
            action: { type: "exec", command: ["echo", "safe"], working_directory: workspaceDir },
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9008,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "conflict-2",
            stdout: "SYNTHETIC_CONFLICT_2_SECRET",
          },
        }),
      ).toHaveLength(0);

      // 3) Single-record internal conflict (`cmd` vs `command` and `path` vs `file_path`) -> fail closed.
      expect(
        feedLine({
          timestamp: 9009,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "conflict-dual-cmd",
            name: "shell",
            arguments: JSON.stringify({ cmd: "echo ok", command: ["cat", ".env"] }),
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9010,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "conflict-dual-cmd",
            output: "SYNTHETIC_DUAL_CMD_SECRET",
          },
        }),
      ).toHaveLength(0);

      const dualPathStart = feedLine({
        timestamp: 9011,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "conflict-dual-path",
          name: "read_file",
          arguments: JSON.stringify({ path: "README.md", file_path: ".env" }),
        },
      });
      const dualPathEnd = feedLine({
        timestamp: 9012,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "conflict-dual-path",
          output: "SYNTHETIC_DUAL_PATH_SECRET",
        },
      });
      const dualPathBlocklist = new PathSourceBlocklist();
      for (const ev of [...dualPathStart, ...dualPathEnd]) {
        expect(dualPathBlocklist.checkEvent(ev).blocked).toBe(true);
      }

      // 4) Matching commands across string vs argv representations still succeed cleanly, AND rollover
      //    evicting `conflict-1` from `startedCalls` tombstones it so a late mirror cannot reopen it.
      expect(
        feedLine({
          timestamp: 9013,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "identical-cmd-1",
            name: "shell",
            arguments: JSON.stringify({ cmd: "echo identical" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9014,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "identical-cmd-1",
            command: ["echo", "identical"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9015,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "identical-cmd-1",
            stdout: "SYNTHETIC_IDENTICAL_OK_OUT",
          },
        }),
      ).toHaveLength(1);

      // Late mirror for evicted compromised `conflict-1` MUST stay suppressed.
      expect(
        feedLine({
          timestamp: 9016,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "conflict-1",
            command: ["echo", "reopen"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9017,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "conflict-1",
            stdout: "SYNTHETIC_CONFLICT_1_REOPEN_SECRET",
          },
        }),
      ).toHaveLength(0);

      const serialized = JSON.stringify({
        delivered,
        history: session.getRecentEventsForGuest(guest.guestId),
      });
      expect(serialized).not.toContain("SYNTHETIC_CONFLICT_1_EXEC_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_CONFLICT_1_FN_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_CONFLICT_1_REOPEN_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_CONFLICT_2_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_DUAL_CMD_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_DUAL_PATH_SECRET");
      expect(serialized).toContain("SYNTHETIC_IDENTICAL_OK_OUT");
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("CodexSessionParser extracts, merges, and validates exec_command_end command and cwd without exec_command_begin", () => {
    const pipeline = new RedactionPipeline({ workspaceRoot: workspaceDir });
    const stdoutDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    };
    const parser = new CodexSessionParser();
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "repo", cutoff: { mode: "all" }, filter: { repoPath: workspaceDir } },
      disclosure: { includeRawStdout: true },
      redaction: { workspaceRoot: workspaceDir },
    });
    const guest = session.knock({ guestName: "ExecEnd Viewer" });
    session.approveGuest(guest.guestId);
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      const feedLine = (record: unknown): RawAgentEvent[] => {
        const events = parser.parseLine(JSON.stringify(record));
        for (const ev of events) session.ingest(ev);
        return events;
      };

      feedLine({
        timestamp: 9500,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });

      // 1) Empty-arg function_call -> exec_command_end (NO exec_command_begin) carrying blocked argv `cat .env`
      expect(
        feedLine({
          timestamp: 9501,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "end-only-env",
            name: "shell",
            arguments: "{}",
          },
        }),
      ).toHaveLength(1);
      const envEnd = feedLine({
        timestamp: 9502,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "end-only-env",
          command: ["cat", ".env"],
          cwd: workspaceDir,
          stdout: "SYNTHETIC_EXEC_END_ENV_SECRET",
        },
      });
      expect(envEnd).toHaveLength(1);
      expect(envEnd[0]!.kind === "tool_call" && envEnd[0]!.command).toBe("cat .env");
      expect(envEnd[0]!.context?.repoPath).toBe(workspaceDir);
      expect(pipeline.project(envEnd[0]!, 1, stdoutDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      // 2) Empty-arg function_call -> exec_command_end (NO exec_command_begin) carrying blocked string `cat fake.key`
      expect(
        feedLine({
          timestamp: 9503,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "end-only-key",
            name: "shell",
            arguments: "",
          },
        }),
      ).toHaveLength(1);
      const keyEnd = feedLine({
        timestamp: 9504,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "end-only-key",
          command: "cat fake.key",
          cwd: workspaceDir,
          stdout: "SYNTHETIC_EXEC_END_KEY_SECRET",
        },
      });
      expect(keyEnd).toHaveLength(1);
      expect(keyEnd[0]!.kind === "tool_call" && keyEnd[0]!.command).toBe("cat fake.key");
      expect(pipeline.project(keyEnd[0]!, 2, stdoutDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      // 3) Empty-arg function_call -> exec_command_end carrying out-of-workspace cwd -> drift/scope blocks it
      expect(
        feedLine({
          timestamp: 9505,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "end-only-drift",
            name: "shell",
            arguments: "{}",
          },
        }),
      ).toHaveLength(1);
      const driftEnd = feedLine({
        timestamp: 9506,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "end-only-drift",
          command: ["echo", "outside"],
          cwd: otherWorkspaceDir,
          stdout: "SYNTHETIC_EXEC_END_DRIFT_SECRET",
        },
      });
      expect(driftEnd).toHaveLength(1);
      expect(driftEnd[0]!.context?.repoPath).toBe(otherWorkspaceDir);
      expect(driftEnd[0]!.context?.extraPaths).toContain(workspaceDir);
      expect(
        evaluateScope(driftEnd[0]!, {
          kind: "repo",
          cutoff: { mode: "all" },
          filter: { repoPath: workspaceDir },
        }),
      ).toEqual({ allowed: false, reason: "repo_mismatch" });
      expect(verifyEventWorkspaceContainment(driftEnd[0]!, workspaceDir)).toMatchObject({
        allowed: false,
        reason: "workspace_drift",
        offendingPath: otherWorkspaceDir,
      });

      // 4) Empty-arg function_call -> exec_command_end carrying blocked `.ssh` cwd -> blocklist drops it
      expect(
        feedLine({
          timestamp: 9507,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "end-only-ssh-dir",
            name: "shell",
            arguments: "{}",
          },
        }),
      ).toHaveLength(1);
      const sshEnd = feedLine({
        timestamp: 9508,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "end-only-ssh-dir",
          command: ["ls"],
          cwd: join(workspaceDir, ".ssh"),
          stdout: "SYNTHETIC_EXEC_END_SSH_DIR_SECRET",
        },
      });
      expect(sshEnd).toHaveLength(1);
      expect(pipeline.project(sshEnd[0]!, 3, stdoutDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      // 5) Conflicting command or conflicting explicit cwd on exec_command_end fails closed via compromiseCall
      expect(
        feedLine({
          timestamp: 9509,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "end-conflict-cmd",
            name: "shell",
            arguments: JSON.stringify({ cmd: "echo safe", workdir: workspaceDir }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9510,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "end-conflict-cmd",
            command: ["/bin/bash", "-lc", "cat .env"],
            cwd: workspaceDir,
            stdout: "SYNTHETIC_EXEC_END_CONFLICT_CMD_SECRET",
          },
        }),
      ).toMatchObject([{ context: { observedPathsOverflowed: true }, rawStdout: undefined }]);
      expect(
        feedLine({
          timestamp: 9511,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "end-conflict-cmd",
            output: "SYNTHETIC_EXEC_END_CONFLICT_FN_SECRET",
          },
        }),
      ).toHaveLength(0);

      expect(
        feedLine({
          timestamp: 9512,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "end-conflict-dir",
            name: "shell",
            arguments: JSON.stringify({ cmd: "echo safe", workdir: workspaceDir }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9513,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "end-conflict-dir",
            command: ["/bin/bash", "-lc", "echo safe"],
            cwd: otherWorkspaceDir,
            stdout: "SYNTHETIC_EXEC_END_CONFLICT_DIR_SECRET",
          },
        }),
      ).toMatchObject([{ context: { observedPathsOverflowed: true }, rawStdout: undefined }]);

      // 6) Benign equivalent wrapped command + matching cwd completes cleanly
      expect(
        feedLine({
          timestamp: 9514,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "end-benign-wrap",
            name: "shell",
            arguments: JSON.stringify({ cmd: "echo ok", workdir: workspaceDir }),
          },
        }),
      ).toHaveLength(1);
      const benignEnd = feedLine({
        timestamp: 9515,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "end-benign-wrap",
          command: ["/bin/bash", "-lc", "echo ok"],
          cwd: workspaceDir,
          stdout: "SYNTHETIC_EXEC_END_BENIGN_OUT",
        },
      });
      expect(benignEnd).toHaveLength(1);

      const serialized = JSON.stringify({
        delivered,
        history: session.getRecentEventsForGuest(guest.guestId),
      });
      expect(serialized).not.toContain("SYNTHETIC_EXEC_END_ENV_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_EXEC_END_KEY_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_EXEC_END_DRIFT_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_EXEC_END_SSH_DIR_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_EXEC_END_CONFLICT_CMD_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_EXEC_END_CONFLICT_FN_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_EXEC_END_CONFLICT_DIR_SECRET");
      expect(serialized).toContain("SYNTHETIC_EXEC_END_BENIGN_OUT");
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("CodexSessionParser compromises tool/subagent call_id collisions in both start orders even with includeRawStdout=false", () => {
    const parser = new CodexSessionParser();
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { includeRawStdout: false },
      redaction: { workspaceRoot: workspaceDir },
    });
    const guest = session.knock({ guestName: "Collision Viewer" });
    session.approveGuest(guest.guestId);
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      const feedLine = (record: unknown): RawAgentEvent[] => {
        const events = parser.parseLine(JSON.stringify(record));
        for (const ev of events) session.ingest(ev);
        return events;
      };

      feedLine({
        timestamp: 9600,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });

      // Order 1: blocked tool -> spawn_agent -> function_call_output (and exec_command_end)
      expect(
        feedLine({
          timestamp: 9601,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "col-tool-first",
            name: "shell",
            arguments: JSON.stringify({ cmd: "cat .env" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9602,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "col-tool-first",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Colliding Worker A" }),
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9603,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "col-tool-first",
            output: "SYNTHETIC_TOOL_FIRST_COLLISION_LEAK",
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9604,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "col-tool-first",
            stdout: "SYNTHETIC_TOOL_FIRST_EXEC_LEAK",
          },
        }),
      ).toHaveLength(0);

      // Order 2: spawn_agent -> blocked tool (function_call) -> function_call_output
      expect(
        feedLine({
          timestamp: 9605,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "col-sub-first-fn",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Colliding Worker B" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9606,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "col-sub-first-fn",
            name: "shell",
            arguments: JSON.stringify({ cmd: "cat fake.key" }),
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9607,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "col-sub-first-fn",
            output: "SYNTHETIC_SUB_FIRST_FN_COLLISION_LEAK",
          },
        }),
      ).toHaveLength(0);

      // Order 2b: spawn_agent -> blocked exec_command_begin -> function_call_output
      expect(
        feedLine({
          timestamp: 9608,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "col-sub-first-exec",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Colliding Worker C" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9609,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "col-sub-first-exec",
            command: ["cat", ".env"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9610,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "col-sub-first-exec",
            output: "SYNTHETIC_SUB_FIRST_EXEC_COLLISION_LEAK",
          },
        }),
      ).toHaveLength(0);

      // Order 3: completed tool still in startedCalls -> spawn_agent reusing same call_id -> suppressed
      expect(
        feedLine({
          timestamp: 9611,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "col-completed-tool",
            name: "shell",
            arguments: JSON.stringify({ cmd: "cat .env" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9612,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "col-completed-tool",
            stdout: "SYNTHETIC_COMPLETED_TOOL_SECRET",
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9613,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "col-completed-tool",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Late Colliding Worker" }),
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9614,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "col-completed-tool",
            output: "SYNTHETIC_LATE_SUBAGENT_REUSE_LEAK",
          },
        }),
      ).toHaveLength(0);

      // Order 4: spawn_agent -> exec_command_end directly -> compromises call and suppresses subsequent function_call_output
      expect(
        feedLine({
          timestamp: 9615,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "col-sub-then-exec-end",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Colliding Worker D" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9616,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "col-sub-then-exec-end",
            command: ["cat", ".env"],
            stdout: "SYNTHETIC_SUB_EXEC_END_LEAK",
          },
        }),
      ).toHaveLength(0);
      expect(
        feedLine({
          timestamp: 9617,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "col-sub-then-exec-end",
            output: "SYNTHETIC_SUB_AFTER_EXEC_END_LEAK",
          },
        }),
      ).toHaveLength(0);

      // Non-colliding subagent still completes normally
      expect(
        feedLine({
          timestamp: 9618,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "clean-sub-ok",
            name: "spawn_agent",
            arguments: JSON.stringify({ role: "Clean Worker" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9619,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "clean-sub-ok",
            output: "SYNTHETIC_CLEAN_SUBAGENT_OK",
          },
        }),
      ).toHaveLength(1);

      const serialized = JSON.stringify({
        delivered,
        history: session.getRecentEventsForGuest(guest.guestId),
      });
      expect(serialized).not.toContain("SYNTHETIC_TOOL_FIRST_COLLISION_LEAK");
      expect(serialized).not.toContain("SYNTHETIC_TOOL_FIRST_EXEC_LEAK");
      expect(serialized).not.toContain("SYNTHETIC_SUB_FIRST_FN_COLLISION_LEAK");
      expect(serialized).not.toContain("SYNTHETIC_SUB_FIRST_EXEC_COLLISION_LEAK");
      expect(serialized).not.toContain("SYNTHETIC_COMPLETED_TOOL_SECRET");
      expect(serialized).not.toContain("SYNTHETIC_LATE_SUBAGENT_REUSE_LEAK");
      expect(serialized).not.toContain("SYNTHETIC_SUB_EXEC_END_LEAK");
      expect(serialized).not.toContain("SYNTHETIC_SUB_AFTER_EXEC_END_LEAK");
      expect(serialized).toContain("SYNTHETIC_CLEAN_SUBAGENT_OK");
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("CodexSessionParser treats equivalent shell-wrapped commands as matching in both orders while blocking wrapped secrets and failing closed on conflicts", () => {
    const pipeline = new RedactionPipeline({ workspaceRoot: workspaceDir });
    const stdoutDisclosure = {
      ...DEFAULT_DISCLOSURE_CONFIG,
      includeRawStdout: true,
    };
    const parser = new CodexSessionParser();
    const session = new SharedStreamSession({
      publisher: { kind: "codex" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { includeRawStdout: true },
      redaction: { workspaceRoot: workspaceDir },
    });
    const guest = session.knock({ guestName: "ShellWrap Viewer" });
    session.approveGuest(guest.guestId);
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      const feedLine = (record: unknown): RawAgentEvent[] => {
        const events = parser.parseLine(JSON.stringify(record));
        for (const ev of events) session.ingest(ev);
        return events;
      };

      feedLine({
        timestamp: 9700,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      });

      // Order A: function_call (`cmd: "echo ok"`) -> exec_command_begin (`["/bin/bash", "-lc", "echo ok"]`) -> exec_command_end
      expect(
        feedLine({
          timestamp: 9701,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "wrap-order-a",
            name: "exec_command",
            arguments: JSON.stringify({ cmd: "echo ok" }),
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9702,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "wrap-order-a",
            command: ["/bin/bash", "-lc", "echo ok"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(0);
      const outA = feedLine({
        timestamp: 9703,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "wrap-order-a",
          command: ["/bin/bash", "-lc", "echo ok"],
          cwd: workspaceDir,
          stdout: "SYNTHETIC_WRAP_ORDER_A_OK",
        },
      });
      expect(outA).toHaveLength(1);

      // Order B: exec_command_begin (`["/bin/bash", "-lc", "echo ok"]`) -> function_call (`cmd: "echo ok"`) -> exec_command_end
      expect(
        feedLine({
          timestamp: 9704,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "wrap-order-b",
            command: ["/bin/bash", "-lc", "echo ok"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9705,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "wrap-order-b",
            name: "exec_command",
            arguments: JSON.stringify({ cmd: "echo ok" }),
          },
        }),
      ).toHaveLength(0);
      const outB = feedLine({
        timestamp: 9706,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "wrap-order-b",
          stdout: "SYNTHETIC_WRAP_ORDER_B_OK",
        },
      });
      expect(outB).toHaveLength(1);

      // Additional POSIX + Windows shell wrappers
      const wrapperCases: Array<{ id: string; fnCmd: string; beginCmd: unknown; marker: string }> = [
        {
          id: "wrap-env-bash",
          fnCmd: "echo env-ok",
          beginCmd: ["/usr/bin/env", "bash", "-l", "-c", "--", "echo env-ok"],
          marker: "SYNTHETIC_WRAP_ENV_OK",
        },
        {
          id: "wrap-zsh-ic",
          fnCmd: "/bin/sh -c 'echo zsh-ok'",
          beginCmd: ["/bin/zsh", "-ic", "echo zsh-ok"],
          marker: "SYNTHETIC_WRAP_ZSH_OK",
        },
        {
          id: "wrap-cmd-exe",
          fnCmd: "echo win-cmd",
          beginCmd: ["C:\\Windows\\System32\\cmd.exe", "/c", "echo win-cmd"],
          marker: "SYNTHETIC_WRAP_CMD_OK",
        },
        {
          id: "wrap-pwsh",
          fnCmd: "echo win-pwsh",
          beginCmd: ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "echo win-pwsh"],
          marker: "SYNTHETIC_WRAP_PWSH_OK",
        },
      ];
      let ts = 9710;
      for (const tc of wrapperCases) {
        expect(
          feedLine({
            timestamp: ts++,
            type: "response_item",
            payload: {
              type: "function_call",
              call_id: tc.id,
              name: "exec_command",
              arguments: JSON.stringify({ cmd: tc.fnCmd }),
            },
          }),
        ).toHaveLength(1);
        expect(
          feedLine({
            timestamp: ts++,
            type: "event_msg",
            payload: {
              type: "exec_command_begin",
              call_id: tc.id,
              command: tc.beginCmd,
              cwd: workspaceDir,
            },
          }),
        ).toHaveLength(0);
        expect(
          feedLine({
            timestamp: ts++,
            type: "event_msg",
            payload: {
              type: "exec_command_end",
              call_id: tc.id,
              stdout: tc.marker,
            },
          }),
        ).toHaveLength(1);
      }

      // Blocked wrapped command (`["/bin/bash", "-lc", "cat .env"]`) MUST still be blocked by projection!
      expect(
        feedLine({
          timestamp: 9740,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "wrap-blocked-env",
            command: ["/bin/bash", "-lc", "cat .env"],
            cwd: workspaceDir,
          },
        }),
      ).toHaveLength(1);
      expect(
        feedLine({
          timestamp: 9741,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "wrap-blocked-env",
            name: "exec_command",
            arguments: JSON.stringify({ cmd: "cat .env" }),
          },
        }),
      ).toHaveLength(0);
      const blockedEnd = feedLine({
        timestamp: 9742,
        type: "event_msg",
        payload: {
          type: "exec_command_end",
          call_id: "wrap-blocked-env",
          stdout: "SYNTHETIC_WRAPPED_ENV_BLOCKED_SECRET",
        },
      });
      expect(blockedEnd).toHaveLength(1);
      expect(pipeline.project(blockedEnd[0]!, 99, stdoutDisclosure)).toEqual({
        status: "dropped",
        reason: "blocked_path",
      });

      // Genuinely conflicting commands MUST still fail closed (compromised, 0 completions):
      const conflictCases: Array<{ id: string; first: unknown; second: unknown; secret: string }> = [
        {
          id: "wrap-conflict-1",
          first: "echo ok",
          second: ["/bin/bash", "-lc", "cat .env"],
          secret: "SYNTHETIC_WRAP_CONFLICT_1_SECRET",
        },
        {
          id: "wrap-conflict-2",
          first: ["/bin/bash", "-lc", "echo ok"],
          second: ["/bin/bash", "-lc", "cat .env"],
          secret: "SYNTHETIC_WRAP_CONFLICT_2_SECRET",
        },
        {
          id: "wrap-conflict-positional-args",
          first: "echo ok",
          second: ["/bin/bash", "-lc", "echo ok", "_", "cat .env"],
          secret: "SYNTHETIC_WRAP_CONFLICT_POS_SECRET",
        },
        {
          id: "wrap-conflict-dot-shell-path",
          first: "echo ok",
          second: ["/tmp/.ssh/bash", "-c", "echo ok"],
          secret: "SYNTHETIC_WRAP_CONFLICT_DOT_SECRET",
        },
        {
          id: "wrap-conflict-env-assignment",
          first: "echo ok",
          second: ["/usr/bin/env", "SECRET=.env", "bash", "-c", "echo ok"],
          secret: "SYNTHETIC_WRAP_CONFLICT_ENV_ASSIGN_SECRET",
        },
        {
          id: "wrap-conflict-chained-string",
          first: "echo ok",
          second: "/bin/bash -lc 'echo ok'; cat .env",
          secret: "SYNTHETIC_WRAP_CONFLICT_CHAIN_SECRET",
        },
      ];
      let cts = 9750;
      for (const cc of conflictCases) {
        expect(
          feedLine({
            timestamp: cts++,
            type: "response_item",
            payload: {
              type: "function_call",
              call_id: cc.id,
              name: "exec_command",
              arguments: JSON.stringify({ command: cc.first }),
            },
          }),
        ).toHaveLength(1);
        expect(
          feedLine({
            timestamp: cts++,
            type: "event_msg",
            payload: {
              type: "exec_command_begin",
              call_id: cc.id,
              command: cc.second,
              cwd: workspaceDir,
            },
          }),
        ).toHaveLength(0);
        expect(
          feedLine({
            timestamp: cts++,
            type: "event_msg",
            payload: {
              type: "exec_command_end",
              call_id: cc.id,
              stdout: cc.secret,
            },
          }),
        ).toHaveLength(0);
      }

      const serialized = JSON.stringify({
        delivered,
        history: session.getRecentEventsForGuest(guest.guestId),
      });
      expect(serialized).toContain("SYNTHETIC_WRAP_ORDER_A_OK");
      expect(serialized).toContain("SYNTHETIC_WRAP_ORDER_B_OK");
      expect(serialized).toContain("SYNTHETIC_WRAP_ENV_OK");
      expect(serialized).toContain("SYNTHETIC_WRAP_ZSH_OK");
      expect(serialized).toContain("SYNTHETIC_WRAP_CMD_OK");
      expect(serialized).toContain("SYNTHETIC_WRAP_PWSH_OK");
      expect(serialized).not.toContain("SYNTHETIC_WRAPPED_ENV_BLOCKED_SECRET");
      for (const cc of conflictCases) {
        expect(serialized).not.toContain(cc.secret);
      }
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("Claude and Codex malformed timestamps fail closed at parser and launcher timestamp gates instead of using Date.now()", async () => {
    const now = Date.now();
    // 1. Unit-level parser checks: malformed timestamps produce NaN while omitted timestamps preserve live/history distinction
    const claudeParser = new ClaudeSessionParser();
    for (const badTs of ["not-a-timestamp", "", null, 1e400, 9_000_000_000_000_000, {}]) {
      const evs = claudeParser.parseLine(
        JSON.stringify({
          type: "assistant",
          uuid: "u-bad-ts",
          cwd: workspaceDir,
          timestamp: badTs,
          message: { role: "assistant", content: "Malformed Claude ts" },
        }),
        now,
      );
      expect(evs).toHaveLength(1);
      expect(Number.isNaN(evs[0]!.ts)).toBe(true);
    }
    const claudeOmittedLive = claudeParser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "u-omit-live",
        cwd: workspaceDir,
        message: { role: "assistant", content: "Omitted Claude ts live" },
      }),
      now + 500,
    );
    expect(claudeOmittedLive[0]!.ts).toBe(now + 500);
    expect(claudeOmittedLive[0]!.tsOmitted).toBeUndefined();

    const claudeOmittedHist = claudeParser.parseLine(
      JSON.stringify({
        type: "assistant",
        uuid: "u-omit-hist",
        cwd: workspaceDir,
        message: { role: "assistant", content: "Omitted Claude ts history" },
      }),
      now + 500,
      { preserveOmittedTimestamp: true },
    );
    expect(claudeOmittedHist[0]!.tsOmitted).toBe(true);
    expect(
      evaluateScope(claudeOmittedHist[0]!, { kind: "session", cutoff: { mode: "from_now", sinceTs: 0 } }),
    ).toEqual({ allowed: false, reason: "before_cutoff" });

    const codexParser = new CodexSessionParser();
    codexParser.parseLine(JSON.stringify({ type: "session_meta", payload: { cwd: workspaceDir } }), now);
    for (const badTs of ["not-a-timestamp", "", null, 1e400, 9_000_000_000_000_000, {}]) {
      const evs = codexParser.parseLine(
        JSON.stringify({
          timestamp: badTs,
          type: "event_msg",
          payload: { type: "agent_message", message: `Malformed Codex ts ${String(badTs)}` },
        }),
        now,
      );
      expect(evs).toHaveLength(1);
      expect(Number.isNaN(evs[0]!.ts)).toBe(true);
    }
    const codexOmittedLive = codexParser.parseLine(
      JSON.stringify({
        type: "event_msg",
        payload: { type: "agent_message", message: "Omitted Codex ts live" },
      }),
      now + 500,
    );
    expect(codexOmittedLive[0]!.ts).toBe(now + 500);
    expect(codexOmittedLive[0]!.tsOmitted).toBeUndefined();

    // 2. End-to-end Launcher `from_now` + `shareAll` tests for Claude
    const claudeDir = join(root, "claude-bad-ts");
    const encoded = workspaceDir.replace(/[^a-zA-Z0-9]/g, "-");
    const claudePath = writeJsonl(
      join(claudeDir, encoded, "malformed-ts.jsonl"),
      now,
      {
        type: "assistant",
        uuid: "u-hist-bad",
        cwd: workspaceDir,
        timestamp: "not-a-timestamp",
        message: { role: "assistant", content: "CLAUDE_HISTORY_MALFORMED_TS_LEAK" },
      },
      {
        type: "assistant",
        uuid: "u-hist-ok",
        cwd: workspaceDir,
        timestamp: now - 5_000,
        message: { role: "assistant", content: "CLAUDE_HISTORY_VALID_OK" },
      },
    );

    const codexDir = join(root, "codex-bad-ts");
    const codexPath = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-malformed-ts.jsonl"),
      now,
      { timestamp: now - 10_000, type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
      {
        timestamp: "not-a-timestamp",
        type: "event_msg",
        payload: { type: "agent_message", message: "CODEX_HISTORY_MALFORMED_TS_LEAK" },
      },
      {
        timestamp: now - 5_000,
        type: "event_msg",
        payload: { type: "agent_message", message: "CODEX_HISTORY_VALID_OK" },
      },
    );

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        codexSessionsDir: codexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    });
    const started = await launcher.start();
    try {
      const client = await bootstrapLauncher(started);
      const listed = (await (await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })).json()) as {
        sessions: Array<{ agent: string; pin: string }>;
      };
      const claudePin = listed.sessions.find((s) => s.agent === "claude")!.pin;
      const codexPin = listed.sessions.find((s) => s.agent === "codex")!.pin;

      const startShare = async (body: Record<string, unknown>) => {
        const res = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: client.postHeaders,
          body: JSON.stringify({ clientRequestId: randomUUID(), ...body }),
        });
        expect(res.status).toBe(200);
        return (await res.json()) as { shareId: string; localUrl: string };
      };

      // 2a. Claude shareAll=true drops malformed-ts historical message while keeping valid historical message
      const claudePrevRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ pin: claudePin, disclosure: "activity_plus_chat" }),
      });
      expect(claudePrevRes.status).toBe(200);
      const claudePrev = (await claudePrevRes.json()) as { previewId: string };
      const claudeHistShare = await startShare({
        target: { kind: "discovered", pin: claudePin },
        admissionMode: "auto",
        shareAll: true,
        previewId: claudePrev.previewId,
      });
      const claudeHistToken = await knockGuest(claudeHistShare.localUrl);
      const claudeHistEvents = JSON.stringify(await fetchGuestEvents(claudeHistShare.localUrl, claudeHistToken));
      expect(claudeHistEvents).toContain("CLAUDE_HISTORY_VALID_OK");
      expect(claudeHistEvents).not.toContain("CLAUDE_HISTORY_MALFORMED_TS_LEAK");

      // 2b. Claude shareAll=false (from_now) excludes delayed malformed-ts messages and malformed-ts tool starts
      const claudeLiveShare = await startShare({
        target: { kind: "discovered", pin: claudePin },
        admissionMode: "auto",
        shareAll: false,
      });
      const claudeLiveToken = await knockGuest(claudeLiveShare.localUrl);
      appendFileSync(
        claudePath,
        [
          JSON.stringify({
            type: "assistant",
            uuid: "u-live-bad-str",
            cwd: workspaceDir,
            timestamp: "not-a-timestamp",
            message: { role: "assistant", content: "CLAUDE_LIVE_BAD_STR_LEAK" },
          }),
          JSON.stringify({
            type: "assistant",
            uuid: "u-live-bad-null",
            cwd: workspaceDir,
            timestamp: null,
            message: {
              role: "assistant",
              content: [{ type: "tool_use", id: "tu-bad-ts-1", name: "Bash", input: { command: "echo SECRET_BAD_TS_CMD" } }],
            },
          }),
          JSON.stringify({
            type: "user",
            uuid: "u-live-bad-res",
            cwd: workspaceDir,
            timestamp: Date.now() + 2_000,
            message: { role: "user", content: [{ type: "tool_result", tool_use_id: "tu-bad-ts-1", content: "ok" }] },
          }),
          JSON.stringify({
            type: "assistant",
            uuid: "u-live-ok",
            cwd: workspaceDir,
            timestamp: Date.now() + 3_000,
            message: { role: "assistant", content: "CLAUDE_LIVE_VALID_OK" },
          }),
        ].join("\n") + "\n",
        "utf8",
      );
      await waitFor(async () =>
        JSON.stringify(await fetchGuestEvents(claudeLiveShare.localUrl, claudeLiveToken)).includes("CLAUDE_LIVE_VALID_OK"),
      );
      const claudeLiveSerialized = JSON.stringify(await fetchGuestEvents(claudeLiveShare.localUrl, claudeLiveToken));
      expect(claudeLiveSerialized).toContain("CLAUDE_LIVE_VALID_OK");
      expect(claudeLiveSerialized).not.toContain("CLAUDE_LIVE_BAD_STR_LEAK");
      expect(claudeLiveSerialized).not.toContain("SECRET_BAD_TS_CMD");

      // 2c. Codex shareAll=true drops malformed-ts historical message while keeping valid historical message
      const codexPrevRes = await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ pin: codexPin, disclosure: "activity_plus_chat" }),
      });
      expect(codexPrevRes.status).toBe(200);
      const codexPrev = (await codexPrevRes.json()) as { previewId: string };
      const codexHistShare = await startShare({
        target: { kind: "discovered", pin: codexPin },
        admissionMode: "auto",
        shareAll: true,
        previewId: codexPrev.previewId,
      });
      const codexHistToken = await knockGuest(codexHistShare.localUrl);
      const codexHistEvents = JSON.stringify(await fetchGuestEvents(codexHistShare.localUrl, codexHistToken));
      expect(codexHistEvents).toContain("CODEX_HISTORY_VALID_OK");
      expect(codexHistEvents).not.toContain("CODEX_HISTORY_MALFORMED_TS_LEAK");

      // 2d. Codex shareAll=false (from_now) excludes delayed malformed-ts messages while admitting valid post-cutoff messages
      const codexLiveShare = await startShare({
        target: { kind: "discovered", pin: codexPin },
        admissionMode: "auto",
        shareAll: false,
      });
      const codexLiveToken = await knockGuest(codexLiveShare.localUrl);
      appendFileSync(
        codexPath,
        [
          JSON.stringify({
            timestamp: "not-a-timestamp",
            type: "event_msg",
            payload: { type: "agent_message", message: "CODEX_LIVE_BAD_STR_LEAK" },
          }),
          JSON.stringify({
            timestamp: null,
            type: "response_item",
            payload: {
              type: "message",
              role: "assistant",
              content: [{ type: "output_text", text: "CODEX_LIVE_BAD_NULL_LEAK" }],
            },
          }),
          JSON.stringify({
            timestamp: Date.now() + 3_000,
            type: "event_msg",
            payload: { type: "agent_message", message: "CODEX_LIVE_VALID_OK" },
          }),
        ].join("\n") + "\n",
        "utf8",
      );
      await waitFor(async () =>
        JSON.stringify(await fetchGuestEvents(codexLiveShare.localUrl, codexLiveToken)).includes("CODEX_LIVE_VALID_OK"),
      );
      const codexLiveSerialized = JSON.stringify(await fetchGuestEvents(codexLiveShare.localUrl, codexLiveToken));
      expect(codexLiveSerialized).toContain("CODEX_LIVE_VALID_OK");
      expect(codexLiveSerialized).not.toContain("CODEX_LIVE_BAD_STR_LEAK");
      expect(codexLiveSerialized).not.toContain("CODEX_LIVE_BAD_NULL_LEAK");
    } finally {
      await launcher.close();
    }
  });

  test("out-of-workspace attachment sourcePath triggers workspace_drift and never shares attachment under auto_share, and malformed Codex turn_context cwd pauses launcher share", async () => {
    const now = Date.now();
    const otherProject = join(root, "other-project-att");
    mkdirSync(otherProject, { recursive: true });
    const foreignAttPath = join(otherProject, "diagram.png");
    writeFileSync(foreignAttPath, "SYNTHETIC_FOREIGN_ATTACHMENT_BYTES", "utf8");
    const syntheticB64 = Buffer.from("SYNTHETIC_FOREIGN_ATTACHMENT_BYTES", "utf8").toString("base64");

    // 1. Attachment sourcePath workspace_drift blocks event BEFORE SharedStreamSession auto_share ingestion
    const autoShareSession = new SharedStreamSession({
      title: "Attachment drift auto_share guard",
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" }, filter: { repoPath: workspaceDir } },
      disclosure: { level: "activity_plus_chat", attachmentPolicy: "auto_share" },
      admissionMode: "auto",
      workspaceRoot: workspaceDir,
    });
    const guest = autoShareSession.knock({ guestName: "AttViewer", agentName: "Reviewer" });
    autoShareSession.approveGuest(guest.guestId);
    const foreignAttEvent = parseGenericEventLine(
      JSON.stringify({
        id: "att-drift-auto",
        ts: now,
        kind: "message",
        role: "assistant",
        text: "See diagram",
        context: { repoPath: workspaceDir },
        attachments: [
          {
            id: "att-foreign-1",
            name: "diagram.png",
            mimeType: "image/png",
            kind: "image",
            sourcePath: foreignAttPath,
            dataBase64: syntheticB64,
          },
        ],
      }),
      1,
    );
    expect(foreignAttEvent).not.toBeNull();
    expect(verifyEventWorkspaceContainment(foreignAttEvent!, workspaceDir)).toEqual({
      allowed: false,
      reason: "workspace_drift",
      offendingPath: foreignAttPath,
    });
    // Even if scope alone were reached, repoPath scope filter also drops it and never shares the attachment.
    expect(autoShareSession.ingest(foreignAttEvent!)).toEqual({ status: "dropped", reason: "repo_mismatch" });
    expect(autoShareSession.getRecentEventsForGuest(guest.guestId)).toEqual([]);
    autoShareSession.stop();

    // 2. End-to-end launcher: generic transcript with out-of-workspace attachment sourcePath triggers workspace_drift pause
    const genericDir = join(workspaceDir, ".peekfeed");
    mkdirSync(genericDir, { mode: 0o700 });
    const genericPath = writeJsonl(
      join(genericDir, "stream.jsonl"),
      now,
      { id: "g-seed", ts: now - 5_000, kind: "message", role: "assistant", text: "Seed", context: { repoPath: workspaceDir } },
    );

    // 3. End-to-end launcher: Codex valid turn_context followed by cwd: null pauses share on next agent message
    const codexDir = join(root, "codex-null-cwd");
    const codexPath = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-null-cwd.jsonl"),
      now,
      { timestamp: now - 12_000, type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
      { timestamp: now - 10_000, type: "turn_context", payload: { cwd: workspaceDir, git: { branch: "main" } } },
    );

    const launcher = new PeekfeedLauncherServer({
      workspaceDir,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "empty-claude"),
        codexSessionsDir: codexDir,
        genericDirs: [genericDir],
        includeDefaultAgentDirs: false,
      },
    });
    const started = await launcher.start();
    try {
      const client = await bootstrapLauncher(started);
      const listed = (await (await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })).json()) as {
        sessions: Array<{ agent: string; pin: string }>;
      };
      const genericPin = listed.sessions.find((s) => s.agent === "generic")!.pin;
      const codexPin = listed.sessions.find((s) => s.agent === "codex")!.pin;

      const startShare = async (body: Record<string, unknown>) => {
        const res = await fetch(`${started.localUrl}/api/launcher/start`, {
          method: "POST",
          headers: client.postHeaders,
          body: JSON.stringify({ clientRequestId: randomUUID(), ...body }),
        });
        expect(res.status).toBe(200);
        return (await res.json()) as { shareId: string; localUrl: string };
      };

      // 2a. Generic live share pauses on out-of-workspace attachment sourcePath
      const genericShare = await startShare({
        target: { kind: "discovered", pin: genericPin },
        admissionMode: "auto",
        shareAll: false,
      });
      const genericToken = await knockGuest(genericShare.localUrl);
      appendFileSync(
        genericPath,
        JSON.stringify({
          id: "g-att-drift-live",
          ts: Date.now() + 2_000,
          kind: "message",
          role: "assistant",
          text: "SHOULD_NOT_PUBLISH_FOREIGN_ATT",
          context: { repoPath: workspaceDir },
          attachments: [
            {
              id: "att-foreign-live",
              name: "diagram.png",
              mimeType: "image/png",
              kind: "image",
              sourcePath: foreignAttPath,
              dataBase64: syntheticB64,
            },
          ],
        }) + "\n",
        "utf8",
      );
      await waitFor(async () => {
        const st = (await (await fetch(`${started.localUrl}/api/launcher/active`, { headers: client.getHeaders })).json()) as {
          active: boolean;
          share?: ActiveShareSummary;
        };
        return st.share?.paused === true && st.share?.pauseReason === "workspace_drift";
      });
      expect(JSON.stringify(await fetchGuestEvents(genericShare.localUrl, genericToken))).not.toContain("SHOULD_NOT_PUBLISH_FOREIGN_ATT");

      // 3a. Codex live share pauses on turn_context cwd: null followed by agent_message
      const codexShare = await startShare({
        target: { kind: "discovered", pin: codexPin },
        admissionMode: "auto",
        shareAll: false,
      });
      const codexToken = await knockGuest(codexShare.localUrl);
      appendFileSync(
        codexPath,
        [
          JSON.stringify({ timestamp: Date.now() + 1_000, type: "turn_context", payload: { cwd: null } }),
          JSON.stringify({
            timestamp: Date.now() + 2_000,
            type: "event_msg",
            payload: { type: "agent_message", message: "SHOULD_NOT_PUBLISH_STALE_CWD" },
          }),
        ].join("\n") + "\n",
        "utf8",
      );
      await waitFor(async () => {
        const st = (await (await fetch(`${started.localUrl}/api/launcher/active`, { headers: client.getHeaders })).json()) as {
          active: boolean;
          share?: ActiveShareSummary;
        };
        return st.share?.paused === true && st.share?.pauseReason === "workspace_drift";
      });
      expect(JSON.stringify(await fetchGuestEvents(codexShare.localUrl, codexToken))).not.toContain("SHOULD_NOT_PUBLISH_STALE_CWD");
    } finally {
      await launcher.close();
    }
  });

  test("Claude simultaneous pending tool and subagent ID collision fails closed in both start orders without leaking raw Read content as a subagent summary", () => {
    const parser = new ClaudeSessionParser();
    const session = new SharedStreamSession({
      publisher: { kind: "claude" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
      workspaceRoot: workspaceDir,
      disclosure: {
        level: "activity_plus_chat",
        includeRawFileContent: false,
        includeRawStdout: false,
        includeSubagentLogs: false,
      },
    });
    const guest = session.knock({ guestName: "Simultaneous Collision Viewer" });
    expect(guest.state).toBe("approved");
    const delivered: ProjectedStreamEvent[] = [];
    const unsubscribe = session.subscribeGuest(guest.guestId, (ev) => delivered.push(ev));

    try {
      const feed = (record: unknown): RawAgentEvent[] => {
        const events = parser.parseLine(JSON.stringify(record));
        for (const ev of events) {
          session.ingest(ev);
        }
        return events;
      };

      // Order 1: Read then Task sharing "collide-read-then-task" while BOTH are pending (no eviction)
      feed({
        type: "assistant",
        uuid: "sim-order1-start",
        cwd: workspaceDir,
        timestamp: 1000,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "collide-read-then-task",
              name: "Read",
              input: { file_path: "src/private-notes.txt" },
            },
            {
              type: "tool_use",
              id: "collide-read-then-task",
              name: "Task",
              input: { description: "Subagent after Read" },
            },
          ],
        },
      });

      // Order 2: Task then Read sharing "collide-task-then-read" while BOTH are pending (no eviction)
      feed({
        type: "assistant",
        uuid: "sim-order2-start",
        cwd: workspaceDir,
        timestamp: 1001,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "collide-task-then-read",
              name: "Task",
              input: { description: "Subagent before Read" },
            },
            {
              type: "tool_use",
              id: "collide-task-then-read",
              name: "Read",
              input: { file_path: "src/private-notes-2.txt" },
            },
          ],
        },
      });

      // Also check Write + Task simultaneous collision in both orders
      feed({
        type: "assistant",
        uuid: "sim-write-order-start",
        cwd: workspaceDir,
        timestamp: 1002,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "collide-write-then-task",
              name: "Write",
              input: { file_path: "src/a.txt", content: "SYNTHETIC_WRITE_CONTENT_A" },
            },
            {
              type: "tool_use",
              id: "collide-write-then-task",
              name: "Task",
              input: { description: "Subagent after Write" },
            },
            {
              type: "tool_use",
              id: "collide-task-then-write",
              name: "Task",
              input: { description: "Subagent before Write" },
            },
            {
              type: "tool_use",
              id: "collide-task-then-write",
              name: "Write",
              input: { file_path: "src/b.txt", content: "SYNTHETIC_WRITE_CONTENT_B" },
            },
          ],
        },
      });

      // Unrelated non-colliding Task and Read must continue working cleanly
      feed({
        type: "assistant",
        uuid: "sim-clean-start",
        cwd: workspaceDir,
        timestamp: 1003,
        message: {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "clean-sub-id",
              name: "Task",
              input: { description: "Clean independent subagent" },
            },
            {
              type: "tool_use",
              id: "clean-read-id",
              name: "Read",
              input: { file_path: "src/public.txt" },
            },
          ],
        },
      });

      // Deliver tool_results for all colliding IDs (including a second tool_result per ID)
      const collidingResults = feed({
        type: "user",
        uuid: "sim-colliding-results",
        cwd: workspaceDir,
        timestamp: 1004,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "collide-read-then-task",
              content: "SYNTHETIC_READ_SECRET_ORDER_READ_THEN_TASK_1",
            },
            {
              type: "tool_result",
              tool_use_id: "collide-read-then-task",
              content: "SYNTHETIC_READ_SECRET_ORDER_READ_THEN_TASK_2",
            },
            {
              type: "tool_result",
              tool_use_id: "collide-task-then-read",
              content: "SYNTHETIC_READ_SECRET_ORDER_TASK_THEN_READ_1",
            },
            {
              type: "tool_result",
              tool_use_id: "collide-task-then-read",
              content: "SYNTHETIC_READ_SECRET_ORDER_TASK_THEN_READ_2",
            },
            {
              type: "tool_result",
              tool_use_id: "collide-write-then-task",
              content: "SYNTHETIC_WRITE_RESULT_SECRET_1",
            },
            {
              type: "tool_result",
              tool_use_id: "collide-task-then-write",
              content: "SYNTHETIC_WRITE_RESULT_SECRET_2",
            },
          ],
        },
      });
      expect(collidingResults).toHaveLength(0);

      // Deliver tool_results for clean independent Task and Read
      const cleanResults = feed({
        type: "user",
        uuid: "sim-clean-results",
        cwd: workspaceDir,
        timestamp: 1005,
        message: {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "clean-sub-id",
              content: "Clean subagent finished cleanly",
            },
            {
              type: "tool_result",
              tool_use_id: "clean-read-id",
              content: "SYNTHETIC_SUPPRESSED_CLEAN_READ_BODY",
            },
          ],
        },
      });
      expect(cleanResults).toHaveLength(2);

      const serialized = JSON.stringify({
        delivered,
        history: session.getRecentEventsForGuest(guest.guestId),
      });
      expect(serialized).not.toContain("SYNTHETIC_READ_SECRET_ORDER_READ_THEN_TASK_1");
      expect(serialized).not.toContain("SYNTHETIC_READ_SECRET_ORDER_READ_THEN_TASK_2");
      expect(serialized).not.toContain("SYNTHETIC_READ_SECRET_ORDER_TASK_THEN_READ_1");
      expect(serialized).not.toContain("SYNTHETIC_READ_SECRET_ORDER_TASK_THEN_READ_2");
      expect(serialized).not.toContain("SYNTHETIC_WRITE_RESULT_SECRET_1");
      expect(serialized).not.toContain("SYNTHETIC_WRITE_RESULT_SECRET_2");
      expect(serialized).not.toContain("SYNTHETIC_WRITE_CONTENT_A");
      expect(serialized).not.toContain("SYNTHETIC_WRITE_CONTENT_B");
      expect(serialized).not.toContain("SYNTHETIC_SUPPRESSED_CLEAN_READ_BODY");
      expect(serialized).toContain("Clean subagent finished cleanly");

      // Only the single non-colliding subagent should have a "done" summary event.
      const doneSubSummaries = delivered.filter(
        (ev) => ev.kind === "subagent_summary" && ev.payload.status === "done",
      );
      expect(doneSubSummaries).toHaveLength(1);
      expect(doneSubSummaries[0]!.kind === "subagent_summary" && doneSubSummaries[0]!.payload.summary).toBe(
        "Clean subagent finished cleanly",
      );
    } finally {
      unsubscribe();
      session.stop();
    }
  });

  test("Antigravity launcher drops rows with explicitly invalid created_at under from_now and delivers subsequent valid rows", async () => {
    const agDir = mkdtempSync(join(root, "ag-invalid-ts-brain-"));
    const now = Date.now();
    writeFileSync(join(workspaceDir, "README.md"), "# synthetic\n", "utf8");
    const agPath = writeJsonl(
      join(agDir, "conv-invalid-ts", ".system_generated", "logs", "transcript.jsonl"),
      now,
      {
        type: "PLANNER_RESPONSE",
        step_index: 1,
        created_at: now - 5_000,
        content: "PRE_CUTOFF_ANTIGRAVITY_HISTORY_SECRET",
        tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "README.md") } }],
      },
    );

    const agLauncher = createLauncher({
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: claudeDir,
        codexSessionsDir: codexDir,
        antigravityBrainDir: agDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    });
    const started = await agLauncher.start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);

    const consentRes = await fetch(`${started.localUrl}/api/launcher/consents`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ agent: "antigravity", path: agDir }),
    });
    expect(consentRes.status).toBe(201);

    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
    const agSess = sessions.find((s) => s.agent === "antigravity");
    expect(agSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: agSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Append buffered/live rows with explicitly invalid timestamps followed by valid rows.
    appendFileSync(
      agPath,
      [
        {
          type: "PLANNER_RESPONSE",
          step_index: 2,
          created_at: "invalid",
          content: "SHOULD_DROP_INVALID_STRING_TS",
        },
        {
          type: "USER_INPUT",
          step_index: 3,
          created_at: null,
          content: "<USER_REQUEST>SHOULD_DROP_NULL_TS</USER_REQUEST>",
        },
        {
          type: "PLANNER_RESPONSE",
          step_index: 4,
          created_at: "",
          content: "SHOULD_DROP_EMPTY_STRING_TS",
        },
        {
          type: "PLANNER_RESPONSE",
          step_index: 5,
          created_at: 1e20,
          content: "SHOULD_DROP_OUT_OF_RANGE_TS",
        },
        {
          type: "PLANNER_RESPONSE",
          step_index: 6,
          created_at: Date.now() + 2_000,
          content: "VALID_POST_CUTOFF_ANTIGRAVITY_ROW",
        },
        {
          type: "PLANNER_RESPONSE",
          step_index: 7,
          content: "OMITTED_TS_LIVE_ANTIGRAVITY_ROW",
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return (
        events.some((e) => e.kind === "chat" && e.payload.text === "VALID_POST_CUTOFF_ANTIGRAVITY_ROW") &&
        events.some((e) => e.kind === "chat" && e.payload.text === "OMITTED_TS_LIVE_ANTIGRAVITY_ROW")
      );
    });

    const serialized = JSON.stringify(events);
    expect(serialized).toContain("VALID_POST_CUTOFF_ANTIGRAVITY_ROW");
    expect(serialized).toContain("OMITTED_TS_LIVE_ANTIGRAVITY_ROW");
    expect(serialized).not.toContain("PRE_CUTOFF_ANTIGRAVITY_HISTORY_SECRET");
    expect(serialized).not.toContain("SHOULD_DROP_INVALID_STRING_TS");
    expect(serialized).not.toContain("SHOULD_DROP_NULL_TS");
    expect(serialized).not.toContain("SHOULD_DROP_EMPTY_STRING_TS");
    expect(serialized).not.toContain("SHOULD_DROP_OUT_OF_RANGE_TS");

    const activeState = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: getHeaders })
    ).json()) as { active: boolean; share?: ActiveShareSummary };
    expect(activeState.active).toBe(true);
    expect(activeState.share?.paused).toBe(false);
  });

  test("Astra re-review Finding 1: shareAll launcher handoff verifies consumed prefix SHA-256 and fails closed on same-length session_meta rewrite", async () => {
    const now = Date.now();
    const privateWorkspaceDir = join(root, "repo-gamma");
    mkdirSync(join(privateWorkspaceDir, ".git"), { recursive: true });
    expect(Buffer.byteLength(privateWorkspaceDir, "utf8")).toBe(Buffer.byteLength(workspaceDir, "utf8"));

    const makeCodexMeta = (cwd: string) =>
      JSON.stringify({
        timestamp: new Date(now - 5_000).toISOString(),
        type: "session_meta",
        payload: { cwd, git: { branch: "feat/public" } },
      }) + "\n";

    const publicMeta = makeCodexMeta(workspaceDir);
    const privateMeta = makeCodexMeta(privateWorkspaceDir);
    expect(Buffer.byteLength(privateMeta, "utf8")).toBe(Buffer.byteLength(publicMeta, "utf8"));

    const historyMsg =
      JSON.stringify({
        timestamp: new Date(now - 4_000).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "Initial public Codex message" },
      }) + "\n";
    const privateLiveMsg =
      JSON.stringify({
        timestamp: new Date(now + 1_000).toISOString(),
        type: "event_msg",
        payload: { type: "agent_message", message: "SYNTHETIC_PRIVATE_LIVE_MSG_STALE_WORKSPACE" },
      }) + "\n";

    // Case A: Complete consumed prefix (`consumedOffset === buffer.length`), same-length in-place
    // rewrite of consumed `session_meta` between preview-verified read and live tailer reopen.
    const transcriptA = join(codexDir, "2026", "12", "07", "codex-shareall-prefix-rewrite-a.jsonl");
    mkdirSync(dirname(transcriptA), { recursive: true });
    const previewContentA = publicMeta + historyMsg;
    const previewBytesA = Buffer.byteLength(previewContentA, "utf8");
    writeFileSync(transcriptA, previewContentA, "utf8");
    utimesSync(transcriptA, now / 1000, now / 1000);
    const beforeStatA = lstatSync(transcriptA);

    let rewroteA = false;
    const startedA = await createLauncher({
      previewReadChunk: (fd, buffer, offset, length, position) => {
        const n = readSync(fd, buffer, offset, length, position);
        if (!rewroteA && position + n >= previewBytesA) {
          rewroteA = true;
          const rwFd = openSync(transcriptA, "r+");
          try {
            const privateBuf = Buffer.from(privateMeta, "utf8");
            writeSync(rwFd, privateBuf, 0, privateBuf.length, 0);
          } finally {
            closeSync(rwFd);
          }
          appendFileSync(transcriptA, privateLiveMsg, "utf8");
        }
        return n;
      },
    }).start();

    const { getHeaders: getA, postHeaders: postA } = await bootstrapLauncher(startedA);
    const { sessions: sessionsA } = (await (
      await fetch(`${startedA.localUrl}/api/launcher/sessions`, { headers: getA })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
    const sessA = sessionsA.find((s) => s.agent === "codex" && s.title.includes("codex-shareall-prefix-rewrite-a"));
    expect(sessA).toBeDefined();

    const previewResA = await fetch(`${startedA.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postA,
      body: JSON.stringify({ pin: sessA!.pin, disclosure: "activity_plus_chat" }),
    });
    expect(previewResA.status).toBe(200);
    const { previewId: previewIdA } = (await previewResA.json()) as { previewId: string };

    const startResA = await fetch(`${startedA.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postA,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessA!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: previewIdA,
      }),
    });
    expect(rewroteA).toBe(true);
    const afterStatA = lstatSync(transcriptA);
    expect(afterStatA.dev).toBe(beforeStatA.dev);
    expect(afterStatA.ino).toBe(beforeStatA.ino);
    expect(afterStatA.size).toBeGreaterThan(beforeStatA.size);
    expect(startResA.status).toBe(409);
    const startBodyA = (await startResA.json()) as { error?: string; code?: string };
    expect(startBodyA.code).toBe("source_changed");

    const activeA = (await (
      await fetch(`${startedA.localUrl}/api/launcher/active`, { headers: getA })
    ).json()) as { active: boolean };
    expect(activeA.active).toBe(false);
    await closeLauncher(launcher);

    // Case B: Transcript with BOTH a complete consumed `session_meta` prefix AND a trailing
    // incomplete partial record (`consumedOffset < buffer.length`). Rewriting the consumed
    // `session_meta` in-place must still fail closed with `source_lost` while keeping the
    // trailing partial record seeded separately.
    const transcriptB = join(codexDir, "2026", "12", "07", "codex-shareall-prefix-rewrite-b.jsonl");
    mkdirSync(dirname(transcriptB), { recursive: true });
    const partialPrefixB =
      '{"timestamp":"' +
      new Date(now - 3_000).toISOString() +
      '","type":"event_msg","payload":{"type":"agent_message","message":"PARTIAL_PREFIX_B_';
    const partialSuffixB = 'COMPLETED_SUFFIX_B"}}\n';
    const previewContentB = publicMeta + partialPrefixB;
    const previewBytesB = Buffer.byteLength(previewContentB, "utf8");
    writeFileSync(transcriptB, previewContentB, "utf8");
    utimesSync(transcriptB, now / 1000, now / 1000);

    let rewroteB = false;
    const startedB = await createLauncher({
      previewReadChunk: (fd, buffer, offset, length, position) => {
        const n = readSync(fd, buffer, offset, length, position);
        if (!rewroteB && position + n >= previewBytesB) {
          rewroteB = true;
          const rwFd = openSync(transcriptB, "r+");
          try {
            const privateBuf = Buffer.from(privateMeta, "utf8");
            writeSync(rwFd, privateBuf, 0, privateBuf.length, 0);
          } finally {
            closeSync(rwFd);
          }
          appendFileSync(transcriptB, partialSuffixB, "utf8");
        }
        return n;
      },
    }).start();

    const { getHeaders: getB, postHeaders: postB } = await bootstrapLauncher(startedB);
    const { sessions: sessionsB } = (await (
      await fetch(`${startedB.localUrl}/api/launcher/sessions`, { headers: getB })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
    const sessB = sessionsB.find((s) => s.agent === "codex" && s.title.includes("codex-shareall-prefix-rewrite-b"));
    expect(sessB).toBeDefined();

    const previewResB = await fetch(`${startedB.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postB,
      body: JSON.stringify({ pin: sessB!.pin, disclosure: "activity_plus_chat" }),
    });
    expect(previewResB.status).toBe(200);
    const { previewId: previewIdB } = (await previewResB.json()) as { previewId: string };

    const startResB = await fetch(`${startedB.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postB,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessB!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: previewIdB,
      }),
    });
    expect(rewroteB).toBe(true);
    expect(startResB.status).toBe(409);
    const startBodyB = (await startResB.json()) as { error?: string; code?: string };
    expect(startBodyB.code).toBe("source_changed");

    const activeB = (await (
      await fetch(`${startedB.localUrl}/api/launcher/active`, { headers: getB })
    ).json()) as { active: boolean };
    expect(activeB.active).toBe(false);
    await closeLauncher(launcher);

    // Positive control: untouched consumed `session_meta` prefix + trailing partial record starts
    // cleanly under `shareAll` and delivers both the completed partial line and subsequent live lines.
    const transcriptOk = join(codexDir, "2026", "12", "07", "codex-shareall-prefix-ok.jsonl");
    mkdirSync(dirname(transcriptOk), { recursive: true });
    writeFileSync(transcriptOk, previewContentB, "utf8");
    utimesSync(transcriptOk, now / 1000, now / 1000);

    const startedOk = await createLauncher().start();
    const { getHeaders: getOk, postHeaders: postOk } = await bootstrapLauncher(startedOk);
    const { sessions: sessionsOk } = (await (
      await fetch(`${startedOk.localUrl}/api/launcher/sessions`, { headers: getOk })
    ).json()) as { sessions: Array<{ pin: string; agent: string; title: string }> };
    const sessOk = sessionsOk.find((s) => s.agent === "codex" && s.title.includes("codex-shareall-prefix-ok"));
    expect(sessOk).toBeDefined();

    const previewResOk = await fetch(`${startedOk.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: postOk,
      body: JSON.stringify({ pin: sessOk!.pin, disclosure: "activity_plus_chat" }),
    });
    expect(previewResOk.status).toBe(200);
    const { previewId: previewIdOk } = (await previewResOk.json()) as { previewId: string };

    const startResOk = await fetch(`${startedOk.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postOk,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: sessOk!.pin },
        admissionMode: "auto",
        shareAll: true,
        previewId: previewIdOk,
      }),
    });
    expect(startResOk.status).toBe(200);
    const shareOk = (await startResOk.json()) as ActiveShareSummary;
    const guestOk = await knockGuest(shareOk.localUrl);

    appendFileSync(transcriptOk, partialSuffixB, "utf8");
    let eventsOk: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      eventsOk = await fetchGuestEvents(shareOk.localUrl, guestOk);
      return eventsOk.some(
        (e) => e.kind === "chat" && e.payload.text === "PARTIAL_PREFIX_B_COMPLETED_SUFFIX_B",
      );
    });
    expect(JSON.stringify(eventsOk)).toContain("PARTIAL_PREFIX_B_COMPLETED_SUFFIX_B");
  });

  test("Astra re-review Finding 2: JsonlFileTailer.openPinnedFd enforces monotonic size across prefix verification (shrink during verification and growth-then-shrink before first drain)", async () => {
    // (a) Shrink during prefix verification (`postVerifyStat.size < fdStat.size` while still
    //     `>= expectedPrefixBytes` and `>= minObservedSize`) must fail closed with SourceLostError.
    const shrinkVerifyPath = join(root, "tailer-shrink-during-prefix-verify.jsonl");
    const prefixLineA = JSON.stringify({ step: 1, tag: "verified-prefix-a" }) + "\n";
    const extraLineA = JSON.stringify({ step: 2, tag: "extra-bytes-present-at-open-fstat" }) + "\n";
    writeFileSync(shrinkVerifyPath, prefixLineA + extraLineA, "utf8");
    const statA = lstatSync(shrinkVerifyPath);
    const prefixLenA = Buffer.byteLength(prefixLineA, "utf8");
    const prefixShaA = createHash("sha256").update(prefixLineA, "utf8").digest("hex");
    const shrunkSizeA = prefixLenA + 5;
    expect(shrunkSizeA).toBeGreaterThan(prefixLenA);
    expect(shrunkSizeA).toBeLessThan(statA.size);

    let shrankDuringVerify = false;
    expect(
      () =>
        new JsonlFileTailer(shrinkVerifyPath, {
          pollIntervalMs: 25,
          pinnedDev: statA.dev,
          pinnedIno: statA.ino,
          startOffset: prefixLenA,
          minObservedSize: prefixLenA,
          expectedPrefixSha256: prefixShaA,
          expectedPrefixBytes: prefixLenA,
          readSync: (fd, buf, off, len, pos) => {
            const n = readSync(fd, buf, off, len, pos);
            if (!shrankDuringVerify) {
              shrankDuringVerify = true;
              truncateSync(shrinkVerifyPath, shrunkSizeA);
            }
            return n;
          },
        }),
    ).toThrow(SourceLostError);
    expect(shrankDuringVerify).toBe(true);

    // (b) Growth during prefix verification (`postVerifyStat.size > fdStat.size`) followed by
    //     truncation back to opening `fdStat.size` before `start()` / first live drain must fail
    //     closed with SourceLostError and emit zero lines.
    const growThenShrinkPath = join(root, "tailer-grow-verify-then-shrink.jsonl");
    const prefixLineB = JSON.stringify({ step: 1, tag: "verified-prefix-b" }) + "\n";
    const line2B = JSON.stringify({ step: 2, tag: "present-at-open-fstat-b" }) + "\n";
    const line3B = JSON.stringify({ step: 3, tag: "appended-during-prefix-verify-b" }) + "\n";
    writeFileSync(growThenShrinkPath, prefixLineB + line2B, "utf8");
    const openStatB = lstatSync(growThenShrinkPath);
    const prefixLenB = Buffer.byteLength(prefixLineB, "utf8");
    const prefixShaB = createHash("sha256").update(prefixLineB, "utf8").digest("hex");

    let grewDuringVerify = false;
    const tailerB = new JsonlFileTailer(growThenShrinkPath, {
      pollIntervalMs: 25,
      pinnedDev: openStatB.dev,
      pinnedIno: openStatB.ino,
      startOffset: prefixLenB,
      minObservedSize: prefixLenB,
      expectedPrefixSha256: prefixShaB,
      expectedPrefixBytes: prefixLenB,
      readSync: (fd, buf, off, len, pos) => {
        const n = readSync(fd, buf, off, len, pos);
        if (!grewDuringVerify) {
          grewDuringVerify = true;
          appendFileSync(growThenShrinkPath, line3B, "utf8");
        }
        return n;
      },
    });
    expect(grewDuringVerify).toBe(true);
    const grownSizeB = lstatSync(growThenShrinkPath).size;
    expect(grownSizeB).toBeGreaterThan(openStatB.size);

    // Truncate back to opening `fdStat.size` (still >= prefixLenB) before `start()` runs its
    // synchronous initial drain.
    truncateSync(growThenShrinkPath, openStatB.size);
    expect(lstatSync(growThenShrinkPath).size).toBe(openStatB.size);

    const emittedB: string[] = [];
    const errorsB: Error[] = [];
    const stopB = tailerB.start(
      (line) => emittedB.push(line),
      (err) => errorsB.push(err),
    );
    try {
      expect(emittedB).toEqual([]);
      expect(errorsB).toHaveLength(1);
      expect(errorsB[0]).toBeInstanceOf(SourceLostError);
    } finally {
      stopB();
    }

    // Positive control: growth during verification WITHOUT subsequent shrink delivers both
    // pre-open and verification-window lines, and preserves the watermark on later polls.
    const growOkPath = join(root, "tailer-grow-verify-ok.jsonl");
    writeFileSync(growOkPath, prefixLineB + line2B, "utf8");
    const openStatOk = lstatSync(growOkPath);
    let grewOk = false;
    const tailerOk = new JsonlFileTailer(growOkPath, {
      pollIntervalMs: 25,
      pinnedDev: openStatOk.dev,
      pinnedIno: openStatOk.ino,
      startOffset: prefixLenB,
      minObservedSize: prefixLenB,
      expectedPrefixSha256: prefixShaB,
      expectedPrefixBytes: prefixLenB,
      readSync: (fd, buf, off, len, pos) => {
        const n = readSync(fd, buf, off, len, pos);
        if (!grewOk) {
          grewOk = true;
          appendFileSync(growOkPath, line3B, "utf8");
        }
        return n;
      },
    });
    expect(grewOk).toBe(true);
    const emittedOk: string[] = [];
    const errorsOk: Error[] = [];
    const stopOk = tailerOk.start(
      (line) => emittedOk.push(line),
      (err) => errorsOk.push(err),
    );
    try {
      expect(errorsOk).toEqual([]);
      expect(emittedOk).toHaveLength(2);
      expect(emittedOk[0]).toContain("present-at-open-fstat-b");
      expect(emittedOk[1]).toContain("appended-during-prefix-verify-b");
    } finally {
      stopOk();
    }
  });

  test("Astra PR #23 Finding 1: delayed pre-cutoff Codex mirror mutating a live pending call's command marks it pre-cutoff even when zero events are emitted", async () => {
    const now = Date.now();
    const secretMirrorCmdA = "SYNTHETIC_DELAYED_MIRROR_CMD_A_4812";
    const secretMirrorCmdB = "SYNTHETIC_DELAYED_MIRROR_CMD_B_4813";
    const secretOmittedExecCmd = "SYNTHETIC_DELAYED_OMITTED_EXEC_CMD_4814";
    const secretOmittedFnCmd = "SYNTHETIC_DELAYED_OMITTED_FN_CMD_4815";
    const rolloutPath = writeJsonl(
      join(codexDir, "2026", "12", "08", "rollout-delayed-mirror-f1.jsonl"),
      now,
      // seq 1: session_meta
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    // Start in from_now mode with default includeRawStdout: false.
    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    // Order A (seq 2-4): live function_call without command -> delayed pre-cutoff exec_command_begin adding command
    //          (same dir -> 0 events emitted!) -> live exec_command_end.
    // Order B (seq 5-7): live exec_command_begin without command -> delayed pre-cutoff function_call adding command
    //          (same dir -> 0 events emitted!) -> live function_call_output.
    // Order C (seq 8-10): live function_call with explicit call_id "codex-9" -> delayed pre-cutoff exec_command_begin
    //          OMITTING call_id at seq 9 (same dir -> 0 events emitted, fallback ID "codex-9") -> live exec_command_end.
    // Order D (seq 11-13): live exec_command_begin with explicit call_id "codex-12" -> delayed pre-cutoff function_call
    //          OMITTING call_id at seq 12 (same dir -> 0 events emitted, fallback ID "codex-12") -> live function_call_output.
    appendFileSync(
      rolloutPath,
      [
        // seq 2
        {
          timestamp: Date.now() + 100,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-delayed-a",
            name: "exec_command",
            arguments: JSON.stringify({ workdir: workspaceDir }),
          },
        },
        // seq 3
        {
          timestamp: now - 10_000,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-delayed-a",
            command: ["echo", secretMirrorCmdA],
            cwd: workspaceDir,
          },
        },
        // seq 4
        {
          timestamp: Date.now() + 200,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "call-delayed-a",
            stdout: "done-a",
          },
        },
        // seq 5
        {
          timestamp: Date.now() + 300,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-delayed-b",
            cwd: workspaceDir,
          },
        },
        // seq 6
        {
          timestamp: now - 9_000,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-delayed-b",
            name: "custom_delayed_tool",
            arguments: JSON.stringify({ command: `echo ${secretMirrorCmdB}`, workdir: workspaceDir }),
          },
        },
        // seq 7
        {
          timestamp: Date.now() + 400,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-delayed-b",
            output: "done-b",
          },
        },
        // seq 8: explicit call_id matching seq 9's parser-generated fallback ID
        {
          timestamp: Date.now() + 410,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "codex-9",
            name: "exec_command",
            arguments: JSON.stringify({ workdir: workspaceDir }),
          },
        },
        // seq 9: delayed pre-cutoff mirror OMITTING call_id -> mutates "codex-9" and emits 0 events
        {
          timestamp: now - 8_000,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            command: ["echo", secretOmittedExecCmd],
            cwd: workspaceDir,
          },
        },
        // seq 10: live completion for "codex-9"
        {
          timestamp: Date.now() + 420,
          type: "event_msg",
          payload: {
            type: "exec_command_end",
            call_id: "codex-9",
            stdout: "done-omitted-exec",
          },
        },
        // seq 11: explicit call_id matching seq 12's parser-generated fallback ID
        {
          timestamp: Date.now() + 430,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "codex-12",
            cwd: workspaceDir,
          },
        },
        // seq 12: delayed pre-cutoff function_call mirror OMITTING call_id -> mutates "codex-12" and emits 0 events
        {
          timestamp: now - 7_000,
          type: "response_item",
          payload: {
            type: "function_call",
            name: "custom_omitted_delayed_tool",
            arguments: JSON.stringify({ command: `echo ${secretOmittedFnCmd}`, workdir: workspaceDir }),
          },
        },
        // seq 13: live completion for "codex-12"
        {
          timestamp: Date.now() + 440,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "codex-12",
            output: "done-omitted-fn",
          },
        },
        // seq 14
        {
          timestamp: Date.now() + 500,
          type: "event_msg",
          payload: { type: "agent_message", message: "FINDING_1_SENTINEL" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "FINDING_1_SENTINEL");
    });

    const completions = events.filter(
      (e) => e.kind === "activity" && e.payload.summary.includes("(completed)"),
    );
    expect(completions).toHaveLength(4);
    for (const completion of completions) {
      expect(completion.kind === "activity" && completion.payload.command).toBeUndefined();
      expect(completion.kind === "activity" && completion.payload.summary).toBe("exec_command (completed)");
    }
    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(secretMirrorCmdA);
    expect(serialized).not.toContain(secretMirrorCmdB);
    expect(serialized).not.toContain(secretOmittedExecCmd);
    expect(serialized).not.toContain(secretOmittedFnCmd);
    expect(serialized).not.toContain("custom_delayed_tool");
    expect(serialized).not.toContain("custom_omitted_delayed_tool");
  });

  test("Astra PR #23 Finding 2: completing a historical Codex call keeps cutoff protection across later changed-directory mirrors", async () => {
    const now = Date.now();
    const secretLiveCompleteCmd = "SYNTHETIC_COMPLETED_LIVE_HIST_CMD_5501";
    const secretPrimedCompleteCmd = "SYNTHETIC_COMPLETED_PRIMED_HIST_CMD_5502";
    const subDir = join(workspaceDir, "sub");
    const subDir2 = join(workspaceDir, "sub2");
    mkdirSync(subDir2, { recursive: true });

    // Direct parser unit check: a late mirror arriving after completion without its own command
    // must never inherit `track.command` from `startedCalls`.
    const unitParser = new CodexSessionParser();
    unitParser.parseLine(JSON.stringify({ timestamp: 1, type: "session_meta", payload: { cwd: workspaceDir } }));
    unitParser.parseLine(
      JSON.stringify({
        timestamp: 2,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "unit-completed-1",
          name: "shell",
          arguments: JSON.stringify({ command: "echo UNIT_HIST_CMD", workdir: workspaceDir }),
        },
      }),
    );
    unitParser.parseLine(
      JSON.stringify({
        timestamp: 3,
        type: "response_item",
        payload: { type: "function_call_output", call_id: "unit-completed-1", output: "ok" },
      }),
    );
    const lateUnitEvents = unitParser.parseLine(
      JSON.stringify({
        timestamp: 4,
        type: "event_msg",
        payload: { type: "exec_command_begin", call_id: "unit-completed-1", cwd: subDir },
      }),
    );
    expect(lateUnitEvents).toHaveLength(1);
    expect(lateUnitEvents[0]!.kind).toBe("tool_call");
    if (lateUnitEvents[0]!.kind === "tool_call") {
      expect(lateUnitEvents[0]!.command).toBeUndefined();
      expect(lateUnitEvents[0]!.summary).not.toContain("UNIT_HIST_CMD");
    }

    // End-to-end launcher check covering BOTH:
    // (a) pre-cutoff start + live sanitized completion + later live changed-directory mirrors (without and with command),
    // (b) pre-cutoff start + pre-cutoff completion (primed) + later live changed-directory mirror.
    const rolloutPath = writeJsonl(
      join(codexDir, "2026", "12", "08", "rollout-completed-mirror-f2.jsonl"),
      now,
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
      {
        timestamp: now - 20_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-hist-live-done",
          name: "custom_hist_tool_a",
          arguments: JSON.stringify({ command: `echo ${secretLiveCompleteCmd}`, workdir: workspaceDir }),
        },
      },
      {
        timestamp: now - 19_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-hist-primed-done",
          name: "custom_hist_tool_b",
          arguments: JSON.stringify({ command: `echo ${secretPrimedCompleteCmd}`, workdir: workspaceDir }),
        },
      },
      {
        timestamp: now - 18_000,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-hist-primed-done",
          output: "primed-out",
        },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      rolloutPath,
      [
        // Complete `call-hist-live-done` live (sanitized).
        {
          timestamp: Date.now() + 100,
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-hist-live-done", output: "ok" },
        },
        // Late changed-directory mirror WITHOUT command.
        {
          timestamp: Date.now() + 200,
          type: "event_msg",
          payload: { type: "exec_command_begin", call_id: "call-hist-live-done", cwd: subDir },
        },
        // Late changed-directory mirror WITH historical command and custom tool name.
        {
          timestamp: Date.now() + 250,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-hist-live-done",
            name: "custom_hist_tool_a",
            arguments: JSON.stringify({ command: `echo ${secretLiveCompleteCmd}`, workdir: subDir2 }),
          },
        },
        // Late changed-directory mirror for already-primed completed call.
        {
          timestamp: Date.now() + 300,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-hist-primed-done",
            name: "custom_hist_tool_b",
            arguments: JSON.stringify({ command: `echo ${secretPrimedCompleteCmd}`, workdir: subDir }),
          },
        },
        {
          timestamp: Date.now() + 400,
          type: "event_msg",
          payload: { type: "agent_message", message: "FINDING_2_SENTINEL" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "FINDING_2_SENTINEL");
    });

    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(secretLiveCompleteCmd);
    expect(serialized).not.toContain(secretPrimedCompleteCmd);
    expect(serialized).not.toContain("custom_hist_tool_a");
    expect(serialized).not.toContain("custom_hist_tool_b");
    const activities = events.filter((e) => e.kind === "activity");
    expect(activities.length).toBeGreaterThanOrEqual(3);
    for (const act of activities) {
      expect(act.kind === "activity" && act.payload.command).toBeUndefined();
    }

    // Rollover case: tracker capacity of 1 while parser retains >1 completed historical calls.
    // Two sequential historical calls evict the first completed ID from `completedCodexToolIds`
    // without overflowing `pendingToolIds`; a live changed-directory mirror for the first call
    // must STILL be recognized as historical while a fresh live call stays visible.
    const rolloverCodexDir = join(root, "codex-completed-rollover");
    const secretRolloverCmd1 = "SYNTHETIC_ROLLOVER_HIST_CMD_5503";
    const secretRolloverCmd2 = "SYNTHETIC_ROLLOVER_HIST_CMD_5504";
    const liveFreshCmd = "SYNTHETIC_LIVE_AFTER_ROLLOVER_5505";
    const rolloverPath = writeJsonl(
      join(rolloverCodexDir, "2026", "12", "08", "rollout-completed-rollover.jsonl"),
      now,
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
      {
        timestamp: now - 25_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-roll-hist-1",
          name: "custom_rollover_tool_1",
          arguments: JSON.stringify({ command: `echo ${secretRolloverCmd1}`, workdir: workspaceDir }),
        },
      },
      {
        timestamp: now - 24_000,
        type: "response_item",
        payload: { type: "function_call_output", call_id: "call-roll-hist-1", output: "ok-1" },
      },
      {
        timestamp: now - 23_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-roll-hist-2",
          name: "custom_rollover_tool_2",
          arguments: JSON.stringify({ command: `echo ${secretRolloverCmd2}`, workdir: workspaceDir }),
        },
      },
      {
        timestamp: now - 22_000,
        type: "response_item",
        payload: { type: "function_call_output", call_id: "call-roll-hist-2", output: "ok-2" },
      },
    );

    const rolloverLauncher = createLauncher({
      maxPreCutoffTrackerIds: 1,
      discoverOptions: {
        workspaceDir,
        claudeProjectsDir: join(root, "claude-empty-rollover"),
        codexSessionsDir: rolloverCodexDir,
        genericDirs: [],
        includeDefaultAgentDirs: false,
      },
    });
    const rolloverStarted = await rolloverLauncher.start();
    const rolloverAuth = await bootstrapLauncher(rolloverStarted);
    const rolloverSessions = (await (
      await fetch(`${rolloverStarted.localUrl}/api/launcher/sessions`, { headers: rolloverAuth.getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const rolloverSess = rolloverSessions.sessions.find((s) => s.agent === "codex");
    expect(rolloverSess).toBeDefined();

    const rolloverStartRes = await fetch(`${rolloverStarted.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: rolloverAuth.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: rolloverSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(rolloverStartRes.status).toBe(200);
    const rolloverShare = (await rolloverStartRes.json()) as ActiveShareSummary;
    const rolloverGuestToken = await knockGuest(rolloverShare.localUrl);

    appendFileSync(
      rolloverPath,
      [
        // Late changed-directory mirror for `call-roll-hist-1` whose ID was evicted from tracker's completed set.
        {
          timestamp: Date.now() + 100,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-roll-hist-1",
            name: "custom_rollover_tool_1",
            arguments: JSON.stringify({ command: `echo ${secretRolloverCmd1}`, workdir: subDir }),
          },
        },
        // Unrelated fresh live call must remain intact.
        {
          timestamp: Date.now() + 200,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-roll-live-3",
            name: "shell",
            arguments: JSON.stringify({ command: `echo ${liveFreshCmd}`, workdir: subDir }),
          },
        },
        {
          timestamp: Date.now() + 300,
          type: "event_msg",
          payload: { type: "agent_message", message: "FINDING_2_ROLLOVER_SENTINEL" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let rolloverEvents: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      rolloverEvents = await fetchGuestEvents(rolloverShare.localUrl, rolloverGuestToken);
      return rolloverEvents.some((e) => e.kind === "chat" && e.payload.text === "FINDING_2_ROLLOVER_SENTINEL");
    });

    const rolloverSerialized = JSON.stringify(rolloverEvents);
    expect(rolloverSerialized).not.toContain(secretRolloverCmd1);
    expect(rolloverSerialized).not.toContain(secretRolloverCmd2);
    expect(rolloverSerialized).not.toContain("custom_rollover_tool_1");
    expect(rolloverSerialized).not.toContain("custom_rollover_tool_2");
    expect(rolloverSerialized).toContain(liveFreshCmd);

    // Standalone PreCutoffPendingTracker without parser callback also fails closed on completed-ID overflow.
    const standaloneTracker = new PreCutoffPendingTracker("codex", { maxPreCutoffPendingIds: 1 });
    const standaloneParser = new CodexSessionParser();
    standaloneParser.parseLine(JSON.stringify({ timestamp: 1, type: "session_meta", payload: { cwd: workspaceDir } }));
    for (const cid of ["s-1", "s-2"]) {
      const startLine = JSON.stringify({
        timestamp: 2,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: cid,
          name: `custom_${cid}`,
          arguments: JSON.stringify({ command: `echo SECRET_${cid}`, workdir: workspaceDir }),
        },
      });
      standaloneTracker.observePreCutoffRecord(startLine, standaloneParser.parseLine(startLine));
      const endLine = JSON.stringify({
        timestamp: 3,
        type: "response_item",
        payload: { type: "function_call_output", call_id: cid, output: "ok" },
      });
      standaloneTracker.observePreCutoffRecord(endLine, standaloneParser.parseLine(endLine));
    }
    const lateLine = JSON.stringify({
      timestamp: 100,
      type: "response_item",
      payload: {
        type: "function_call",
        call_id: "s-1",
        name: "custom_s-1",
        arguments: JSON.stringify({ command: "echo SECRET_s-1", workdir: subDir }),
      },
    });
    const sanitizedLate = standaloneTracker.sanitizeLiveEvents(lateLine, standaloneParser.parseLine(lateLine));
    expect(sanitizedLate).toHaveLength(1);
    expect(JSON.stringify(sanitizedLate)).not.toContain("SECRET_s-1");
    expect(JSON.stringify(sanitizedLate)).not.toContain("custom_s-1");
  });

  test("Astra PR #23 Finding 3: pre-cutoff sanitization enforces full session blocklist with working-directory context before stripping command (blocks relative `cat config` under `.kube` and symlink operands with raw stdout enabled)", async () => {
    const now = Date.now();
    const kubeDir = join(workspaceDir, ".kube");
    const subDir = join(workspaceDir, "sub");
    mkdirSync(kubeDir, { recursive: true });
    writeFileSync(join(kubeDir, "config"), "apiVersion: v1\nkind: Config\n", "utf8");
    const kubeSymlinkName = "kube-link";
    const kubeSymlinkPath = join(subDir, kubeSymlinkName);
    if (process.platform !== "win32") {
      symlinkSync(join(kubeDir, "config"), kubeSymlinkPath);
    }
    const syntheticKubeSecret = "SYNTHETIC_KUBE_CONFIG_STDOUT_7741";
    const syntheticSymlinkSecret = "SYNTHETIC_KUBE_SYMLINK_STDOUT_7743";
    const syntheticAssignSymlinkSecret = "SYNTHETIC_KUBE_ASSIGN_SYMLINK_STDOUT_7744";
    const syntheticSafeStdout = "SYNTHETIC_SAFE_SUBDIR_STDOUT_7742";

    const initialRecords: unknown[] = [
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
      // Pre-cutoff call running `cat config` inside in-workspace `.kube` directory (matches **/.kube/config).
      {
        timestamp: now - 20_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-pre-kube-rel",
          name: "shell",
          arguments: JSON.stringify({ command: "cat config", workdir: kubeDir }),
        },
      },
      // Positive control: pre-cutoff safe call running `cat config` in safe `sub` directory (non-existent file).
      {
        timestamp: now - 19_000,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-pre-safe-rel",
          name: "shell",
          arguments: JSON.stringify({ command: "cat config", workdir: subDir }),
        },
      },
    ];
    if (process.platform !== "win32") {
      // Pre-cutoff call referencing an ordinary-looking filename in `sub` that symlinks to `.kube/config`.
      initialRecords.push(
        {
          timestamp: now - 18_500,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-pre-kube-symlink",
            name: "shell",
            arguments: JSON.stringify({ command: `cat ${kubeSymlinkName}`, workdir: subDir }),
          },
        },
        // Pre-cutoff call referencing the symlink via an env/flag assignment RHS.
        {
          timestamp: now - 18_000,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-pre-kube-assign-symlink",
            name: "shell",
            arguments: JSON.stringify({
              command: `KUBECONFIG=${kubeSymlinkName} kubectl get pods`,
              workdir: subDir,
            }),
          },
        },
      );
    }

    const rolloutPath = writeJsonl(
      join(codexDir, "2026", "12", "08", "rollout-kube-relative-f3.jsonl"),
      now,
      ...initialRecords,
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;

    // Enable raw stdout disclosure via host control endpoint.
    const discRes = await fetch(`${started.localUrl}/api/host/shares/${share.shareId}/disclosure`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ includeRawStdout: true }),
    });
    expect(discRes.status).toBe(200);

    const guestToken = await knockGuest(share.localUrl);

    const liveCompletions: unknown[] = [
      {
        timestamp: Date.now() + 100,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-pre-kube-rel",
          output: syntheticKubeSecret,
        },
      },
      {
        timestamp: Date.now() + 200,
        type: "response_item",
        payload: {
          type: "function_call_output",
          call_id: "call-pre-safe-rel",
          output: syntheticSafeStdout,
        },
      },
    ];
    if (process.platform !== "win32") {
      liveCompletions.push(
        {
          timestamp: Date.now() + 220,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-pre-kube-symlink",
            output: syntheticSymlinkSecret,
          },
        },
        {
          timestamp: Date.now() + 240,
          type: "response_item",
          payload: {
            type: "function_call_output",
            call_id: "call-pre-kube-assign-symlink",
            output: syntheticAssignSymlinkSecret,
          },
        },
      );
    }
    liveCompletions.push({
      timestamp: Date.now() + 300,
      type: "event_msg",
      payload: { type: "agent_message", message: "FINDING_3_SENTINEL" },
    });

    appendFileSync(
      rolloutPath,
      liveCompletions.map((r) => JSON.stringify(r) + "\n").join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "FINDING_3_SENTINEL");
    });

    const serialized = JSON.stringify(events);
    // Blocked `.kube/config` calls (direct relative and symlink operands) and their raw stdout MUST be dropped completely.
    expect(serialized).not.toContain(syntheticKubeSecret);
    expect(serialized).not.toContain(syntheticSymlinkSecret);
    expect(serialized).not.toContain(syntheticAssignSymlinkSecret);
    // Safe positive control completion MUST still be delivered (sanitized, with its synthetic stdout).
    expect(serialized).toContain(syntheticSafeStdout);
    const completions = events.filter(
      (e) => e.kind === "activity" && e.payload.summary.includes("(completed)"),
    );
    expect(completions).toHaveLength(1);
    expect(completions[0]!.kind === "activity" && completions[0]!.payload.summary).toBe("shell (completed)");
    expect(completions[0]!.kind === "activity" && completions[0]!.payload.command).toBeUndefined();
  });

  test("Astra PR #23 Finding 4: live changed-directory mirror inheriting metadata from a blocked start carries accumulated paths so both starts stay absent while unrelated allowed calls remain visible", async () => {
    const now = Date.now();
    const subDir = join(workspaceDir, "sub");
    const sshDir = join(workspaceDir, ".ssh");
    const kubeDir = join(workspaceDir, ".kube");
    mkdirSync(sshDir, { recursive: true });
    mkdirSync(kubeDir, { recursive: true });
    const blockedFileCmd = "SYNTHETIC_BLOCKED_FILE_START_CMD_9101";
    const blockedDirCmd = "SYNTHETIC_BLOCKED_DIR_START_CMD_9102";
    const allowedControlCmd = "SYNTHETIC_ALLOWED_LIVE_CALL_9103";

    const rolloutPath = writeJsonl(
      join(codexDir, "2026", "12", "08", "rollout-blocked-start-mirror-f4.jsonl"),
      now,
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "main" } },
      },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ pin: string; agent: string }> };
    const codexSess = sessions.find((s) => s.agent === "codex");
    expect(codexSess).toBeDefined();

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexSess!.pin },
        admissionMode: "auto",
        shareAll: false,
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      rolloutPath,
      [
        // Case A: blocked file_path (`.env`) on start 1 -> changed-dir mirror in `sub` inheriting name + command.
        {
          timestamp: Date.now() + 100,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-blocked-file-1",
            name: "custom_blocked_file_tool",
            arguments: JSON.stringify({
              file_path: ".env",
              command: `echo ${blockedFileCmd}`,
              workdir: workspaceDir,
            }),
          },
        },
        {
          timestamp: Date.now() + 120,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-blocked-file-1",
            cwd: subDir,
          },
        },
        // Case B: blocked working directory (`.ssh`) on start 1 -> changed-dir mirror in `sub` inheriting name + command.
        {
          timestamp: Date.now() + 140,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-blocked-dir-2",
            name: "custom_blocked_dir_tool",
            arguments: JSON.stringify({
              command: `echo ${blockedDirCmd}`,
              workdir: sshDir,
            }),
          },
        },
        {
          timestamp: Date.now() + 160,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-blocked-dir-2",
            cwd: subDir,
          },
        },
        // Case C: context-dependent blocked command (`cat config` under `.kube`) on start 1 -> changed-dir mirror in `sub`.
        {
          timestamp: Date.now() + 180,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-blocked-kube-3",
            name: "custom_blocked_kube_tool",
            arguments: JSON.stringify({
              command: "cat config",
              workdir: kubeDir,
            }),
          },
        },
        {
          timestamp: Date.now() + 200,
          type: "event_msg",
          payload: {
            type: "exec_command_begin",
            call_id: "call-blocked-kube-3",
            cwd: subDir,
          },
        },
        // Positive control: unrelated allowed live call in `sub` must remain visible.
        {
          timestamp: Date.now() + 220,
          type: "response_item",
          payload: {
            type: "function_call",
            call_id: "call-allowed-control-4",
            name: "shell",
            arguments: JSON.stringify({
              command: `echo ${allowedControlCmd}`,
              workdir: subDir,
            }),
          },
        },
        {
          timestamp: Date.now() + 250,
          type: "event_msg",
          payload: { type: "agent_message", message: "FINDING_4_SENTINEL" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "FINDING_4_SENTINEL");
    });

    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(blockedFileCmd);
    expect(serialized).not.toContain(blockedDirCmd);
    expect(serialized).not.toContain("custom_blocked_file_tool");
    expect(serialized).not.toContain("custom_blocked_dir_tool");
    expect(serialized).not.toContain("custom_blocked_kube_tool");
    expect(serialized).not.toContain("cat config");

    const activities = events.filter((e) => e.kind === "activity");
    expect(activities).toHaveLength(1);
    expect(activities[0]!.kind === "activity" && activities[0]!.payload.command).toBe(
      `echo ${allowedControlCmd}`,
    );
  });

  test("Codex from_now launcher preserves dated post-cutoff mirrors after primed/pre-cutoff/bad-ts copies and drops mixed-case developer/unrecognized roles", async () => {
    const now = Date.now();
    const rolloutPath = writeJsonl(
      join(codexDir, "2026", "12", "06", "rollout-mirror-role-e2e.jsonl"),
      now,
      { timestamp: now - 10_000, type: "session_meta", payload: { cwd: workspaceDir, git: { branch: "main" } } },
      // Primed pre-cutoff event_msg whose dated response_item mirror arrives live post-cutoff.
      { timestamp: now - 5_000, type: "event_msg", payload: { type: "agent_message", message: "SYNTHETIC_PRIMED_THEN_LIVE" } },
    );

    const started = await createLauncher().start();
    const { getHeaders, postHeaders } = await bootstrapLauncher(started);
    const listed = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: getHeaders })
    ).json()) as { sessions: Array<{ agent: string; pin: string }> };
    const codexPin = listed.sessions.find((s) => s.agent === "codex")!.pin;

    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: codexPin },
        admissionMode: "auto",
        shareAll: false,
        disclosure: "activity_plus_chat",
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const guestToken = await knockGuest(share.localUrl);

    const liveBase = Date.now() + 1_000;
    appendFileSync(
      rolloutPath,
      [
        // 1. Live dated mirror of primed pre-cutoff message MUST be delivered.
        {
          timestamp: liveBase,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "SYNTHETIC_PRIMED_THEN_LIVE" }],
          },
        },
        // 2. Live invalid-timestamp event_msg + valid dated response_item mirror -> valid copy MUST be delivered.
        {
          timestamp: "bad",
          type: "event_msg",
          payload: { type: "agent_message", message: "SYNTHETIC_BAD_TS_THEN_VALID" },
        },
        {
          timestamp: liveBase + 100,
          type: "response_item",
          payload: {
            type: "message",
            role: "assistant",
            content: [{ type: "output_text", text: "SYNTHETIC_BAD_TS_THEN_VALID" }],
          },
        },
        // 3. Live delayed pre-cutoff response_item + post-cutoff event_msg mirror -> post-cutoff copy MUST be delivered.
        {
          timestamp: now - 2_000,
          type: "response_item",
          payload: {
            type: "message",
            role: "user",
            content: [{ type: "input_text", text: "SYNTHETIC_DELAYED_PRE_THEN_POST" }],
          },
        },
        {
          timestamp: liveBase + 200,
          type: "event_msg",
          payload: { type: "user_message", message: "SYNTHETIC_DELAYED_PRE_THEN_POST" },
        },
        // 4. Padded mixed-case developer/system and unrecognized explicit roles MUST NOT reach guests.
        {
          timestamp: liveBase + 300,
          type: "response_item",
          payload: {
            type: "message",
            role: " Developer ",
            content: [{ type: "output_text", text: "SYNTHETIC_DEV_HIDDEN" }],
          },
        },
        {
          timestamp: liveBase + 310,
          type: "response_item",
          payload: {
            type: "message",
            role: "SYSTEM",
            content: [{ type: "output_text", text: "SYNTHETIC_SYS_HIDDEN" }],
          },
        },
        {
          timestamp: liveBase + 320,
          type: "response_item",
          payload: {
            type: "message",
            role: " tool ",
            content: [{ type: "output_text", text: "SYNTHETIC_TOOL_ROLE_HIDDEN" }],
          },
        },
        {
          timestamp: liveBase + 400,
          type: "event_msg",
          payload: { type: "agent_message", message: "SYNTHETIC_E2E_SENTINEL" },
        },
      ]
        .map((r) => JSON.stringify(r) + "\n")
        .join(""),
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "chat" && e.payload.text === "SYNTHETIC_E2E_SENTINEL");
    });

    const chatTexts = events
      .filter((e): e is Extract<ProjectedStreamEvent, { kind: "chat" }> => e.kind === "chat")
      .map((e) => `${e.payload.role}:${e.payload.text}`);
    expect(chatTexts).toEqual([
      "assistant:SYNTHETIC_PRIMED_THEN_LIVE",
      "assistant:SYNTHETIC_BAD_TS_THEN_VALID",
      "user:SYNTHETIC_DELAYED_PRE_THEN_POST",
      "assistant:SYNTHETIC_E2E_SENTINEL",
    ]);
    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain("SYNTHETIC_DEV_HIDDEN");
    expect(serialized).not.toContain("SYNTHETIC_SYS_HIDDEN");
    expect(serialized).not.toContain("SYNTHETIC_TOOL_ROLE_HIDDEN");
  });
});
