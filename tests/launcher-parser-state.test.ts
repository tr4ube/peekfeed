import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { request } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ClaudeCodeAdapter } from "../src/adapters/claude.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import { JsonlFileTailer } from "../src/adapters/jsonl-tailer.ts";
import type { ProjectedStreamEvent, RawAgentEvent } from "../src/core/model.ts";
import { PeekfeedPublisherMcpServer } from "../src/mcp/publisher-server.ts";
import {
  PeekfeedLauncherServer,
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

beforeEach(() => {
  root = mkdtempSync(fileURLToPath(new URL("../.test-launcher-parser-state-", import.meta.url)));
  workspaceDir = join(root, "repo-alpha");
  otherWorkspaceDir = join(root, "repo-beta");
  claudeDir = join(root, "claude-projects");
  codexDir = join(root, "codex-sessions");
  mkdirSync(join(workspaceDir, ".git"), { recursive: true });
  mkdirSync(join(workspaceDir, "sub"), { recursive: true });
  mkdirSync(join(otherWorkspaceDir, ".git"), { recursive: true });
});

afterEach(async () => {
  try {
    await launcher?.close();
  } finally {
    launcher = undefined;
    rmSync(root, { recursive: true, force: true });
  }
});

function createLauncher(overrides: Partial<LauncherServerOptions> = {}): PeekfeedLauncherServer {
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
    controlFilePath: join(root, "runtime", "peekfeed", "launcher.json"),
    renderHtml: renderLauncherPickerHtml,
    tunnelBinaryPath: join(root, "absent-cloudflared"),
    verifyRetryDelayMs: 10,
    ...overrides,
  });
  return launcher;
}

describe("launcher shared history + live parser state", () => {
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

  test("Codex shareAll=false (from_now) primes pre-cutoff state: emits live completion and detects drift on out-of-workspace pre-cutoff call", async () => {
    const now = Date.now();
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
          arguments: JSON.stringify({ command: "echo ready" }),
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

    // Append live completion for pre-cutoff call + live relative file call
    appendFileSync(
      inWsRollout,
      [
        {
          timestamp: Date.now() + 200,
          type: "response_item",
          payload: { type: "function_call_output", call_id: "call-pre-ok", output: "ready" },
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

    expect(events.some((e) => e.kind === "activity" && e.payload.summary.includes("echo ready") && e.payload.summary.includes("completed"))).toBe(true);
    const liveRead = events.find((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    expect(liveRead?.payload.filePath).toBe("sub/live.ts");

    await launcher!.close();
    launcher = undefined;

    // Now test pre-cutoff out-of-workspace call completing live -> must NOT trip drift on start,
    // and MUST trip workspace_drift when the live completion arrives.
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
          arguments: JSON.stringify({ command: "ls", workdir: otherWorkspaceDir }),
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

  test("Codex shareAll=false primes session_meta from the first 64 KiB even when file exceeds maxPreviewBytes", async () => {
    const largeCodexDir = join(root, "codex-large");
    const now = Date.now();
    const padding = "x".repeat(400);
    const records: unknown[] = [
      {
        timestamp: now - 30_000,
        type: "session_meta",
        payload: { cwd: workspaceDir, git: { branch: "feat/large-prime" } },
      },
    ];
    for (let i = 0; i < 20; i += 1) {
      records.push({
        timestamp: now - 20_000 + i,
        type: "response_item",
        payload: { type: "message", role: "assistant", content: [{ type: "output_text", text: `pad-${i}-${padding}` }] },
      });
    }
    const rolloutPath = writeJsonl(
      join(largeCodexDir, "2026", "12", "06", "rollout-large.jsonl"),
      now,
      ...records,
    );

    // Set maxPreviewBytes smaller than the rollout file (> 8 KiB) to exercise the bounded prefix-priming path.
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
    const guestToken = await knockGuest(share.localUrl);

    appendFileSync(
      rolloutPath,
      JSON.stringify({
        timestamp: Date.now() + 200,
        type: "response_item",
        payload: {
          type: "function_call",
          call_id: "call-large-live",
          name: "read_file",
          arguments: JSON.stringify({ workdir: "sub", file_path: "primed.ts" }),
        },
      }) + "\n",
      "utf8",
    );

    let events: ProjectedStreamEvent[] = [];
    await waitFor(async () => {
      events = await fetchGuestEvents(share.localUrl, guestToken);
      return events.some((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    });

    const liveRead = events.find((e) => e.kind === "activity" && e.payload.toolName === "read_file");
    expect(liveRead?.payload.filePath).toBe("sub/primed.ts");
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

    // No active share -> 409 (and Origin rejected with 403)
    const noShareRes = await fetch(`${started.localUrl}/api/host/state`);
    expect(noShareRes.status).toBe(409);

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

    // Stop share -> GET /api/host/state returns 409 again
    const stopRes = await fetch(`${started.localUrl}/api/host/shares/${share.shareId}/stop`, {
      method: "POST",
      headers: postHeaders,
      body: "{}",
    });
    expect(stopRes.status).toBe(200);

    const afterStop = await fetch(`${started.localUrl}/api/host/state`, {
      headers: { Authorization: `Bearer ${hostMeta.hostToken}` },
    });
    expect(afterStop.status).toBe(409);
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
});
