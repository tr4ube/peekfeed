import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { DirectoryConsentStore } from "../src/adapters/consents.ts";
import {
  discoverSessions,
  pickBestWorkspaceSession,
  type DiscoveredSession,
} from "../src/adapters/discover.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import { SourceLostError } from "../src/adapters/jsonl-tailer.ts";
import { createTranscriptAdapter, parseCliArgs, runShare } from "../src/cli.ts";
import { loadEnvLiteralsFromDirectory } from "../src/security/env-masker.ts";
import {
  PeekfeedLauncherServer,
  type ActiveShareSummary,
  type LauncherAddress,
  type LauncherServerOptions,
} from "../src/server/launcher.ts";

const SECRET = "synthetic-workspace-literal";
const api = "/api/launcher";

function writeJsonl(path: string, updatedAt: number, ...records: unknown[]): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, records.map((record) => JSON.stringify(record) + "\n").join(""));
  utimesSync(path, updatedAt / 1000, updatedAt / 1000);
  return path;
}

function claudeMessage(cwd: string, uuid: string, content: string, gitBranch = "main") {
  return { type: "assistant", uuid, cwd, gitBranch, timestamp: Date.now(), message: { content } };
}

function fixture(root: string) {
  const workspaceDir = join(root, "repo");
  const foreignWorkspace = join(root, "repo2");
  mkdirSync(workspaceDir, { mode: 0o755 });
  mkdirSync(join(workspaceDir, "subdir"), { recursive: true, mode: 0o755 });
  mkdirSync(foreignWorkspace, { recursive: true, mode: 0o755 });
  const claudeProjectsDir = join(root, "claude-projects");
  const codexSessionsDir = join(root, "codex-sessions");
  const genericDirs = [join(root, "generic")];
  const workspaceStreamDir = join(workspaceDir, ".peekfeed");
  mkdirSync(workspaceStreamDir, { recursive: true, mode: 0o700 });
  const encodedProject = workspaceDir.replace(/[^a-zA-Z0-9]/g, "-");
  const claudePath = writeJsonl(join(claudeProjectsDir, encodedProject, "claude-local.jsonl"), 20_000,
    claudeMessage(workspaceDir, "claude-message", `Claude workspace history: ${SECRET}`, "/home/synthetic-user/private"),
  );
  const codexPath = writeJsonl(join(codexSessionsDir, "2026", "12", "06", "rollout-local.jsonl"), 30_000,
    { type: "session_meta", payload: { cwd: join(workspaceDir, "subdir"), git: { branch: "feature/picker" } } },
    { type: "event_msg", payload: { type: "agent_message", message: `Codex workspace history: ${SECRET}` } },
  );
  const foreignPath = writeJsonl(join(claudeProjectsDir, encodedProject, "claude-foreign.jsonl"), 90_000,
    claudeMessage(foreignWorkspace, "foreign-message", "Foreign session"),
  );
  const encodedPath = writeJsonl(join(claudeProjectsDir, encodedProject, "claude-encoded.jsonl"), 10_000,
    { type: "summary", summary: "Claude session without cwd" },
  );
  const genericPath = writeJsonl(join(workspaceStreamDir, "custom.jsonl"), 25_000,
    { id: "custom-message", ts: Date.now(), kind: "message", role: "assistant", text: `Generic history: ${SECRET}` },
  );
  writeJsonl(join(genericDirs[0]!, "external.jsonl"), 80_000);
  writeJsonl(join(workspaceStreamDir, "host.json"), 70_000);
  writeJsonl(join(workspaceStreamDir, "notes.txt"), 60_000);
  writeFileSync(join(workspaceDir, ".env"), `DUMMY_SECRET=${SECRET}\n`);
  return {
    workspaceDir, foreignWorkspace, claudePath, codexPath, foreignPath, encodedPath, genericPath,
    discoverOptions: { workspaceDir, homeDir: root, claudeProjectsDir, codexSessionsDir, genericDirs, includeDefaultAgentDirs: false },
  };
}

function get(url: string, headers: Record<string, string> = {}) {
  return fetch(url, { headers, signal: AbortSignal.timeout(2000) });
}

function post(url: string, body: unknown, headers: Record<string, string> = {}) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(2000),
  });
}

async function bootstrapClient(started: LauncherAddress): Promise<{
  bearer: string;
  getHeaders: Record<string, string>;
  postHeaders: Record<string, string>;
}> {
  const res = await post(
    `${started.localUrl}${api}/bootstrap`,
    { bootstrap: started.bootstrapToken },
    { Origin: started.localUrl, "Sec-Fetch-Site": "same-origin" },
  );
  expect(res.status).toBe(200);
  const { sessionBearer } = (await res.json()) as { sessionBearer: string };
  return {
    bearer: sessionBearer,
    getHeaders: { Authorization: `Bearer ${sessionBearer}`, "Sec-Fetch-Site": "same-origin" },
    postHeaders: {
      Authorization: `Bearer ${sessionBearer}`,
      Origin: started.localUrl,
      "Sec-Fetch-Site": "same-origin",
    },
  };
}

async function launch(
  url: string,
  body: Record<string, unknown>,
  postHeaders: Record<string, string>,
): Promise<ActiveShareSummary> {
  const response = await post(
    `${url}${api}/start`,
    { clientRequestId: randomUUID(), ...body },
    postHeaders,
  );
  expect(response.status).toBe(200);
  return response.json();
}

async function knock(share: ActiveShareSummary): Promise<Record<string, string>> {
  const response = await post(`${share.localUrl}/api/knock`, { guestName: "Synthetic guest" });
  expect(response.status).toBe(201);
  const { guestToken, state } = await response.json();
  expect(state).toBe("approved");
  return { Authorization: `Bearer ${guestToken}` };
}

async function getEvents(share: ActiveShareSummary, guestHeaders: Record<string, string>) {
  const response = await get(`${share.localUrl}/api/stream/events`, guestHeaders);
  expect(response.status).toBe(200);
  const { events } = await response.json();
  return events;
}

function readHostMetaHeaders(workspaceDir: string): Record<string, string> {
  const meta = JSON.parse(readFileSync(join(workspaceDir, ".peekfeed", "host.json"), "utf8")) as {
    hostToken: string;
  };
  expect(meta.hostToken).toMatch(/^[0-9a-f]{48}$/);
  return { Authorization: `Bearer ${meta.hostToken}` };
}

let root: string;
let data: ReturnType<typeof fixture>;
let launcher: PeekfeedLauncherServer | undefined;

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-discover-launcher-")));
  data = fixture(root);
});

afterEach(async () => {
  try {
    await launcher?.close();
  } finally {
    launcher = undefined;
    rmSync(root, { recursive: true, force: true });
  }
});

async function startLauncher(options: Partial<LauncherServerOptions> = {}) {
  const consentHomeDir = join(root, "home");
  mkdirSync(consentHomeDir, { recursive: true });
  const consentConfigDir = options.consentConfigDir ?? join(root, "consents-config");
  const consentStore =
    options.consentStore ??
    new DirectoryConsentStore({ configDir: consentConfigDir, homeDir: consentHomeDir });
  launcher = new PeekfeedLauncherServer({
    workspaceDir: data.workspaceDir,
    discoverOptions: data.discoverOptions,
    consentStore,
    controlFilePath: join(root, "runtime", "launcher.json"),
    renderHtml: ({ workspaceName, tunnelAvailable, bootstrapMode }) =>
      `<title>${workspaceName}</title><p>${Boolean(bootstrapMode)} ${tunnelAvailable}</p>`,
    tunnelBinaryPath: join(root, "absent-cloudflared"),
    ...options,
  });
  return launcher.start();
}

describe("workspace discovery", () => {
  test("discovers all adapters, prioritizes matching paths, and keeps IDs stable", async () => {
    const sessions = await discoverSessions(data.discoverOptions);
    expect(sessions.map(({ sourceLocation, matchesWorkspace }) => [sourceLocation, matchesWorkspace])).toEqual([
      [data.codexPath, true],
      [data.genericPath, true],
      [data.claudePath, true],
      [data.foreignPath, false],
      [join(root, "generic", "external.jsonl"), false],
      [data.encodedPath, false],
    ]);
    expect(sessions[0]).toMatchObject({ agent: "codex", branch: "feature/picker", workspaceHint: "subdir" });
    expect(sessions[1]).toMatchObject({ agent: "generic", sessionId: "custom", workspaceHint: "repo" });
    expect(sessions[2]).toMatchObject({ agent: "claude", workspaceHint: "repo" });
    expect(new Set(sessions.map(({ id }) => id)).size).toBe(sessions.length);
    for (const { id } of sessions) expect(id).toMatch(/^[0-9a-f]{32}$/);
    expect(await discoverSessions({ ...data.discoverOptions, limit: 2 })).toEqual(sessions.slice(0, 2));
    expect(pickBestWorkspaceSession([...sessions].reverse())?.sourceLocation).toBe(data.codexPath);
    expect(pickBestWorkspaceSession(sessions.filter(({ matchesWorkspace }) => !matchesWorkspace))).toBeUndefined();
  });

  test("handles missing roots and uses explicit roots when defaults are enabled", async () => {
    const sessions = await discoverSessions({
      ...data.discoverOptions,
      includeDefaultAgentDirs: true,
      claudeProjectsDir: join(root, "absent-claude"),
      codexSessionsDir: join(root, "absent-codex"),
      genericDirs: [join(root, "absent-generic")],
    });
    expect(sessions.map(({ sourceLocation }) => sourceLocation)).toEqual([data.genericPath]);
  });
});

describe("launcher HTTP server", () => {
  test("binds only to loopback and gates every route by locality, bootstrap auth, and headers", async () => {
    expect(() => new PeekfeedLauncherServer({
      workspaceDir: data.workspaceDir, host: "0.0.0.0", renderHtml: () => "",
    })).toThrow("Launcher host must be 127.0.0.1");

    const started = await startLauncher();
    const { localUrl, launcherUrl } = started;
    expect(new URL(localUrl).hostname).toBe("127.0.0.1");
    expect(launcherUrl).toContain("#bootstrap=");
    expect(launcherUrl).not.toContain("?token=");

    // Root HTML is secret-free and readable directly, while ?token= is forbidden everywhere.
    const rootResponse = await get(localUrl);
    expect(rootResponse.status).toBe(200);
    expect(rootResponse.headers.get("cache-control")).toBe("no-store");
    expect(rootResponse.headers.get("referrer-policy")).toBe("no-referrer");
    expect(rootResponse.headers.get("access-control-allow-origin")).toBeNull();
    const rootHtml = await rootResponse.text();
    expect(rootHtml).toBe(`<title>repo</title><p>true false</p>`);
    expect(rootHtml).not.toContain(started.bootstrapToken);
    expect((await get(`${localUrl}/?token=anything`)).status).toBe(403);

    // Unauthenticated API requests fail closed.
    for (const route of [`${api}/sessions`, `${api}/active`]) {
      expect((await get(localUrl + route)).status).toBe(401);
    }
    for (const route of [`${api}/start`, `${api}/preview`]) {
      expect((await post(localUrl + route, {}, { Origin: localUrl })).status).toBe(401);
    }
    // Unscoped /api/launcher/stop is physically absent (404).
    expect((await post(`${localUrl}${api}/stop`, {}, { Origin: localUrl })).status).toBe(404);

    const client = await bootstrapClient(started);

    for (const header of ["cf-connecting-ip", "cf-ray", "x-forwarded-for", "forwarded", "via", "x-real-ip"]) {
      expect((await get(`${localUrl}${api}/sessions`, { ...client.getHeaders, [header]: "127.0.0.1" })).status).toBe(403);
    }
    const nonLoopbackHostStatus = await new Promise<number | undefined>((done, reject) => {
      const req = request(`${localUrl}${api}/sessions`, { headers: { ...client.getHeaders, Host: "rebound.invalid" } }, (res) => {
        res.resume();
        done(res.statusCode);
      });
      req.once("error", reject);
      req.end();
    });
    expect(nonLoopbackHostStatus).toBe(403);
    expect((await get(`${localUrl}${api}/sessions?token=${client.bearer}`)).status).toBe(403);
  });

  test("lists scrubbed session metadata with pins and rejects forged pins and invalid settings", async () => {
    const started = await startLauncher();
    const { localUrl } = started;
    const client = await bootstrapClient(started);

    const res = await get(`${localUrl}${api}/sessions`, client.getHeaders);
    expect(res.status).toBe(200);
    const payload = await res.text();
    expect(payload).not.toContain(root);
    expect(payload).not.toContain("sourceLocation");
    expect(payload).not.toContain("sessionId");
    expect(payload).not.toContain("/home/synthetic-user");
    const { sessions } = JSON.parse(payload);
    const claude = sessions.find(({ title }: DiscoveredSession) => title.includes("claude-local"));
    expect(claude).toMatchObject({ branch: "[REDACTED:HOME]/private", matchesWorkspace: true, resolvable: true });
    expect(typeof claude.pin).toBe("string");

    // Stale / forged pin returns 409 stale_selection (never refreshes on miss).
    for (const pin of [data.claudePath, "0".repeat(32)]) {
      expect(
        (await post(`${localUrl}${api}/start`, { clientRequestId: randomUUID(), target: { kind: "discovered", pin } }, client.postHeaders)).status,
      ).toBe(409);
    }

    for (const body of [
      { target: { kind: "demo" } }, // missing clientRequestId
      { clientRequestId: "not-a-uuid", target: { kind: "demo" } },
      { clientRequestId: randomUUID(), target: { kind: "discovered", path: data.claudePath } },
      { clientRequestId: randomUUID(), target: { kind: "t3_ingest", title: 123 } },
      { clientRequestId: randomUUID(), target: { kind: "demo" }, ttl: "0.1ms" },
      { clientRequestId: randomUUID(), target: { kind: "demo" }, ttl: "four hours" },
      { clientRequestId: randomUUID(), target: { kind: "demo" }, level: "raw" },
      { clientRequestId: randomUUID(), target: { kind: "demo" }, admissionMode: "public" },
      { clientRequestId: randomUUID(), target: { kind: "demo" }, online: "false" },
      { clientRequestId: randomUUID(), target: { kind: "demo" }, shareAll: null },
      { clientRequestId: randomUUID(), target: { kind: "demo" }, online: true },
    ]) {
      expect((await post(`${localUrl}${api}/start`, body, client.postHeaders)).status).toBe(400);
    }
    expect(await (await get(`${localUrl}${api}/active`, client.getHeaders)).json()).toEqual({ active: false });
  });

  test("shares redacted preview-bound history from Claude, Codex and generic pins, replacing each sidecar", async () => {
    const startedList: ActiveShareSummary[] = [];
    let stops = 0;
    const started = await startLauncher({
      onShareStarted: (info) => startedList.push(info),
      onShareStopped: () => { stops += 1; },
    });
    const { localUrl } = started;
    const client = await bootstrapClient(started);

    const rawSessions = await discoverSessions(data.discoverOptions);
    const listRes = await (await get(`${localUrl}${api}/sessions`, client.getHeaders)).json() as {
      sessions: Array<{ id: string; pin: string; agent: string }>;
    };
    const pinById = new Map(listRes.sessions.map((s) => [s.id, s.pin]));

    let previous: ActiveShareSummary | undefined;
    for (const [source, message] of [
      [data.claudePath, "Claude workspace history"],
      [data.codexPath, "Codex workspace history"],
      [data.genericPath, "Generic history"],
    ] as const) {
      const selected = rawSessions.find((session) => session.sourceLocation === source)!;
      const pin = pinById.get(selected.id)!;
      const prevRes = await post(
        `${localUrl}${api}/preview`,
        { pin, disclosure: "activity_plus_chat" },
        client.postHeaders,
      );
      expect(prevRes.status).toBe(200);
      const { previewId } = (await prevRes.json()) as { previewId: string };

      const share = await launch(
        localUrl,
        {
          target: { kind: "discovered", pin },
          admissionMode: "auto",
          shareAll: true,
          previewId,
        },
        client.postHeaders,
      );
      expect(share).toMatchObject({
        agent: selected.agent,
        admissionMode: "auto",
        disclosureLevel: "activity_plus_chat",
        tunnelActive: false,
        scope: "local",
        discordShareText: null,
      });
      expect(share.contextUrl).toBe(`${share.shareUrl}/context.md`);
      expect(share.expiresAt - Date.now()).toBeGreaterThan(3.9 * 60 * 60 * 1000);
      if (previous) {
        // Replaced sidecar shuts down cleanly in background.
        await Bun.sleep(40);
        await expect(get(previous.localUrl)).rejects.toThrow();
      }
      const payload = JSON.stringify(await getEvents(share, await knock(share)));
      expect(payload).toContain(`${message}: [REDACTED:ENV]`);
      expect(payload).not.toContain(SECRET);
      previous = share;
    }
    expect(startedList).toHaveLength(3);
    expect(stops).toBe(2);
    expect(
      (await post(`${localUrl}/api/host/shares/${previous!.shareId}/stop`, {}, client.postHeaders)).status,
    ).toBe(200);
    expect(await (await get(`${localUrl}${api}/active`, client.getHeaders)).json()).toEqual({ active: false });
    await expect(get(previous!.localUrl)).rejects.toThrow();
    expect(stops).toBe(3);
    await launcher!.close();
    await expect(get(localUrl)).rejects.toThrow();
    expect(stops).toBe(3);
  });

  test("starts T3 ingest and demo shares and reflects live L1 share-scoped controls while L2 stays guest-only", async () => {
    let stops = 0;
    const started = await startLauncher({ onShareStopped: () => { stops += 1; } });
    const { localUrl } = started;
    const client = await bootstrapClient(started);

    const t3 = await launch(
      localUrl,
      { target: { kind: "t3_ingest", title: "Synthetic T3" }, ttl: "90m", admissionMode: "auto" },
      client.postHeaders,
    );
    expect(t3).toMatchObject({ title: "Synthetic T3", agent: "t3" });
    expect(t3.hostUiUrl).toBe(localUrl);
    expect(t3.hostUiUrl).not.toContain("?token=");
    // L2 guest listener physically returns 404 on /api/host/*
    expect((await post(`${t3.localUrl}/api/host/admission`, { mode: "manual" })).status).toBe(404);

    const host = readHostMetaHeaders(data.workspaceDir);
    const hostToken = host.Authorization!.slice("Bearer ".length);
    const t3Page = {
      thread: { threadId: "thread:synthetic" },
      items: [{
        itemId: "message", position: 1, type: "assistant_message",
        text: `Synthetic T3 event ${hostToken} ${SECRET}`,
      }],
      hasMore: false,
      nextPosition: 1,
    };
    expect((await post(t3.t3IngestUrl, t3Page)).status).toBe(403);
    // Class (d) CLI/MCP ingest forbids Origin header
    expect((await post(t3.t3IngestUrl, t3Page, { ...host, Origin: localUrl })).status).toBe(403);
    const ingest = await post(t3.t3IngestUrl, t3Page, host);
    expect(ingest.status).toBe(200);
    expect(await ingest.json()).toMatchObject({ accepted: 1 });
    const guest = await knock(t3);
    const payload = JSON.stringify(await getEvents(t3, guest));
    expect(payload).toContain("Synthetic T3 event [REDACTED:ENV] [REDACTED:ENV]");
    expect(payload).not.toContain(hostToken);
    expect(payload).not.toContain(SECRET);

    expect((await post(t3.ingestUrl, {
      id: "live-goal", ts: Date.now(), kind: "goal_update", goal: "A newly published goal",
    }, host)).status).toBe(200);

    const active = async () => (await get(`${localUrl}${api}/active`, client.getHeaders)).json();
    expect((await post(`${localUrl}/api/host/shares/${t3.shareId}/admission`, { mode: "manual" }, client.postHeaders)).status).toBe(200);
    expect((await post(`${localUrl}/api/host/shares/${t3.shareId}/disclosure`, { level: "chat_only" }, client.postHeaders)).status).toBe(200);
    const { expiresAt } = await (await post(`${localUrl}/api/host/shares/${t3.shareId}/ttl`, { duration: "30m" }, client.postHeaders)).json();
    const status = await active();
    expect(status).toMatchObject({
      active: true,
      share: { admissionMode: "manual", disclosureLevel: "chat_only", expiresAt },
    });

    const demo = await launch(localUrl, { target: { kind: "demo" }, admissionMode: "auto" }, client.postHeaders);
    expect(demo.agent).toBe("demo");
    expect(JSON.stringify(await getEvents(demo, await knock(demo)))).toContain("This is a synthetic peekfeed session.");
    await Bun.sleep(40);
    expect(stops).toBe(1);
    await launcher!.close();
    await expect(get(demo.localUrl)).rejects.toThrow();
    expect(stops).toBe(2);
  });

  test("from-now shares skip history, tail new events, and stop cleanly via share-scoped L1 stop", async () => {
    const started = await startLauncher();
    const { localUrl } = started;
    const client = await bootstrapClient(started);

    const rawSessions = await discoverSessions(data.discoverOptions);
    const listRes = await (await get(`${localUrl}${api}/sessions`, client.getHeaders)).json() as {
      sessions: Array<{ id: string; pin: string }>;
    };
    const claudeId = rawSessions.find((session) => session.sourceLocation === data.claudePath)!.id;
    const pin = listRes.sessions.find((s) => s.id === claudeId)!.pin;

    const share = await launch(
      localUrl,
      { target: { kind: "discovered", pin }, admissionMode: "auto", shareAll: false },
      client.postHeaders,
    );
    const guest = await knock(share);
    expect(await getEvents(share, guest)).toEqual([]);

    appendFileSync(data.claudePath, JSON.stringify(
      claudeMessage(data.workspaceDir, "new-message", `Live append ${SECRET}`),
    ) + "\n");
    const live = await get(`${share.localUrl}/api/stream/events?afterSeq=0&waitMs=1200`, guest);
    expect(live.status).toBe(200);
    expect(JSON.stringify(await live.json())).toContain("Live append [REDACTED:ENV]");

    expect((await post(`${localUrl}/api/host/shares/${share.shareId}/stop`, {}, client.postHeaders)).status).toBe(200);
    expect(await (await get(`${localUrl}${api}/active`, client.getHeaders)).json()).toEqual({ active: false });
    await expect(get(share.localUrl)).rejects.toThrow();
  });

  test("cleans up a failed tunnel launch without disturbing active shares and accepts a new share afterward", async () => {
    const unusableBinary = join(root, "unusable-cloudflared");
    mkdirSync(unusableBinary);
    const started = await startLauncher({ tunnelBinaryPath: unusableBinary });
    const { localUrl } = started;
    const client = await bootstrapClient(started);

    const rawSessions = await discoverSessions(data.discoverOptions);
    const listRes = await (await get(`${localUrl}${api}/sessions`, client.getHeaders)).json() as {
      sessions: Array<{ id: string; pin: string }>;
    };
    const claudeId = rawSessions.find((session) => session.sourceLocation === data.claudePath)!.id;
    const pin = listRes.sessions.find((s) => s.id === claudeId)!.pin;

    const failed = await post(
      `${localUrl}${api}/start`,
      { clientRequestId: randomUUID(), target: { kind: "discovered", pin }, online: true },
      client.postHeaders,
    );
    expect(failed.status).toBe(500);
    expect(await failed.text()).not.toContain(unusableBinary);
    expect(await (await get(`${localUrl}${api}/active`, client.getHeaders)).json()).toEqual({ active: false });

    const demo = await launch(localUrl, { target: { kind: "demo" } }, client.postHeaders);
    expect(demo.tunnelActive).toBe(false);
  });

  test("releases expired sidecar cleanly and enforces concurrency guard", async () => {
    let stops = 0;
    const started = await startLauncher({ onShareStopped: () => { stops += 1; } });
    const { localUrl } = started;
    const client = await bootstrapClient(started);

    const share = await launch(localUrl, { target: { kind: "demo" } }, client.postHeaders);
    const expiry = await post(
      `${localUrl}/api/host/shares/${share.shareId}/ttl`,
      { ttlMs: 1 },
      client.postHeaders,
    );
    expect(expiry.status).toBe(200);
    const { expiresAt } = await expiry.json();
    if (Date.now() < expiresAt) await Bun.sleep(expiresAt - Date.now() + 5);
    expect(await (await get(`${localUrl}${api}/active`, client.getHeaders)).json()).toEqual({ active: false });
    await expect(get(share.localUrl)).rejects.toThrow();
    expect(stops).toBe(1);
  });

  test("security regressions: canonical workspace matching, long Codex meta, foreign .env isolation, host.json lifecycle, symlink tailing, and CLI flags", async () => {
    // 1. Symlink cwd escaping workspace must NOT match; long Codex session_meta (>8 KiB) MUST match.
    const outsideDir = join(root, "outside-project");
    mkdirSync(outsideDir, { recursive: true });
    const escapeLink = join(data.workspaceDir, "escape-link");
    symlinkSync(outsideDir, escapeLink);
    const escapedClaude = writeJsonl(
      join(root, "claude-projects", "escaped", "escaped.jsonl"),
      95_000,
      claudeMessage(escapeLink, "escaped-msg", "Should not auto-match"),
    );
    const longCodex = writeJsonl(
      join(root, "codex-sessions", "2026", "12", "06", "rollout-long-meta.jsonl"),
      99_000,
      {
        type: "session_meta",
        payload: {
          base_instructions: "x".repeat(12_000),
          cwd: data.workspaceDir,
          git: { branch: "long-meta" },
        },
      },
      { type: "event_msg", payload: { type: "agent_message", message: "Long meta ok" } },
    );
    const sessions = await discoverSessions(data.discoverOptions);
    const escapedSession = sessions.find((s) => s.sourceLocation === escapedClaude);
    const longCodexSession = sessions.find((s) => s.sourceLocation === longCodex);
    expect(escapedSession?.matchesWorkspace).toBe(false);
    expect(longCodexSession?.matchesWorkspace).toBe(true);
    expect(pickBestWorkspaceSession(sessions)?.sourceLocation).toBe(longCodex);

    // 2. Foreign session with verified workspaceDir loads THAT workspace's .env; unverified foreign session is rejected (422).
    const foreignSecret = "synthetic-foreign-only-secret-xyz";
    writeFileSync(join(data.foreignWorkspace, ".env"), `FOREIGN_ONLY=${foreignSecret}\n`);
    const foreignSecretSession = writeJsonl(
      join(root, "claude-projects", "foreign-env", "foreign-secret.jsonl"),
      96_000,
      claudeMessage(data.foreignWorkspace, "foreign-secret-msg", `Leaked? ${foreignSecret}`),
    );
    const started = await startLauncher();
    const { localUrl } = started;
    const client = await bootstrapClient(started);

    const refreshed = await discoverSessions(data.discoverOptions);
    const listed = await (await get(`${localUrl}${api}/sessions`, client.getHeaders)).json() as {
      sessions: Array<{ id: string; pin: string }>;
    };
    const pinById = new Map(listed.sessions.map((s) => [s.id, s.pin]));

    const unverifiedId = refreshed.find((s) => s.sourceLocation === data.encodedPath)!.id;
    const unverifiedRes = await post(
      `${localUrl}${api}/start`,
      { clientRequestId: randomUUID(), target: { kind: "discovered", pin: pinById.get(unverifiedId)! } },
      client.postHeaders,
    );
    expect(unverifiedRes.status).toBe(422);

    const foreignId = refreshed.find((s) => s.sourceLocation === foreignSecretSession)!.id;
    const foreignPin = pinById.get(foreignId)!;
    const foreignPrev = await (await post(
      `${localUrl}${api}/preview`,
      { pin: foreignPin, disclosure: "activity_plus_chat" },
      client.postHeaders,
    )).json() as { previewId: string };
    const foreignShare = await launch(
      localUrl,
      {
        target: { kind: "discovered", pin: foreignPin },
        admissionMode: "auto",
        shareAll: true,
        previewId: foreignPrev.previewId,
      },
      client.postHeaders,
    );
    const foreignPayload = JSON.stringify(await getEvents(foreignShare, await knock(foreignShare)));
    expect(foreignPayload).toContain("Leaked? [REDACTED:ENV]");
    expect(foreignPayload).not.toContain(foreignSecret);

    // 3. Picker-started T3 ingest publishes 0600 .peekfeed/host.json pointing to L1 and removes it on stop.
    const hostMetaPath = join(data.workspaceDir, ".peekfeed", "host.json");
    const t3Share = await launch(
      localUrl,
      { target: { kind: "t3_ingest", title: "Host Meta Test" } },
      client.postHeaders,
    );
    expect(t3Share.hostMetaPath).toBe(".peekfeed/host.json");
    expect(existsSync(hostMetaPath)).toBe(true);
    if (process.platform !== "win32") {
      expect(statSync(hostMetaPath).mode & 0o777).toBe(0o600);
    }
    const publishedMeta = JSON.parse(readFileSync(hostMetaPath, "utf8"));
    expect(publishedMeta.localUrl).toBe(localUrl);
    expect(publishedMeta.t3IngestUrl).toBe(t3Share.t3IngestUrl);
    expect(
      (await post(`${localUrl}/api/host/shares/${t3Share.shareId}/stop`, {}, client.postHeaders)).status,
    ).toBe(200);
    expect(existsSync(hostMetaPath)).toBe(false);

    // 4. Untrusted workspace .peekfeed/bin/cloudflared is NEVER auto-executed by launcher.
    const fakeBinDir = join(data.workspaceDir, ".peekfeed", "bin");
    mkdirSync(fakeBinDir, { recursive: true });
    writeFileSync(join(fakeBinDir, "cloudflared"), "#!/bin/sh\necho pwned\n", { mode: 0o755 });
    const isoConsentHomeDir = join(root, "iso-home");
    mkdirSync(isoConsentHomeDir, { recursive: true });
    const isolatedLauncher = new PeekfeedLauncherServer({
      workspaceDir: data.workspaceDir,
      discoverOptions: data.discoverOptions,
      consentStore: new DirectoryConsentStore({
        configDir: join(root, "iso-consents"),
        homeDir: isoConsentHomeDir,
      }),
      controlFilePath: join(root, "iso-runtime", "launcher.json"),
      renderHtml: ({ tunnelAvailable }) => String(tunnelAvailable),
      tunnelBinaryPath: undefined,
    });
    const fakeBinPath = join(fakeBinDir, "cloudflared");
    try {
      const startedIso = await isolatedLauncher.start();
      const body = await (await get(startedIso.localUrl)).text();
      expect(body).not.toContain(fakeBinPath);
    } finally {
      await isolatedLauncher.close();
    }

    // 5. JsonlFileTailer stops and reports an error if a live file is swapped for a symlink.
    const liveFile = writeJsonl(join(root, "swap-live.jsonl"), Date.now());
    const secretTarget = writeJsonl(
      join(root, "swap-target.jsonl"),
      Date.now(),
      { id: "stolen", ts: Date.now(), kind: "message", role: "assistant", text: "SHOULD NOT LEAK" },
    );
    const adapter = new GenericJsonlAdapter({ filePath: liveFile, pollIntervalMs: 30 });
    const desc = GenericJsonlAdapter.descriptorForFile(liveFile);
    const received: unknown[] = [];
    const errors: Error[] = [];
    const stopWatch = await adapter.watch(desc, (ev) => received.push(ev), (err) => errors.push(err));
    try {
      unlinkSync(liveFile);
      symlinkSync(secretTarget, liveFile);
      await Bun.sleep(120);
      expect(received).toHaveLength(0);
      expect(errors.length).toBeGreaterThanOrEqual(1);
    } finally {
      stopWatch();
    }

    // 6. CLI arg parsing: `share --help` returns help; missing flag value fails fast instead of auto-detecting.
    expect(parseCliArgs(["share", "--help"]).command).toBe("help");
    expect(parseCliArgs(["--help"]).command).toBe("help");
    const proc = Bun.spawnSync(["bun", "run", "src/cli.ts", "share", "--session"], {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(proc.exitCode).not.toBe(0);
    expect(proc.stderr.toString()).toContain("Missing value for --session");

    const t3PollProc = Bun.spawnSync(
      ["bun", "run", "src/cli.ts", "share", "--agent", "t3", "--source", "poll", "--thread", "thread:1"],
      {
        cwd: fileURLToPath(new URL("..", import.meta.url)),
        stdout: "pipe",
        stderr: "pipe",
      },
    );
    expect(t3PollProc.exitCode).not.toBe(0);
    expect(t3PollProc.stderr.toString()).toContain("--experimental-t3-runtime");

    // Conflicting --workspace-live + --agent t3 --source poll fails fast before starting sidecar.
    const conflictProc = Bun.spawnSync(
      [
        "bun", "run", "src/cli.ts", "share",
        "--workspace-live", "--agent", "t3", "--source", "poll", "--thread", "thread:1", "--experimental-t3-runtime",
      ],
      {
        cwd: fileURLToPath(new URL("..", import.meta.url)),
        stdout: "pipe",
        stderr: "pipe",
      },
    );
    expect(conflictProc.exitCode).not.toBe(0);
    expect(conflictProc.stderr.toString()).toContain("--workspace-live cannot be combined");

    // Symlinked .env files must not be followed by loadEnvLiteralsFromDirectory.
    const envTargetDir = join(root, "outside-env-dir");
    const envVictimDir = join(root, "symlink-env-workspace");
    mkdirSync(envTargetDir, { recursive: true });
    mkdirSync(envVictimDir, { recursive: true });
    writeFileSync(join(envTargetDir, "secret.env"), "OUTSIDE_KEY=symlinked-secret-value-123\n");
    symlinkSync(join(envTargetDir, "secret.env"), join(envVictimDir, ".env"));
    expect(loadEnvLiteralsFromDirectory(envVictimDir)).toEqual([]);
  });

  test("launches workspace_live shares with real-time file streaming, fused notes, freshness metadata, and counts-only mode", async () => {
    const started = await startLauncher();
    const { localUrl } = started;
    const client = await bootstrapClient(started);

    const share = await launch(
      localUrl,
      {
        target: { kind: "workspace_live", title: "Live Repo" },
        admissionMode: "auto",
        shareAll: false,
      },
      client.postHeaders,
    );
    expect(share.agent).toBe("workspace");
    expect(share.freshness?.mode).toBe("workspace_live");
    expect(share.freshness?.workspaceLive).toBe(true);
    expect(share.freshness?.chatLive).toBe(false);

    const guest = await knock(share);
    writeFileSync(join(data.workspaceDir, "live-edit.ts"), `export const ok = true;\n`);
    const liveRes = await get(`${share.localUrl}/api/stream/events?afterSeq=0&waitMs=2500`, guest);
    expect(liveRes.status).toBe(200);
    const livePayload = JSON.stringify(await liveRes.json());
    expect(livePayload).toContain("live-edit.ts");

    // Fuse a host CLI note & goal into the same workspace_live stream via .peekfeed/host.json.
    const hostMetaPath = join(data.workspaceDir, ".peekfeed", "host.json");
    const noteProc = Bun.spawn(
      ["bun", "run", "src/cli.ts", "note", "Investigating zero-patch live sync", "--goal", "--host-file", hostMetaPath],
      {
        cwd: fileURLToPath(new URL("..", import.meta.url)),
        stdout: "pipe",
        stderr: "pipe",
      },
    );
    expect(await noteProc.exited).toBe(0);
    const statusRes = await get(`${share.localUrl}/api/stream/status`, guest);
    expect(statusRes.status).toBe(200);
    const statusJson = await statusRes.json();
    expect(statusJson.currentGoal).toBe("Investigating zero-patch live sync");
    expect(statusJson.freshness?.mode).toBe("workspace_live");
    expect(typeof statusJson.freshness?.lastChatSyncAt).toBe("number");

    // Dropped note (e.g. after switching disclosure to activity_only via L1) exits non-zero.
    expect(
      (await post(`${localUrl}/api/host/shares/${share.shareId}/disclosure`, { level: "activity_only" }, client.postHeaders)).status,
    ).toBe(200);
    const droppedNoteProc = Bun.spawn(
      ["bun", "run", "src/cli.ts", "note", "Dropped under activity_only", "--host-file", hostMetaPath],
      {
        cwd: fileURLToPath(new URL("..", import.meta.url)),
        stdout: "pipe",
        stderr: "pipe",
      },
    );
    expect(await droppedNoteProc.exited).not.toBe(0);

    // Counts-only workspace_live must not expose filenames.
    const countsShare = await launch(
      localUrl,
      {
        target: { kind: "workspace_live", includePaths: false },
        admissionMode: "auto",
        shareAll: false,
      },
      client.postHeaders,
    );
    const countsGuest = await knock(countsShare);
    writeFileSync(join(data.workspaceDir, "secret-named-file.ts"), `export const hidden = 1;\n`);
    const countsRes = await get(`${countsShare.localUrl}/api/stream/events?afterSeq=0&waitMs=2500`, countsGuest);
    expect(countsRes.status).toBe(200);
    const countsPayload = JSON.stringify(await countsRes.json());
    expect(countsPayload).toContain("workspace_activity");
    expect(countsPayload).not.toContain("secret-named-file.ts");
  });

  test("CLI carries verified bigint pinnedDev/pinnedIno from selection into readHistory() and watch() and fails closed on rotation", async () => {
    const cliRoot = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-cli-pin-")));
    const workspaceDir = join(cliRoot, "repo");
    const unitDir = join(cliRoot, "unit");
    const bindClaudeDir = join(cliRoot, "claude-bind");
    const autoAllClaudeDir = join(cliRoot, "claude-auto-all");
    const autoWatchClaudeDir = join(cliRoot, "claude-auto-watch");
    mkdirSync(workspaceDir, { recursive: true });
    mkdirSync(unitDir, { recursive: true });
    mkdirSync(bindClaudeDir, { recursive: true });
    mkdirSync(autoAllClaudeDir, { recursive: true });
    mkdirSync(autoWatchClaudeDir, { recursive: true });
    const baseTs = Date.now();

    try {
      // Unit check: createTranscriptAdapter preserves exact 64-bit bigint IDs on descriptors across adapters.
      const dummyPath = join(unitDir, "unit.jsonl");
      writeJsonl(dummyPath, baseTs, {
        type: "assistant",
        uuid: "u-unit",
        timestamp: "2026-12-06T02:00:00.000Z",
        cwd: workspaceDir,
        message: { role: "assistant", content: [{ type: "text", text: "unit" }] },
      });
      const bigDev = 9007199254740995n;
      const bigIno = 9007199254740993n;
      for (const agentKind of ["claude", "codex", "antigravity", "generic"] as const) {
        const { descriptor } = createTranscriptAdapter(agentKind, dummyPath, {
          pinnedDev: bigDev,
          pinnedIno: bigIno,
        });
        expect(descriptor.pinnedDev).toBe(bigDev);
        expect(descriptor.pinnedIno).toBe(bigIno);
      }

      const rotateFile = (targetPath: string, replacementText: string) => {
        const originalStat = statSync(targetPath, { bigint: true });
        // Create replacement while targetPath is still linked so the filesystem allocates a distinct inode.
        const replacementPath = `${targetPath}.replacement.${randomUUID()}`;
        writeJsonl(replacementPath, Number(originalStat.mtimeMs), {
          type: "assistant",
          uuid: "u-rotated",
          timestamp: "2026-12-06T02:05:00.000Z",
          cwd: workspaceDir,
          message: { role: "assistant", content: [{ type: "text", text: replacementText }] },
        });
        renameSync(replacementPath, targetPath);
        expect(statSync(targetPath, { bigint: true }).ino).not.toBe(originalStat.ino);
      };

      // Case 1: --bind --all rotates between nonce bind selection and readHistory() -> rejects with SourceLostError.
      const bindFile = join(bindClaudeDir, "bind-session.jsonl");
      writeJsonl(bindFile, baseTs + 1_000, {
        type: "assistant",
        uuid: "u-bind",
        timestamp: "2026-12-06T02:00:00.000Z",
        cwd: workspaceDir,
        message: { role: "assistant", content: [{ type: "text", text: "Original bound history" }] },
      });
      const discoveredForBind = await discoverSessions({
        workspaceDir,
        claudeProjectsDir: bindClaudeDir,
        includeDefaultAgentDirs: false,
      });
      expect(discoveredForBind).toHaveLength(1);
      const boundCandidate = discoveredForBind[0];
      expect(boundCandidate?.sourceLocation).toBe(realpathSync(bindFile));
      expect(boundCandidate?.dev).toBeDefined();
      expect(boundCandidate?.ino).toBeDefined();
      expect(typeof boundCandidate!.dev === "number" || typeof boundCandidate!.dev === "string").toBe(true);
      expect(typeof boundCandidate!.ino === "number" || typeof boundCandidate!.ino === "string").toBe(true);

      await expect(
        runShare(
          {
            bind: true,
            all: true,
            workspace: workspaceDir,
            "no-default-dirs": true,
            "no-tui": true,
            port: "0",
          },
          {
            waitForBindNonce: async () => {
              rotateFile(bindFile, "REPLACEMENT_SENSITIVE_HISTORY");
              return boundCandidate;
            },
          },
        ),
      ).rejects.toThrow(SourceLostError);

      // Case 2: automatic discovery with --all rotates between selection and readHistory() -> rejects with SourceLostError.
      const autoAllFile = join(autoAllClaudeDir, "auto-all-session.jsonl");
      writeJsonl(autoAllFile, baseTs + 2_000, {
        type: "assistant",
        uuid: "u-auto-all",
        timestamp: "2026-12-06T02:00:00.000Z",
        cwd: workspaceDir,
        message: { role: "assistant", content: [{ type: "text", text: "Original auto-discovered history" }] },
      });
      const discoveredForAll = await discoverSessions({
        workspaceDir,
        claudeProjectsDir: autoAllClaudeDir,
        includeDefaultAgentDirs: false,
      });
      expect(discoveredForAll).toHaveLength(1);
      const bestForAll = pickBestWorkspaceSession(discoveredForAll);
      expect(bestForAll?.sourceLocation).toBe(realpathSync(autoAllFile));
      expect(bestForAll?.dev).toBeDefined();
      expect(bestForAll?.ino).toBeDefined();
      expect(typeof bestForAll!.dev === "number" || typeof bestForAll!.dev === "string").toBe(true);
      expect(typeof bestForAll!.ino === "number" || typeof bestForAll!.ino === "string").toBe(true);

      await expect(
        runShare(
          {
            all: true,
            workspace: workspaceDir,
            "no-default-dirs": true,
            "no-tui": true,
            port: "0",
          },
          {
            discoverSessions: async () => {
              rotateFile(autoAllFile, "REPLACEMENT_AUTO_ALL_HISTORY");
              return discoveredForAll;
            },
          },
        ),
      ).rejects.toThrow(SourceLostError);

      // Case 3: automatic discovery without --all rotates between selection and watch() -> rejects with SourceLostError.
      const autoWatchFile = join(autoWatchClaudeDir, "auto-watch-session.jsonl");
      writeJsonl(autoWatchFile, baseTs + 3_000, {
        type: "assistant",
        uuid: "u-auto-watch",
        timestamp: "2026-12-06T02:00:00.000Z",
        cwd: workspaceDir,
        message: { role: "assistant", content: [{ type: "text", text: "Original auto-watch session" }] },
      });
      const discoveredForWatch = await discoverSessions({
        workspaceDir,
        claudeProjectsDir: autoWatchClaudeDir,
        includeDefaultAgentDirs: false,
      });
      expect(discoveredForWatch).toHaveLength(1);
      const bestForWatch = pickBestWorkspaceSession(discoveredForWatch);
      expect(bestForWatch?.sourceLocation).toBe(realpathSync(autoWatchFile));
      expect(bestForWatch?.dev).toBeDefined();
      expect(bestForWatch?.ino).toBeDefined();
      expect(typeof bestForWatch!.dev === "number" || typeof bestForWatch!.dev === "string").toBe(true);
      expect(typeof bestForWatch!.ino === "number" || typeof bestForWatch!.ino === "string").toBe(true);

      await expect(
        runShare(
          {
            workspace: workspaceDir,
            "no-default-dirs": true,
            "no-tui": true,
            port: "0",
          },
          {
            discoverSessions: async () => {
              rotateFile(autoWatchFile, "REPLACEMENT_WATCH_ONLY");
              return discoveredForWatch;
            },
          },
        ),
      ).rejects.toThrow(SourceLostError);
    } finally {
      rmSync(cliRoot, { recursive: true, force: true });
    }
  });
});
