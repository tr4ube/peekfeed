import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { request } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  discoverSessions,
  pickBestWorkspaceSession,
  type DiscoveredSession,
} from "../src/adapters/discover.ts";
import { GenericJsonlAdapter } from "../src/adapters/generic.ts";
import { parseCliArgs } from "../src/cli.ts";
import { loadEnvLiteralsFromDirectory } from "../src/security/env-masker.ts";
import {
  PeekfeedLauncherServer,
  type ActiveShareSummary,
  type LauncherServerOptions,
} from "../src/server/launcher.ts";

const SECRET = "synthetic-workspace-literal";
const LAUNCHER_TOKEN = "synthetic-launcher-token";
const auth = { Authorization: `Bearer ${LAUNCHER_TOKEN}` };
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
  mkdirSync(join(workspaceDir, "subdir"), { recursive: true });
  mkdirSync(foreignWorkspace, { recursive: true });
  const claudeProjectsDir = join(root, "claude-projects");
  const codexSessionsDir = join(root, "codex-sessions");
  const genericDirs = [join(root, "generic")];
  const workspaceStreamDir = join(workspaceDir, ".peekfeed");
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
    discoverOptions: { workspaceDir, claudeProjectsDir, codexSessionsDir, genericDirs, includeDefaultAgentDirs: false },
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

async function launch(url: string, body: unknown): Promise<ActiveShareSummary> {
  const response = await post(`${url}${api}/start`, body, auth);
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

function hostHeaders(share: ActiveShareSummary): Record<string, string> {
  const token = new URL(share.hostUiUrl).searchParams.get("token");
  expect(token).toMatch(/^[0-9a-f]{48}$/);
  return { Authorization: `Bearer ${token}` };
}

let root: string;
let data: ReturnType<typeof fixture>;
let launcher: PeekfeedLauncherServer | undefined;

beforeEach(() => {
  root = mkdtempSync(fileURLToPath(new URL("../.test-discover-launcher-", import.meta.url)));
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
  launcher = new PeekfeedLauncherServer({
    workspaceDir: data.workspaceDir,
    launcherToken: LAUNCHER_TOKEN,
    discoverOptions: data.discoverOptions,
    renderHtml: ({ workspaceName, launcherToken, tunnelAvailable }) =>
      `<title>${workspaceName}</title><p>${launcherToken} ${tunnelAvailable}</p>`,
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
  test("binds only to loopback and gates every route by locality and token", async () => {
    expect(() => new PeekfeedLauncherServer({
      workspaceDir: data.workspaceDir, host: "0.0.0.0", renderHtml: () => "",
    })).toThrow("Launcher host must be 127.0.0.1");

    const { localUrl, launcherUrl } = await startLauncher();
    expect(new URL(localUrl).hostname).toBe("127.0.0.1");
    for (const route of ["/", `${api}/sessions`, `${api}/active`]) {
      expect((await get(localUrl + route)).status).toBe(403);
    }
    for (const route of [`${api}/start`, `${api}/stop`]) {
      expect((await post(localUrl + route, {})).status).toBe(403);
    }
    for (const header of ["cf-connecting-ip", "cf-ray", "x-forwarded-for"]) {
      expect((await get(`${localUrl}${api}/sessions`, { ...auth, [header]: "127.0.0.1" })).status).toBe(403);
    }
    const nonLoopbackHostStatus = await new Promise<number | undefined>((done, reject) => {
      const req = request(`${localUrl}${api}/sessions`, { headers: { ...auth, Host: "rebound.invalid" } }, (res) => {
        res.resume();
        done(res.statusCode);
      });
      req.once("error", reject);
      req.end();
    });
    expect(nonLoopbackHostStatus).toBe(403);

    expect((await get(`${localUrl}${api}/sessions?token=${LAUNCHER_TOKEN}`)).status).toBe(403);
    expect((await get(`${localUrl}/?token=incorrect`)).status).toBe(403);
    expect((await get(localUrl, auth)).status).toBe(200);
    const rootResponse = await get(launcherUrl);
    expect(rootResponse.status).toBe(200);
    expect(rootResponse.headers.get("cache-control")).toBe("no-store");
    expect(rootResponse.headers.get("referrer-policy")).toBe("no-referrer");
    expect(await rootResponse.text()).toBe(`<title>repo</title><p>${LAUNCHER_TOKEN} false</p>`);
  });

  test("lists scrubbed session metadata and rejects forged IDs and invalid settings", async () => {
    const { localUrl } = await startLauncher();
    const res = await get(`${localUrl}${api}/sessions`, auth);
    expect(res.status).toBe(200);
    const payload = await res.text();
    expect(payload).not.toContain(root);
    expect(payload).not.toContain("sourceLocation");
    expect(payload).not.toContain("sessionId");
    expect(payload).not.toContain("/home/synthetic-user");
    const { sessions } = JSON.parse(payload);
    const claude = sessions.find(({ title }: DiscoveredSession) => title.includes("claude-local"));
    expect(claude).toMatchObject({ branch: "[REDACTED:HOME]/private", matchesWorkspace: true });
    expect(Object.keys(claude).sort()).toEqual([
      "agent", "branch", "id", "matchesWorkspace", "title", "updatedAt", "workspaceHint",
    ]);

    for (const body of [
      { target: { kind: "discovered", id: data.claudePath } },
      { target: { kind: "discovered", id: "0".repeat(32) } },
      { target: { kind: "discovered", path: data.claudePath } },
      { target: { kind: "t3_ingest", title: 123 } },
      { target: { kind: "demo" }, ttl: "0.1ms" },
      { target: { kind: "demo" }, ttl: "four hours" },
      { target: { kind: "demo" }, level: "raw" },
      { target: { kind: "demo" }, admissionMode: "public" },
      { target: { kind: "demo" }, online: "false" },
      { target: { kind: "demo" }, shareAll: null },
      { target: { kind: "demo" }, online: true },
    ]) {
      expect((await post(`${localUrl}${api}/start`, body, auth)).status).toBe(400);
    }
    expect(await (await get(`${localUrl}${api}/active`, auth)).json()).toEqual({ active: false });
  });

  test("shares redacted history from Claude, Codex and generic IDs, replacing each sidecar", async () => {
    const started: ActiveShareSummary[] = [];
    let stops = 0;
    const { localUrl } = await startLauncher({
      onShareStarted: (info) => started.push(info),
      onShareStopped: () => { stops += 1; },
    });
    // The first start exercises refreshing an empty discovery map.
    const sessions = await discoverSessions(data.discoverOptions);
    let previous: ActiveShareSummary | undefined;
    for (const [source, message] of [
      [data.claudePath, "Claude workspace history"],
      [data.codexPath, "Codex workspace history"],
      [data.genericPath, "Generic history"],
    ] as const) {
      const selected = sessions.find((session) => session.sourceLocation === source)!;
      const share = await launch(localUrl, { target: { kind: "discovered", id: selected.id } });
      expect(share).toMatchObject({
        agent: selected.agent, admissionMode: "auto", disclosureLevel: "activity_plus_chat", tunnelActive: false,
      });
      expect(share.contextUrl).toBe(`${share.shareUrl}/context.md`);
      expect(share.expiresAt - Date.now()).toBeGreaterThan(3.9 * 60 * 60 * 1000);
      if (previous) {
        expect(hostHeaders(share)).not.toEqual(hostHeaders(previous));
        await expect(get(previous.localUrl)).rejects.toThrow();
      }
      const payload = JSON.stringify(await getEvents(share, await knock(share)));
      expect(payload).toContain(`${message}: [REDACTED:ENV]`);
      expect(payload).not.toContain(SECRET);
      previous = share;
    }
    expect(started).toHaveLength(3);
    expect(stops).toBe(2);
    expect(await (await post(`${localUrl}${api}/stop`, {}, auth)).json()).toEqual({ stopped: true });
    expect(await (await get(`${localUrl}${api}/active`, auth)).json()).toEqual({ active: false });
    await expect(get(previous!.localUrl)).rejects.toThrow();
    expect(stops).toBe(3);
    await launcher!.close();
    await expect(get(localUrl)).rejects.toThrow();
    expect(stops).toBe(3);
  });

  test("starts T3 ingest and demo shares and reflects live sidecar controls", async () => {
    let stops = 0;
    const { localUrl } = await startLauncher({ onShareStopped: () => { stops += 1; } });
    const t3 = await launch(localUrl, { target: { kind: "t3_ingest", title: "Synthetic T3" }, ttl: "90m" });
    expect(t3).toMatchObject({ title: "Synthetic T3", agent: "t3" });
    const host = hostHeaders(t3);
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
    const active = async () => (await get(`${localUrl}${api}/active`, auth)).json();
    expect((await active()).share.discordShareText).toContain("A newly published goal");
    expect((await post(`${t3.localUrl}/api/host/admission`, { mode: "manual" }, host)).status).toBe(200);
    expect((await post(`${t3.localUrl}/api/host/disclosure`, { level: "chat_only" }, host)).status).toBe(200);
    const { expiresAt } = await (await post(`${t3.localUrl}/api/host/ttl`, { duration: "30m" }, host)).json();
    const status = await active();
    expect(status).toMatchObject({ active: true, share: { admissionMode: "manual", disclosureLevel: "chat_only", expiresAt } });
    expect(status.share.discordShareText).not.toContain("A newly published goal");

    const demo = await launch(localUrl, { target: { kind: "demo" } });
    expect(demo.agent).toBe("demo");
    expect(JSON.stringify(await getEvents(demo, await knock(demo)))).toContain("This is a synthetic peekfeed session.");
    expect(stops).toBe(1);
    await launcher!.close();
    await expect(get(demo.localUrl)).rejects.toThrow();
    expect(stops).toBe(2);
  });

  test("from-now shares skip history, tail new events, and stop when the sidecar stops", async () => {
    const { localUrl } = await startLauncher();
    const sessions = await discoverSessions(data.discoverOptions);
    const id = sessions.find((session) => session.sourceLocation === data.claudePath)!.id;
    const share = await launch(localUrl, { target: { kind: "discovered", id }, shareAll: false });
    const guest = await knock(share);
    expect(await getEvents(share, guest)).toEqual([]);

    appendFileSync(data.claudePath, JSON.stringify(
      claudeMessage(data.workspaceDir, "new-message", `Live append ${SECRET}`),
    ) + "\n");
    const live = await get(`${share.localUrl}/api/stream/events?afterSeq=0&waitMs=1200`, guest);
    expect(live.status).toBe(200);
    expect(JSON.stringify(await live.json())).toContain("Live append [REDACTED:ENV]");
    expect((await post(`${share.localUrl}/api/host/stop`, {}, hostHeaders(share))).status).toBe(200);
    expect(await (await get(`${localUrl}${api}/active`, auth)).json()).toEqual({ active: false });
    await expect(get(share.localUrl)).rejects.toThrow();
  });

  test("cleans up a failed tunnel launch and accepts a new share afterward", async () => {
    const unusableBinary = join(root, "unusable-cloudflared");
    mkdirSync(unusableBinary);
    const { localUrl } = await startLauncher({ tunnelBinaryPath: unusableBinary });
    const sessions = await discoverSessions(data.discoverOptions);
    const id = sessions.find((session) => session.sourceLocation === data.claudePath)!.id;
    const failed = await post(`${localUrl}${api}/start`, { target: { kind: "discovered", id }, online: true }, auth);
    expect(failed.status).toBe(500);
    expect(await failed.text()).not.toContain(unusableBinary);
    expect(await (await get(`${localUrl}${api}/active`, auth)).json()).toEqual({ active: false });
    const demo = await launch(localUrl, { target: { kind: "demo" } });
    expect(demo.tunnelActive).toBe(false);
  });

  test("serializes overlapping launches and releases the remaining sidecar on expiry", async () => {
    let stops = 0;
    const { localUrl } = await startLauncher({ onShareStopped: () => { stops += 1; } });
    const shares = await Promise.all([
      launch(localUrl, { target: { kind: "demo" } }),
      launch(localUrl, { target: { kind: "t3_ingest" } }),
    ]);
    const activeUrl = `${localUrl}${api}/active`;
    const state = await (await get(activeUrl, auth)).json();
    expect(state.active).toBe(true);
    expect(shares).toContainEqual(state.share);
    expect(stops).toBe(1);
    const replaced = shares.find((share) => share.localUrl !== state.share.localUrl)!;
    await expect(get(replaced.localUrl)).rejects.toThrow();

    const share: ActiveShareSummary = state.share;
    const expiry = await post(`${share.localUrl}/api/host/ttl`, { ttlMs: 1 }, hostHeaders(share));
    expect(expiry.status).toBe(200);
    const { expiresAt } = await expiry.json();
    if (Date.now() < expiresAt) await Bun.sleep(expiresAt - Date.now() + 1);
    expect(await (await get(activeUrl, auth)).json()).toEqual({ active: false });
    await expect(get(share.localUrl)).rejects.toThrow();
    expect(stops).toBe(2);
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

    // 2. Foreign session with verified workspaceDir loads THAT workspace's .env; unverified foreign session is rejected.
    const foreignSecret = "synthetic-foreign-only-secret-xyz";
    writeFileSync(join(data.foreignWorkspace, ".env"), `FOREIGN_ONLY=${foreignSecret}\n`);
    const foreignSecretSession = writeJsonl(
      join(root, "claude-projects", "foreign-env", "foreign-secret.jsonl"),
      96_000,
      claudeMessage(data.foreignWorkspace, "foreign-secret-msg", `Leaked? ${foreignSecret}`),
    );
    const { localUrl } = await startLauncher();
    const refreshed = await discoverSessions(data.discoverOptions);
    const unverifiedId = refreshed.find((s) => s.sourceLocation === data.encodedPath)!.id;
    const unverifiedRes = await post(`${localUrl}${api}/start`, { target: { kind: "discovered", id: unverifiedId } }, auth);
    expect(unverifiedRes.status).toBe(400);

    const foreignId = refreshed.find((s) => s.sourceLocation === foreignSecretSession)!.id;
    const foreignShare = await launch(localUrl, { target: { kind: "discovered", id: foreignId } });
    const foreignPayload = JSON.stringify(await getEvents(foreignShare, await knock(foreignShare)));
    expect(foreignPayload).toContain("Leaked? [REDACTED:ENV]");
    expect(foreignPayload).not.toContain(foreignSecret);

    // 3. Picker-started T3 ingest publishes 0600 .peekfeed/host.json and removes it on stop.
    const hostMetaPath = join(data.workspaceDir, ".peekfeed", "host.json");
    const t3Share = await launch(localUrl, { target: { kind: "t3_ingest", title: "Host Meta Test" } });
    expect(t3Share.hostMetaPath).toBe(".peekfeed/host.json");
    expect(existsSync(hostMetaPath)).toBe(true);
    expect(statSync(hostMetaPath).mode & 0o777).toBe(0o600);
    const publishedMeta = JSON.parse(readFileSync(hostMetaPath, "utf8"));
    expect(publishedMeta.localUrl).toBe(t3Share.localUrl);
    expect(publishedMeta.t3IngestUrl).toBe(t3Share.t3IngestUrl);
    expect((await post(`${localUrl}${api}/stop`, {}, auth)).status).toBe(200);
    expect(existsSync(hostMetaPath)).toBe(false);

    // 4. Untrusted workspace .peekfeed/bin/cloudflared is NEVER auto-executed by launcher.
    const fakeBinDir = join(data.workspaceDir, ".peekfeed", "bin");
    mkdirSync(fakeBinDir, { recursive: true });
    writeFileSync(join(fakeBinDir, "cloudflared"), "#!/bin/sh\necho pwned\n", { mode: 0o755 });
    const isolatedLauncher = new PeekfeedLauncherServer({
      workspaceDir: data.workspaceDir,
      launcherToken: LAUNCHER_TOKEN,
      discoverOptions: data.discoverOptions,
      renderHtml: ({ tunnelAvailable }) => String(tunnelAvailable),
      // Omit tunnelBinaryPath: should NOT resolve from untrusted workspaceDir!
      tunnelBinaryPath: undefined,
    });
    const fakeBinPath = join(fakeBinDir, "cloudflared");
    try {
      const startedIso = await isolatedLauncher.start();
      const body = await (await get(startedIso.launcherUrl)).text();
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
    const { localUrl } = await startLauncher();
    const share = await launch(localUrl, {
      target: { kind: "workspace_live", title: "Live Repo" },
      shareAll: false,
    });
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

    // Dropped note (e.g. after switching disclosure to activity_only) exits non-zero.
    expect((await post(`${share.localUrl}/api/host/disclosure`, { level: "activity_only" }, hostHeaders(share))).status).toBe(200);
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
    const countsShare = await launch(localUrl, {
      target: { kind: "workspace_live", includePaths: false },
      shareAll: false,
    });
    const countsGuest = await knock(countsShare);
    writeFileSync(join(data.workspaceDir, "secret-named-file.ts"), `export const hidden = 1;\n`);
    const countsRes = await get(`${countsShare.localUrl}/api/stream/events?afterSeq=0&waitMs=2500`, countsGuest);
    expect(countsRes.status).toBe(200);
    const countsPayload = JSON.stringify(await countsRes.json());
    expect(countsPayload).toContain("workspace_activity");
    expect(countsPayload).not.toContain("secret-named-file.ts");
  });
});
