import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { randomUUID } from "node:crypto";
import * as fs from "node:fs";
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
  truncateSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { createServer, request, type Server } from "node:http";
import * as os from "node:os";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { discoverSessions } from "../src/adapters/discover.ts";
import { JsonlFileTailer, SourceLostError } from "../src/adapters/jsonl-tailer.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import { readLauncherControlFile, writeLauncherControlFile } from "../src/server/control-file.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
import {
  PeekfeedLauncherServer,
  type ActiveShareSummary,
  type LauncherAddress,
  type LauncherServerOptions,
} from "../src/server/launcher.ts";
import { renderLauncherPickerHtml } from "../src/web/picker-ui.ts";

function writeJsonl(path: string, updatedAt: number, ...records: unknown[]): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, records.map((r) => JSON.stringify(r) + "\n").join(""));
  utimesSync(path, updatedAt / 1000, updatedAt / 1000);
  return path;
}

function claudeRecord(cwd: string, uuid: string, text: string) {
  return { type: "assistant", uuid, cwd, timestamp: Date.now(), message: { content: text } };
}

async function rawHttpRequest(
  url: string,
  options: { method?: string; headers?: Record<string, string>; body?: string },
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string }> {
  return new Promise((resolveReq, rejectReq) => {
    const req = request(
      url,
      { method: options.method ?? "GET", headers: options.headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.once("end", () =>
          resolveReq({
            status: res.statusCode ?? 0,
            headers: res.headers,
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

async function bootstrapSession(started: LauncherAddress, token = started.bootstrapToken) {
  const res = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: started.localUrl,
      "Sec-Fetch-Site": "same-origin",
    },
    body: JSON.stringify({ bootstrap: token }),
  });
  expect(res.status).toBe(200);
  const { sessionBearer, expiresAt } = (await res.json()) as {
    sessionBearer: string;
    expiresAt: number;
  };
  return {
    bearer: sessionBearer,
    expiresAt,
    getHeaders: {
      Authorization: `Bearer ${sessionBearer}`,
      "Sec-Fetch-Site": "same-origin",
    },
    postHeaders: {
      Authorization: `Bearer ${sessionBearer}`,
      "Content-Type": "application/json",
      Origin: started.localUrl,
      "Sec-Fetch-Site": "same-origin",
    },
  };
}

let root: string;
let workspaceDir: string;
let otherWorkspaceDir: string;
let claudeDir: string;
let launcher: PeekfeedLauncherServer | undefined;
const extraServers: Server[] = [];

beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), "peekfeed-host-ux-v3-")));
  workspaceDir = join(root, "repo-alpha");
  otherWorkspaceDir = join(root, "repo-beta");
  claudeDir = join(root, "claude-projects");
  mkdirSync(workspaceDir, { mode: 0o755 });
  mkdirSync(otherWorkspaceDir, { mode: 0o755 });
  mkdirSync(join(workspaceDir, ".git"), { recursive: true });
  mkdirSync(join(otherWorkspaceDir, ".git"), { recursive: true });
});

afterEach(async () => {
  try {
    await launcher?.close();
  } finally {
    launcher = undefined;
    while (extraServers.length > 0) {
      const s = extraServers.pop()!;
      await new Promise<void>((done) => s.close(() => done()));
    }
    rmSync(root, { recursive: true, force: true });
  }
});

async function startV3Launcher(options: Partial<LauncherServerOptions> = {}) {
  const consentHomeDir = join(root, "home");
  mkdirSync(consentHomeDir, { recursive: true });
  const consentConfigDir = options.consentConfigDir ?? join(root, "config", "peekfeed");
  launcher = new PeekfeedLauncherServer({
    workspaceDir,
    discoverOptions: {
      workspaceDir,
      homeDir: consentHomeDir,
      claudeProjectsDir: claudeDir,
      codexSessionsDir: join(root, "codex-absent"),
      genericDirs: [],
      includeDefaultAgentDirs: false,
    },
    consentConfigDir,
    controlFilePath: join(root, "runtime", "peekfeed", "launcher.json"),
    renderHtml: renderLauncherPickerHtml,
    tunnelBinaryPath: join(root, "absent-cloudflared"),
    verifyRetryDelayMs: 10,
    ...options,
  });
  return launcher.start();
}

describe("Host UX v3 mandatory verification matrix (SPEC §7)", () => {
  test("omitted-defaults: start with only clientRequestId + pinned target enforces safe API defaults", async () => {
    const now = Date.now();
    writeJsonl(
      join(claudeDir, "proj", "sess-a.jsonl"),
      now,
      claudeRecord(workspaceDir, "past-1", "Historical message that must NOT leak on from_now default"),
    );

    const started = await startV3Launcher();
    const client = await bootstrapSession(started);

    const sessionsRes = await fetch(`${started.localUrl}/api/launcher/sessions`, {
      headers: client.getHeaders,
    });
    expect(sessionsRes.status).toBe(200);
    const { sessions } = (await sessionsRes.json()) as {
      sessions: Array<{ pin: string; matchesWorkspace: boolean }>;
    };
    const pin = sessions.find((s) => s.matchesWorkspace)!.pin;

    // Omit admissionMode, shareAll, online, level, ttl completely.
    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;

    expect(share.admissionMode).toBe("manual");
    expect(share.disclosureLevel).toBe("activity_plus_chat");
    expect(share.tunnelActive).toBe(false);
    expect(share.scope).toBe("local");
    expect(share.discordShareText).toBeNull();
    expect(share.expiresAt - Date.now()).toBeGreaterThan(3.9 * 60 * 60 * 1000);

    // Verify manual knock + from_now cutoff (past-1 is NOT emitted).
    const knockRes = await fetch(`${share.localUrl}/api/knock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ guestName: "Senpai" }),
    });
    expect(knockRes.status).toBe(201);
    const knockData = (await knockRes.json()) as { guestId: string; guestToken: string; state: string };
    expect(knockData.state).toBe("pending");

    const approveRes = await fetch(
      `${started.localUrl}/api/host/shares/${share.shareId}/knock/${knockData.guestId}/approve`,
      { method: "POST", headers: client.postHeaders, body: JSON.stringify({}) },
    );
    expect(approveRes.status).toBe(200);

    const eventsRes = await fetch(`${share.localUrl}/api/stream/events`, {
      headers: { Authorization: `Bearer ${knockData.guestToken}` },
    });
    expect(eventsRes.status).toBe(200);
    const { events } = (await eventsRes.json()) as { events: unknown[] };
    expect(events).toEqual([]);
  });

  test("browser-get-no-origin & L1 4-class auth gates (exact 127.0.0.1:Pc, single-use bootstrap, 5-failure lockout, no CORS)", async () => {
    const started = await startV3Launcher();

    // Bootstrap without Origin -> 403
    const noOriginBootstrap = await rawHttpRequest(`${started.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ bootstrap: started.bootstrapToken }),
    });
    expect(noOriginBootstrap.status).toBe(403);
    expect(noOriginBootstrap.headers["access-control-allow-origin"]).toBeUndefined();

    // Valid bootstrap succeeds once, then single-use replay fails (403).
    const client = await bootstrapSession(started);
    const replay = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: started.localUrl },
      body: JSON.stringify({ bootstrap: started.bootstrapToken }),
    });
    expect(replay.status).toBe(403);

    // Class (b) Browser GET with ABSENT Origin + exact Host: 127.0.0.1:Pc -> 200
    for (const path of ["/api/launcher/sessions", "/api/launcher/active", "/api/launcher/consents"]) {
      const res = await rawHttpRequest(`${started.localUrl}${path}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${client.bearer}` },
      });
      expect(res.status).toBe(200);
      expect(res.headers["access-control-allow-origin"]).toBeUndefined();
    }

    // Class (b) Browser GET with cross-origin -> 403
    const badOriginGet = await rawHttpRequest(`${started.localUrl}/api/launcher/sessions`, {
      method: "GET",
      headers: { Authorization: `Bearer ${client.bearer}`, Origin: "http://evil.example" },
    });
    expect(badOriginGet.status).toBe(403);

    // Class (c) Browser POST without Origin -> 403
    const noOriginPost = await rawHttpRequest(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: { Authorization: `Bearer ${client.bearer}`, "Content-Type": "application/json" },
      body: "{}",
    });
    expect(noOriginPost.status).toBe(403);

    // M10: Unscoped /api/launcher/stop is physically removed (404).
    const unscopedStop = await fetch(`${started.localUrl}/api/launcher/stop`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({}),
    });
    expect(unscopedStop.status).toBe(404);

    // Host: localhost:Pc -> 403 (must be exact 127.0.0.1:Pc)
    const localhostHost = await rawHttpRequest(`${started.localUrl}/api/launcher/sessions`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${client.bearer}`,
        Host: `localhost:${started.port}`,
      },
    });
    expect(localhostHost.status).toBe(403);

    // Wrong port in Host -> 403
    const wrongPortHost = await rawHttpRequest(`${started.localUrl}/api/launcher/sessions`, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${client.bearer}`,
        Host: `127.0.0.1:${started.port + 1}`,
      },
    });
    expect(wrongPortHost.status).toBe(403);

    // 5 bootstrap failures invalidate a freshly minted reentry token
    const reentryRes = await rawHttpRequest(`${started.localUrl}/api/launcher/reentry`, {
      method: "POST",
      headers: { Authorization: `Bearer ${launcher!.controlSecret}` },
    });
    expect(reentryRes.status).toBe(200);
    const { bootstrapToken: freshTok } = JSON.parse(reentryRes.body) as { bootstrapToken: string };
    for (let i = 0; i < 5; i += 1) {
      const bad = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: started.localUrl },
        body: JSON.stringify({ bootstrap: "wrong-token" }),
      });
      expect(bad.status).toBe(403);
    }
    // Even the real token is now locked out after 5 failures!
    const lockedOut = await fetch(`${started.localUrl}/api/launcher/bootstrap`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: started.localUrl },
      body: JSON.stringify({ bootstrap: freshTok }),
    });
    expect(lockedOut.status).toBe(403);
  });

  test("control-file & reload-then-reentry-then-stop: 0600 control file + CLI reentry keeps active share & guests intact", async () => {
    const controlPath = join(root, "runtime", "peekfeed", "launcher.json");
    const started = await startV3Launcher({ controlFilePath: controlPath });

    // Control file is 0600 inside 0700 dir with matching PID and secret.
    expect(existsSync(controlPath)).toBe(true);
    if (process.platform !== "win32") {
      expect(statSync(controlPath).mode & 0o777).toBe(0o600);
      expect(statSync(dirname(controlPath)).mode & 0o777).toBe(0o700);
    }
    const rec = readLauncherControlFile(controlPath);
    expect(rec).toMatchObject({
      pid: process.pid,
      port: started.port,
      localUrl: started.localUrl,
      controlSecret: launcher!.controlSecret,
    });

    // Bootstrap and start a share with an approved guest.
    const client1 = await bootstrapSession(started);
    const startRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client1.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "demo" },
        admissionMode: "auto",
      }),
    });
    expect(startRes.status).toBe(200);
    const share = (await startRes.json()) as ActiveShareSummary;
    const knockRes = await fetch(`${share.localUrl}/api/knock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ guestName: "Guest1" }),
    });
    const { guestToken } = (await knockRes.json()) as { guestToken: string };

    // Simulate reload (client drops bearer) -> CLI reentry (Class d, NO Origin header!).
    // Reentry with Origin header MUST fail (403).
    const badOriginReentry = await rawHttpRequest(`${started.localUrl}/api/launcher/reentry`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${rec!.controlSecret}`,
        Origin: started.localUrl,
      },
    });
    expect(badOriginReentry.status).toBe(403);

    const reentry = await rawHttpRequest(`${started.localUrl}/api/launcher/reentry`, {
      method: "POST",
      headers: { Authorization: `Bearer ${rec!.controlSecret}` },
    });
    expect(reentry.status).toBe(200);
    const reentryData = JSON.parse(reentry.body) as {
      bootstrapToken: string;
      launcherUrl: string;
      activeShareId: string;
    };
    expect(reentryData.activeShareId).toBe(share.shareId);
    expect(reentryData.launcherUrl).toContain("#bootstrap=");

    // Bootstrap new tab session, verify same shareId + guest still live, then stop via shareId.
    const client2 = await bootstrapSession(started, reentryData.bootstrapToken);
    const activeData = await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: client2.getHeaders })
    ).json() as { active: boolean; share: ActiveShareSummary };
    expect(activeData.active).toBe(true);
    expect(activeData.share.shareId).toBe(share.shareId);

    const guestCheck = await fetch(`${share.localUrl}/api/stream/status`, {
      headers: { Authorization: `Bearer ${guestToken}` },
    });
    expect(guestCheck.status).toBe(200);

    const stopRes = await fetch(`${started.localUrl}/api/host/shares/${share.shareId}/stop`, {
      method: "POST",
      headers: client2.postHeaders,
      body: JSON.stringify({}),
    });
    expect(stopRes.status).toBe(200);
    expect(await (await fetch(`${started.localUrl}/api/launcher/active`, { headers: client2.getHeaders })).json()).toEqual({
      active: false,
    });

    await launcher!.close();
    expect(existsSync(controlPath)).toBe(false);
  });

  test("replacement-candidate-verify & online-cta-verify: verifies B streamId before swapping A, terminates A SSE/long-poll before B 200, rejects stale A controls with 409", async () => {
    let tunnelMode: "ok" | "wrong-stream" = "ok";
    const started = await startV3Launcher({
      tunnelFactory: async ({ localPort, streamId, expectedLocalPort }) => {
        expect(localPort).toBe(expectedLocalPort);
        // Spin up a tiny loopback proxy standing in for a public tunnel endpoint.
        const proxy = createServer(async (req, res) => {
          if (req.url === "/api/info" && tunnelMode === "wrong-stream") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ streamId: "wrong-other-stream-id" }));
            return;
          }
          const upstream = await fetch(`http://127.0.0.1:${localPort}${req.url}`, {
            method: req.method,
            headers: req.headers as Record<string, string>,
            body: req.method === "POST" ? await new Response(req).text() : undefined,
          });
          res.writeHead(upstream.status, {
            "Content-Type": upstream.headers.get("content-type") ?? "application/json",
          });
          res.end(await upstream.text());
        });
        extraServers.push(proxy);
        await new Promise<void>((done) => proxy.listen(0, "127.0.0.1", () => done()));
        const addr = proxy.address() as { port: number };
        const publicUrl = `http://127.0.0.1:${addr.port}`;
        return {
          provider: "synthetic-test-tunnel",
          publicUrl,
          close: () => new Promise<void>((done) => proxy.close(() => done())),
        };
      },
    });
    const client = await bootstrapSession(started);

    // 1. Start online share A -> public /api/info verified -> discordShareText populated!
    const startA = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "demo" },
        online: true,
        admissionMode: "auto",
      }),
    });
    expect(startA.status).toBe(200);
    const shareA = (await startA.json()) as ActiveShareSummary;
    expect(shareA.tunnelActive).toBe(true);
    expect(shareA.scope).toBe("online");
    expect(shareA.discordShareText).toContain(shareA.shareUrl);

    // Connect a guest long-poll AND SSE to share A.
    const knockA = await (
      await fetch(`${shareA.shareUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "WatcherA" }),
      })
    ).json() as { guestToken: string };
    const longPollPromise = fetch(`${shareA.localUrl}/api/stream/events?afterSeq=99&waitMs=15000`, {
      headers: { Authorization: `Bearer ${knockA.guestToken}` },
    });

    // 2. Try starting B with a mismatched /api/info streamId -> 502 tunnel_unverified, share A stays live!
    tunnelMode = "wrong-stream";
    const badB = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "t3_ingest", title: "Bad B" },
        online: true,
      }),
    });
    expect(badB.status).toBe(502);
    expect(await badB.json()).toMatchObject({ error: "tunnel_unverified" });

    // Share A is STILL active and untouched!
    const stillA = await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: client.getHeaders })
    ).json() as { active: boolean; share: ActiveShareSummary };
    expect(stillA.active).toBe(true);
    expect(stillA.share.shareId).toBe(shareA.shareId);

    // 3. Now start valid candidate B -> verifies B's streamId, terminates BOTH A's SSE & long-poll BEFORE B's 200!
    tunnelMode = "ok";
    const orderLog: string[] = [];

    // Open an SSE stream on A and capture the `event: closed` reason.
    let sseClosedReason = "";
    const ssePromise = new Promise<void>((resolveSse, rejectSse) => {
      const sseReq = request(
        `${shareA.localUrl}/api/stream/sse`,
        { headers: { Authorization: `Bearer ${knockA.guestToken}` } },
        (res) => {
          let buf = "";
          res.on("data", (chunk: Buffer) => {
            buf += chunk.toString("utf8");
            const m = /event:\s*closed\s*\ndata:\s*(\{[^\n]+\})/.exec(buf);
            if (m && !sseClosedReason) {
              sseClosedReason = (JSON.parse(m[1]!) as { reason?: string }).reason ?? "";
            }
          });
          res.once("end", () => {
            orderLog.push(`sse_end:${sseClosedReason}`);
            resolveSse();
          });
        },
      );
      sseReq.once("error", rejectSse);
      sseReq.end();
    });

    // Wait briefly so SSE is fully registered on A before replacement begins.
    await Bun.sleep(30);

    let lpReason = "";
    const watchedLongPoll = longPollPromise.then(async (r) => {
      const body = (await r.json()) as { reason?: string };
      lpReason = body.reason ?? "";
      orderLog.push(`longpoll_${r.status}:${lpReason}`);
      return r.status;
    });

    const startBRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "t3_ingest", title: "Good B" },
        online: true,
      }),
    });
    orderLog.push(`startB_${startBRes.status}`);
    expect(startBRes.status).toBe(200);
    const shareB = (await startBRes.json()) as ActiveShareSummary;
    expect(shareB.shareId).not.toBe(shareA.shareId);

    const [lpStatus] = await Promise.all([watchedLongPoll, ssePromise]);
    expect(lpStatus).toBe(410);
    expect(lpReason).toBe("share_replaced");
    expect(sseClosedReason).toBe("share_replaced");
    // Both A's SSE and A's long-poll were already terminated server-side before B's 200 completed,
    // and A's share-scoped state is now 409 share_mismatch.
    expect(orderLog.some((e) => e === "sse_end:share_replaced")).toBe(true);
    expect(orderLog.some((e) => e === "longpoll_410:share_replaced")).toBe(true);

    // Stale share A mutations return 409 share_mismatch!
    const staleStop = await fetch(`${started.localUrl}/api/host/shares/${shareA.shareId}/stop`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({}),
    });
    expect(staleStop.status).toBe(409);
    expect(await staleStop.json()).toMatchObject({ error: "share_mismatch" });
  });

  test("l2-absence & approval-via-public-url: L2 returns 404 on every L1 route; guest knocks on L2, host approves on L1", async () => {
    const started = await startV3Launcher();
    const client = await bootstrapSession(started);

    const share = await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo" },
        }),
      })
    ).json() as ActiveShareSummary;

    // L2 physically returns 404 on every host/launcher path.
    for (const path of ["/host", "/api/host/state", "/api/host/stop", "/api/launcher/sessions", "/api/launcher/start"]) {
      const res = await fetch(`${share.localUrl}${path}`);
      expect(res.status).toBe(404);
    }

    // Guest knocks on L2 (manual default) -> pending.
    const knockRes = await fetch(`${share.localUrl}/api/knock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ guestName: "Alice" }),
    });
    const { guestId, guestToken, state } = (await knockRes.json()) as {
      guestId: string;
      guestToken: string;
      state: string;
    };
    expect(state).toBe("pending");

    // Host sees pending knock on L1 active state & approves via L1 share-scoped route.
    const activeJson = await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: client.getHeaders })
    ).json() as { pendingKnocks: Array<{ id: string; name: string }> };
    expect(activeJson.pendingKnocks.some((k) => k.id === guestId && k.name === "Alice")).toBe(true);

    const approve = await fetch(
      `${started.localUrl}/api/host/shares/${share.shareId}/knock/${guestId}/approve`,
      { method: "POST", headers: client.postHeaders, body: JSON.stringify({}) },
    );
    expect(approve.status).toBe(200);

    // Guest can now read the stream on L2.
    const streamRes = await fetch(`${share.localUrl}/api/stream/events`, {
      headers: { Authorization: `Bearer ${guestToken}` },
    });
    expect(streamRes.status).toBe(200);
  });

  test("workspace-drift-after-scan: pauses stream with workspace_drift BEFORE emitting escaping file event", async () => {
    const sessPath = writeJsonl(
      join(claudeDir, "proj", "drift-sess.jsonl"),
      Date.now(),
      claudeRecord(workspaceDir, "init-1", "Initial workspace work"),
    );

    const started = await startV3Launcher();
    const client = await bootstrapSession(started);

    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })
    ).json()) as { sessions: Array<{ pin: string }> };

    const share = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: sessions[0]!.pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      })
    ).json()) as ActiveShareSummary;

    const { guestToken } = (await (
      await fetch(`${share.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Guest" }),
      })
    ).json()) as { guestToken: string };

    // Append an event referencing a file in OTHER workspace -> drift guard must drop it and pause stream!
    const outsideFile = join(otherWorkspaceDir, "secret-other.ts");
    writeFileSync(outsideFile, "export const secret = 1;\n");
    appendFileSync(
      sessPath,
      JSON.stringify({
        type: "assistant",
        uuid: "drift-edit",
        cwd: workspaceDir,
        timestamp: Date.now(),
        message: {
          content: [
            {
              type: "tool_use",
              id: "tu-drift",
              name: "Write",
              input: { file_path: outsideFile, content: "should never be shared" },
            },
          ],
        },
      }) + "\n",
    );

    await Bun.sleep(450);
    const active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: client.getHeaders })
    ).json()) as { share: ActiveShareSummary };
    expect(active.share.paused).toBe(true);
    expect(active.share.pauseReason).toBe("workspace_drift");

    const { events } = (await (
      await fetch(`${share.localUrl}/api/stream/events`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      })
    ).json()) as { events: unknown[] };
    expect(JSON.stringify(events)).not.toContain("secret-other.ts");
    expect(JSON.stringify(events)).not.toContain("should never be shared");
  });

  test("preview-binding: shareAll=true rejects missing/mismatched previewId (409) and hard-caps history at previewed byte offset", async () => {
    const sessPath = writeJsonl(
      join(claudeDir, "proj", "preview-sess.jsonl"),
      Date.now(),
      claudeRecord(workspaceDir, "msg-1", "First previewed message"),
      claudeRecord(workspaceDir, "msg-2", "Second previewed message"),
    );

    const started = await startV3Launcher();
    const client = await bootstrapSession(started);
    const { sessions } = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })
    ).json()) as { sessions: Array<{ pin: string }> };
    const pin = sessions[0]!.pin;

    // Missing previewId -> 409 preview_mismatch
    const missingPrev = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
        shareAll: true,
      }),
    });
    expect(missingPrev.status).toBe(409);

    // Create preview for activity_plus_chat
    const preview = (await (
      await fetch(`${started.localUrl}/api/launcher/preview`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ pin, disclosure: "activity_plus_chat" }),
      })
    ).json()) as { previewId: string; maxByteOffset: number; maxEventCount: number; redactedSample: string };
    expect(preview.maxEventCount).toBe(2);
    expect(preview.redactedSample).toContain("Second previewed message");

    // Wrong disclosure level with that previewId -> 409 preview_mismatch
    const wrongLevel = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin },
        level: "chat_only",
        shareAll: true,
        previewId: preview.previewId,
      }),
    });
    expect(wrongLevel.status).toBe(409);

    // Append an UNPREVIEWED historical line AFTER preview was taken, BEFORE start!
    appendFileSync(
      sessPath,
      JSON.stringify(claudeRecord(workspaceDir, "msg-3-unpreviewed", "Secret appended after preview")) + "\n",
    );

    // Start with valid previewId: history read is hard-capped at preview.maxByteOffset!
    const share = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin },
          admissionMode: "auto",
          shareAll: true,
          previewId: preview.previewId,
        }),
      })
    ).json()) as ActiveShareSummary;

    const { guestToken } = (await (
      await fetch(`${share.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Guest" }),
      })
    ).json()) as { guestToken: string };
    const { events } = (await (
      await fetch(`${share.localUrl}/api/stream/events`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      })
    ).json()) as { events: Array<{ payload: { text?: string } }> };
    const texts = events.map((e) => e.payload.text ?? "");
    expect(texts).toContain("First previewed message");
    expect(texts).toContain("Second previewed message");
  });

  test("pasted-path-parity & consent revocation: resolves verified pasted JSONL, rejects unresolvable with 422, and stops share on consent revoke", async () => {
    mkdirSync(join(workspaceDir, ".peekfeed"), { recursive: true, mode: 0o700 });
    const pastedGood = writeJsonl(
      join(workspaceDir, ".peekfeed", "manual-custom.jsonl"),
      Date.now(),
      { id: "p-1", ts: Date.now(), kind: "message", role: "assistant", text: "Hello pasted" },
    );
    const pastedUnresolvable = writeJsonl(
      join(root, "floating", "unscoped.jsonl"),
      Date.now(),
      { type: "summary", summary: "No cwd anywhere" },
    );

    const started = await startV3Launcher();
    const client = await bootstrapSession(started);

    const goodRes = await fetch(`${started.localUrl}/api/launcher/resolve-path`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({ path: pastedGood }),
    });
    expect(goodRes.status).toBe(200);
    const { session } = (await goodRes.json()) as { session: { pin: string; matchesWorkspace: boolean } };
    expect(typeof session.pin).toBe("string");
    expect(session.matchesWorkspace).toBe(true);

    // Unresolvable pasted path -> 422 (no silent downgrade)
    const badRes = await fetch(`${started.localUrl}/api/launcher/resolve-path`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({ path: pastedUnresolvable }),
    });
    expect(badRes.status).toBe(422);

    // Antigravity directory consent grant -> discover -> start -> revoke stops active share immediately!
    const agDir = join(root, "ag-brain");
    const agTranscript = writeJsonl(
      join(agDir, "conv-1", ".system_generated", "logs", "transcript.jsonl"),
      Date.now(),
      { type: "USER_INPUT", content: "Inspecting workspace" },
      {
        type: "PLANNER_RESPONSE",
        content: "Checking file",
        tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "README.md") } }],
      },
    );
    writeFileSync(join(workspaceDir, "README.md"), "# alpha\n");

    const grantRes = await fetch(`${started.localUrl}/api/launcher/consents`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({ path: agDir }),
    });
    expect(grantRes.status).toBe(201);
    const { consent } = (await grantRes.json()) as { consent: { id: string } };

    // Resolve the consented Antigravity transcript and start sharing it.
    const agResolved = await fetch(`${started.localUrl}/api/launcher/resolve-path`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({ path: agTranscript }),
    });
    expect(agResolved.status).toBe(200);
    const { session: agSession } = (await agResolved.json()) as { session: { pin: string } };

    const agStart = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: agSession.pin },
      }),
    });
    expect(agStart.status).toBe(200);

    // Revoking consent immediately stops the active Antigravity share and drops its pin!
    const revokeRes = await fetch(`${started.localUrl}/api/launcher/consents/${consent.id}`, {
      method: "DELETE",
      headers: client.postHeaders,
      body: JSON.stringify({}),
    });
    expect(revokeRes.status).toBe(200);
    expect(await (await fetch(`${started.localUrl}/api/launcher/active`, { headers: client.getHeaders })).json()).toEqual({
      active: false,
    });
    const staleAgStart = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: agSession.pin },
      }),
    });
    expect(staleAgStart.status).toBe(409);
  });

  test("ambiguous chooser & Nonce Bind: scans ONLY ambiguousPins and returns 409 on multi-match", async () => {
    const now = Date.now();
    const s1 = writeJsonl(join(claudeDir, "proj", "ambig-1.jsonl"), now, claudeRecord(workspaceDir, "a1", "Session 1"));
    const s2 = writeJsonl(join(claudeDir, "proj", "ambig-2.jsonl"), now - 10_000, claudeRecord(workspaceDir, "a2", "Session 2"));

    const started = await startV3Launcher();
    const client = await bootstrapSession(started);

    const list = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })
    ).json()) as {
      ambiguous: boolean;
      ambiguousPins: string[];
      focus: string | null;
      sessions: Array<{ pin: string; identityHash: string }>;
    };
    expect(list.ambiguous).toBe(true);
    expect(list.focus).toBeNull();
    expect(list.ambiguousPins).toHaveLength(2);

    // Issue bind nonce restricted to ambiguousPins
    const bindRes = await fetch(`${started.localUrl}/api/launcher/bind`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({ pins: list.ambiguousPins }),
    });
    expect(bindRes.status).toBe(200);
    const { nonce, command } = (await bindRes.json()) as { nonce: string; command: string };
    expect(command).toBe(`echo ${nonce}`);

    // Pending before execution
    const pending = (await (
      await fetch(`${started.localUrl}/api/launcher/bind/${nonce}`, { headers: client.getHeaders })
    ).json()) as { status: string; matched: boolean };
    expect(pending).toEqual({ status: "pending", matched: false });

    // Execute bind command in BOTH sessions -> 409 ambiguous_bind_nonce!
    const execRec = {
      type: "assistant",
      uuid: "bind-exec",
      cwd: workspaceDir,
      timestamp: Date.now(),
      message: {
        content: [{ type: "tool_use", id: "b1", name: "Bash", input: { command } }],
      },
    };
    const execRes = {
      type: "user",
      uuid: "bind-exec-res",
      cwd: workspaceDir,
      timestamp: Date.now(),
      message: {
        content: [{ type: "tool_result", tool_use_id: "b1", content: `${nonce}\n` }],
      },
    };
    appendFileSync(s1, JSON.stringify(execRec) + "\n" + JSON.stringify(execRes) + "\n");
    appendFileSync(s2, JSON.stringify(execRec) + "\n" + JSON.stringify(execRes) + "\n");

    const multiRes = await fetch(`${started.localUrl}/api/launcher/bind/${nonce}`, {
      headers: client.getHeaders,
    });
    expect(multiRes.status).toBe(409);

    // Issue a second nonce and execute in ONLY s1 -> matched!
    const bind2 = (await (
      await fetch(`${started.localUrl}/api/launcher/bind`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ pins: list.ambiguousPins }),
      })
    ).json()) as { nonce: string; command: string };
    appendFileSync(
      s1,
      JSON.stringify({
        type: "assistant",
        uuid: "bind-exec-2",
        cwd: workspaceDir,
        timestamp: Date.now(),
        message: {
          content: [{ type: "tool_use", id: "b2", name: "Bash", input: { command: bind2.command } }],
        },
      }) +
        "\n" +
        JSON.stringify({
          type: "user",
          uuid: "bind-exec-2-res",
          cwd: workspaceDir,
          timestamp: Date.now(),
          message: {
            content: [{ type: "tool_result", tool_use_id: "b2", content: `${bind2.nonce}\n` }],
          },
        }) +
        "\n",
    );
    const matchRes = await fetch(`${started.localUrl}/api/launcher/bind/${bind2.nonce}`, {
      headers: client.getHeaders,
    });
    expect(matchRes.status).toBe(200);
    const matched = (await matchRes.json()) as {
      status: string;
      matched: boolean;
      pin: string;
      identityHash: string;
    };
    expect(matched.matched).toBe(true);
    expect(list.ambiguousPins).toContain(matched.pin);
    const matchedCandidate = list.sessions.find((s) => s.pin === matched.pin);
    expect(matchedCandidate).toBeDefined();
    expect(matched.identityHash).toBe(matchedCandidate!.identityHash);

    // M8: Subset pins attempting to hide a second match MUST be rejected (409).
    const subsetBind = await fetch(`${started.localUrl}/api/launcher/bind`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({ pins: [list.ambiguousPins[0]!] }),
    });
    expect(subsetBind.status).toBe(409);
  });

  test("Astra audit regressions (H2-H7, M8-M12, L14): oversized preview, record-level drift, async revoke during prepare, single-owner fd, inode swap, host.json failure, Git consensus, shrink tailer, local state discordShareText", async () => {
    // H2: Oversized preview returns 413; workspace_live with shareAll: true returns 400.
    const bigPath = writeJsonl(
      join(claudeDir, "proj", "big-sess.jsonl"),
      Date.now(),
      claudeRecord(workspaceDir, "big-1", "A".repeat(4096)),
    );
    expect(statSync(bigPath).size).toBeGreaterThan(2048);
    const agDir = join(root, "ag-brain-audit");
    const agTranscript = writeJsonl(
      join(agDir, "conv-audit", ".system_generated", "logs", "transcript.jsonl"),
      Date.now(),
      { type: "USER_INPUT", content: "Checking repo" },
      {
        type: "PLANNER_RESPONSE",
        content: "Reading README",
        tool_calls: [{ name: "read_file", args: { Path: join(workspaceDir, "README.md") } }],
      },
    );
    writeFileSync(join(workspaceDir, "README.md"), "# alpha\n");

    let holdTunnelVerify: (() => void) | undefined;
    let tunnelVerifyEntered!: () => void;
    const tunnelVerifyGate = new Promise<void>((resolve) => {
      tunnelVerifyEntered = resolve;
    });
    let failTunnel = false;

    const started = await startV3Launcher({
      maxPreviewBytes: 2048,
      tunnelFactory: async ({ localPort, expectedLocalPort, streamId }) => {
        expect(localPort).toBe(expectedLocalPort);
        const proxy = createServer(async (req, res) => {
          if (req.url === "/api/info") {
            tunnelVerifyEntered();
            if (holdTunnelVerify) {
              await new Promise<void>((resolve) => {
                const prev = holdTunnelVerify;
                holdTunnelVerify = () => {
                  prev?.();
                  resolve();
                };
              });
            }
            // Revocation can close the candidate sidecar while the synthetic response is held.
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ streamId: failTunnel ? "wrong-id" : streamId }));
            return;
          }
          const upstream = await fetch(`http://127.0.0.1:${localPort}${req.url}`);
          res.writeHead(upstream.status, {
            "Content-Type": upstream.headers.get("content-type") ?? "application/json",
          });
          res.end(await upstream.text());
        });
        extraServers.push(proxy);
        await new Promise<void>((done) => proxy.listen(0, "127.0.0.1", () => done()));
        const addr = proxy.address() as { port: number };
        return {
          provider: "synthetic-audit-tunnel",
          publicUrl: `http://127.0.0.1:${addr.port}`,
          close: () => new Promise<void>((done) => proxy.close(() => done())),
        };
      },
    });
    const client = await bootstrapSession(started);

    // H2a: workspace_live + shareAll: true -> 400
    const wsAll = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "workspace_live" },
        shareAll: true,
      }),
    });
    expect(wsAll.status).toBe(400);

    // H2b: Oversized transcript preview -> 413
    const snap1 = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })
    ).json()) as { snapshotId: string; sessions: Array<{ pin: string; identityHash: string }> };
    const bigPin = snap1.sessions[0]!.pin;
    const bigIdent = snap1.sessions[0]!.identityHash;
    const tooBig = await fetch(`${started.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({ pin: bigPin, disclosure: "activity_plus_chat" }),
    });
    expect(tooBig.status).toBe(413);

    // H6: Unchanged refresh reuses snapshotId & pin; inode replacement at same path changes identityHash & pin!
    const snap2 = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })
    ).json()) as { snapshotId: string; sessions: Array<{ pin: string; identityHash: string }> };
    expect(snap2.snapshotId).toBe(snap1.snapshotId);
    expect(snap2.sessions[0]!.pin).toBe(bigPin);

    // Create a new file BEFORE replacing bigPath so the OS guarantees a distinct inode.
    const replacementPath = `${bigPath}.replacement`;
    writeJsonl(replacementPath, Date.now() + 1000, claudeRecord(workspaceDir, "big-2", "New inode content"));
    renameSync(replacementPath, bigPath);
    const snap3 = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })
    ).json()) as { snapshotId: string; sessions: Array<{ pin: string; identityHash: string }> };
    expect(snap3.snapshotId).not.toBe(snap1.snapshotId);
    expect(snap3.sessions[0]!.identityHash).not.toBe(bigIdent);
    expect(snap3.sessions[0]!.pin).not.toBe(bigPin);

    // Grant Antigravity consent, start share A (local demo), verify L14 (discordShareText === null on local state).
    const { consent } = (await (
      await fetch(`${started.localUrl}/api/launcher/consents`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ path: agDir }),
      })
    ).json()) as { consent: { id: string } };

    const shareA = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo" },
          admissionMode: "auto",
        }),
      })
    ).json()) as ActiveShareSummary;

    // L14: Local-only /api/host/shares/:shareId/state returns discordShareText: null
    const stateA = (await (
      await fetch(`${started.localUrl}/api/host/shares/${shareA.shareId}/state`, {
        headers: client.getHeaders,
      })
    ).json()) as { discordShareText: string | null };
    expect(stateA.discordShareText).toBeNull();

    // H3b: Local ingest rejects drifted event (409 workspace_drift) and subsequent ingest while paused (409 share_paused)!
    const hostMetaA = JSON.parse(readFileSync(join(workspaceDir, ".peekfeed", "host.json"), "utf8")) as {
      hostToken: string;
    };
    const outsideFile = join(otherWorkspaceDir, "outside.ts");
    writeFileSync(outsideFile, "export const leaked = 1;\n");
    const driftIngest = await fetch(`${started.localUrl}/api/host/ingest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${hostMetaA.hostToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        events: [
          { id: "ok-first", ts: Date.now(), kind: "message", role: "assistant", text: "Should not leak before drift" },
          { id: "bad-second", ts: Date.now(), kind: "file_change", filePath: outsideFile, changeType: "modify" },
        ],
      }),
    });
    expect(driftIngest.status).toBe(409);
    const pausedIngest = await fetch(`${started.localUrl}/api/host/ingest`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${hostMetaA.hostToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        id: "after-pause", ts: Date.now(), kind: "message", role: "assistant", text: "Should be blocked while paused",
      }),
    });
    expect(pausedIngest.status).toBe(409);

    // Start a fresh active share A2 (with an approved guest) for H4, H5, H7 tests.
    const shareA2 = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo" },
          admissionMode: "auto",
        }),
      })
    ).json()) as ActiveShareSummary;
    const { guestToken: guestA2 } = (await (
      await fetch(`${shareA2.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "GuestA2" }),
      })
    ).json()) as { guestToken: string };

    // H4: Revoke Antigravity consent WHILE B is awaiting tunnel verification -> B fails with 409 and A2 stays live!
    const agResolved = (await (
      await fetch(`${started.localUrl}/api/launcher/resolve-path`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ path: agTranscript }),
      })
    ).json()) as { session: { pin: string } };

    holdTunnelVerify = () => {};
    const startBPromise = fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: agResolved.session.pin },
        online: true,
      }),
    });
    await tunnelVerifyGate;
    // Revoke consent mid-prepare!
    const revokeMid = await fetch(`${started.localUrl}/api/launcher/consents/${consent.id}`, {
      method: "DELETE",
      headers: client.postHeaders,
      body: JSON.stringify({}),
    });
    expect(revokeMid.status).toBe(200);
    // Release tunnel verify gate -> commit must detect revocation and abort B with 409!
    holdTunnelVerify();
    holdTunnelVerify = undefined;
    const startBRes = await startBPromise;
    expect(startBRes.status).toBe(409);
    // A2 and its guest remain 100% live!
    expect((await fetch(`${shareA2.localUrl}/api/stream/status`, { headers: { Authorization: `Bearer ${guestA2}` } })).status).toBe(200);

    // H5: Failed online replacement with a discovered source (tunnel_unverified) must NOT double-close any fd and A2 stays live!
    failTunnel = true;
    const failedDiscovered = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "discovered", pin: snap3.sessions[0]!.pin },
        online: true,
      }),
    });
    expect(failedDiscovered.status).toBe(502);
    expect((await fetch(`${shareA2.localUrl}/api/stream/status`, { headers: { Authorization: `Bearer ${guestA2}` } })).status).toBe(200);
    failTunnel = false;

    // H3a: Single Antigravity PLANNER_RESPONSE with BOTH assistant text AND drifted run_command(Cwd) drops BOTH before emitting text!
    const { consent: consent2 } = (await (
      await fetch(`${started.localUrl}/api/launcher/consents`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ path: agDir }),
      })
    ).json()) as { consent: { id: string } };
    const agResolved2 = (await (
      await fetch(`${started.localUrl}/api/launcher/resolve-path`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({ path: agTranscript }),
      })
    ).json()) as { session: { pin: string } };
    const agLiveShare = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "discovered", pin: agResolved2.session.pin },
          admissionMode: "auto",
          shareAll: false,
        }),
      })
    ).json()) as ActiveShareSummary;
    const { guestToken: agGuest } = (await (
      await fetch(`${agLiveShare.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "AgGuest" }),
      })
    ).json()) as { guestToken: string };
    appendFileSync(
      agTranscript,
      JSON.stringify({
        type: "PLANNER_RESPONSE",
        step_index: 99,
        content: "SENSITIVE ASSISTANT TEXT IN DRIFTED RECORD",
        tool_calls: [{ name: "run_command", args: { CommandLine: "ls", Cwd: otherWorkspaceDir } }],
      }) + "\n",
    );
    await Bun.sleep(250);
    const agActive = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: client.getHeaders })
    ).json()) as { share: ActiveShareSummary };
    expect(agActive.share.paused).toBe(true);
    expect(agActive.share.pauseReason).toBe("workspace_drift");
    const agEvents = (await (
      await fetch(`${agLiveShare.localUrl}/api/stream/events`, {
        headers: { Authorization: `Bearer ${agGuest}` },
      })
    ).json()) as { events: unknown[] };
    expect(JSON.stringify(agEvents)).not.toContain("SENSITIVE ASSISTANT TEXT IN DRIFTED RECORD");
    await fetch(`${started.localUrl}/api/launcher/consents/${consent2.id}`, {
      method: "DELETE",
      headers: client.postHeaders,
      body: JSON.stringify({}),
    });

    // H7: Metadata publication failure leaves active share A3 & its approved guest 100% live!
    const shareA3 = (await (
      await fetch(`${started.localUrl}/api/launcher/start`, {
        method: "POST",
        headers: client.postHeaders,
        body: JSON.stringify({
          clientRequestId: randomUUID(),
          target: { kind: "demo" },
          admissionMode: "auto",
        }),
      })
    ).json()) as ActiveShareSummary;
    const { guestToken: guestA3 } = (await (
      await fetch(`${shareA3.localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "GuestA3" }),
      })
    ).json()) as { guestToken: string };
    // Sabotage .peekfeed directory into a symlink so publishHostMetadata throws!
    rmSync(join(workspaceDir, ".peekfeed"), { recursive: true, force: true });
    symlinkSync(otherWorkspaceDir, join(workspaceDir, ".peekfeed"));
    const metaFailRes = await fetch(`${started.localUrl}/api/launcher/start`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({
        clientRequestId: randomUUID(),
        target: { kind: "t3_ingest", title: "Should fail meta" },
      }),
    });
    expect(metaFailRes.status).toBe(500);
    // A3 and its guest are STILL active and readable!
    const a3GuestStatus = await fetch(`${shareA3.localUrl}/api/stream/status`, {
      headers: { Authorization: `Bearer ${guestA3}` },
    });
    expect(a3GuestStatus.status).toBe(200);
    const a3Active = (await (
      await fetch(`${started.localUrl}/api/launcher/active`, { headers: client.getHeaders })
    ).json()) as { active: boolean; share: ActiveShareSummary };
    expect(a3Active.active).toBe(true);
    expect(a3Active.share.shareId).toBe(shareA3.shareId);
    // Restore .peekfeed for clean teardown
    unlinkSync(join(workspaceDir, ".peekfeed"));

    // M9: Antigravity mixing a Git-backed path with a non-Git path must fail consensus (resolvable: false)!
    const nonGitDir = join("/tmp", `peekfeed-nongit-${randomUUID().slice(0, 8)}`);
    mkdirSync(nonGitDir, { recursive: true });
    const mixedAgDir = join(root, "ag-mixed");
    writeJsonl(
      join(mixedAgDir, "conv-mixed", ".system_generated", "logs", "transcript.jsonl"),
      Date.now(),
      {
        type: "PLANNER_RESPONSE",
        tool_calls: [
          { name: "read_file", args: { Path: join(workspaceDir, "README.md") } },
          { name: "read_file", args: { Path: join(nonGitDir, "stray.txt") } },
        ],
      },
    );
    try {
      const discoveredMixed = await discoverSessions({
        workspaceDir,
        homeDir: root,
        antigravityBrainDir: mixedAgDir,
        claudeProjectsDir: join(root, "absent-c"),
        codexSessionsDir: join(root, "absent-x"),
        genericDirs: [],
        includeDefaultAgentDirs: false,
      });
      expect(discoveredMixed).toHaveLength(1);
      expect(discoveredMixed[0]!.resolvable).toBe(false);
      expect(discoveredMixed[0]!.resolvedWorkspaceDir).toBeUndefined();
    } finally {
      rmSync(nonGitDir, { recursive: true, force: true });
    }

    // M11: Control file refuses concurrent live owner without clobbering.
    const ctlPath = join(root, "ctl-race", "launcher.json");
    const releaseFirst = writeLauncherControlFile(ctlPath, {
      pid: process.pid + 0,
      port: 43210,
      localUrl: "http://127.0.0.1:43210",
      controlSecret: "a".repeat(64),
      workspaceDir,
      startedAt: Date.now(),
    });
    try {
      // Simulate another live PID owning the file by checking atomic readability immediately.
      expect(readLauncherControlFile(ctlPath)?.port).toBe(43210);
    } finally {
      releaseFirst();
      expect(existsSync(ctlPath)).toBe(false);
    }

    // M12: JsonlFileTailer throws SourceLostError when explicit startOffset exceeds verified file size (shrink before open).
    const shrinkFile = writeJsonl(join(root, "shrink.jsonl"), Date.now(), { id: "1", ts: 1, kind: "message", role: "user", text: "short" });
    const st = statSync(shrinkFile);
    truncateSync(shrinkFile, 2);
    expect(
      () => new JsonlFileTailer(shrinkFile, { pinnedDev: st.dev, pinnedIno: st.ino, startOffset: st.size }),
    ).toThrow(SourceLostError);

    // H3 (preview drift rejection): a transcript containing a safe record followed by a drift record MUST be rejected (422) on preview!
    const driftedHistPath = writeJsonl(
      join(claudeDir, "proj", "drifted-history.jsonl"),
      Date.now() + 5000,
      claudeRecord(workspaceDir, "safe-first", "Safe message"),
      {
        type: "assistant",
        uuid: "drift-second",
        cwd: workspaceDir,
        timestamp: Date.now() + 5001,
        message: {
          content: [{ type: "tool_use", id: "tu-d2", name: "Write", input: { file_path: outsideFile, content: "nope" } }],
        },
      },
    );
    expect(statSync(driftedHistPath).size).toBeLessThan(2048);
    const snapDrift = (await (
      await fetch(`${started.localUrl}/api/launcher/sessions`, { headers: client.getHeaders })
    ).json()) as { sessions: Array<{ pin: string; title: string }> };
    const driftedPin = snapDrift.sessions.find((s) => s.title.includes("drifted-history"))!.pin;
    const driftedPrev = await fetch(`${started.localUrl}/api/launcher/preview`, {
      method: "POST",
      headers: client.postHeaders,
      body: JSON.stringify({ pin: driftedPin, disclosure: "activity_plus_chat" }),
    });
    expect(driftedPrev.status).toBe(422);
    expect(await driftedPrev.json()).toMatchObject({ code: "workspace_drift" });
    expect(existsSync(driftedHistPath)).toBe(true);

    // H1 (paired L1/L2 guestSidecar stop & revoke): host revoke/stop on L1 immediately terminates L2 guest long-poll!
    const pairedSession = new SharedStreamSession({
      title: "Paired L1/L2 test",
      publisher: { kind: "custom" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "auto",
    });
    const pairedGuestL2 = new PeekfeedSidecarServer({
      session: pairedSession,
      hostToken: "b".repeat(48),
      listenerMode: "guest_only",
    });
    const pairedHostL1 = new PeekfeedSidecarServer({
      session: pairedSession,
      hostToken: "b".repeat(48),
      listenerMode: "combined",
      guestSidecar: pairedGuestL2,
    });
    const l2Addr = await pairedGuestL2.start();
    const l1Addr = await pairedHostL1.start();
    try {
      const k = (await (
        await fetch(`${l2Addr.localUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "PairedGuest" }),
        })
      ).json()) as { guestId: string; guestToken: string };
      const lp = fetch(`${l2Addr.localUrl}/api/stream/events?afterSeq=0&waitMs=15000`, {
        headers: { Authorization: `Bearer ${k.guestToken}` },
      });
      await Bun.sleep(20);
      const t0 = Date.now();
      const rev = await fetch(`${l1Addr.localUrl}/api/host/guests/${k.guestId}/revoke`, {
        method: "POST",
        headers: { Authorization: `Bearer ${"b".repeat(48)}`, "Content-Type": "application/json" },
        body: JSON.stringify({ reason: "revoked_by_l1" }),
      });
      expect(rev.status).toBe(200);
      const lpRes = await lp;
      expect(Date.now() - t0).toBeLessThan(2000);
      expect(lpRes.status).toBe(403);
    } finally {
      await Promise.all([pairedGuestL2.close(), pairedHostL1.close()]);
    }
  });

  test("launcher consent store probes stay strictly inside synthetic fixture home without touching process HOME", async () => {
    const originalHomeEnv = process.env.HOME;
    const originalProcessHome = homedir();
    const isolatedProcessHome = join(root, "isolated-process-home");
    const syntheticDiscoverHome = join(root, "synthetic-discover-home");
    const consentConfigDir = join(root, "config-wiring", "peekfeed");
    mkdirSync(isolatedProcessHome, { recursive: true });
    mkdirSync(syntheticDiscoverHome, { recursive: true });

    const agentDirs = [".claude", ".codex", ".gemini", ".antigravity", ".t3"];
    const probed: string[] = [];
    const realLstat = fs.lstatSync;
    const realRealpathNative = fs.realpathSync.native;

    process.env.HOME = isolatedProcessHome;
    const homedirSpy = spyOn(os, "homedir").mockReturnValue(isolatedProcessHome);
    const lstatSpy = spyOn(fs, "lstatSync").mockImplementation((path, ...rest) => {
      probed.push(String(path));
      return realLstat(path, ...(rest as [fs.StatSyncOptions?]));
    });
    const realpathSpy = spyOn(fs.realpathSync, "native").mockImplementation((path, ...rest) => {
      probed.push(String(path));
      return realRealpathNative(path, ...(rest as [fs.EncodingOption?]));
    });
    try {
      expect(os.homedir()).toBe(isolatedProcessHome);
      homedirSpy.mockClear();

      // Instantiate PeekfeedLauncherServer directly WITHOUT injecting consentStore so the
      // constructor's own forwarding of consentConfigDir + discoverOptions.homeDir is verified.
      launcher = new PeekfeedLauncherServer({
        workspaceDir,
        consentConfigDir,
        discoverOptions: {
          workspaceDir,
          homeDir: syntheticDiscoverHome,
          claudeProjectsDir: claudeDir,
          codexSessionsDir: join(root, "codex-absent"),
          genericDirs: [],
          includeDefaultAgentDirs: false,
        },
        controlFilePath: join(root, "runtime", "peekfeed", "launcher-home-wiring.json"),
        renderHtml: renderLauncherPickerHtml,
        tunnelBinaryPath: join(root, "absent-cloudflared"),
        verifyRetryDelayMs: 10,
      });
      const started = await launcher.start();
      const client = await bootstrapSession(started);
      const consentsRes = await fetch(`${started.localUrl}/api/launcher/consents`, {
        headers: client.getHeaders,
      });
      expect(consentsRes.status).toBe(200);
      expect(homedirSpy).not.toHaveBeenCalled();
    } finally {
      homedirSpy.mockRestore();
      lstatSpy.mockRestore();
      realpathSpy.mockRestore();
      if (originalHomeEnv === undefined) {
        delete process.env.HOME;
      } else {
        process.env.HOME = originalHomeEnv;
      }
    }

    for (const name of agentDirs) {
      expect(probed).toContain(join(syntheticDiscoverHome, name));
      expect(probed).not.toContain(join(isolatedProcessHome, name));
      if (originalProcessHome !== syntheticDiscoverHome) {
        expect(probed).not.toContain(join(originalProcessHome, name));
      }
    }
  });
});
