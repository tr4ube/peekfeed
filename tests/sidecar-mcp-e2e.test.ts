import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { DisclosureLevel, GuestViewMode } from "../src/core/model.ts";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  handleMcpJsonRpcRequest,
  RemoteHttpStreamClient,
} from "../src/mcp/server.ts";
import { createServer, type Server } from "node:http";
import { handleHostControlRoute, PeekfeedSidecarServer } from "../src/server/http.ts";
import { CloudflareTunnelAdapter } from "../src/transport/cloudflare.ts";
import { parseDurationMs } from "../src/cli.ts";

describe("Host push ingest", () => {
  test("deduplicates T3 revisions and redacts the events delivered to guests", async () => {
    const secret = "DUMMY_T3_ENV_998877";
    const home = "/home/synthetic-user";
    const session = new SharedStreamSession({
      title: "T3 push",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      envLiterals: [secret],
    });
    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();
    try {
      const headers = { Authorization: `Bearer ${sidecar.hostToken}`, "Content-Type": "application/json" };
      const post = async (body: unknown, padding = "") => {
        const res = await fetch(`${localUrl}/api/host/ingest/t3`, {
          method: "POST",
          headers,
          body: JSON.stringify(body) + padding,
        });
        expect(res.status).toBe(200);
        return res.json();
      };
      const thread = { threadId: "thread:synthetic" };
      const running = {
        thread,
        items: [{
          itemId: "reply", position: 2, type: "assistant_message", status: "running",
          text: `Using ${secret} in ${home}/workspace/src/index.ts`, textTruncated: true,
        }, {
          itemId: "tool", position: 3, type: "dynamic_tool", status: "pending", toolName: "test",
          output: "DUMMY_RAW_STDOUT",
        }],
        hasMore: false,
        nextPosition: 3,
      };
      const completed = {
        ...running,
        items: [
          {
            ...running.items[0],
            status: "completed",
            text: `Finished using ${secret} in ${home}/workspace/src/index.ts`,
            textTruncated: false,
          },
          { ...running.items[1], status: "completed" },
        ],
      };

      const knock = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Synthetic guest" }),
      });
      const { guestToken } = await knock.json();
      expect(typeof guestToken).toBe("string");
      // Truncated assistant_message is withheld while textTruncated: true; only non-truncated tool emits.
      expect(await post({ payload: { result: { structuredContent: running } } }, " ".repeat(600 * 1024))).toEqual({
        threadId: thread.threadId, accepted: 1, skipped: 0, dropped: 0, nextAfterPosition: 1,
        hasMore: false, truncatedItemIds: ["reply"], runningItemIds: ["reply", "tool"],
      });
      expect(await post(running)).toMatchObject({ accepted: 0, skipped: 1, dropped: 0, nextAfterPosition: 1 });
      const midEvents = await new RemoteHttpStreamClient(localUrl, guestToken).getRecentEvents();
      expect(midEvents.map((event) => event.id)).toEqual(["16:thread:synthetic:tool"]);
      expect(await post(completed)).toMatchObject({
        accepted: 1, skipped: 1, dropped: 0, nextAfterPosition: 3, truncatedItemIds: [], runningItemIds: [],
      });
      expect(await post(completed)).toMatchObject({ accepted: 0, skipped: 2, nextAfterPosition: 3 });
      expect(await post(running)).toMatchObject({ accepted: 0, skipped: 2, nextAfterPosition: 3 });
      const events = await new RemoteHttpStreamClient(localUrl, guestToken).getRecentEvents();
      const guestPayload = JSON.stringify(events);
      expect(events.map((event) => event.id)).toEqual([
        "16:thread:synthetic:tool",
        "16:thread:synthetic:reply",
      ]);
      expect(guestPayload).toContain("[REDACTED:ENV]");
      expect(guestPayload).toContain("[REDACTED:HOME]/workspace/src/index.ts");
      expect(guestPayload).not.toContain(secret);
      expect(guestPayload).not.toContain(home);
      expect(guestPayload).not.toContain("DUMMY_RAW_STDOUT");

      session.setDisclosure({ level: "activity_only" });
      expect(await post({
        thread,
        items: [{ itemId: "hidden", position: 4, type: "assistant_message", text: "Hidden by disclosure" }],
        hasMore: false,
        nextPosition: 4,
      })).toMatchObject({ accepted: 0, dropped: 1, skipped: 0 });
    } finally {
      await sidecar.close();
    }
  });

  test("withholds truncated T3 messages on push ingest so split secrets never leak to guests, then publishes and redacts once complete", async () => {
    const secretHalfA = "SYNTH_SPLIT_SECRET_PART_ALPHA_42";
    const secretHalfB = "_PART_OMEGA_99";
    const fullSecret = `${secretHalfA}${secretHalfB}`;
    const session = new SharedStreamSession({
      title: "T3 push truncation guard",
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
      envLiterals: [fullSecret],
    });
    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();
    try {
      const headers = { Authorization: `Bearer ${sidecar.hostToken}`, "Content-Type": "application/json" };
      const post = async (body: unknown) => {
        const res = await fetch(`${localUrl}/api/host/ingest/t3`, {
          method: "POST",
          headers,
          body: JSON.stringify(body),
        });
        expect(res.status).toBe(200);
        return res.json();
      };
      const knock = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Synthetic guest" }),
      });
      const { guestToken } = await knock.json();
      const guestClient = new RemoteHttpStreamClient(localUrl, guestToken);

      const thread = { threadId: "thread:synthetic-trunc-push" };
      const runningTruncText = `Running split token: ${secretHalfA}`;
      const completedTruncText = `Completed split token: ${secretHalfA}`;
      const userTruncText = `User split token: ${secretHalfA}`;
      const truncatedPage = {
        thread,
        items: [
          {
            itemId: "msg-running-trunc",
            position: 2,
            type: "assistant_message",
            status: "running",
            text: runningTruncText,
            textTruncated: true,
            nextTextOffset: runningTruncText.length,
          },
          {
            itemId: "msg-completed-trunc",
            position: 3,
            type: "assistant_message",
            status: "completed",
            text: completedTruncText,
            textTruncated: true,
            nextTextOffset: completedTruncText.length,
          },
          {
            itemId: "msg-user-trunc-no-offset",
            position: 4,
            type: "user_message",
            status: "completed",
            text: userTruncText,
            textTruncated: true,
            nextTextOffset: null,
          },
          {
            itemId: "msg-control",
            position: 5,
            type: "assistant_message",
            status: "completed",
            text: "Control non-truncated message",
            textTruncated: false,
            nextTextOffset: null,
          },
        ],
        hasMore: false,
        nextPosition: 5,
      };

      // First push: ONLY the non-truncated control message is published; all 3 truncated items
      // stay pending with cursor pinned before pos 2 and zero prefix bytes leaked to guests.
      expect(await post(truncatedPage)).toEqual({
        threadId: thread.threadId,
        accepted: 1,
        skipped: 0,
        dropped: 0,
        nextAfterPosition: 1,
        hasMore: false,
        truncatedItemIds: ["msg-running-trunc", "msg-completed-trunc", "msg-user-trunc-no-offset"],
        runningItemIds: ["msg-running-trunc"],
      });

      // Repeating the truncated page must remain withheld and pinned.
      expect(await post(truncatedPage)).toMatchObject({
        accepted: 0,
        dropped: 0,
        nextAfterPosition: 1,
        truncatedItemIds: ["msg-running-trunc", "msg-completed-trunc", "msg-user-trunc-no-offset"],
      });

      const pendingGuestEvents = await guestClient.getRecentEvents();
      const pendingPayload = JSON.stringify(pendingGuestEvents);
      expect(pendingGuestEvents.map((e) => e.id)).toEqual(["27:thread:synthetic-trunc-push:msg-control"]);
      expect(pendingPayload).not.toContain(secretHalfA);
      expect(pendingPayload).not.toContain(fullSecret);
      expect(pendingPayload).not.toContain("Running split token");
      expect(pendingPayload).not.toContain("Completed split token");
      expect(pendingPayload).not.toContain("User split token");

      // Complete revisions arrive: all 3 publish cleanly, redact the full secret, and unpin cursor.
      const completePage = {
        thread,
        items: [
          {
            itemId: "msg-running-trunc",
            position: 2,
            type: "assistant_message",
            status: "completed",
            text: `Running split token: ${fullSecret}`,
            textTruncated: false,
            nextTextOffset: null,
          },
          {
            itemId: "msg-completed-trunc",
            position: 3,
            type: "assistant_message",
            status: "completed",
            text: `Completed split token: ${fullSecret}`,
            textTruncated: false,
            nextTextOffset: null,
          },
          {
            itemId: "msg-user-trunc-no-offset",
            position: 4,
            type: "user_message",
            status: "completed",
            text: `User split token: ${fullSecret}`,
            textTruncated: false,
            nextTextOffset: null,
          },
          truncatedPage.items[3],
        ],
        hasMore: false,
        nextPosition: 5,
      };
      expect(await post(completePage)).toEqual({
        threadId: thread.threadId,
        accepted: 3,
        skipped: 1,
        dropped: 0,
        nextAfterPosition: 5,
        hasMore: false,
        truncatedItemIds: [],
        runningItemIds: [],
      });

      const finalGuestEvents = await guestClient.getRecentEvents();
      const finalPayload = JSON.stringify(finalGuestEvents);
      expect(finalGuestEvents.map((e) => e.id)).toEqual([
        "27:thread:synthetic-trunc-push:msg-control",
        "27:thread:synthetic-trunc-push:msg-running-trunc",
        "27:thread:synthetic-trunc-push:msg-completed-trunc",
        "27:thread:synthetic-trunc-push:msg-user-trunc-no-offset",
      ]);
      expect(finalPayload).toContain("Running split token: [REDACTED:ENV]");
      expect(finalPayload).toContain("Completed split token: [REDACTED:ENV]");
      expect(finalPayload).toContain("User split token: [REDACTED:ENV]");
      expect(finalPayload).not.toContain(secretHalfA);
      expect(finalPayload).not.toContain(secretHalfB);
      expect(finalPayload).not.toContain(fullSecret);
    } finally {
      await sidecar.close();
    }
  });

  test("rejects unauthorized, proxied, oversized, and delegated child requests", async () => {
    const session = new SharedStreamSession({ title: "Host guard", publisher: { kind: "custom" } });
    const sidecar = new PeekfeedSidecarServer({ session, restrictHostAdminToLocal: false });
    const { localUrl } = await sidecar.start();
    try {
      const headers = { Authorization: `Bearer ${sidecar.hostToken}`, "Content-Type": "application/json" };
      const endpoint = `${localUrl}/api/host/ingest/t3`;
      const page = { thread: { threadId: "thread:synthetic" }, items: [], hasMore: false, nextPosition: null };
      const body = JSON.stringify(page);
      const proxied = await fetch(endpoint, {
        method: "POST", headers: { ...headers, "cf-connecting-ip": "192.0.2.1" }, body,
      });
      expect(proxied.status).toBe(403);
      // Generic batch ingest MUST also enforce loopback/proxy lockdown even when restrictHostAdminToLocal is false.
      const proxiedGeneric = await fetch(`${localUrl}/api/host/ingest`, {
        method: "POST",
        headers: { ...headers, "cf-connecting-ip": "192.0.2.1" },
        body: JSON.stringify({ events: [] }),
      });
      expect(proxiedGeneric.status).toBe(403);
      expect((await fetch(endpoint, { method: "POST", body })).status).toBe(403);

      // Malformed batch must fail atomically with 0 partial publishes.
      const badBatch = await fetch(`${localUrl}/api/host/ingest`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          events: [
            { id: "valid-first", ts: Date.now(), kind: "goal_update", goal: "Should not leak" },
            null,
          ],
        }),
      });
      expect(badBatch.status).toBe(400);
      expect(session.getHostPreviewEvents()).toHaveLength(0);

      for (const payload of [
        { ...page, thread: { ...page.thread, parentThreadId: "thread:parent" }, allowChildThread: true },
        { ...page, thread: { threadId: "thread:delegated-task:synthetic" }, allowChildThread: true },
        { threadId: "thread:flat-child", parentThreadId: "thread:parent", items: [], hasMore: false, nextPosition: null },
      ]) {
        const child = await fetch(endpoint, {
          method: "POST", headers, body: JSON.stringify(payload),
        });
        expect(child.status).toBe(400);
        expect(await child.json()).toMatchObject({ error: expect.stringContaining("delegated child thread") });
      }

      for (const [url, size] of [
        [endpoint, Math.ceil(4.1 * 1024 * 1024)],
        [`${localUrl}/api/host/ingest`, 512 * 1024 + 1],
      ] as const) {
        const oversized = await fetch(url, { method: "POST", headers, body: body.padEnd(size) });
        expect(oversized.status).toBe(413);
        expect(await oversized.json()).toEqual({ error: "Request body too large" });
      }
    } finally {
      await sidecar.close();
    }
  });

  test("accepts ordered generic batches alongside the existing single-event format", async () => {
    const session = new SharedStreamSession({
      title: "Generic push",
      publisher: { kind: "custom" },
      disclosure: { level: "activity_only" },
    });
    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();
    try {
      const post = async (body: unknown) => {
        const res = await fetch(`${localUrl}/api/host/ingest`, {
          method: "POST",
          headers: { Authorization: `Bearer ${sidecar.hostToken}`, "Content-Type": "application/json" },
          body: JSON.stringify(body),
        });
        expect(res.status).toBe(200);
        return res.json();
      };
      const ts = Date.now();
      expect(await post({ id: "single", ts, kind: "goal_update", goal: "One" })).toMatchObject({
        status: "emitted", event: { id: "single", seq: 1 },
      });
      expect(await post({ events: [
        { id: "first", ts, kind: "goal_update", goal: "Two" },
        { id: "hidden", ts, kind: "message", role: "assistant", text: "Hidden by disclosure" },
        { id: "last", ts, kind: "goal_update", goal: "Three" },
      ] })).toMatchObject({
        accepted: 2,
        dropped: 1,
        results: [
          { status: "emitted", event: { id: "first", seq: 2 } },
          { status: "dropped", reason: "disclosure_activity_only" },
          { status: "emitted", event: { id: "last", seq: 3 } },
        ],
      });
    } finally {
      await sidecar.close();
    }
  });

  test("CLI starts without ACP, pushes via metadata and env, and cleans up only its own metadata", async () => {
    const cwd = mkdtempSync(join(tmpdir(), "peekfeed-cli-test-"));
    const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
    const hostFile = resolve(cwd, ".peekfeed/host.json");
    const alternateHostFile = resolve(cwd, "connection.json");
    const startShare = (...options: string[]) => Bun.spawn([
      process.execPath, cli, "share", "--agent", "t3", "--source", "ingest", "--json", ...options,
    ], { cwd, env: {}, stdout: "pipe", stderr: "inherit" });
    const readStartup = async (share: ReturnType<typeof startShare>) => {
      const decoder = new TextDecoder();
      const reader = share.stdout.getReader();
      let output = "";
      try {
        while (!output.includes("\n")) {
          const { value, done } = await reader.read();
          if (done) throw new Error("Share exited before startup");
          output += decoder.decode(value, { stream: true });
        }
        return JSON.parse(output.slice(0, output.indexOf("\n")));
      } finally {
        reader.releaseLock();
      }
    };
    const first = startShare();
    let second: ReturnType<typeof startShare> | undefined;
    try {
      const startup = await readStartup(first);
      expect(startup).toMatchObject({
        hostMetaPath: ".peekfeed/host.json",
        ingestUrl: `${startup.localUrl}/api/host/ingest`,
        t3IngestUrl: `${startup.localUrl}/api/host/ingest/t3`,
      });
      // Default --json omits hostToken and hostUiUrl so unfiltered agent transcripts never capture credentials.
      expect(startup.hostToken).toBeUndefined();
      expect(startup.hostUiUrl).toBeUndefined();
      expect(statSync(hostFile).mode & 0o777).toBe(0o600);
      const firstMeta = JSON.parse(readFileSync(hostFile, "utf8"));
      expect(firstMeta).toEqual({
        localUrl: startup.localUrl, hostToken: expect.stringMatching(/^[0-9a-f]{48}$/),
        ingestUrl: startup.ingestUrl, t3IngestUrl: startup.t3IngestUrl,
        shareUrl: startup.shareUrl, startedAt: expect.any(Number),
      });
      expect(startup.mcpCommand).not.toContain(firstMeta.hostToken);
      expect(startup.watchCommand).not.toContain(firstMeta.hostToken);

      const page = {
        thread: { threadId: "thread:synthetic" },
        items: [{
          itemId: "push",
          position: 1,
          type: "user_message",
          updatedAt: new Date(Date.now() + 60_000).toISOString(),
          text: "Hello",
        }],
        hasMore: false,
        nextPosition: 1,
      };
      const payload = JSON.stringify(page);
      const payloadPath = resolve(cwd, "t3.json");
      writeFileSync(payloadPath, payload);
      writeFileSync(alternateHostFile, readFileSync(hostFile), { mode: 0o600 });
      const filePush = Bun.spawn([
        process.execPath, cli, "ingest", "t3", "--file", payloadPath, "--host-file", alternateHostFile,
      ], { cwd: resolve(cwd, ".peekfeed"), env: {}, stdout: "pipe", stderr: "inherit" });
      expect(await new Response(filePush.stdout).json()).toMatchObject({ accepted: 1, skipped: 0 });
      expect(await filePush.exited).toBe(0);

      second = startShare("--thread", page.thread.threadId, "--include-host-token");
      const secondStartup = await readStartup(second);
      expect(secondStartup.hostToken).toMatch(/^[0-9a-f]{48}$/);
      expect(secondStartup.hostUiUrl).toContain(secondStartup.hostToken);
      first.kill("SIGTERM");
      expect(await first.exited).toBe(0);
      expect(JSON.parse(readFileSync(hostFile, "utf8")).localUrl).toBe(secondStartup.localUrl);

      const stdinPush = Bun.spawn([process.execPath, cli, "ingest", "t3"], {
        cwd, stdin: "pipe", stdout: "pipe", stderr: "inherit",
        env: { PEEKFEED_HOST_URL: secondStartup.localUrl, PEEKFEED_HOST_TOKEN: secondStartup.hostToken },
      });
      stdinPush.stdin.write(payload);
      stdinPush.stdin.end();
      expect(await new Response(stdinPush.stdout).json()).toMatchObject({ accepted: 1, nextAfterPosition: 1 });
      expect(await stdinPush.exited).toBe(0);
      const wrongThread = await fetch(secondStartup.t3IngestUrl, {
        method: "POST",
        headers: { Authorization: `Bearer ${secondStartup.hostToken}` },
        body: JSON.stringify({ ...page, thread: { threadId: "thread:other" } }),
      });
      expect(wrongThread.status).toBe(400);

      second.kill("SIGTERM");
      expect(await second.exited).toBe(0);
      expect(() => statSync(hostFile)).toThrow();
    } finally {
      first.kill();
      second?.kill();
      await Promise.all([first.exited, second?.exited]);
      rmSync(cwd, { force: true, recursive: true });
    }
  });
});

describe("Sidecar HTTP server + Read-only MCP (HTTP & stdio client) E2E", () => {
  test("full knock -> approve -> any-agent MCP & HTTP read -> live disclosure toggle -> revoke/stop flow", async () => {
    const dummySecret = "DUMMY_SIDECAR_ENV_998877";
    const session = new SharedStreamSession({
      title: "Live Hackathon Pairing",
      publisher: { kind: "claude", sessionId: "claude-live-1" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      envLiterals: [dummySecret],
    });

    session.ingest({
      id: "e1",
      ts: Date.now() - 2000,
      kind: "goal_update",
      goal: "Build shared live session feed for teammates",
    });
    session.ingest({
      id: "e2",
      ts: Date.now() - 1000,
      kind: "file_change",
      filePath: "src/api/feed.ts",
      changeType: "modify",
      diffSummary: "Added /api/stream/events cursor pagination",
    });
    session.ingest({
      id: "e3",
      ts: Date.now(),
      kind: "message",
      role: "assistant",
      text: `Cursor pagination ready; never expose ${dummySecret} or Bearer DummyLiveBearer999`,
    });

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl, hostUiUrl } = await sidecar.start();

    try {
      // 1. Web UI routes serve secret-free HTML; query-string ?token= is rejected on host routes, and /api/host/* requires Bearer
      const guestHtmlRes = await fetch(localUrl);
      expect(guestHtmlRes.status).toBe(200);
      expect(await guestHtmlRes.text()).toContain("peekfeed");

      const hostQueryTokenRejected = await fetch(`${localUrl}/host?token=${sidecar.hostToken}`);
      expect(hostQueryTokenRejected.status).toBe(403);

      const hostApiNoToken = await fetch(`${localUrl}/api/host/state`);
      expect(hostApiNoToken.status).toBe(403);

      const hostApiQueryTokenRejected = await fetch(`${localUrl}/api/host/state?token=${sidecar.hostToken}`);
      expect(hostApiQueryTokenRejected.status).toBe(403);

      expect(hostUiUrl).toContain(`#token=${sidecar.hostToken}`);
      expect(hostUiUrl).not.toContain("?token=");
      const hostHtmlRes = await fetch(hostUiUrl);
      expect(hostHtmlRes.status).toBe(200);
      const hostHtmlText = await hostHtmlRes.text();
      expect(hostHtmlText).toContain("Host Preview");
      expect(hostHtmlText).not.toContain(sidecar.hostToken);

      // 2. Guest knocks from another agent (e.g., Codex CLI / Cursor / OpenCode)
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          guestName: "Partner",
          agentName: "Codex CLI",
          note: "Checking API shape",
        }),
      });
      expect(knockRes.status).toBe(201);
      const { guestId, guestToken, state } = (await knockRes.json()) as {
        guestId: string;
        guestToken: string;
        state: string;
      };
      expect(state).toBe("pending");

      // 3. Before approval: REST & HTTP MCP must reject with 403
      const blockedRest = await fetch(`${localUrl}/api/stream/status`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      });
      expect(blockedRest.status).toBe(403);

      const blockedMcp = await fetch(`${localUrl}/mcp`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${guestToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        }),
      });
      expect(blockedMcp.status).toBe(403);

      // 4. Host inspects queue and approves guest
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "Content-Type": "application/json",
      };
      const hostStateRes = await fetch(`${localUrl}/api/host/state`, { headers: hostHeaders });
      expect(hostStateRes.status).toBe(200);
      const hostState = (await hostStateRes.json()) as {
        pendingKnocks: Array<{ guestId: string }>;
      };
      expect(hostState.pendingKnocks.map((g) => g.guestId)).toEqual([guestId]);

      const approveRes = await fetch(
        `${localUrl}/api/host/guests/${encodeURIComponent(guestId)}/approve`,
        { method: "POST", headers: hostHeaders, body: "{}" },
      );
      expect(approveRes.status).toBe(200);

      // 5. Direct HTTP MCP (any agent connecting over Streamable HTTP)
      const listToolsRes = await fetch(`${localUrl}/mcp`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${guestToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      });
      expect(listToolsRes.status).toBe(200);
      const listToolsJson = (await listToolsRes.json()) as {
        result: { tools: Array<{ name: string }> };
      };
      expect(listToolsJson.result.tools.map((t) => t.name)).toEqual([
        "peek_status",
        "peek_recent_events",
        "peek_diff_summary",
        "peek_search",
      ]);

      // 6. Stdio MCP client proxy (RemoteHttpStreamClient -> handleMcpJsonRpcRequest)
      const remoteClient = new RemoteHttpStreamClient(localUrl, guestToken);
      const statusRpc = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        },
        remoteClient,
      );
      const statusPayload = JSON.stringify(statusRpc);
      expect(statusPayload).toContain("Build shared live session feed for teammates");
      expect(statusPayload).toContain("src/api/feed.ts");

      const eventsRpc = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "peek_recent_events", arguments: { afterSeq: 0, limit: 10 } },
        },
        remoteClient,
      );
      const eventsPayload = JSON.stringify(eventsRpc);
      expect(eventsPayload).toContain("[REDACTED:ENV]");
      expect(eventsPayload).toContain("[REDACTED:BEARER]");
      expect(eventsPayload).not.toContain(dummySecret);
      expect(eventsPayload).not.toContain("DummyLiveBearer999");

      const searchRpc = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: { name: "peek_search", arguments: { query: "pagination" } },
        },
        remoteClient,
      );
      expect(JSON.stringify(searchRpc)).toContain("Cursor pagination ready");

      // 7. Host live toggles disclosure to activity_only
      const toggleRes = await fetch(`${localUrl}/api/host/disclosure`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({ level: "activity_only" }),
      });
      expect(toggleRes.status).toBe(200);

      const ingestDropped = await fetch(`${localUrl}/api/host/ingest`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({
          id: "e4",
          ts: Date.now() + 100,
          kind: "message",
          role: "assistant",
          text: "Chat message hidden in activity_only mode",
        }),
      });
      const ingestJson = (await ingestDropped.json()) as { status: string; reason?: string };
      expect(ingestJson).toEqual({ status: "dropped", reason: "disclosure_activity_only" });

      // 8. Host stops stream -> guest immediately locked out
      await fetch(`${localUrl}/api/host/stop`, {
        method: "POST",
        headers: hostHeaders,
        body: "{}",
      });
      const afterStop = await fetch(`${localUrl}/api/stream/status`, {
        headers: { Authorization: `Bearer ${guestToken}` },
      });
      expect(afterStop.status).toBe(403);
    } finally {
      await sidecar.close();
    }
  });

  test("live disclosure updates filter guest HTTP reads and notify the open SSE connection", async () => {
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
    });
    const ts = Date.now();
    session.ingest({ id: "goal", ts, kind: "goal_update", goal: "Improve search" });
    session.ingest({
      id: "tool",
      ts,
      kind: "tool_call",
      toolName: "Read",
      summary: "Inspect the query parser",
    });
    session.ingest({
      id: "file",
      ts,
      kind: "file_change",
      filePath: "src/query.ts",
      changeType: "modify",
    });
    session.ingest({
      id: "subagent",
      ts,
      kind: "subagent_event",
      parentEventId: "tool",
      childId: "parser-helper",
      title: "Check parser behavior",
      status: "done",
    });
    session.ingest({
      id: "chat",
      ts,
      kind: "message",
      role: "assistant",
      text: "Ready to review",
    });

    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();
    const sseAbort = new AbortController();
    const sseTimeout = setTimeout(() => sseAbort.abort(), 3000);
    try {
      const knock = await fetch(`${localUrl}/api/knock`, { method: "POST" });
      expect(knock.status).toBe(201);
      const { guestToken } = (await knock.json()) as { guestToken: string };
      const readGuest = async (path: string) => {
        const response = await fetch(`${localUrl}${path}`, {
          headers: { Authorization: `Bearer ${guestToken}` },
        });
        expect(response.status).toBe(200);
        return response;
      };
      const readEventIds = async () => {
        const { events } = (await (await readGuest("/api/stream/events?view=chat_only")).json()) as {
          events: Array<{ id: string }>;
        };
        return events.map((event) => event.id);
      };
      const setHostLevel = async (level: DisclosureLevel) => {
        const response = await fetch(`${localUrl}/api/host/disclosure`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${sidecar.hostToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ level }),
        });
        expect(response.status).toBe(200);
        expect(await response.json()).toMatchObject({ disclosure: { level } });
      };

      const remoteClient = new RemoteHttpStreamClient(localUrl, guestToken);
      const initialStatus = await remoteClient.getStatus();
      expect(initialStatus).toMatchObject({
        allowedGuestViews: ["all", "chat_only", "activity_only"],
        activeFiles: ["src/query.ts"],
        subagents: [{ childId: "parser-helper" }],
      });
      const fullContext = await (await readGuest("/context.md?view=chat_only")).text();
      expect(fullContext).toContain("Ready to review");
      expect(fullContext).toContain("Inspect the query parser");
      expect(fullContext).toContain("src/query.ts");
      expect(fullContext).toContain("Check parser behavior");
      expect(await readEventIds()).toEqual(["goal", "tool", "file", "subagent", "chat"]);
      expect((await remoteClient.getRecentEvents()).map((e) => e.id))
        .toEqual(["goal", "tool", "file", "subagent", "chat"]);

      const sse = await fetch(`${localUrl}/api/stream/sse?afterSeq=${initialStatus.latestSeq}`, {
        headers: { Authorization: `Bearer ${guestToken}` },
        signal: sseAbort.signal,
      });
      expect(sse.status).toBe(200);
      expect(sse.headers.get("x-accel-buffering")).toBe("no");
      const reader = sse.body!.getReader();
      const decoder = new TextDecoder();
      let pending = "";
      const expectDisclosure = async (level: DisclosureLevel, allowedGuestViews: GuestViewMode[]) => {
        while (true) {
          while (!pending.includes("\n\n")) {
            const { value, done } = await reader.read();
            if (done) throw new Error("SSE closed before disclosure event");
            pending += decoder.decode(value, { stream: true });
          }
          const end = pending.indexOf("\n\n");
          const frame = pending.slice(0, end);
          pending = pending.slice(end + 2);
          if (frame === "event: ping\ndata: {}") continue;
          // Skip SSE comment and retry control frames.
          const hasEventOrData = frame
            .split("\n")
            .some((line) => line.startsWith("event:") || line.startsWith("data:"));
          if (!hasEventOrData) {
            continue;
          }
          expect(frame.startsWith("event: disclosure\ndata: ")).toBe(true);
          const payload = JSON.parse(frame.slice("event: disclosure\ndata: ".length)) as {
            level: DisclosureLevel;
            disclosureRevision: number;
            allowedGuestViews: GuestViewMode[];
          };
          expect(payload.level).toBe(level);
          expect(payload.allowedGuestViews).toEqual(allowedGuestViews);
          expect(typeof payload.disclosureRevision).toBe("number");
          return;
        }
      };
      await expectDisclosure("activity_plus_chat", ["all", "chat_only", "activity_only"]);

      await setHostLevel("chat_only");
      await expectDisclosure("chat_only", ["chat_only"]);
      expect(await (await readGuest("/api/stream/status")).json()).toMatchObject({
        allowedGuestViews: ["chat_only"],
        activeFiles: [],
        subagents: [],
      });
      expect(await (await readGuest("/api/stream/diff")).json()).toEqual({ files: [] });
      expect(await readEventIds()).toEqual(["goal", "chat"]);
      expect(await remoteClient.searchEvents("parser")).toEqual([]);
      const chatContext = await (await readGuest("/context.md")).text();
      expect(chatContext).toContain("Improve search");
      expect(chatContext).toContain("Ready to review");
      for (const activity of ["Active Files", "Subagents", "parser", "src/query.ts"]) {
        expect(chatContext).not.toContain(activity);
      }

      session.setDisclosure({ level: "activity_plus_chat" });
      await expectDisclosure("activity_plus_chat", ["all", "chat_only", "activity_only"]);
      await setHostLevel("activity_only");
      await expectDisclosure("activity_only", ["activity_only"]);
      expect(await (await readGuest("/api/stream/status")).json()).toMatchObject({
        allowedGuestViews: ["activity_only"],
      });
      expect(await readEventIds()).toEqual(["goal", "tool", "file", "subagent"]);
      expect(await (await readGuest("/api/stream/search?q=review")).json()).toMatchObject({ events: [] });
      const logsContext = await (await readGuest("/context.md")).text();
      expect(logsContext).toContain("Inspect the query parser");
      expect(logsContext).not.toContain("Ready to review");

      expect((await remoteClient.getRecentEvents()).map((e) => e.kind))
        .toEqual(["goal_update", "activity", "file_change", "subagent_summary"]);
      await reader.cancel();
    } finally {
      clearTimeout(sseTimeout);
      sseAbort.abort();
      await sidecar.close();
    }
  });

  test("auto-admission mode, custom TTL durations, and agent-friendly /context.md endpoint", async () => {
    const session = new SharedStreamSession({
      title: "Session using DUMMY_CONTEXT_SECRET_88",
      publisher: { kind: "claude", sessionId: "/home/alice/sessions/demo.jsonl" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      admissionMode: "manual",
      envLiterals: ["DUMMY_CONTEXT_SECRET_88"],
    });
    session.ingest({
      id: "c1",
      ts: Date.now(),
      kind: "goal_update",
      goal: "Verify agent-friendly sharing flow",
    });
    session.ingest({
      id: "c2",
      ts: Date.now() + 1,
      kind: "message",
      role: "assistant",
      text: "Ready to share without leaking DUMMY_CONTEXT_SECRET_88",
    });

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    const hostHeaders = {
      Authorization: `Bearer ${sidecar.hostToken}`,
      "Content-Type": "application/json",
    };

    try {
      // In manual mode: /context.md without token is blocked (403) and Guest OGP hides goal
      const manualCtx = await fetch(`${localUrl}/context.md`);
      expect(manualCtx.status).toBe(403);
      const manualGuestHtml = await (await fetch(`${localUrl}/`)).text();
      expect(manualGuestHtml).toContain('property="og:description"');
      expect(manualGuestHtml).toContain("knock approval required");
      expect(manualGuestHtml).not.toContain("Verify agent-friendly sharing flow");

      // Host switches to auto-admission mode
      const switchRes = await fetch(`${localUrl}/api/host/admission`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({ mode: "auto" }),
      });
      expect(switchRes.status).toBe(200);

      // Now /api/info reports auto, Guest OGP includes redacted goal & redacted title (no env secret), and /api/host/state exposes discordShareText
      const autoGuestHtml = await (await fetch(`${localUrl}/`)).text();
      expect(autoGuestHtml).toContain("Verify agent-friendly sharing flow");
      expect(autoGuestHtml).not.toContain("DUMMY_CONTEXT_SECRET_88");
      const hostStateJson = (await (
        await fetch(`${localUrl}/api/host/state`, { headers: hostHeaders })
      ).json()) as { discordShareText: string };
      expect(hostStateJson.discordShareText).toContain("/context.md");

      const info = (await (await fetch(`${localUrl}/api/info`)).json()) as {
        admissionMode: string;
      };
      expect(info.admissionMode).toBe("auto");

      const autoCtxRes = await fetch(`${localUrl}/context.md`);
      expect(autoCtxRes.status).toBe(200);
      const md = await autoCtxRes.text();
      expect(md).toContain("Verify agent-friendly sharing flow");
      expect(md).toContain("[REDACTED:ENV]");
      expect(md).not.toContain("DUMMY_CONTEXT_SECRET_88");
      expect(md).not.toContain("/home/alice");

      // Knock in auto mode immediately approves
      const knockRes = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "AutoGuest" }),
      });
      const knockData = (await knockRes.json()) as { state: string };
      expect(knockData.state).toBe("approved");

      // Custom TTL (e.g. "90m" or "15m") works via /api/host/ttl
      const ttlRes = await fetch(`${localUrl}/api/host/ttl`, {
        method: "POST",
        headers: hostHeaders,
        body: JSON.stringify({ duration: "90m" }),
      });
      expect(ttlRes.status).toBe(200);
      const ttlJson = (await ttlRes.json()) as { remainingMs: number };
      expect(ttlJson.remainingMs).toBeGreaterThan(85 * 60 * 1000);
      expect(ttlJson.remainingMs).toBeLessThanOrEqual(90 * 60 * 1000 + 1000);
    } finally {
      await sidecar.close();
    }
  });

  test("hardens attachment responses with magic-byte checks, sandbox CSP, and nosniff, and pages >50 events via HTTP", async () => {
    const validPng = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    ]);
    const activeSvg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');

    const session = new SharedStreamSession({
      publisher: { kind: "claude" },
      scope: { kind: "session", cutoff: { mode: "all" } },
      disclosure: { level: "activity_plus_chat", attachmentPolicy: "auto_share" },
      admissionMode: "auto",
    });

    const result = session.ingest({
      id: "att-msg",
      ts: Date.now(),
      kind: "message",
      role: "assistant",
      text: "Uploaded attachments",
      attachments: [
        {
          id: "valid-png",
          name: "shot.png",
          mimeType: "image/png",
          kind: "image",
          dataBase64: validPng.toString("base64"),
        },
        {
          id: "forged-svg",
          name: "evil.svg",
          mimeType: "image/png",
          kind: "image",
          dataBase64: activeSvg.toString("base64"),
        },
      ],
    });
    if (result.status !== "emitted" || result.event.kind !== "chat") throw new Error("Expected chat");
    const [png, svg] = result.event.payload.attachments!;

    for (let i = 1; i <= 65; i += 1) {
      session.ingest({
        id: `batch-${i}`,
        ts: Date.now() + i,
        kind: "tool_call",
        toolName: "Read",
        summary: `Batch item ${i}`,
      });
    }

    const sidecar = new PeekfeedSidecarServer({ session, port: 0 });
    const { localUrl } = await sidecar.start();
    try {
      const knockJson = (await (
        await fetch(`${localUrl}/api/knock`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ guestName: "AuditGuest" }),
        })
      ).json()) as { guestToken: string };
      const guestHeaders = { Authorization: `Bearer ${knockJson.guestToken}` };
      const hostHeaders = { Authorization: `Bearer ${sidecar.hostToken}` };

      // Valid PNG served inline with nosniff + sandbox CSP
      const guestPng = await fetch(`${localUrl}/api/stream/attachments/${png!.id}`, { headers: guestHeaders });
      expect(guestPng.status).toBe(200);
      expect(guestPng.headers.get("content-type")).toBe("image/png");
      expect(guestPng.headers.get("content-disposition")).toBe("inline");
      expect(guestPng.headers.get("x-content-type-options")).toBe("nosniff");
      expect(guestPng.headers.get("content-security-policy")).toContain("sandbox");

      // Active SVG (even claiming image/png) is forced to octet-stream attachment download on BOTH host and guest routes
      for (const [url, hdrs] of [
        [`${localUrl}/api/stream/attachments/${svg!.id}`, guestHeaders],
        [`${localUrl}/api/host/attachments/${svg!.id}`, hostHeaders],
      ] as const) {
        const res = await fetch(url, { headers: hdrs });
        expect(res.status).toBe(200);
        expect(res.headers.get("content-type")).toBe("application/octet-stream");
        expect(res.headers.get("content-disposition")).toContain("attachment;");
        expect(res.headers.get("x-content-type-options")).toBe("nosniff");
        expect(res.headers.get("content-security-policy")).toContain("sandbox");
      }

      // HTTP forward cursor pagination across 66 events (1 chat + 65 tool calls) skips 0 events
      const page1 = (await (
        await fetch(`${localUrl}/api/stream/events?afterSeq=0&limit=50`, { headers: guestHeaders })
      ).json()) as { events: Array<{ id: string; seq: number }>; nextCursor: number };
      expect(page1.events).toHaveLength(50);
      expect(page1.events[0]!.id).toBe("att-msg");

      const page2 = (await (
        await fetch(`${localUrl}/api/stream/events?afterSeq=${page1.nextCursor}&limit=50`, { headers: guestHeaders })
      ).json()) as { events: Array<{ id: string; seq: number }>; nextCursor: number };
      expect(page2.events).toHaveLength(16);
      expect(page2.events[page2.events.length - 1]!.id).toBe("batch-65");

      // HTTP long-poll (`waitMs`) wakes immediately when a new event is ingested
      const waitPromise = fetch(
        `${localUrl}/api/stream/events?afterSeq=${page2.nextCursor}&limit=50&waitMs=5000`,
        { headers: guestHeaders },
      );
      await new Promise((r) => setTimeout(r, 40));
      const tPush = performance.now();
      session.ingest({
        id: "long-poll-live",
        ts: Date.now(),
        kind: "message",
        role: "assistant",
        text: "Woke long-poll immediately!",
      });
      const longPollRes = await waitPromise;
      const wakeMs = performance.now() - tPush;
      expect(longPollRes.status).toBe(200);
      expect(wakeMs).toBeLessThan(1000);
      const lpJson = (await longPollRes.json()) as {
        events: Array<{ id: string }>;
        disclosureLevel: string;
        allowedGuestViews: string[];
      };
      expect(lpJson.events.map((e) => e.id)).toEqual(["long-poll-live"]);
      expect(lpJson.disclosureLevel).toBe("activity_plus_chat");
      expect(lpJson.allowedGuestViews).toEqual(["all", "chat_only", "activity_only"]);
    } finally {
      await sidecar.close();
    }
  });

  test("CLI duration parser handles presets and custom units (h/m/s/ms/bare minutes)", () => {
    expect(parseDurationMs("4h")).toBe(4 * 60 * 60 * 1000);
    expect(parseDurationMs("90m")).toBe(90 * 60 * 1000);
    expect(parseDurationMs("45")).toBe(45 * 60 * 1000);
    expect(parseDurationMs("1.5h")).toBe(90 * 60 * 1000);
    expect(parseDurationMs("90s")).toBe(90 * 1000);
    expect(() => parseDurationMs("invalid")).toThrow();
  });
});

describe("Host UX v3 Wave 1A: L2 guest-only listener, /api/info streamId, share-scoped host control", () => {
  test("GET /api/info exposes the opaque streamId (and nothing secret)", async () => {
    const session = new SharedStreamSession({ publisher: { kind: "custom" } });
    const sidecar = new PeekfeedSidecarServer({ session });
    const { localUrl } = await sidecar.start();
    try {
      const res = await fetch(`${localUrl}/api/info`);
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.streamId).toBe(session.getStream().id);
      expect(typeof body.streamId).toBe("string");
      expect(JSON.stringify(body)).not.toContain(sidecar.hostToken);
    } finally {
      await sidecar.close();
    }
  });

  test("guest_only listener serves the exact guest allowlist and 404s host routes even with a valid hostToken", async () => {
    const session = new SharedStreamSession({ publisher: { kind: "custom" }, admissionMode: "auto" });
    session.ingest({ id: "goal", ts: Date.now(), kind: "goal_update", goal: "Synthetic goal" });
    const sidecar = new PeekfeedSidecarServer({ session, listenerMode: "guest_only" });
    const { localUrl } = await sidecar.start();
    const sseAbort = new AbortController();
    try {
      const hostHeaders = {
        Authorization: `Bearer ${sidecar.hostToken}`,
        "X-Peekfeed-Host-Token": sidecar.hostToken,
        "Content-Type": "application/json",
      };
      const hostProbes: Array<[string, string]> = [
        ["GET", "/host"],
        ["GET", `/host?token=${sidecar.hostToken}`],
        ["GET", "/api/host/state"],
        ["POST", "/api/host/stop"],
        ["POST", "/api/host/ingest"],
        ["POST", "/api/host/ingest/t3"],
        ["POST", "/api/host/shares/any/stop"],
        ["GET", "/api/launcher/sessions"],
        ["POST", "/api/launcher/start"],
        ["OPTIONS", "/api/host/state"],
      ];
      for (const [method, path] of hostProbes) {
        const res = await fetch(`${localUrl}${path}`, {
          method,
          headers: hostHeaders,
          body: method === "POST" ? JSON.stringify({ events: [] }) : undefined,
        });
        expect({ method, path, status: res.status }).toEqual({ method, path, status: 404 });
      }
      // Host-only side effects never happened.
      expect(session.getState()).toBe("active");

      // Paths outside the allowlist are also absent.
      expect((await fetch(`${localUrl}/api/stream/unknown`)).status).toBe(404);
      expect((await fetch(`${localUrl}/api/info`, { method: "POST" })).status).toBe(404);

      // Guest allowlist works end to end.
      expect((await fetch(`${localUrl}/api/info`)).status).toBe(200);
      expect((await fetch(`${localUrl}/`)).status).toBe(200);
      expect((await fetch(`${localUrl}/guest`)).status).toBe(200);
      expect((await fetch(`${localUrl}/context.md`)).status).toBe(200);
      expect((await fetch(`${localUrl}/llms.txt`)).status).toBe(200);
      expect((await fetch(`${localUrl}/api/info`, { method: "OPTIONS" })).status).toBe(204);

      const knock = await fetch(`${localUrl}/api/knock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ guestName: "Synthetic guest" }),
      });
      expect(knock.status).toBe(201);
      const { guestId, guestToken } = (await knock.json()) as { guestId: string; guestToken: string };
      const guestHeaders = { Authorization: `Bearer ${guestToken}` };
      const statusRes = await fetch(`${localUrl}/api/knock/${guestId}/status`, { headers: guestHeaders });
      expect(statusRes.status).toBe(200);
      for (const path of [
        "/api/stream/status",
        "/api/stream/events",
        "/api/stream/diff",
        "/api/stream/search?q=goal",
      ]) {
        const res = await fetch(`${localUrl}${path}`, { headers: guestHeaders });
        expect({ path, status: res.status }).toEqual({ path, status: 200 });
      }
      // Unknown attachment is routed (guest-authorized 403), not physically absent (404).
      expect((await fetch(`${localUrl}/api/stream/attachments/missing`, { headers: guestHeaders })).status).toBe(403);

      const sse = await fetch(`${localUrl}/api/stream/sse`, { headers: guestHeaders, signal: sseAbort.signal });
      expect(sse.status).toBe(200);
      expect(sse.headers.get("content-type")).toContain("text/event-stream");

      const mcp = await fetch(`${localUrl}/mcp`, {
        method: "POST",
        headers: { ...guestHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      expect(mcp.status).toBe(200);
    } finally {
      sseAbort.abort();
      await sidecar.close();
    }
  });

  test("terminateConnections('share_replaced') ends open SSE streams and long-polls before returning", async () => {
    const session = new SharedStreamSession({ publisher: { kind: "custom" }, admissionMode: "auto" });
    const sidecar = new PeekfeedSidecarServer({ session, listenerMode: "guest_only" });
    const { localUrl } = await sidecar.start();
    try {
      const knock = await fetch(`${localUrl}/api/knock`, { method: "POST" });
      const { guestToken } = (await knock.json()) as { guestToken: string };
      const headers = { Authorization: `Bearer ${guestToken}` };

      const sse = await fetch(`${localUrl}/api/stream/sse`, { headers });
      expect(sse.status).toBe(200);
      const longPoll = fetch(`${localUrl}/api/stream/events?afterSeq=0&waitMs=20000`, { headers });
      // Let the long-poll register before terminating.
      await new Promise((r) => setTimeout(r, 100));

      const started = Date.now();
      sidecar.stopAndTerminate("share_replaced");
      expect(session.getState()).toBe("stopped");

      const lp = await longPoll;
      expect(lp.status).toBe(410);
      expect(await lp.json()).toEqual({ error: "share_replaced", reason: "share_replaced" });
      const sseText = await sse.text();
      expect(sseText).toContain("event: closed");
      expect(sseText).toContain('"reason":"share_replaced"');
      expect(Date.now() - started).toBeLessThan(5000);
    } finally {
      await sidecar.close();
    }
  });

  test("handleHostControlRoute enforces share_mismatch and applies share-scoped knock/stop actions", async () => {
    const session = new SharedStreamSession({ publisher: { kind: "custom" }, admissionMode: "manual" });
    session.ingest({ id: "goal", ts: Date.now(), kind: "goal_update", goal: "Synthetic share-scoped goal" });
    const sidecar = new PeekfeedSidecarServer({ session, listenerMode: "guest_only" });
    const guestBase = (await sidecar.start()).localUrl;
    const activeShareId = "share_A";
    const stoppedShares: string[] = [];
    const l1: Server = createServer((req, res) => {
      void handleHostControlRoute(req, res, {
        activeShareId,
        sidecar,
        onStop: (id) => {
          stoppedShares.push(id);
        },
      }).then((handled) => {
        if (!handled) {
          res.writeHead(404).end();
        }
      });
    });
    await new Promise<void>((r) => l1.listen(0, "127.0.0.1", () => r()));
    const addr = l1.address();
    const l1Base = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;
    const post = (path: string, body: unknown = {}) =>
      fetch(`${l1Base}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    const knockGuest = async () => {
      const res = await fetch(`${guestBase}/api/knock`, { method: "POST" });
      return (await res.json()) as { guestId: string; guestToken: string };
    };
    try {
      const alice = await knockGuest();
      const bob = await knockGuest();

      // Stale / wrong shareId never mutates the active share.
      for (const path of [
        `/api/host/shares/share_OLD/knock/${alice.guestId}/approve`,
        `/api/host/shares/share_OLD/knock/${alice.guestId}/deny`,
        "/api/host/shares/share_OLD/stop",
        "/api/host/shares/share_OLD/disclosure",
      ]) {
        const res = await post(path, { level: "activity_only" });
        expect(res.status).toBe(409);
        expect(res.headers.get("access-control-allow-origin")).toBeNull();
        expect(await res.json()).toEqual({ error: "share_mismatch" });
      }
      const staleState = await fetch(`${l1Base}/api/host/shares/share_OLD/state`);
      expect(staleState.status).toBe(409);
      expect(session.listPendingKnocks().map((g) => g.guestId).sort()).toEqual(
        [alice.guestId, bob.guestId].sort(),
      );
      expect(session.getStream().disclosure.level).not.toBe("activity_only");
      expect(session.getState()).toBe("active");

      // Unrelated paths fall through to the caller.
      expect((await fetch(`${l1Base}/api/host/state`)).status).toBe(404);

      const stateRes = await fetch(`${l1Base}/api/host/shares/${activeShareId}/state`);
      expect(stateRes.status).toBe(200);
      const state = (await stateRes.json()) as {
        shareId: string;
        pendingKnocks: Array<{ guestId: string }>;
        redactionCount: number;
        status: { streamId: string; state: string };
      };
      expect(state.shareId).toBe(activeShareId);
      expect(state.pendingKnocks).toHaveLength(2);
      expect(typeof state.redactionCount).toBe("number");
      expect(state.status.streamId).toBe(session.getStream().id);
      expect(state.status.state).toBe("active");

      const missing = await post(`/api/host/shares/${activeShareId}/attachments/unknown/approve`);
      expect(missing.status).toBe(404);
      expect(await missing.json()).toEqual({ error: "Attachment unavailable" });

      const approve = await post(`/api/host/shares/${activeShareId}/knock/${alice.guestId}/approve`);
      expect(approve.status).toBe(200);
      expect(((await approve.json()) as { guest: { state: string } }).guest.state).toBe("approved");
      const deny = await post(`/api/host/shares/${activeShareId}/knock/${bob.guestId}/deny`, { reason: "nope" });
      expect(deny.status).toBe(200);
      expect(((await deny.json()) as { guest: { state: string } }).guest.state).toBe("denied");
      expect(session.listPendingKnocks()).toHaveLength(0);

      const aliceRead = await fetch(`${guestBase}/api/stream/events`, {
        headers: { Authorization: `Bearer ${alice.guestToken}` },
      });
      expect(aliceRead.status).toBe(200);
      const bobRead = await fetch(`${guestBase}/api/stream/events`, {
        headers: { Authorization: `Bearer ${bob.guestToken}` },
      });
      expect(bobRead.status).toBe(403);

      const ttl = await post(`/api/host/shares/${activeShareId}/ttl`, { duration: "2h" });
      expect(ttl.status).toBe(200);
      const admission = await post(`/api/host/shares/${activeShareId}/admission`, { mode: "auto" });
      expect(((await admission.json()) as { admissionMode: string }).admissionMode).toBe("auto");
      const disclosure = await post(`/api/host/shares/${activeShareId}/disclosure`, { level: "chat_only" });
      expect(((await disclosure.json()) as { disclosure: { level: string } }).disclosure.level).toBe("chat_only");

      const stop = await post(`/api/host/shares/${activeShareId}/stop`);
      expect(stop.status).toBe(200);
      expect(((await stop.json()) as { shareId: string }).shareId).toBe(activeShareId);
      expect(session.getState()).toBe("stopped");
      expect(stoppedShares).toEqual([activeShareId]);
      const aliceAfterStop = await fetch(`${guestBase}/api/stream/events`, {
        headers: { Authorization: `Bearer ${alice.guestToken}` },
      });
      expect(aliceAfterStop.status).toBe(403);
    } finally {
      await new Promise<void>((r) => l1.close(() => r()));
      await sidecar.close();
    }
  });

  test("CloudflareTunnelAdapter.start refuses any localPort other than expectedLocalPort", async () => {
    let spawned = false;
    const adapter = new CloudflareTunnelAdapter({
      binaryPath: "/nonexistent/synthetic-cloudflared",
      expectedLocalPort: 41001,
      spawnImpl: (() => {
        spawned = true;
        throw new Error("spawn must not be reached");
      }) as never,
    });
    await expect(adapter.start({ localPort: 41000, streamId: "s-mismatch" })).rejects.toThrow(
      /only the guest-only listener port 41001/,
    );
    expect(spawned).toBe(false);
  });
});
