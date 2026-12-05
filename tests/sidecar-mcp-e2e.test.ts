import { describe, expect, test } from "bun:test";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  handleMcpJsonRpcRequest,
  RemoteHttpStreamClient,
} from "../src/mcp/server.ts";
import { PeekfeedSidecarServer } from "../src/server/http.ts";
import { parseDurationMs } from "../src/cli.ts";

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
      // 1. Web UI routes serve HTML; /host requires token
      const guestHtmlRes = await fetch(localUrl);
      expect(guestHtmlRes.status).toBe(200);
      expect(await guestHtmlRes.text()).toContain("peekfeed");

      const hostNoToken = await fetch(`${localUrl}/host`);
      expect(hostNoToken.status).toBe(403);

      const hostHtmlRes = await fetch(hostUiUrl);
      expect(hostHtmlRes.status).toBe(200);
      expect(await hostHtmlRes.text()).toContain("Host Preview");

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

  test("CLI duration parser handles presets and custom units (h/m/s/ms/bare minutes)", () => {
    expect(parseDurationMs("4h")).toBe(4 * 60 * 60 * 1000);
    expect(parseDurationMs("90m")).toBe(90 * 60 * 1000);
    expect(parseDurationMs("45")).toBe(45 * 60 * 1000);
    expect(parseDurationMs("1.5h")).toBe(90 * 60 * 1000);
    expect(parseDurationMs("90s")).toBe(90 * 1000);
    expect(() => parseDurationMs("invalid")).toThrow();
  });
});
