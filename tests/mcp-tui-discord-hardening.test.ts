import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  PeekfeedPublisherMcpServer,
  resolveLocalHostConnection,
} from "../src/mcp/publisher-server.ts";
import {
  handleMcpJsonRpcRequest,
  RemoteHttpStreamClient,
  type ReadOnlyStreamClient,
} from "../src/mcp/server.ts";
import { HostTerminalTui } from "../src/tui/host-tui.ts";
import { formatDiscordShareMessage, renderOpenGraphMetaTags } from "../src/web/discord.ts";

async function startTempServer(
  handler: Parameters<typeof createServer>[0],
): Promise<{ server: Server; baseUrl: string; close: () => Promise<void> }> {
  const server = createServer(handler);
  await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    server,
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((res) => {
        server.closeAllConnections?.();
        server.close(() => res());
      }),
  };
}

const VALID_STATUS_SNAPSHOT = {
  streamId: "s-1",
  publisher: { kind: "custom" as const },
  state: "active" as const,
  admissionMode: "auto" as const,
  disclosure: {
    level: "activity_plus_chat" as const,
    includeRawStdout: false,
    includeRawFileContent: false,
    includeSubagentLogs: false,
    attachmentPolicy: "summary_only" as const,
    redactPii: true,
  },
  allowedGuestViews: ["all", "chat_only", "activity_only"] as const,
  createdAt: 1_700_000_000_000,
  expiresAt: 1_700_003_600_000,
  remainingMs: 3_600_000,
  viewerCount: 1,
  pendingKnockCount: 0,
  activeFiles: [] as string[],
  subagents: [] as never[],
  latestSeq: 0,
};

const dummyClient: ReadOnlyStreamClient = {
  getStatus: () => ({
    ...VALID_STATUS_SNAPSHOT,
    allowedGuestViews: [...VALID_STATUS_SNAPSHOT.allowedGuestViews],
  }),
  getRecentEvents: () => [],
  getDiffSummary: () => [],
  searchEvents: () => [],
};

describe("RemoteHttpStreamClient hardening", () => {
  test("rejects non-http(s) URLs, malformed URLs, and embedded credentials", () => {
    const invalidUrls = [
      "not-a-url",
      "ftp://127.0.0.1:4000",
      "file:///etc/hosts",
      "javascript:alert(1)",
      "ws://127.0.0.1:4000",
      "http://user:pass@127.0.0.1:4000",
      "https://user@example.test/share",
      "https://:secret@example.test/share",
    ];
    for (const bad of invalidUrls) {
      expect(() => new RemoteHttpStreamClient(bad, "DUMMY_GUEST_TOKEN")).toThrow();
    }
  });

  test("normalizes baseUrl by stripping query, fragment, and trailing slashes before appending API path", async () => {
    const seenPaths: string[] = [];
    const { baseUrl, close } = await startTempServer((req, res) => {
      seenPaths.push(req.url ?? "");
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(VALID_STATUS_SNAPSHOT));
    });

    try {
      const client = new RemoteHttpStreamClient(
        `${baseUrl}/prefix/share///?ignored=1&foo=bar#section`,
        "DUMMY_GUEST_TOKEN",
      );
      await client.getStatus();
      expect(seenPaths).toEqual(["/prefix/share/api/stream/status"]);
    } finally {
      await close();
    }
  });

  test("rejects HTTP 302 redirects without following them", async () => {
    let targetHit = false;
    const { baseUrl, close } = await startTempServer((req, res) => {
      if (req.url?.startsWith("/redirected")) {
        targetHit = true;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ streamId: "ssrf-target" }));
        return;
      }
      res.statusCode = 302;
      res.setHeader("Location", `${baseUrl}/redirected`);
      res.end();
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, "DUMMY_GUEST_TOKEN");
      await expect(client.getStatus()).rejects.toThrow();
      expect(targetHit).toBe(false);
    } finally {
      await close();
    }
  });

  test("times out cleanly when remote server hangs", async () => {
    const { baseUrl, close } = await startTempServer((_req, _res) => {
      // Intentionally never respond.
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, "DUMMY_GUEST_TOKEN", { timeoutMs: 80 });
      const started = Date.now();
      await expect(client.getStatus()).rejects.toThrow();
      expect(Date.now() - started).toBeLessThan(3_000);

      // Invalid timeout values should construct safely (falling back to default).
      expect(() => new RemoteHttpStreamClient(baseUrl, "DUMMY_GUEST_TOKEN", { timeoutMs: 0 })).not.toThrow();
      expect(() => new RemoteHttpStreamClient(baseUrl, "DUMMY_GUEST_TOKEN", { timeoutMs: -10 })).not.toThrow();
      expect(() => new RemoteHttpStreamClient(baseUrl, "DUMMY_GUEST_TOKEN", { timeoutMs: Number.NaN })).not.toThrow();
      expect(() => new RemoteHttpStreamClient(baseUrl, "DUMMY_GUEST_TOKEN", { timeoutMs: Number.POSITIVE_INFINITY })).not.toThrow();
    } finally {
      await close();
    }
  });

  test("scrubs guestToken when remote server reflects it in body.error or statusText", async () => {
    const token = "DUMMY_GUEST_SECRET_987654";
    const { baseUrl, close } = await startTempServer((req, res) => {
      if (req.url?.includes("/diff")) {
        res.statusCode = 403;
        res.statusMessage = `Forbidden for token ${token}`;
        res.end("plain text failure");
        return;
      }
      res.statusCode = 401;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: `Invalid credentials: ${token} rejected (${token})` }));
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, token);

      let jsonErr: Error | undefined;
      try {
        await client.getStatus();
      } catch (err) {
        jsonErr = err as Error;
      }
      expect(jsonErr).toBeDefined();
      expect(jsonErr!.message).not.toContain(token);
      expect(jsonErr!.message).toContain("[REDACTED]");

      let statusErr: Error | undefined;
      try {
        await client.getDiffSummary();
      } catch (err) {
        statusErr = err as Error;
      }
      expect(statusErr).toBeDefined();
      expect(statusErr!.message).not.toContain(token);
      expect(statusErr!.message).toContain("[REDACTED]");
    } finally {
      await close();
    }
  });

  test("returns a fixed safe MCP error when a 200 response has malformed JSON containing a guest token", async () => {
    const token = "DUMMY_MALFORMED_200_TOKEN_123456";
    const rawBody = `NOT_JSON_LEAK_${token}_RAW_PAYLOAD`;
    const { baseUrl, close } = await startTempServer((req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      if (req.url?.includes("/events")) {
        res.end(JSON.stringify(rawBody));
        return;
      }
      res.end(rawBody);
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, token);

      const statusResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "malformed-200",
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        },
        client,
      );
      const statusResult = statusResp?.result as {
        isError?: boolean;
        content?: Array<{ type: string; text: string }>;
      };
      expect(statusResult?.isError).toBe(true);
      const statusText = statusResult?.content?.[0]?.text ?? "";
      expect(statusText).toBe("Invalid JSON response from peekfeed host (200)");
      expect(statusText).not.toContain(token);
      expect(statusText).not.toContain("NOT_JSON_LEAK");
      expect(statusText).not.toContain("RAW_PAYLOAD");

      const eventsResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "wrong-shape-200",
          method: "tools/call",
          params: { name: "peek_recent_events", arguments: {} },
        },
        client,
      );
      const eventsResult = eventsResp?.result as {
        isError?: boolean;
        content?: Array<{ type: string; text: string }>;
      };
      expect(eventsResult?.isError).toBe(true);
      const eventsText = eventsResult?.content?.[0]?.text ?? "";
      expect(eventsText).not.toContain(token);
      expect(eventsText).not.toContain("RAW_PAYLOAD");

      // Publisher MCP server also refuses to quote malformed 200 response bodies.
      const pubServer = new PeekfeedPublisherMcpServer({
        localUrl: baseUrl,
        hostToken: token,
        env: {},
      });
      const pubResp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "pub-malformed-200",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const pubResult = pubResp?.result as {
        isError?: boolean;
        content?: Array<{ type: string; text: string }>;
      };
      expect(pubResult?.isError).toBe(true);
      const pubText = pubResult?.content?.[0]?.text ?? "";
      expect(pubText).toBe("Invalid JSON response from peekfeed host (200)");
      expect(pubText).not.toContain(token);
      expect(pubText).not.toContain("RAW_PAYLOAD");
    } finally {
      await close();
    }
  });

  test("rejects HTTP 200 error envelopes on /api/stream/status and strips unknown keys like leakedToken", async () => {
    const token = "DUMMY_REFLECTED_GUEST_TOKEN_424242";
    let mode: "error_envelope" | "extra_keys" | "bad_events" | "extra_event_keys" = "error_envelope";
    const { baseUrl, close } = await startTempServer((req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      if (req.url?.startsWith("/api/stream/status")) {
        if (mode === "error_envelope") {
          res.end(JSON.stringify({ error: "unauthorized", reflected: token }));
          return;
        }
        res.end(
          JSON.stringify({
            ...VALID_STATUS_SNAPSHOT,
            leakedToken: token,
            headers: { authorization: `Bearer ${token}` },
            publisher: { ...VALID_STATUS_SNAPSHOT.publisher, leaked: token },
            disclosure: { ...VALID_STATUS_SNAPSHOT.disclosure, leaked: token },
          }),
        );
        return;
      }
      if (req.url?.startsWith("/api/stream/events") || req.url?.startsWith("/api/stream/search")) {
        if (mode === "bad_events") {
          res.end(JSON.stringify({ events: [{ error: "unauthorized", reflected: token }] }));
          return;
        }
        res.end(
          JSON.stringify({
            leakedEnvelope: token,
            events: [
              {
                seq: 1,
                id: "ev-1",
                ts: 1_700_000_000_100,
                kind: "goal_update",
                payload: { goal: "Ship hardening", leakedPayload: token },
                redactions: { count: 0, categories: [], leakedRedaction: token },
                leakedToken: token,
              },
            ],
          }),
        );
        return;
      }
      if (req.url?.startsWith("/api/stream/diff")) {
        if (mode === "bad_events") {
          res.end(JSON.stringify({ files: [{ error: "unauthorized", reflected: token }] }));
          return;
        }
        res.end(
          JSON.stringify({
            leakedEnvelope: token,
            files: [
              {
                filePath: "src/mcp/server.ts",
                lastChangeType: "modify",
                touchCount: 1,
                lastUpdatedAt: 1_700_000_000_200,
                leakedToken: token,
              },
            ],
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, token);

      // 1. HTTP 200 error envelope on /api/stream/status must be rejected with a fixed safe error.
      mode = "error_envelope";
      const errResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "status-err-envelope",
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        },
        client,
      );
      const errResult = errResp?.result as {
        isError?: boolean;
        content?: Array<{ type: string; text: string }>;
      };
      expect(errResult?.isError).toBe(true);
      const errText = errResult?.content?.[0]?.text ?? "";
      expect(errText).toBe("Invalid JSON response from peekfeed host");
      expect(errText).not.toContain(token);
      expect(errText).not.toContain("unauthorized");

      // 2. Valid status object with extra unknown keys must succeed and strip all unknown keys.
      mode = "extra_keys";
      const okResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "status-extra-keys",
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        },
        client,
      );
      const okResult = okResp?.result as {
        isError?: boolean;
        content?: Array<{ type: string; text: string }>;
        structuredContent?: Record<string, unknown>;
      };
      expect(okResult?.isError).toBe(false);
      const okText = okResult?.content?.[0]?.text ?? "";
      expect(okText).not.toContain(token);
      expect(okText).not.toContain("leakedToken");
      expect(okText).not.toContain("headers");
      expect(okResult?.structuredContent).toEqual({
        ...VALID_STATUS_SNAPSHOT,
        allowedGuestViews: [...VALID_STATUS_SNAPSHOT.allowedGuestViews],
      });

      // 3. HTTP 200 error envelopes inside events/diff/search arrays must also be rejected safely.
      mode = "bad_events";
      for (const [toolName, args] of [
        ["peek_recent_events", {}],
        ["peek_diff_summary", {}],
        ["peek_search", { query: "hardening" }],
      ] as const) {
        const resp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `bad-${toolName}`,
            method: "tools/call",
            params: { name: toolName, arguments: args },
          },
          client,
        );
        const result = resp?.result as {
          isError?: boolean;
          content?: Array<{ type: string; text: string }>;
        };
        expect(result?.isError).toBe(true);
        const text = result?.content?.[0]?.text ?? "";
        expect(text).toBe("Invalid JSON response from peekfeed host");
        expect(text).not.toContain(token);
        expect(text).not.toContain("unauthorized");
      }

      // 4. Valid events/diff/search items with extra unknown keys strip unknown keys cleanly.
      mode = "extra_event_keys";
      for (const [toolName, args] of [
        ["peek_recent_events", {}],
        ["peek_diff_summary", {}],
        ["peek_search", { query: "hardening" }],
      ] as const) {
        const resp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `extra-${toolName}`,
            method: "tools/call",
            params: { name: toolName, arguments: args },
          },
          client,
        );
        const result = resp?.result as {
          isError?: boolean;
          content?: Array<{ type: string; text: string }>;
        };
        expect(result?.isError).toBe(false);
        const text = result?.content?.[0]?.text ?? "";
        expect(text).not.toContain(token);
        expect(text).not.toContain("leakedToken");
        expect(text).not.toContain("leakedEnvelope");
        expect(text).not.toContain("leakedPayload");
        expect(text).not.toContain("leakedRedaction");
      }
    } finally {
      await close();
    }
  });

  test("strictly validates missing-metadata events (rejecting nested objects in goal and invalid seq/ts) on peek_recent_events and peek_search", async () => {
    const token = "DUMMY_MINIMAL_EVENT_LEAK_777888";
    let currentEvents: unknown[] = [];

    const { baseUrl, close } = await startTempServer((req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      if (req.url?.startsWith("/api/stream/events") || req.url?.startsWith("/api/stream/search")) {
        res.end(JSON.stringify({ events: currentEvents }));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, token);

      const invalidCases: Array<{ label: string; events: unknown[] }> = [
        {
          label: "object in goal with omitted id/redactions",
          events: [
            {
              seq: 1,
              ts: 1_700_000_000_100,
              kind: "goal_update",
              payload: { goal: { leakedToken: token } },
            },
          ],
        },
        {
          label: "non-numeric string seq with omitted id/redactions",
          events: [
            {
              seq: `1-${token}`,
              ts: 1_700_000_000_100,
              kind: "goal_update",
              payload: { goal: "Ship fix" },
            },
          ],
        },
        {
          label: "object seq with omitted id/redactions",
          events: [
            {
              seq: { leakedToken: token },
              ts: 1_700_000_000_100,
              kind: "goal_update",
              payload: { goal: "Ship fix" },
            },
          ],
        },
        {
          label: "non-numeric string ts with omitted id/redactions",
          events: [
            {
              seq: 1,
              ts: `2026-01-01T00:00:00Z-${token}`,
              kind: "goal_update",
              payload: { goal: "Ship fix" },
            },
          ],
        },
        {
          label: "object ts with omitted id/redactions",
          events: [
            {
              seq: 1,
              ts: { leakedToken: token },
              kind: "goal_update",
              payload: { goal: "Ship fix" },
            },
          ],
        },
        {
          label: "nested object inside touchedFiles with omitted id/redactions",
          events: [
            {
              seq: 2,
              ts: 1_700_000_000_200,
              kind: "subagent_summary",
              payload: {
                parentEventId: "ev-1",
                childId: "c-1",
                title: "Worker",
                status: "running",
                touchedFiles: [{ leakedToken: token }],
                logsHidden: true,
              },
            },
          ],
        },
      ];

      for (const testCase of invalidCases) {
        currentEvents = testCase.events;
        for (const [toolName, args] of [
          ["peek_recent_events", {}],
          ["peek_search", { query: "fix" }],
        ] as const) {
          const resp = await handleMcpJsonRpcRequest(
            {
              jsonrpc: "2.0",
              id: `${toolName}-${testCase.label}`,
              method: "tools/call",
              params: { name: toolName, arguments: args },
            },
            client,
          );
          const result = resp?.result as {
            isError?: boolean;
            content?: Array<{ type: string; text: string }>;
          };
          expect(result?.isError).toBe(true);
          const text = result?.content?.[0]?.text ?? "";
          expect(text).toBe("Invalid JSON response from peekfeed host");
          expect(text).not.toContain(token);
          expect(text).not.toContain("leakedToken");
        }
      }

      // Valid minimal event omitting id/redactions succeeds and strips unknown keys.
      currentEvents = [
        {
          seq: 7,
          ts: 1_700_000_000_700,
          kind: "goal_update",
          payload: { goal: "Minimal compatible goal", leakedPayload: token },
          leakedEnvelope: token,
        },
      ];
      for (const [toolName, args] of [
        ["peek_recent_events", {}],
        ["peek_search", { query: "Minimal" }],
      ] as const) {
        const resp = await handleMcpJsonRpcRequest(
          {
            jsonrpc: "2.0",
            id: `valid-minimal-${toolName}`,
            method: "tools/call",
            params: { name: toolName, arguments: args },
          },
          client,
        );
        const result = resp?.result as {
          isError?: boolean;
          content?: Array<{ type: string; text: string }>;
          structuredContent?: { events?: unknown[] };
        };
        expect(result?.isError).toBe(false);
        const text = result?.content?.[0]?.text ?? "";
        expect(text).not.toContain(token);
        expect(text).not.toContain("leakedPayload");
        expect(text).not.toContain("leakedEnvelope");
        expect(result?.structuredContent?.events).toEqual([
          {
            seq: 7,
            ts: 1_700_000_000_700,
            kind: "goal_update",
            payload: { goal: "Minimal compatible goal" },
          },
        ]);
      }
    } finally {
      await close();
    }
  });

  test("preserves valid 40-deep host-generated subagent trees in peek_status while stripping unknown keys at every level", async () => {
    const token = "DUMMY_DEEP_TREE_LEAK_999111";
    const depth = 40;

    // Build a valid 40-level host-generated subagent tree via SharedStreamSession,
    // then attach unknown leaked keys to every level on the serialized JSON snapshot.
    const session = new SharedStreamSession({
      publisher: { kind: "custom" },
      admissionMode: "auto",
      scope: { kind: "session", cutoff: { mode: "all" } },
    });
    const guest = session.knock({ name: "Deep Tree Guest" });
    for (let level = 0; level < depth; level += 1) {
      session.ingest({
        id: `sub-ev-${level}`,
        ts: 1_700_000_000_000 + level * 100,
        kind: "subagent_event",
        parentEventId: "root-ev",
        ...(level > 0 ? { parentChildId: `child-${level - 1}` } : {}),
        childId: `child-${level}`,
        title: `Level ${level}`,
        status: level === depth - 1 ? "running" : "done",
        touchedFiles: [`src/level-${level}.ts`],
        summary: `Summary at level ${level}`,
      });
    }
    const hostSnapshot = session.getStatusForGuest(guest.guestId) as unknown as Record<
      string,
      unknown
    >;

    // Inject unknown keys at every single node in the serialized 40-deep tree.
    let cursorNode = (hostSnapshot.subagents as Array<Record<string, unknown>>)[0];
    let injectedLevels = 0;
    while (cursorNode) {
      cursorNode.leakedToken = `${token}-level-${injectedLevels}`;
      injectedLevels += 1;
      const children = cursorNode.children as Array<Record<string, unknown>>;
      cursorNode = children[0];
    }
    expect(injectedLevels).toBe(depth);

    const { baseUrl, close } = await startTempServer((req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      if (req.url?.startsWith("/api/stream/status")) {
        res.end(JSON.stringify(hostSnapshot));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, token);
      const resp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "deep-subagent-tree",
          method: "tools/call",
          params: { name: "peek_status", arguments: {} },
        },
        client,
      );
      const result = resp?.result as {
        isError?: boolean;
        content?: Array<{ type: string; text: string }>;
        structuredContent?: { subagents?: Array<Record<string, unknown>> };
      };
      expect(result?.isError).toBe(false);
      const text = result?.content?.[0]?.text ?? "";
      expect(text).not.toContain(token);
      expect(text).not.toContain("leakedToken");

      let current = result?.structuredContent?.subagents?.[0];
      let observedLevels = 0;
      while (current) {
        expect(current.childId).toBe(`child-${observedLevels}`);
        expect(current.title).toBe(`Level ${observedLevels}`);
        expect(current.touchedFiles).toEqual([`src/level-${observedLevels}.ts`]);
        expect("leakedToken" in current).toBe(false);
        if (observedLevels > 0) {
          expect(current.parentChildId).toBe(`child-${observedLevels - 1}`);
        }
        observedLevels += 1;
        const children = current.children as Array<Record<string, unknown>>;
        current = children[0];
      }
      expect(observedLevels).toBe(depth);
    } finally {
      await close();
    }
  });
});

describe("MCP JSON-RPC 2.0 id and params validation", () => {
  const publisher = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir: tmpdir() });
  const badIds: unknown[] = [true, false, {}, [], Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY];

  for (const badId of badIds) {
    test(`rejects invalid JSON-RPC id (${String(badId)}) with -32600 and id null on both servers`, async () => {
      const req = { jsonrpc: "2.0", id: badId, method: "ping" };
      const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
      const pubResp = await publisher.handle(req as never);

      for (const resp of [roResp, pubResp]) {
        expect(resp?.error?.code).toBe(-32600);
        expect(resp?.id).toBeNull();
      }
    });
  }

  const badParams: unknown[] = [null, [], "peek_status", 123, true];

  for (const params of badParams) {
    test(`rejects non-object tools/call params (${JSON.stringify(params)}) with -32602`, async () => {
      const req = { jsonrpc: "2.0", id: 10, method: "tools/call", params };
      const roResp = await handleMcpJsonRpcRequest(req as never, dummyClient);
      const pubResp = await publisher.handle(req as never);

      for (const resp of [roResp, pubResp]) {
        expect(resp?.id).toBe(10);
        expect(resp?.error?.code).toBe(-32602);
        expect(resp?.error?.message).toBe("Invalid params");
      }
    });
  }

  const badArguments: unknown[] = [null, [], "arg", 42, false];

  for (const args of badArguments) {
    test(`rejects non-object tools/call arguments (${JSON.stringify(args)}) with -32602`, async () => {
      const roReq = {
        jsonrpc: "2.0",
        id: "req-ro",
        method: "tools/call",
        params: { name: "peek_status", arguments: args },
      };
      const pubReq = {
        jsonrpc: "2.0",
        id: "req-pub",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: args },
      };

      const roResp = await handleMcpJsonRpcRequest(roReq as never, dummyClient);
      const pubResp = await publisher.handle(pubReq as never);

      expect(roResp?.id).toBe("req-ro");
      expect(roResp?.error?.code).toBe(-32602);
      expect(roResp?.error?.message).toBe("Invalid params");

      expect(pubResp?.id).toBe("req-pub");
      expect(pubResp?.error?.code).toBe(-32602);
      expect(pubResp?.error?.message).toBe("Invalid params");
    });
  }

  test("accepts valid id types and omitted arguments on tools/call", async () => {
    const roResp = await handleMcpJsonRpcRequest(
      { jsonrpc: "2.0", id: 0, method: "tools/call", params: { name: "peek_status" } },
      dummyClient,
    );
    expect(roResp?.id).toBe(0);
    expect(roResp?.error).toBeUndefined();
    expect((roResp?.result as { isError?: boolean })?.isError).toBe(false);

    const pubResp = await publisher.handle({
      jsonrpc: "2.0",
      id: null,
      method: "tools/call",
      params: { name: "peek_publish_status" },
    });
    expect(pubResp?.id).toBeNull();
    expect(pubResp?.error).toBeUndefined();
    expect((pubResp?.result as { isError?: boolean })?.isError).toBe(false);
  });
});

describe("resolveLocalHostConnection hardening", () => {
  test("rejects symlinked parent directory for explicit hostFilePath while allowing real parent directory", () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-hostfile-sym-"));
    try {
      const realDir = join(tmpBase, "real-dir");
      mkdirSync(realDir, { recursive: true });
      const realFile = join(realDir, "host.json");
      writeFileSync(
        realFile,
        JSON.stringify({ localUrl: "http://127.0.0.1:4555", hostToken: "DUMMY_LOCAL_TOKEN" }),
        { mode: 0o600 },
      );

      const symDir = join(tmpBase, "sym-dir");
      symlinkSync(realDir, symDir);
      const viaSymlinkParent = join(symDir, "host.json");

      expect(resolveLocalHostConnection({ env: {}, hostFilePath: viaSymlinkParent })).toBeUndefined();
      expect(resolveLocalHostConnection({ env: {}, hostFilePath: realFile })).toEqual({
        localUrl: "http://127.0.0.1:4555",
        hostToken: "DUMMY_LOCAL_TOKEN",
      });
    } finally {
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("rejects oversized (> 64 KiB) host metadata files", () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-hostfile-size-"));
    try {
      const peekDir = join(tmpBase, ".peekfeed");
      mkdirSync(peekDir, { recursive: true });
      const oversizedPayload = JSON.stringify({
        localUrl: "http://127.0.0.1:4666",
        hostToken: "DUMMY_LOCAL_TOKEN",
        padding: "A".repeat(70 * 1024),
      });
      const defaultPath = join(peekDir, "host.json");
      writeFileSync(defaultPath, oversizedPayload, { mode: 0o600 });

      expect(resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toBeUndefined();
      expect(resolveLocalHostConnection({ env: {}, hostFilePath: defaultPath })).toBeUndefined();

      // A valid file under 64 KiB succeeds.
      const normalPayload = JSON.stringify({
        localUrl: "http://127.0.0.1:4666",
        hostToken: "DUMMY_LOCAL_TOKEN",
      });
      writeFileSync(defaultPath, normalPayload, { mode: 0o600 });
      expect(resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toEqual({
        localUrl: "http://127.0.0.1:4666",
        hostToken: "DUMMY_LOCAL_TOKEN",
      });
    } finally {
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });
});

interface MockTtyContext {
  output: () => string;
  emitKey: (chunk: string) => void;
  calls: {
    setRawMode: boolean[];
    resumeCount: number;
    pauseCount: number;
    listenerCount: () => number;
  };
  restore: () => void;
}

function mockTtyEnvironment(): MockTtyContext {
  const stdin = process.stdin as unknown as Record<string, unknown>;
  const stdout = process.stdout as unknown as Record<string, unknown>;

  const origStdinIsTTY = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
  const origStdoutIsTTY = Object.getOwnPropertyDescriptor(process.stdout, "isTTY");
  const origSetRawMode = stdin.setRawMode;
  const origResume = stdin.resume;
  const origPause = stdin.pause;
  const origSetEncoding = stdin.setEncoding;
  const origOn = stdin.on;
  const origOff = stdin.off;
  const origWrite = process.stdout.write.bind(process.stdout);

  const listeners = new Set<(chunk: string) => void>();
  const setRawModeCalls: boolean[] = [];
  let resumeCount = 0;
  let pauseCount = 0;
  let captured = "";

  Object.defineProperty(process.stdin, "isTTY", { value: true, configurable: true });
  Object.defineProperty(process.stdout, "isTTY", { value: true, configurable: true });
  stdin.setRawMode = (flag: boolean) => {
    setRawModeCalls.push(flag);
    return process.stdin;
  };
  stdin.resume = () => {
    resumeCount += 1;
    return process.stdin;
  };
  stdin.pause = () => {
    pauseCount += 1;
    return process.stdin;
  };
  stdin.setEncoding = () => process.stdin;
  stdin.on = (event: string, fn: (chunk: string) => void) => {
    if (event === "data") listeners.add(fn);
    return process.stdin;
  };
  stdin.off = (event: string, fn: (chunk: string) => void) => {
    if (event === "data") listeners.delete(fn);
    return process.stdin;
  };
  process.stdout.write = ((chunk: string | Uint8Array) => {
    captured += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stdout.write;

  return {
    output: () => captured,
    emitKey: (chunk: string) => {
      for (const fn of [...listeners]) {
        fn(chunk);
      }
    },
    calls: {
      setRawMode: setRawModeCalls,
      get resumeCount() {
        return resumeCount;
      },
      get pauseCount() {
        return pauseCount;
      },
      listenerCount: () => listeners.size,
    },
    restore: () => {
      if (origStdinIsTTY) Object.defineProperty(process.stdin, "isTTY", origStdinIsTTY);
      else delete stdin.isTTY;
      if (origStdoutIsTTY) Object.defineProperty(process.stdout, "isTTY", origStdoutIsTTY);
      else delete stdout.isTTY;
      stdin.setRawMode = origSetRawMode;
      stdin.resume = origResume;
      stdin.pause = origPause;
      stdin.setEncoding = origSetEncoding;
      stdin.on = origOn;
      stdin.off = origOff;
      process.stdout.write = origWrite;
    },
  };
}

describe("HostTerminalTui hardening", () => {
  test("pressing t or y on an expired/stopped stream does not throw or reject and renders an error notice", async () => {
    const tty = mockTtyEnvironment();
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);

    let cleanup: (() => void) | undefined;
    try {
      let now = 1_700_000_000_000;
      const session = new SharedStreamSession({
        publisher: { kind: "custom" },
        admissionMode: "manual",
        ttlMs: 1_000,
        clock: () => now,
      });
      // Advance clock past TTL so session is expired.
      now += 5_000;

      const tui = new HostTerminalTui({
        session,
        shareUrl: "https://share.example.test/s/demo",
        hostUiUrl: "http://127.0.0.1:41234",
        onStop: () => {},
        copyToClipboard: () => false,
      });

      cleanup = tui.start();
      tty.emitKey("t");
      tty.emitKey("y");
      await new Promise((r) => setTimeout(r, 20));

      expect(unhandled).toHaveLength(0);
      expect(tty.output()).toContain("Cannot set TTL when stream is expired");
      expect(tty.output()).toContain("Cannot approve guest when stream is expired");
    } finally {
      cleanup?.();
      process.off("unhandledRejection", onUnhandled);
      tty.restore();
    }
  });

  test("repeated q and Ctrl-C invokes async onStop only once, and handles onStop rejection safely", async () => {
    const tty = mockTtyEnvironment();
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);

    let cleanup: (() => void) | undefined;
    try {
      const session = new SharedStreamSession({ publisher: { kind: "custom" } });
      let stopCalls = 0;
      let resolveStop!: () => void;
      const tui = new HostTerminalTui({
        session,
        shareUrl: "https://share.example.test/s/demo",
        hostUiUrl: "http://127.0.0.1:41234",
        onStop: () => {
          stopCalls += 1;
          return new Promise<void>((res) => {
            resolveStop = res;
          });
        },
        copyToClipboard: () => true,
      });

      cleanup = tui.start();
      tty.emitKey("q");
      tty.emitKey("q");
      tty.emitKey("\x03");
      await new Promise((r) => setTimeout(r, 15));
      expect(stopCalls).toBe(1);
      resolveStop();
      await new Promise((r) => setTimeout(r, 15));
      // Subsequent q after resolved stop still does not re-trigger.
      tty.emitKey("q");
      await new Promise((r) => setTimeout(r, 15));
      expect(stopCalls).toBe(1);
      cleanup();
      cleanup = undefined;

      // Also verify rejecting onStop does not cause unhandled rejection and allows retry.
      let rejectCalls = 0;
      const failingTui = new HostTerminalTui({
        session,
        shareUrl: "https://share.example.test/s/demo",
        hostUiUrl: "http://127.0.0.1:41234",
        onStop: async () => {
          rejectCalls += 1;
          throw new Error("\x1b[31mstop failed\x1b[0m");
        },
        copyToClipboard: () => true,
      });
      cleanup = failingTui.start();
      tty.emitKey("\x03");
      await new Promise((r) => setTimeout(r, 20));
      expect(rejectCalls).toBe(1);
      expect(unhandled).toHaveLength(0);
      expect(tty.output()).toContain("stop failed");
    } finally {
      cleanup?.();
      process.off("unhandledRejection", onUnhandled);
      tty.restore();
    }
  });

  test("failed copyToClipboard on start() does not falsely claim copy success, and cleanup pauses stdin", () => {
    const tty = mockTtyEnvironment();
    let cleanup: (() => void) | undefined;
    try {
      const session = new SharedStreamSession({ publisher: { kind: "custom" } });
      const shareUrl = "https://share.example.test/s/no-clip";
      const tui = new HostTerminalTui({
        session,
        shareUrl,
        hostUiUrl: "http://127.0.0.1:41234",
        onStop: () => {},
        copyToClipboard: () => false,
      });

      cleanup = tui.start();
      expect(tty.output()).not.toContain("共有URLをコピーしました");
      expect(tty.output()).toContain(`URL: ${shareUrl}`);
      expect(tty.calls.resumeCount).toBe(1);
      expect(tty.calls.pauseCount).toBe(0);
      expect(tty.calls.setRawMode).toEqual([true]);
      expect(tty.calls.listenerCount()).toBe(1);

      cleanup();
      cleanup = undefined;
      expect(tty.calls.pauseCount).toBe(1);
      expect(tty.calls.setRawMode).toEqual([true, false]);
      expect(tty.calls.listenerCount()).toBe(0);
    } finally {
      cleanup?.();
      tty.restore();
    }
  });
});

describe("formatDiscordShareMessage hardening", () => {
  test("neutralizes @everyone, @here, user, and role mentions in goals without pinging", () => {
    const msg = formatDiscordShareMessage({
      shareUrl: "https://share.example.test/s/demo",
      goal: "Ping @everyone @HERE <@12345> <@!67890> <@&999> check deploy",
      admissionMode: "auto",
      state: "active",
    });

    const quoteLine = msg.split("\n").find((l) => l.startsWith("> "));
    expect(quoteLine).toBeDefined();
    expect(quoteLine).not.toMatch(/@(everyone|here)\b/i);
    expect(quoteLine).not.toMatch(/<@!?&?\d+>/);
    expect(quoteLine).toContain("@\u200beveryone");
    expect(quoteLine).toContain("@\u200bHERE");
    expect(quoteLine).toContain("<@\u200b12345>");
    expect(quoteLine).toContain("<@\u200b!67890>");
    expect(quoteLine).toContain("<@\u200b&999>");
  });

  test("strips newlines, backticks, and control chars from shareUrl and contextUrl while preserving query params", () => {
    const autoMsg = formatDiscordShareMessage({
      shareUrl: "https://share.example.test/s/demo\r\n`breakout`\x00\x9b31m/",
      contextUrl: "https://share.example.test/context.md?token=dummy_tok_123\n`evil`\t\x07",
      goal: "Normal goal",
      admissionMode: "auto",
      state: "active",
    });

    const autoLines = autoMsg.split("\n");
    expect(autoLines).toHaveLength(4);
    expect(autoMsg).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    // Inline code span on Agent line must have exactly 2 backticks (opening & closing).
    const agentLine = autoLines[3]!;
    expect(agentLine.split("`")).toHaveLength(3);
    expect(agentLine).toContain("https://share.example.test/context.md?token=dummy_tok_123evil");

    const manualMsg = formatDiscordShareMessage({
      shareUrl: "https://manual.example.test\r\n`inject`\x1b[31m///",
      admissionMode: "manual",
      state: "active",
    });
    const manualLines = manualMsg.split("\n");
    expect(manualLines).toHaveLength(3);
    expect(manualMsg).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    const mcpLine = manualLines[2]!;
    expect(mcpLine.split("`")).toHaveLength(3);
  });

  test("redacts emails and secrets split by control or zero-width characters before formatting", () => {
    const splitEmailMsg = formatDiscordShareMessage({
      shareUrl: "https://share.example.test/s/demo",
      goal: "Notify al\x00ice@exa\x07mple.test and bob\u200b@example.test",
      admissionMode: "auto",
      state: "active",
    });
    expect(splitEmailMsg).not.toContain("alice@example.test");
    expect(splitEmailMsg).not.toContain("bob@example.test");
    expect(splitEmailMsg).toContain("[REDACTED:EMAIL]");

    // Regression: U+200C (ZWNJ), U+200D (ZWJ), and U+00AD (SHY) placed immediately before '@'
    // or inside API keys must be stripped before scrubbing in both Discord and OpenGraph output.
    const zwnjZwjGoal =
      "Reach carol\u200c@example.test, dave\u200d@example.test, eve\u00ad@example.test";
    const zwnjZwjDiscord = formatDiscordShareMessage({
      shareUrl: "https://share.example.test/s/demo",
      goal: zwnjZwjGoal,
      admissionMode: "auto",
      state: "active",
    });
    const zwnjZwjQuoteLine = zwnjZwjDiscord.split("\n").find((l) => l.startsWith("> ")) ?? "";
    expect(zwnjZwjQuoteLine).toBe(
      "> Reach [REDACTED:EMAIL], [REDACTED:EMAIL], [REDACTED:EMAIL]",
    );
    expect(zwnjZwjDiscord).not.toContain("carol");
    expect(zwnjZwjDiscord).not.toContain("dave");
    expect(zwnjZwjDiscord).not.toContain("eve");
    expect(zwnjZwjDiscord).not.toContain("@example.test");

    const zwnjZwjSecretDiscord = formatDiscordShareMessage({
      shareUrl: "https://share.example.test/s/demo",
      goal: "Keys sk-\u200ctest-DUMMYKEY01234567 and ghp_\u200dDUMMYTOKEN0123456789",
      admissionMode: "auto",
      state: "active",
    });
    expect(zwnjZwjSecretDiscord).not.toContain("DUMMYKEY01234567");
    expect(zwnjZwjSecretDiscord).not.toContain("DUMMYTOKEN0123456789");
    expect(zwnjZwjSecretDiscord).toContain("[REDACTED:API_KEY]");

    const zwnjZwjOg = renderOpenGraphMetaTags({
      shareUrl: "https://live.example.test/",
      title: "Key sk-\u200ctest-DUMMYKEY01234567 ghp_\u200dDUMMYTOKEN0123456789",
      goal: zwnjZwjGoal,
      admissionMode: "auto",
      state: "active",
    });
    expect(zwnjZwjOg).toContain(
      '<meta property="og:description" content="Reach [REDACTED:EMAIL], [REDACTED:EMAIL], [REDACTED:EMAIL]" />',
    );
    expect(zwnjZwjOg).toContain(
      '<meta property="og:title" content="peekfeed — Key [REDACTED:API_KEY] [REDACTED:API_KEY]" />',
    );
    expect(zwnjZwjOg).not.toContain("carol");
    expect(zwnjZwjOg).not.toContain("dave");
    expect(zwnjZwjOg).not.toContain("eve");
    expect(zwnjZwjOg).not.toContain("@example.test");
    expect(zwnjZwjOg).not.toContain("DUMMYKEY01234567");
    expect(zwnjZwjOg).not.toContain("DUMMYTOKEN0123456789");

    // Regression: Unicode variation selectors (Default_Ignorable_Code_Point outside \p{Cf},
    // e.g. U+FE0F VS-16 and U+FE0E VS-15) immediately before '@' must be stripped before
    // scrubbing in both Discord share output and OpenGraph meta tag output.
    const vsGoal = "Ping frank\uFE0F@example.test and grace\uFE0E@example.test";
    const vsDiscord = formatDiscordShareMessage({
      shareUrl: "https://share.example.test/s/demo",
      goal: vsGoal,
      admissionMode: "auto",
      state: "active",
    });
    const vsQuoteLine = vsDiscord.split("\n").find((l) => l.startsWith("> ")) ?? "";
    expect(vsQuoteLine).toBe("> Ping [REDACTED:EMAIL] and [REDACTED:EMAIL]");
    expect(vsDiscord).not.toContain("frank");
    expect(vsDiscord).not.toContain("grace");
    expect(vsDiscord).not.toContain("@example.test");

    const vsOg = renderOpenGraphMetaTags({
      shareUrl: "https://live.example.test/",
      title: "Contact frank\uFE0F@example.test grace\uFE0E@example.test",
      goal: vsGoal,
      admissionMode: "auto",
      state: "active",
    });
    expect(vsOg).toContain(
      '<meta property="og:title" content="peekfeed — Contact [REDACTED:EMAIL] [REDACTED:EMAIL]" />',
    );
    expect(vsOg).toContain(
      '<meta property="og:description" content="Ping [REDACTED:EMAIL] and [REDACTED:EMAIL]" />',
    );
    expect(vsOg).not.toContain("frank");
    expect(vsOg).not.toContain("grace");
    expect(vsOg).not.toContain("@example.test");

    const splitSecretMsg = formatDiscordShareMessage({
      shareUrl: "https://share.example.test/s/demo",
      goal: "Rotate sk-\x07test-DUMMYKEY01234567 and ghp_\x00DUMMYTOKEN0123456789",
      admissionMode: "auto",
      state: "active",
    });
    expect(splitSecretMsg).not.toContain("sk-test-DUMMYKEY01234567");
    expect(splitSecretMsg).not.toContain("ghp_DUMMYTOKEN0123456789");
    expect(splitSecretMsg).toContain("[REDACTED:API_KEY]");

    const ogHtml = renderOpenGraphMetaTags({
      shareUrl: "https://live.example.test/",
      title: "Key sk-\x00test-DUMMYKEY01234567",
      goal: "Email al\x00ice@exa\x07mple.test",
      admissionMode: "auto",
      state: "active",
    });
    expect(ogHtml).not.toContain("sk-test-DUMMYKEY01234567");
    expect(ogHtml).not.toContain("alice@example.test");
    expect(ogHtml).not.toMatch(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/);
    expect(ogHtml).toContain("[REDACTED:API_KEY]");
    expect(ogHtml).toContain("[REDACTED:EMAIL]");
  });

  test("preserves normal OpenGraph meta tags output", () => {
    const html = renderOpenGraphMetaTags({
      shareUrl: "https://live.example.test/",
      title: "Pairing Session",
      goal: "Check status with team",
      admissionMode: "auto",
      state: "active",
    });
    expect(html).toContain('<meta property="og:title" content="peekfeed — Pairing Session" />');
    expect(html).toContain('<meta property="og:description" content="Check status with team" />');
    expect(html).toContain('<meta property="og:url" content="https://live.example.test" />');
  });
});
