import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { SharedStreamSession } from "../src/core/stream.ts";
import {
  PeekfeedPublisherMcpServer,
  PublisherConfigError,
  resolveLocalHostConnection,
  servePublisherMcpOverStdio,
} from "../src/mcp/publisher-server.ts";
import {
  handleMcpJsonRpcRequest,
  MAX_REMOTE_ERROR_BYTES,
  MAX_REMOTE_RESPONSE_BYTES,
  readBoundedResponseText,
  RemoteHttpStreamClient,
  ResponseTooLargeError,
  serveMcpOverStdio,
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

  test("preserves tunnel routing query params while stripping fragments and trailing slashes, and overrides colliding endpoint params", async () => {
    const seenUrls: string[] = [];
    const { baseUrl, close } = await startTempServer((req, res) => {
      seenUrls.push(req.url ?? "");
      res.setHeader("Content-Type", "application/json");
      if (req.url?.includes("/api/stream/status")) {
        res.end(JSON.stringify(VALID_STATUS_SNAPSHOT));
        return;
      }
      if (req.url?.includes("/api/stream/diff")) {
        res.end(JSON.stringify({ files: [] }));
        return;
      }
      if (req.url?.includes("/api/stream/events") || req.url?.includes("/api/stream/search")) {
        res.end(JSON.stringify({ events: [] }));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });

    try {
      const client = new RemoteHttpStreamClient(
        `${baseUrl}/prefix/share///?route=eu1&tenant=alpha&afterSeq=999&limit=999&q=stale#section`,
        "DUMMY_GUEST_TOKEN",
      );
      await client.getStatus();
      await client.getDiffSummary();
      await client.getRecentEvents({ afterSeq: 7, limit: 25 });
      await client.getRecentEvents();
      await client.searchEvents("deploy");

      expect(seenUrls).toEqual([
        "/prefix/share/api/stream/status?route=eu1&tenant=alpha&afterSeq=999&limit=999&q=stale",
        "/prefix/share/api/stream/diff?route=eu1&tenant=alpha&afterSeq=999&limit=999&q=stale",
        "/prefix/share/api/stream/events?route=eu1&tenant=alpha&afterSeq=7&limit=25&q=stale",
        "/prefix/share/api/stream/events?route=eu1&tenant=alpha&q=stale",
        "/prefix/share/api/stream/search?route=eu1&tenant=alpha&afterSeq=999&limit=999&q=deploy",
      ]);
    } finally {
      await close();
    }
  });

  test("rejects and cancels oversized HTTP responses and error bodies before buffering the full stream", async () => {
    // 1. Direct unit test of readBoundedResponseText cancellation on a streaming ReadableStream.
    let pulledChunks = 0;
    let cancelled = false;
    const chunk = new Uint8Array(32 * 1024).fill(0x61);
    const largeStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulledChunks += 1;
        if (pulledChunks > 500) {
          controller.close();
          return;
        }
        controller.enqueue(chunk);
      },
      cancel() {
        cancelled = true;
      },
    });
    await expect(
      readBoundedResponseText(new Response(largeStream, { status: 200 }), 128 * 1024),
    ).rejects.toThrow(ResponseTooLargeError);
    expect(cancelled).toBe(true);
    expect(pulledChunks).toBeLessThan(10);

    // 2. Content-Length upfront rejection cancels body without reading any chunks.
    let clPulled = 0;
    let clCancelled = false;
    const clStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        clPulled += 1;
        controller.enqueue(chunk);
      },
      cancel() {
        clCancelled = true;
      },
    });
    await expect(
      readBoundedResponseText(
        new Response(clStream, {
          status: 200,
          headers: { "Content-Length": String(MAX_REMOTE_RESPONSE_BYTES + 1) },
        }),
        MAX_REMOTE_RESPONSE_BYTES,
      ),
    ).rejects.toThrow(ResponseTooLargeError);
    expect(clCancelled).toBe(true);
    expect(clPulled).toBe(0);

    // 3. End-to-end HTTP tests for both RemoteHttpStreamClient and PeekfeedPublisherMcpServer.
    let mode: "ok_content_length" | "ok_chunked" | "err_chunked" = "ok_content_length";
    const { baseUrl, close } = await startTempServer((_req, res) => {
      if (mode === "ok_content_length") {
        const oversizedLen = MAX_REMOTE_RESPONSE_BYTES + 4096;
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        res.setHeader("Content-Length", String(oversizedLen));
        res.write('{"pad":"');
        res.write("x".repeat(64 * 1024));
        // Client should reject immediately from Content-Length without waiting for the rest.
        setTimeout(() => {
          if (!res.writableEnded) res.destroy();
        }, 500);
        return;
      }

      if (mode === "ok_chunked") {
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        const block = "a".repeat(64 * 1024);
        let written = 0;
        const maxToAttempt = MAX_REMOTE_RESPONSE_BYTES + 2 * 1024 * 1024;
        const push = () => {
          while (written < maxToAttempt && !res.destroyed && !res.writableEnded) {
            written += block.length;
            if (!res.write(block)) {
              res.once("drain", push);
              return;
            }
          }
          if (!res.destroyed && !res.writableEnded) {
            res.end();
          }
        };
        push();
        return;
      }

      // err_chunked: HTTP 500 with > 64 KiB error body
      res.statusCode = 500;
      res.setHeader("Content-Type", "application/json");
      const errBlock = "e".repeat(16 * 1024);
      let written = 0;
      const target = MAX_REMOTE_ERROR_BYTES + 256 * 1024;
      const pushErr = () => {
        while (written < target && !res.destroyed && !res.writableEnded) {
          written += errBlock.length;
          if (!res.write(errBlock)) {
            res.once("drain", pushErr);
            return;
          }
        }
        if (!res.destroyed && !res.writableEnded) {
          res.end();
        }
      };
      pushErr();
    });

    try {
      const remoteClient = new RemoteHttpStreamClient(baseUrl, "DUMMY_BOUND_TOKEN", { timeoutMs: 5_000 });
      const pubServer = new PeekfeedPublisherMcpServer({
        localUrl: baseUrl,
        hostToken: "DUMMY_PUB_BOUND_TOKEN",
        env: {},
      });

      mode = "ok_content_length";
      await expect(remoteClient.getStatus()).rejects.toThrow(/exceeded size limit/i);
      const pubClResp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "pub-cl",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const pubClResult = pubClResp?.result as { isError?: boolean; content?: Array<{ text: string }> };
      expect(pubClResult?.isError).toBe(true);
      expect(pubClResult?.content?.[0]?.text).toMatch(/exceeded size limit/i);

      mode = "ok_chunked";
      await expect(remoteClient.getStatus()).rejects.toThrow(/exceeded size limit/i);
      const pubChunkResp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "pub-chunked",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const pubChunkResult = pubChunkResp?.result as { isError?: boolean; content?: Array<{ text: string }> };
      expect(pubChunkResult?.isError).toBe(true);
      expect(pubChunkResult?.content?.[0]?.text).toMatch(/exceeded size limit/i);

      mode = "err_chunked";
      await expect(remoteClient.getStatus()).rejects.toThrow(/exceeded size limit/i);
      const pubErrResp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "pub-err",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const pubErrResult = pubErrResp?.result as { isError?: boolean; content?: Array<{ text: string }> };
      expect(pubErrResult?.isError).toBe(true);
      expect(pubErrResult?.content?.[0]?.text).toContain("HTTP 500");
    } finally {
      await close();
    }
  });

  test("bounds huge limit requests and caps returned event arrays in peek_recent_events and peek_search", async () => {
    const seenUrls: string[] = [];
    const manyEvents = Array.from({ length: 350 }, (_, idx) => ({
      seq: idx + 1,
      ts: 1_700_000_000_000 + idx,
      kind: "goal_update",
      payload: { goal: `goal-${idx + 1}` },
    }));

    const { baseUrl, close } = await startTempServer((req, res) => {
      seenUrls.push(req.url ?? "");
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ events: manyEvents }));
    });

    try {
      const client = new RemoteHttpStreamClient(baseUrl, "DUMMY_GUEST_TOKEN");

      // Direct client call with huge limit clamps outgoing limit=200 and caps returned events to 200.
      const directEvents = await client.getRecentEvents({ afterSeq: 0, limit: 999_999 });
      expect(seenUrls[0]).toBe("/api/stream/events?afterSeq=0&limit=200");
      expect(directEvents).toHaveLength(200);

      // MCP peek_recent_events with huge limit clamps to 200 and caps events even if host returns 350.
      const recentResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "huge-limit",
          method: "tools/call",
          params: { name: "peek_recent_events", arguments: { afterSeq: 0, limit: 1_000_000 } },
        },
        client,
      );
      const recentContent = (recentResp?.result as {
        isError?: boolean;
        structuredContent?: { events?: unknown[]; nextCursor?: number };
      });
      expect(recentContent?.isError).toBe(false);
      expect(recentContent?.structuredContent?.events).toHaveLength(200);
      expect(recentContent?.structuredContent?.nextCursor).toBe(200);

      // MCP peek_search caps returned events to 200 when host returns 350.
      const searchResp = await handleMcpJsonRpcRequest(
        {
          jsonrpc: "2.0",
          id: "huge-search",
          method: "tools/call",
          params: { name: "peek_search", arguments: { query: "goal" } },
        },
        client,
      );
      const searchContent = (searchResp?.result as {
        isError?: boolean;
        structuredContent?: { count?: number; events?: unknown[] };
      });
      expect(searchContent?.isError).toBe(false);
      expect(searchContent?.structuredContent?.events).toHaveLength(200);
      expect(searchContent?.structuredContent?.count).toBe(200);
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

  test("suppresses ALL responses for JSON-RPC notifications (ping, tools/list, tools/call valid and invalid) on both servers and stdio", async () => {
    const notifications: Record<string, unknown>[] = [
      { jsonrpc: "2.0", method: "initialize", params: {} },
      { jsonrpc: "2.0", method: "ping" },
      { jsonrpc: "2.0", method: "tools/list" },
      { jsonrpc: "2.0", method: "tools/call", params: { name: "peek_status", arguments: {} } },
      { jsonrpc: "2.0", method: "tools/call", params: { name: "peek_publish_status", arguments: {} } },
      { jsonrpc: "2.0", method: "tools/call", params: "not-an-object" },
      { jsonrpc: "2.0", method: "tools/call", params: { name: "peek_status", arguments: ["bad"] } },
      { jsonrpc: "2.0", method: "tools/call", params: { name: "peek_publish_status", arguments: 123 } },
      { jsonrpc: "2.0", method: "tools/call", params: { name: "unknown_tool", arguments: {} } },
      { jsonrpc: "2.0", method: "unknown/method" },
    ];

    for (const notif of notifications) {
      expect(await handleMcpJsonRpcRequest(notif as never, dummyClient)).toBeNull();
      expect(await publisher.handle(notif as never)).toBeNull();
    }

    // Verify over stdio that none of the notifications emit any stdout line, while a subsequent
    // request with an id receives its normal response.
    const stdioPayload =
      [
        ...notifications.map((n) => JSON.stringify(n)),
        JSON.stringify({ jsonrpc: "2.0", id: "sentinel", method: "ping" }),
      ].join("\n") + "\n";

    async function collectStdioResponses(
      serve: (input: PassThrough, output: PassThrough) => { close: () => void },
    ): Promise<Record<string, unknown>[]> {
      const input = new PassThrough();
      const output = new PassThrough();
      let buf = "";
      output.on("data", (chunk) => {
        buf += chunk.toString("utf8");
      });
      const handle = serve(input, output);
      input.write(stdioPayload);
      await new Promise((r) => setTimeout(r, 80));
      handle.close();
      return buf
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as Record<string, unknown>);
    }

    const roStdio = await collectStdioResponses((i, o) => serveMcpOverStdio(dummyClient, i, o));
    expect(roStdio).toEqual([{ jsonrpc: "2.0", id: "sentinel", result: {} }]);

    const pubStdio = await collectStdioResponses((i, o) =>
      servePublisherMcpOverStdio({ env: {}, workspaceDir: tmpdir() }, i, o),
    );
    expect(pubStdio).toEqual([{ jsonrpc: "2.0", id: "sentinel", result: {} }]);
  });
});

describe("resolveLocalHostConnection hardening", () => {
  test("rejects symlinked parent directory for explicit hostFilePath while allowing real parent directory", () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-hostfile-sym-"));
    try {
      const realDir = join(tmpBase, "real-dir");
      mkdirSync(realDir, { recursive: true, mode: 0o700 });
      chmodSync(realDir, 0o700);
      const realFile = join(realDir, "host.json");
      writeFileSync(
        realFile,
        JSON.stringify({ localUrl: "http://127.0.0.1:4555", hostToken: "DUMMY_LOCAL_TOKEN" }),
        { mode: 0o600 },
      );
      chmodSync(realFile, 0o600);

      const symDir = join(tmpBase, "sym-dir");
      symlinkSync(realDir, symDir);
      const viaSymlinkParent = join(symDir, "host.json");

      // Multi-level symlink along ancestor path must also be rejected.
      const nestedSub = join(realDir, "nested");
      mkdirSync(nestedSub, { recursive: true, mode: 0o700 });
      chmodSync(nestedSub, 0o700);
      const nestedFile = join(nestedSub, "host.json");
      writeFileSync(
        nestedFile,
        JSON.stringify({ localUrl: "http://127.0.0.1:4555", hostToken: "DUMMY_LOCAL_TOKEN" }),
        { mode: 0o600 },
      );
      chmodSync(nestedFile, 0o600);
      const viaSymlinkAncestor = join(symDir, "nested", "host.json");

      expect(resolveLocalHostConnection({ env: {}, hostFilePath: viaSymlinkParent })).toBeUndefined();
      expect(resolveLocalHostConnection({ env: {}, hostFilePath: viaSymlinkAncestor })).toBeUndefined();
      expect(resolveLocalHostConnection({ env: {}, hostFilePath: realFile })).toEqual({
        localUrl: "http://127.0.0.1:4555",
        hostToken: "DUMMY_LOCAL_TOKEN",
      });
    } finally {
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("rejects group-writable (0o620) and world-writable (0o602) host.json files and writable parent directories", async () => {
    if (typeof process.getuid !== "function") {
      return;
    }
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-hostfile-perms-"));
    try {
      const peekDir = join(tmpBase, ".peekfeed");
      mkdirSync(peekDir, { recursive: true, mode: 0o700 });
      chmodSync(peekDir, 0o700);
      const hostFile = join(peekDir, "host.json");
      const token = "DUMMY_PERM_TOKEN_555666";
      writeFileSync(
        hostFile,
        JSON.stringify({ localUrl: "http://127.0.0.1:4777", hostToken: token }),
        { mode: 0o600 },
      );

      // Group-writable host.json (0o620) must fail closed with PublisherConfigError.
      chmodSync(hostFile, 0o620);
      expect(() => resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toThrow(
        PublisherConfigError,
      );
      expect(() => resolveLocalHostConnection({ env: {}, hostFilePath: hostFile })).toThrow(
        /group- or world-writable/i,
      );

      // World-writable host.json (0o602) must fail closed with PublisherConfigError.
      chmodSync(hostFile, 0o602);
      expect(() => resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toThrow(
        PublisherConfigError,
      );

      // Publisher MCP server surfaces the error cleanly without leaking hostToken.
      const pubServer = new PeekfeedPublisherMcpServer({ env: {}, workspaceDir: tmpBase });
      const pubResp = await pubServer.handle({
        jsonrpc: "2.0",
        id: "perm-err",
        method: "tools/call",
        params: { name: "peek_publish_status", arguments: {} },
      });
      const pubResult = pubResp?.result as { isError?: boolean; content?: Array<{ text: string }> };
      expect(pubResult?.isError).toBe(true);
      expect(pubResult?.content?.[0]?.text).toMatch(/group- or world-writable/i);
      expect(pubResult?.content?.[0]?.text).not.toContain(token);

      // Restore private file mode (0o600), then test group-writable (0o720) and world-writable (0o702) parent directory.
      chmodSync(hostFile, 0o600);
      chmodSync(peekDir, 0o720);
      expect(() => resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toThrow(
        PublisherConfigError,
      );
      chmodSync(peekDir, 0o702);
      expect(() => resolveLocalHostConnection({ env: {}, hostFilePath: hostFile })).toThrow(
        /group- or world-writable directory/i,
      );

      // Restoring private 0o700 dir + 0o600 file succeeds cleanly.
      chmodSync(peekDir, 0o700);
      expect(resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toEqual({
        localUrl: "http://127.0.0.1:4777",
        hostToken: token,
      });
    } finally {
      rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test("rejects oversized (> 64 KiB) host metadata files", () => {
    const tmpBase = mkdtempSync(resolve(tmpdir(), "peekfeed-hostfile-size-"));
    try {
      const peekDir = join(tmpBase, ".peekfeed");
      mkdirSync(peekDir, { recursive: true, mode: 0o700 });
      chmodSync(peekDir, 0o700);
      const oversizedPayload = JSON.stringify({
        localUrl: "http://127.0.0.1:4666",
        hostToken: "DUMMY_LOCAL_TOKEN",
        padding: "A".repeat(70 * 1024),
      });
      const defaultPath = join(peekDir, "host.json");
      writeFileSync(defaultPath, oversizedPayload, { mode: 0o600 });
      chmodSync(defaultPath, 0o600);

      expect(resolveLocalHostConnection({ env: {}, workspaceDir: tmpBase })).toBeUndefined();
      expect(resolveLocalHostConnection({ env: {}, hostFilePath: defaultPath })).toBeUndefined();

      // A valid file under 64 KiB succeeds.
      const normalPayload = JSON.stringify({
        localUrl: "http://127.0.0.1:4666",
        hostToken: "DUMMY_LOCAL_TOKEN",
      });
      writeFileSync(defaultPath, normalPayload, { mode: 0o600 });
      chmodSync(defaultPath, 0o600);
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

  test("strips control chars and percent-encodes backticks/mentions/markdown chars in shareUrl and contextUrl while preserving query params", () => {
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
    expect(agentLine).toContain("https://share.example.test/context.md?token=dummy_tok_123%60evil%60");

    const manualMsg = formatDiscordShareMessage({
      shareUrl: "https://manual.example.test/s/\r\n`inject`\x1b[31m///",
      admissionMode: "manual",
      state: "active",
    });
    const manualLines = manualMsg.split("\n");
    expect(manualLines).toHaveLength(3);
    expect(manualMsg).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    const mcpLine = manualLines[2]!;
    expect(mcpLine.split("`")).toHaveLength(3);
  });

  test("neutralizes Discord mentions and markdown links in URLs, rejects non-HTTP schemes, and safely shell-quotes CLI URLs", () => {
    // 1. Non-HTTP(S), malformed, and credential-bearing URLs must be rejected.
    const badUrls = [
      "javascript:alert(1)",
      "file:///etc/passwd",
      "data:text/html,<script>alert(1)</script>",
      "ftp://share.example.test/file",
      "mailto:user@example.test",
      "not-a-valid-url",
      "https://user:pass@share.example.test/s/demo",
      "https://@everyone:pass@share.example.test/s/demo",
    ];
    for (const bad of badUrls) {
      expect(() =>
        formatDiscordShareMessage({ shareUrl: bad, admissionMode: "manual", state: "active" }),
      ).toThrow();
      expect(() =>
        formatDiscordShareMessage({
          shareUrl: "https://share.example.test/s/demo",
          contextUrl: bad,
          admissionMode: "auto",
          state: "active",
        }),
      ).toThrow();
      expect(() =>
        renderOpenGraphMetaTags({
          shareUrl: bad,
          admissionMode: "auto",
          state: "active",
        }),
      ).toThrow();
    }

    // 2. Mention payloads and markdown links inside URLs are percent-encoded so they cannot trigger in Discord.
    const mentionUrl =
      "https://share.example.test/s/@everyone?ping=@here&u=<@12345>&r=<@&999>&md=[click](https://evil.test)#@everyone";
    const autoMentionMsg = formatDiscordShareMessage({
      shareUrl: mentionUrl,
      admissionMode: "auto",
      state: "active",
    });
    expect(autoMentionMsg).not.toMatch(/@(everyone|here)\b/i);
    expect(autoMentionMsg).not.toMatch(/<@!?&?\d+>/);
    expect(autoMentionMsg).not.toContain("[click](");
    expect(autoMentionMsg).toContain("%40everyone");
    expect(autoMentionMsg).toContain("%40here");
    expect(autoMentionMsg).toContain("%3C%4012345%3E");
    expect(autoMentionMsg).toContain("%5Bclick%5D%28");
    // Default derived contextUrl preserves query params cleanly after /context.md.
    expect(autoMentionMsg).toContain("https://share.example.test/s/%40everyone/context.md?ping=%40here");

    // 3. Manual mode shell-quotes URLs with &, ;, $, quotes, and spaces as a single verbatim POSIX argument.
    const shellTrickyUrl =
      "https://share.example.test/s/demo's?route=eu1&token=dummy_tok&x=a'b;id&y=$HOME&z=hello world";
    const manualMsg = formatDiscordShareMessage({
      shareUrl: shellTrickyUrl,
      admissionMode: "manual",
      state: "active",
    });
    const mcpLine = manualMsg.split("\n").find((l) => l.startsWith("MCP接続: "));
    expect(mcpLine).toBeDefined();
    const match = mcpLine!.match(/^MCP接続: `bun run src\/cli\.ts mcp (.+)`$/);
    expect(match).not.toBeNull();
    const quotedArg = match![1]!;
    // Pathname apostrophe is POSIX single-quote escaped as '\'' so it stays a single argument.
    expect(quotedArg).toContain("'\\''");

    // Verify with real POSIX sh that the quoted argument expands to exactly 1 verbatim argv
    // without backgrounding (&), chaining (;), or expanding ($HOME).
    const shRes = Bun.spawnSync(
      ["sh", "-c", `set -- ${quotedArg}; printf '%s\\n%s\\n' "$#" "$1"`],
      { stdout: "pipe", stderr: "pipe" },
    );
    expect(shRes.exitCode).toBe(0);
    const shLines = shRes.stdout.toString("utf8").trimEnd().split("\n");
    expect(shLines).toEqual([
      "1",
      "https://share.example.test/s/demo's?route=eu1&token=dummy_tok&x=a%27b;id&y=$HOME&z=hello%20world",
    ]);

    // 4. IPv6 loopback URLs remain valid without encoding host brackets.
    const ipv6Msg = formatDiscordShareMessage({
      shareUrl: "http://[::1]:4321/",
      admissionMode: "manual",
      state: "active",
    });
    expect(ipv6Msg).toContain("閲覧 / ノック: http://[::1]:4321");
    expect(ipv6Msg).toContain("`bun run src/cli.ts mcp 'http://[::1]:4321'`");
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
